-- BlazeHTTP corpus scoring harness for OpsCore's semantic.lua FFI wrapper.
-- Reuses the project's encoding.deep_decode / encoding.normalize_views and
-- mirrors rules.lua's target extraction (query, uri, ua, referer, cookie, body).
--
-- Run inside an openresty/openresty:alpine container:
--   luajit bench_blazehttp.lua /corpus /lua /out/result.json [ctx2,ctx5]
--
-- The optional last arg is a comma-separated list of sqli ctx numbers to
-- disable (e.g. "2,5" for rce/rce_num) before scoring.

local ffi = require("ffi")

-- Minimal ngx shim so encoding.lua / semantic.lua can run outside OpenResty.
ngx = {
    unescape_uri = function(s)
        return (s:gsub("+", " "):gsub("%%(%x%x)", function(h)
            return string.char(tonumber(h, 16))
        end))
    end,
    log = function() end,
    WARN = 4,
}

local corpus_dir = arg[1] or "/corpus"
local lua_dir = arg[2] or "/lua"
local out_path = arg[3]
local disable_list = arg[4]
local parser_list = arg[5] or "sqli,bash,pt"

package.path = lua_dir .. "/?.lua;" .. package.path
local encoding = require("waf.encoding")
local semantic = require("waf.semantic")
assert(semantic.available, "semantic unavailable: " .. tostring(semantic.load_error))

if disable_list and disable_list ~= "" then
    for num in disable_list:gmatch("%d+") do
        local ok, err = semantic.disable_ctx("sqli", tonumber(num))
        assert(ok, "disable_ctx failed: " .. tostring(err))
    end
end

local PARSERS = {}
for name in parser_list:gmatch("[^,]+") do PARSERS[#PARSERS + 1] = name end
local MAX_BODY = 1048576 -- mirrors rules.lua f:read(1048576)
local MAX_SAMPLE = 2 * 1024 * 1024 -- skip pathological multi-MB samples

-- Collect corpus files.
local files = {}
local function scan(dir)
    local p = io.popen("find '" .. dir .. "' -type f \\( -name '*.white' -o -name '*.black' \\) | sort")
    if not p then error("cannot scan " .. dir) end
    for line in p:lines() do files[#files + 1] = line end
    p:close()
end
scan(corpus_dir)
table.sort(files)

-- views_of mirrors rules.lua: deep_decode (when decode=true) + normalize_views,
-- deduplicated, dropping empty strings.
local function views_of(s)
    local base = encoding.deep_decode(s)
    local out, seen = { base }, { [base] = true }
    local ok, views = pcall(encoding.normalize_views, base)
    if ok and type(views) == "table" then
        for _, v in ipairs(views) do
            if v ~= "" and not seen[v] then
                seen[v] = true
                out[#out + 1] = v
            end
        end
    end
    return out
end

-- Extract the same target fields rules.lua scans: query, uri, ua, referer,
-- cookie, body. Returns an array of {kind=..., value=...}.
local function extract_targets(raw)
    local head, body = raw:match("^(.-)\r?\n\r?\n(.*)$")
    if not head then head, body = raw, "" end
    local lines = {}
    for line in head:gmatch("[^\r\n]+") do lines[#lines + 1] = line end
    if #lines == 0 then return {} end

    local request = lines[1]
    local uri = request:match("^%u+%s+(%S+)") or ""
    local query = uri:match("?([^#]*)") or ""
    local path = uri:match("^([^?]*)") or ""

    local targets = {}
    local function add(kind, v)
        if v and v ~= "" then targets[#targets + 1] = { kind = kind, value = v } end
    end
    add("query", query)
    add("uri", path)

    local want = { ["user-agent"] = "ua", ["referer"] = "referer", ["cookie"] = "cookie" }
    for i = 2, #lines do
        local name, val = lines[i]:match("^([^:]+):%s*(.*)$")
        if name then
            local lname = name:lower():match("^%s*(.-)%s*$")
            if want[lname] then
                add(want[lname], val)
            end
        end
    end
    if body ~= "" then
        if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
        add("body", body)
    end
    return targets
end

ffi.cdef[[ struct timespec { long tv_sec; long tv_nsec; }; ]]
ffi.cdef[[ int clock_gettime(int clk, struct timespec *ts); ]]
local function now_us()
    local ts = ffi.new("struct timespec")
    ffi.C.clock_gettime(1, ts) -- CLOCK_MONOTONIC
    return tonumber(ts.tv_sec) * 1000000 + tonumber(ts.tv_nsec) / 1000
end

local stats = {
    total = 0, white = 0, black = 0, skipped = 0, parse_err = 0,
    detected = 0, missed = 0, fp = 0, tn = 0,
    by_parser_black = { sqli = 0, bash = 0, pt = 0 },
    by_parser_white = { sqli = 0, bash = 0, pt = 0 },
    time_us = 0, max_us = 0,
    fp_samples = {}, missed_samples = {},
}
local t_start = now_us()

for _, path in ipairs(files) do
    stats.total = stats.total + 1
    local is_black = path:sub(-6) == ".black"
    if is_black then stats.black = stats.black + 1 else stats.white = stats.white + 1 end

    local f = io.open(path, "rb")
    if not f then stats.skipped = stats.skipped + 1 else
        local raw = f:read(MAX_SAMPLE + 1)
        f:close()
        if not raw or #raw > MAX_SAMPLE then
            stats.skipped = stats.skipped + 1
        else
            local targets = extract_targets(raw)
            local hit, hit_parser, hit_kind, hit_view, hit_types = false, nil, nil, nil, 0
            local seen_view = {}
            local ok_extract = pcall(function()
                for _, t in ipairs(targets) do
                    for _, view in ipairs(views_of(t.value)) do
                        -- Global per-sample view dedup (same decoded string across
                        -- query/uri/referer need not be scored repeatedly).
                        if not seen_view[view] then
                            seen_view[view] = true
                            for _, parser in ipairs(PARSERS) do
                                local t0 = now_us()
                                local res, err = semantic.detect(parser, view)
                                local dt = now_us() - t0
                                stats.time_us = stats.time_us + dt
                                if dt > stats.max_us then stats.max_us = dt end
                                if res and res.hit then
                                    hit = true
                                    hit_parser = parser
                                    hit_kind = t.kind
                                    hit_view = view
                                    hit_types = res.types
                                    return -- break out of pcall fn on first hit
                                end
                                if not res then stats.parse_err = stats.parse_err + 1 end
                            end
                        end
                    end
                end
            end)
            if not ok_extract then stats.parse_err = stats.parse_err + 1 end

            if hit then
                if is_black then
                    stats.detected = stats.detected + 1
                    stats.by_parser_black[hit_parser] = stats.by_parser_black[hit_parser] + 1
                else
                    stats.fp = stats.fp + 1
                    stats.by_parser_white[hit_parser] = stats.by_parser_white[hit_parser] + 1
                    if #stats.fp_samples < 25 then
                        stats.fp_samples[#stats.fp_samples + 1] = {
                            path = path:match("([^/]+)$"), parser = hit_parser,
                            kind = hit_kind, view = hit_view:sub(1, 160),
                        }
                    end
                end
            else
                if is_black then
                    stats.missed = stats.missed + 1
                    if #stats.missed_samples < 25 then
                        stats.missed_samples[#stats.missed_samples + 1] = {
                            path = path:match("([^/]+)$"),
                            uri = (extract_targets(raw)[1] or {}).value or "",
                        }
                    end
                else
                    stats.tn = stats.tn + 1
                end
            end
        end
    end
    if stats.total % 5000 == 0 then
        io.stderr:write(string.format("  ... %d/%d\n", stats.total, #files))
    end
end

local elapsed_us = now_us() - t_start
local scored = stats.detected + stats.missed + stats.fp + stats.tn
local function pct(n, d) return d > 0 and (n / d * 100) or 0 end

local lines = {}
local function emit(s) lines[#lines + 1] = s end
emit("=== BlazeHTTP corpus scoring (semantic.lua + encoding.lua) ===")
emit(string.format("disable_ctx(sqli): %s", disable_list or "(none)"))
emit(string.format("parsers: %s", parser_list))
emit(string.format("total=%d  white=%d  black=%d  skipped=%d  parse_err=%d",
    stats.total, stats.white, stats.black, stats.skipped, stats.parse_err))
emit(string.format("detection_rate = %d/%d = %.2f%%", stats.detected, stats.black, pct(stats.detected, stats.black)))
emit(string.format("false_positive_rate = %d/%d = %.2f%%", stats.fp, stats.white, pct(stats.fp, stats.white)))
emit(string.format("accuracy = %d/%d = %.2f%%", stats.detected + stats.tn, scored, pct(stats.detected + stats.tn, scored)))
emit(string.format("by_parser_black: sqli=%d bash=%d pt=%d",
    stats.by_parser_black.sqli, stats.by_parser_black.bash, stats.by_parser_black.pt))
emit(string.format("by_parser_white: sqli=%d bash=%d pt=%d",
    stats.by_parser_white.sqli, stats.by_parser_white.bash, stats.by_parser_white.pt))
emit(string.format("elapsed = %.2f s ; avg detection time/sample (FFI sum) = %.2f us ; max single call = %.2f us",
    elapsed_us / 1e6, stats.time_us / math.max(1, scored), stats.max_us))
emit("")
emit("--- false positive samples (first 25) ---")
for _, s in ipairs(stats.fp_samples) do
    emit(string.format("  FP %s [%s/%s] %s", s.path, s.parser, s.kind, s.view:gsub("[\r\n]", " ")))
end
emit("")
emit("--- missed black samples (first 25) ---")
for _, s in ipairs(stats.missed_samples) do
    emit(string.format("  MISS %s %s", s.path, s.uri:gsub("[\r\n]", " "):sub(1, 140)))
end

local report = table.concat(lines, "\n") .. "\n"
io.write(report)
if out_path then
    local o = io.open(out_path, "w")
    if o then o:write(report); o:close() end
end
