-- Clean corpus scoring for libdetection via semantic.lua:
--   mode "sqlipt": single-process, runs ONLY sqli + pt (no bash parser touched).
--   mode "bash":   one fork per sample for bash; verdict passed ONLY via child
--                  exit code (42=hit, 0=miss), crashes via waitpid status.
-- No shared writable memory verdicts are trusted from crash-prone children.
--
-- Usage: luajit bench_clean_modes.lua /corpus /lua /out.txt sqlipt|bash [disable_ctx]

local ffi = require("ffi")
local C = ffi.C

ngx = {
    unescape_uri = function(s)
        return (s:gsub("+", " "):gsub("%%(%x%x)", function(h)
            return string.char(tonumber(h, 16))
        end))
    end,
    log = function() end,
    WARN = 4,
}

ffi.cdef[[
struct timespec { long tv_sec; long tv_nsec; };
int clock_gettime(int clk, struct timespec *ts);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
]]

local corpus_dir = arg[1] or "/corpus"
local lua_dir = arg[2] or "/lua"
local out_path = arg[3] or "/tmp/out.txt"
local mode = arg[4] or "sqlipt"
local disable_ctx = arg[5] or ""

package.path = lua_dir .. "/?.lua;" .. package.path
local encoding = require("waf.encoding")
local semantic = require("waf.semantic")
assert(semantic.available, "semantic unavailable: " .. tostring(semantic.load_error))

if disable_ctx ~= "" then
    for n in disable_ctx:gmatch("%d+") do
        assert(semantic.disable_ctx("sqli", tonumber(n)))
    end
end

local MAX_BODY = 1048576
local MAX_SAMPLE = 2 * 1024 * 1024

local function now_us()
    local ts = ffi.new("struct timespec")
    C.clock_gettime(1, ts)
    return tonumber(ts.tv_sec) * 1000000 + tonumber(ts.tv_nsec) / 1000
end

local files = {}
do
    local p = io.popen("find '" .. corpus_dir .. "' -type f \\( -name '*.white' -o -name '*.black' \\) | sort")
    for line in p:lines() do files[#files + 1] = line end
    p:close()
    table.sort(files)
end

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

local function extract_targets(raw)
    local head, body = raw:match("^(.-)\r?\n\r?\n(.*)$")
    if not head then head, body = raw, "" end
    local lines = {}
    for line in head:gmatch("[^\r\n]+") do lines[#lines + 1] = line end
    if #lines == 0 then return {} end
    local uri = lines[1]:match("^%u+%s+(%S+)") or ""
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
            if want[lname] then add(want[lname], val) end
        end
    end
    if body ~= "" then
        if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
        add("body", body)
    end
    return targets
end

local CATS = {
    { bit = 1, name = "SQLi-like" },
    { bit = 2, name = "XSS-like" },
    { bit = 4, name = "Cmd/RCE-like" },
    { bit = 8, name = "PathTraversal-like" },
    { bit = 16, name = "XXE/XML-like" },
    { bit = 32, name = "Template/Expr-like" },
    { bit = 64, name = "Other (unclassified)" },
}
local function classify_views(views)
    local mask = 0
    for _, v in ipairs(views) do
        local s = v:sub(1, 65536):lower()
        if s:find("union%s+select") or s:find("select.-%s+from") or s:find("['\"]%s*or%s*['\"]?[%w]+")
            or s:find("sleep%s*%(%s*%d") or s:find("benchmark%s*%(") or s:find("xp_cmdshell")
            or s:find("information_schema") or s:find("into%s+outfile") or s:find("updatexml%s*%(")
            or s:find("extractvalue%s*%(") or s:find("order%s+by%s+%d") or s:find("%-%-[%s#]") then
            mask = mask + 1
        end
        if s:find("<script") or s:find("javascript:") or s:find("onerror%s*=") or s:find("onload%s*=")
            or s:find("<svg") or s:find("<iframe") or s:find("alert%s*%(") or s:find("document%.cookie")
            or s:find("<img") or s:find("ontoggle%s*=") or s:find("onfocus%s*=") then
            mask = mask + 2
        end
        if s:find("/bin/sh") or s:find("cmd%.exe") or s:find("powershell") or s:find("bash%s+%-c")
            or s:find("whoami") or s:find("wget%s+http") or s:find("curl%s+http") or s:find("%$%(")
            or s:find(";id") or s:find("|id") or s:find(";cat") or s:find("|cat") or s:find("`%w")
            or s:find("exec%s*%(") or s:find("nslookup") or s:find("/dev/tcp") then
            mask = mask + 4
        end
        if s:find("%.%.[\\/]") or s:find("/etc/passwd") or s:find("win%.ini") or s:find("boot%.ini") then
            mask = mask + 8
        end
        if s:find("<!doctype") or s:find("<!entity") or s:find("xxe") then mask = mask + 16 end
        if s:find("{{.-}}") or s:find("%${") or s:find("#{") then mask = mask + 32 end
    end
    if mask == 0 then mask = 64 end
    return mask
end

local stats = {
    total = 0, white = 0, black = 0, skipped = 0,
    tp = 0, fp = 0, cat_n = {}, cat_tp = {},
    crashes = 0, crash_white = 0, crash_black = 0,
    by_parser_tp = { sqli = 0, pt = 0, bash = 0 },
    by_parser_fp = { sqli = 0, pt = 0, bash = 0 },
    signals = {},
    fp_list = {}, crash_list = {},
    ffi_us = 0, max_call_us = 0,
}
local t_start = now_us()

for _, path in ipairs(files) do
    local is_black = path:sub(-6) == ".black"
    local basename = path:match("([^/]+)$")
    local f = io.open(path, "rb")
    local raw = f and f:read(MAX_SAMPLE + 1) or nil
    if f then f:close() end
    if not raw or #raw > MAX_SAMPLE then
        stats.skipped = stats.skipped + 1
    else
        stats.total = stats.total + 1
        if is_black then stats.black = stats.black + 1 else stats.white = stats.white + 1 end
        local targets = extract_targets(raw)
        local all_views, seen_view = {}, {}
        for _, t in ipairs(targets) do
            for _, v in ipairs(views_of(t.value)) do
                if not seen_view[v] then
                    seen_view[v] = true
                    all_views[#all_views + 1] = v
                end
            end
        end
        local cat_mask = classify_views(all_views)
        for _, cat in ipairs(CATS) do
            if is_black and cat_mask % (cat.bit * 2) >= cat.bit then
                stats.cat_n[cat.bit] = (stats.cat_n[cat.bit] or 0) + 1
            end
        end

        local hit, crashed, hit_parser, crash_sig = false, false, nil, nil
        if mode == "sqlipt" then
            local hit_sqli, hit_pt = false, false
            for _, v in ipairs(all_views) do
                local t0 = now_us()
                if not hit_sqli then
                    local r = semantic.detect("sqli", v)
                    if r and r.hit then hit_sqli = true end
                end
                if not hit_pt then
                    local r = semantic.detect("pt", v)
                    if r and r.hit then hit_pt = true end
                end
                stats.ffi_us = stats.ffi_us + (now_us() - t0)
                if hit_sqli and hit_pt then break end
            end
            hit = hit_sqli or hit_pt
            if hit_sqli then hit_parser = "sqli" end
            if hit then
                if hit_sqli and not hit_pt then hit_parser = "sqli" else hit_parser = hit_parser or "pt" end
            end
            if hit_sqli and hit_pt then hit_parser = "sqli+pt" end
            stats.by_parser_tp.sqli = stats.by_parser_tp.sqli + (hit_sqli and is_black and 1 or 0)
            stats.by_parser_tp.pt = stats.by_parser_tp.pt + (hit_pt and is_black and 1 or 0)
            stats.by_parser_fp.sqli = stats.by_parser_fp.sqli + (hit_sqli and not is_black and 1 or 0)
            stats.by_parser_fp.pt = stats.by_parser_fp.pt + (hit_pt and not is_black and 1 or 0)
        else
            local pid = C.fork()
            assert(pid >= 0, "fork failed")
            if pid == 0 then
                for _, v in ipairs(all_views) do
                    local r = semantic.detect("bash", v)
                    if r and r.hit then C._exit(42) end
                end
                C._exit(0)
            end
            local st = ffi.new("int[1]")
            C.waitpid(pid, st, 0)
            local status = st[0]
            local low = status % 128
            if low ~= 0 and low ~= 0x7f then
                crashed = true
                crash_sig = low
            elseif math.floor(status / 256) == 42 then
                hit = true
                hit_parser = "bash"
            end
            if crashed then
                stats.crashes = stats.crashes + 1
                stats.signals[crash_sig] = (stats.signals[crash_sig] or 0) + 1
                if is_black then stats.crash_black = stats.crash_black + 1 else stats.crash_white = stats.crash_white + 1 end
                if #stats.crash_list < 25 then
                    stats.crash_list[#stats.crash_list + 1] = string.format("  CRASH %s %s sig=%d (counted as NOT hit; file=%s)",
                        basename, is_black and "BLACK" or "WHITE", crash_sig, basename)
                end
            end
        end

        if is_black then
            if hit then
                stats.tp = stats.tp + 1
                for _, cat in ipairs(CATS) do
                    if cat_mask % (cat.bit * 2) >= cat.bit then
                        stats.cat_tp[cat.bit] = (stats.cat_tp[cat.bit] or 0) + 1
                    end
                end
            end
        else
            if hit and not crashed then
                stats.fp = stats.fp + 1
                if #stats.fp_list < 30 then
                    local desc = {}
                    for _, v in ipairs(all_views) do
                        local r = semantic.detect(mode == "bash" and "bash" or "sqli", v)
                        if r and r.hit then desc[#desc + 1] = v:sub(1, 140):gsub("[\r\n]", " ") end
                        if #desc >= 2 then break end
                    end
                    stats.fp_list[#stats.fp_list + 1] = string.format("  FP %s via=%s: %s", basename, tostring(hit_parser), table.concat(desc, " | "))
                end
            end
        end
    end
end

local elapsed = (now_us() - t_start) / 1e6
local function pct(a, b) return b > 0 and (a / b * 100) or 0 end
local scored_b = stats.black - (mode == "bash" and stats.crash_black or 0)
local scored_w = stats.white - (mode == "bash" and stats.crash_white or 0)

local L = {}
local function emit(s) L[#L + 1] = s end
emit(string.format("=== BlazeHTTP clean scoring mode=%s disable_ctx=%s ===", mode, disable_ctx))
emit(string.format("total=%d white=%d black=%d skipped=%d elapsed=%.2fs", stats.total, stats.white, stats.black, stats.skipped, elapsed))
emit(string.format("TP=%d/%d (%.2f%% of all black)  FP=%d/%d (%.3f%%)", stats.tp, stats.black, pct(stats.tp, stats.black), stats.fp, stats.white, pct(stats.fp, stats.white)))
if mode == "bash" then
    emit(string.format("crashes=%d (%.3f%% of total; white=%d, black=%d; signals=%s)", stats.crashes, pct(stats.crashes, stats.total), stats.crash_white, stats.crash_black,
        (function() local t = {} for s, n in pairs(stats.signals) do t[#t+1] = "sig" .. s .. ":" .. n end return table.concat(t, ",") end)()))
    emit(string.format("on non-crashed samples: TP=%d/%d (%.2f%%) FP=%d/%d (%.3f%%); crashes counted as blocked would give black rate %.2f%%", stats.tp, scored_b, pct(stats.tp, scored_b), stats.fp, scored_w, pct(stats.fp, scored_w), pct(stats.tp, stats.black)))
end
if mode == "sqlipt" then
    emit(string.format("sqli black_hit=%d white_hit=%d ; pt black_hit=%d white_hit=%d",
        stats.by_parser_tp.sqli, stats.by_parser_fp.sqli, stats.by_parser_tp.pt, stats.by_parser_fp.pt))
end
emit("")
emit("--- Black recall by heuristic category (overlapping) ---")
for _, cat in ipairs(CATS) do
    local n = stats.cat_n[cat.bit] or 0
    emit(string.format("  %-22s recall=%5.1f%% (%d/%d)", cat.name, pct(stats.cat_tp[cat.bit] or 0, n), stats.cat_tp[cat.bit] or 0, n))
end
emit("")
emit("--- FP samples ---")
for _, s in ipairs(stats.fp_list) do emit(s) end
emit("--- Crash samples (first 25) ---")
for _, s in ipairs(stats.crash_list) do emit(s) end

local report = table.concat(L, "\n") .. "\n"
io.write(report)
local o = io.open(out_path, "w")
if o then o:write(report); o:close() end
