# BlazeHTTP Corpus Scoring & Bash Parser Heap-Corruption Finding

Evaluation of Wallarm `libdetection` (this fork, branch `validation`, including PR
#105 `detect_init` thread-safety fix) against the **BlazeHTTP** corpus
(`chaitin/blazehttp` master tarball, 33,877 `.white`/`.black` HTTP request files:
33,219 white, 658 black, 1 white file >2 MiB skipped).

> BlazeHTTP is licensed GPL-3.0. The corpus itself is **not** redistributed here;
> only benchmark scripts, metrics and sample hashes from reports are included.

## Test setup

- Detector: `libdetection.so` linked against **musl** (`alpine:3.25`), loaded from
  OpenResty LuaJIT via a thin LuaJIT FFI wrapper (`semantic.lua`).
- Target extraction and decoding mirror the OpsCore WAF pipeline: query, path,
  `User-Agent`, `Referer`, `Cookie`, and body (body read capped at 1 MiB); each field
  passed through `deep_decode` + `normalize_views` (URL, HTML entity, base64, hex,
  lowercase, etc.), deduplicated per request, max input per parser call 16 KiB.
- Parsers evaluated: `sqli` (6 contexts: `data`, `str`, `rce`, `data_num`,
  `str_num`, `rce_num`), `pt` (path traversal — **not** protocol traversal), and
  `bash` (command injection).
- **libdetection has NO XSS parser** in this repository, and BlazeHTTP black samples
  span XSS, SQLi, RCE, XXE, template injection, traversal, etc. Overall recall of
  16.72%–22.19% is therefore dominated by out-of-scope attack classes; see the
  heuristic category breakdown below for SQLi-specific numbers.
- To prevent crash-prone `bash` runs from corrupting other measurements, `bash`
  was benchmarked in a **separate process run** from `sqli+pt`, with verdicts
  communicated solely via child exit codes (`42` = hit, `0` = miss) and signals
  read from `waitpid` status.

## Clean results

| Configuration | Black detected | Black recall | White FP | White FP rate | Crashes (child procs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `sqli` only (all ctx) | 98 / 658 | 14.89% | 3 / 33,218 | 0.009% | 0 |
| `sqli` (`ctx 2,5` disabled) | 98 / 658 | 14.89% | 3 / 33,218 | 0.009% | 0 |
| `sqli` + `pt` (all ctx) | 110 / 658 | 16.72% | 3 / 33,218 | 0.009% | 0 |
| `sqli` + `pt` (`ctx 2,5` disabled) | 110 / 658 | 16.72% | 3 / 33,218 | 0.009% | 0 |
| `bash` only — **unpatched** | 37 / 658 | 5.62% | 17 / 33,218 | 0.051% | **445 (1.314%)** — 249 SIGSEGV, 196 SIGILL |
| `bash` only — **patched** (`8c19845`) | 37 / 658 | 5.62% | 17 / 33,218 | 0.051% | **0 (0.000%)** |
| `sqli` + `pt` + `bash` — **patched** | 146 / 658 | 22.19% | 20 / 33,218 | 0.060% | **0 (0.000%)** |

The 445 bash crashes were **all on white (normal) samples** (445 / 33,218 = 1.34%
of normal traffic) and were driven by ordinary JSON bodies / arrays of objects /
search strings, not by attacks. On average, unpatched bash took ~115s to score
33.9k samples vs 67.6s patched (crash handling / core dump overhead).

### Heuristic black-sample category recall (overlapping regex buckets)

| Bucket | `sqli`+`pt` recall | `bash` recall (patched) |
| --- | ---: | ---: |
| SQLi-like (n=64) | **81.2%** (52/64) | 0.0% |
| XSS-like (n=152) | 38.2% (58/152) — incidental SQLi overlap, not XSS detection | 0.7% |
| Cmd/RCE-like (n=166) | 6.0% (10/166) | 4.8% (8/166) |
| PathTraversal-like (n=74) | 13.5% (10/74) | 25.7% (19/74) |
| XXE/XML-like (n=37) | 18.9% (7/37) | 5.4% (2/37) |
| Template/Expr-like (n=30) | 20.0% (6/30) | 3.3% (1/30) |

Canonical command-injection probes such as `;id`, `$(id)`, `` `id` ``, `; cat
/etc/passwd`, `; curl http://...` are detected by `bash` (reported under type bit
`DETECT_ATTACK_INJ = 2`, `RCE` bit is not set). Shell variable/IFS obfuscation such
as `c${IFS}at${IFS}/etc/passwd` and `ca$u?t` are **missed**.

## Critical vulnerability found: heap corruption in bash glob brace expansion

**Root cause:** `lib/bash/bash_lexer.re2c` (line 722 in unpatched tree) inside the
`return_word` glob brace expansion loop:

```c
char *start = memchr(ctx->lexer.buf.data.str, '{', s_len);  /* offset k >= 0 */
...
char *end = memrchr(start, '}', s_len);                     /* BUG: s_len, not s_end - start */
```

`memrchr(start, '}', s_len)` reads `s_len` bytes **starting at `start`**, reading up
to `k` bytes past `s_end`. When a stray `}` exists in that out-of-bounds region,
`end > s_end`, and the next statement computes a negative length:

```c
memcpy(pch - 1, end + 1, s_end - (end + 1) + 1);
```

converting it to `size_t` (`-1` → `SIZE_MAX`).

- Minimal 15-byte reproducer: `{"}"}{"","{"}{,`
- Minimal valid-JSON crash: `{"invoke_info":{"pos_1":[{}],"pos_2":[{}],"pos_3":[{}]}}`
- AddressSanitizer report (unpatched): `negative-size-param: (size=-1)` at
  `bash_get_token` (`lib/bash/bash_lexer.re2c:732`).
- Impact in an Nginx/OpenResty worker: a single normal-looking HTTP request can
  corrupt worker heap memory and kill the worker (SIGSEGV / SIGILL). Wild `memcpy`
  writes also overwrite adjacent shared/anonymous mappings before dying, causing
  cross-request and cross-detector state corruption.
- **Fix:** branch `fix/bash-glob-memrchr-oob` (commit `8c19845`) — bound `memrchr`
  to `(size_t)(s_end - start)` and use `memmove` for overlap safety, plus unit
  regression test `globbing_oob_regress` in `lib/test/detect_unit.c`.

## False positive analysis

1. `sqli` FPs (3 samples, all `ctx 0` (`data`) and `ctx 3` (`data_num`)): query values
   containing `&&`, e.g. `qbossid=2536&&g_tk=1508769380` and
   `key=Holiday&&_fxpcqlniredt=09031121410788884587&x-traceID=...`. The query-string
   `&&` separator is parsed as a SQL logical `AND` expression. Disabling `ctx 2,5`
   does **not** fix these (ctx 0/3 fire), and on BlazeHTTP disabling `ctx 2,5` removes
   zero black detections and zero of these 3 FPs (it only reduced FP noise on our
   earlier standalone `SELECT id FROM users` probe).
2. `bash` FPs (17 samples, 0.051%): semicolon-delimited parameter lists
   (`required=anomaly; significant=position; ...`), single quotes inside Chinese
   search keywords (`wd=高考fen'sh`), and space-bounded `id` appearing inside random
   challenge tokens.

## Reproduce

Scripts in `harness/`:

- `bench_blazehttp.lua` — non-fork `sqli`/`pt` scoring (`arg[4]` = disable_ctx list,
  `arg[5]` = parser list; **do not include `bash`** without patch or process isolation).
- `bench_clean_modes.lua` — clean runner with isolated modes:
  `luajit bench_clean_modes.lua <corpus> <lua_dir> <out.txt> sqlipt|bash [disable_ctx]`.

Raw clean outputs are under `harness/results/`:
`A_default.txt`, `B_disable_rce.txt`, `clean_sqlipt.txt`,
`clean_bash_unpatched.txt`, `clean_bash_patched.txt`.
