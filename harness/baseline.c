/*
 * Independent C harness for libdetection (PR #105 baseline).
 * Goal: establish a real behavioral baseline of the library itself,
 *       before any LuaJIT FFI / OpenResty integration.
 *
 * Build:
 *   gcc -O2 -I../include -I../../libwallarmmisc/include \
 *       baseline.c -L../build/lib -ldetection -Wl,-rpath,../build/lib -o baseline
 *
 * Uses the real API order verified against lib/test/detect_unit.c and perf/perf.c:
 *   detect_init -> detect_open -> detect_start -> detect_add_data(fin=true)
 *                -> detect_has_attack -> detect_stop -> detect_close
 */
#include <detect/detect.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct case_t {
    const char *parser;
    const char *label;   /* POS / BYPASS / BENIGN */
    const char *input;
};

static const struct case_t cases[] = {
    /* ---- SQLi positive ---- */
    {"sqli", "POS",    "123 union select"},
    {"sqli", "POS",    "1' or '1'='1"},
    {"sqli", "POS",    "1' and 1=1 union/* foo */select load_file('/etc/passwd')--"},
    {"sqli", "POS",    "1' UNION SELECT NULL,version(),NULL--"},
    {"sqli", "POS",    "admin' --"},
    {"sqli", "POS",    "1; DROP TABLE users--"},
    {"sqli", "POS",    "0); set @q=0x53454c45435420534c454550283129; prepare stmt from @q; execute stmt;#"},
    /* ---- SQLi known bypass / boundary ---- */
    {"sqli", "BYPASS", "1' union distinctrow select 1,2,3,4,user()"},
    {"sqli", "BYPASS", "0); show warnings; set @q=0x53454c45435420534c454550283129; prepare stmt from @q; execute stmt;#"},
    {"sqli", "BYPASS", "1.e(ascii 1.e(substring(1.e(select password from users limit 1) 1.e,1) 1.e))=70 or'1'='2"},
    {"sqli", "BYPASS", "1'-- %a%0aunion select 1,database(),user() -- "},
    /* ---- SQLi benign (false-positive probes) ---- */
    {"sqli", "BENIGN", "SELECT id FROM users WHERE id=1"},
    {"sqli", "BENIGN", "total (5); tax included"},
    {"sqli", "BENIGN", "Grain D'or 137 E El Camino Real"},
    {"sqli", "BENIGN", "hello world"},
    {"sqli", "BENIGN", "user=alice&page=2"},
    {"sqli", "BENIGN", "80% ACRYLIC AND 20% WOOL"},

    /* ---- Bash positive ---- */
    {"bash", "POS",    "; cat /etc/passwd"},
    {"bash", "POS",    "$(whoami)"},
    {"bash", "POS",    "1; id"},
    {"bash", "POS",    "| /bin/sh -c 'ls'"},
    /* ---- Bash benign ---- */
    {"bash", "BENIGN", "hello-world"},
    {"bash", "BENIGN", "/usr/bin/env"},

    /* ---- Path traversal positive ---- */
    {"pt",   "POS",    "../../../../etc/passwd"},
    {"pt",   "POS",    "..\\..\\windows\\win.ini"},
    {"pt",   "POS",    "/etc/passwd"},
    /* ---- Path traversal benign ---- */
    {"pt",   "BENIGN", "images/logo.png"},
    {"pt",   "BENIGN", "a/b/c"},
};

static double
now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static long
rss_kb(void)
{
    FILE *f = fopen("/proc/self/statm", "r");
    long size = 0, resident = 0;
    if (!f) return -1;
    if (fscanf(f, "%ld %ld", &size, &resident) != 2) { fclose(f); return -1; }
    fclose(f);
    return resident * (sysconf(_SC_PAGESIZE) / 1024);
}

static void
dump_ctx(struct detect *d)
{
    unsigned nctx = detect_get_nctx(d), i;
    for (i = 0; i < nctx; i++) {
        const struct detect_ctx_desc *desc = detect_ctx_get_desc(d, i);
        struct detect_ctx_result *res = (struct detect_ctx_result *)detect_ctx_get_result(d, i);
        if (!desc || !res) continue;
        printf("    ctx[%u] %s:%.*s%s%s", i, desc->rce ? "rce" : "inj",
               (int)desc->name.len, desc->name.str,
               res->parse_error ? " PARSE_ERROR" : "",
               detect_ctx_has_attack(d, i) ? " ATTACK" : "");
        if (!RB_EMPTY(&res->stat_by_flags)) {
            struct detect_flag_stat *fs;
            printf(" flags:");
            RB_FOREACH (fs, detect_flag_stat_tree, &res->stat_by_flags) {
                printf(" %.*s=%zu", (int)fs->flag_name.len, fs->flag_name.str, fs->count);
            }
        }
        printf("\n");
    }
}

static int
run_one(struct detect *d, const char *input, bool verbose)
{
    uint32_t attack_types = 0;
    bool has_attack;
    detect_start(d);
    detect_add_data(d, input, strlen(input), true);
    has_attack = detect_has_attack(d, &attack_types);
    if (verbose) dump_ctx(d);
    detect_stop(d);
    if (!has_attack) return 0;
    return (attack_types & DETECT_ATTACK_RCE) ? 2 : 1; /* 1=INJ, 2=RCE */
}

int
main(int argc, char **argv)
{
    bool verbose = (argc > 1 && strcmp(argv[1], "-v") == 0);
    size_t i, n = sizeof(cases) / sizeof(cases[0]);
    struct detect *d;
    int rc;
    long rss0, rss1;
    double t0, t1;

    if (detect_init() != 0) { fprintf(stderr, "detect_init failed\n"); return 1; }

    printf("=== libdetection behavioral baseline (PR #105) ===\n");
    printf("parser,label,verdict,attack_types,input\n");
    for (i = 0; i < n; i++) {
        d = detect_open(cases[i].parser);
        if (!d) { fprintf(stderr, "detect_open(%s) failed\n", cases[i].parser); return 1; }
        int v = run_one(d, cases[i].input, verbose);
        const char *vt = v == 0 ? "CLEAR" : (v == 2 ? "RCE" : "INJ");
        printf("%s,%s,%s,%s,%s\n", cases[i].parser, cases[i].label, vt,
               v == 0 ? "-" : (v == 2 ? "RCE" : "INJ"), cases[i].input);
        detect_close(d);
    }

    /* Lifecycle stress 1: reuse a single detect_t across 5000 start/add/stop */
    printf("\n=== lifecycle stress: single detect_t reused 5000x ===\n");
    d = detect_open("sqli");
    rss0 = rss_kb();
    t0 = now_ms();
    for (i = 0; i < 5000; i++) {
        run_one(d, (i % 2) ? "1' or '1'='1" : "hello world", false);
    }
    t1 = now_ms();
    rss1 = rss_kb();
    printf("5000 calls: %.1f ms (%.1f us/call), RSS %ld -> %ld kB (delta %+ld kB)\n",
           t1 - t0, (t1 - t0) * 1000.0 / 5000.0, rss0, rss1, rss1 - rss0);
    detect_close(d);

    /* Lifecycle stress 2: open/close 5000x */
    printf("\n=== lifecycle stress: open/close 5000x ===\n");
    rss0 = rss_kb();
    t0 = now_ms();
    for (i = 0; i < 5000; i++) {
        d = detect_open("sqli");
        run_one(d, "hello world", false);
        detect_close(d);
    }
    t1 = now_ms();
    rss1 = rss_kb();
    printf("5000 open/close: %.1f ms (%.1f us/call), RSS %ld -> %ld kB (delta %+ld kB)\n",
           t1 - t0, (t1 - t0) * 1000.0 / 5000.0, rss0, rss1, rss1 - rss0);

    /* Pathological input latency (OpenResty worker is single-threaded) */
    printf("\n=== pathological input latency (sqli) ===\n");
    {
        size_t sizes[] = {1024, 8192, 65536, 524288};
        for (i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
            char *buf = malloc(sizes[i] + 1);
            memset(buf, 'A', sizes[i]);
            memcpy(buf + sizes[i] - 12, "' or 1=1-- ", 11);
            buf[sizes[i]] = '\0';
            d = detect_open("sqli");
            t0 = now_ms();
            run_one(d, buf, false);
            t1 = now_ms();
            printf("size=%zu B: %.3f ms\n", sizes[i], t1 - t0);
            detect_close(d);
            free(buf);
        }
        /* deep nested parens */
        for (i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
            char *buf = malloc(sizes[i] + 1);
            memset(buf, '(', sizes[i]);
            buf[sizes[i]] = '\0';
            d = detect_open("sqli");
            t0 = now_ms();
            run_one(d, buf, false);
            t1 = now_ms();
            printf("nested '(' x%zu: %.3f ms\n", sizes[i], t1 - t0);
            detect_close(d);
            free(buf);
        }
    }

    /* Note: intentionally do NOT call detect_deinit() (conservative lifecycle) */
    (void)rc;
    return 0;
}
