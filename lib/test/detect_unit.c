#include <CUnit/Basic.h>
#include <errno.h>
#include <string.h>
#include <detect/detect.h>
#include <pthread.h>
#include <stdlib.h>
#include "../bash/bash_test.h"

#define STR_LEN_ARGS(str) str, sizeof(str) - 1

#define s_type_checks_(typename, has_attack, ...)                                           \
    s_type_checks(                                                                          \
        typename, (const struct detect_str[]){__VA_ARGS__},                                 \
        sizeof((const struct detect_str[]){__VA_ARGS__}) / sizeof(const struct detect_str), \
        has_attack)

#define s_sqli_attacks(...)     s_type_checks_("sqli", true, __VA_ARGS__)
#define s_sqli_not_attacks(...) s_type_checks_("sqli", false, __VA_ARGS__)

#define s_bash_attacks(...)     s_type_checks_("bash", true, __VA_ARGS__)
#define s_bash_not_attacks(...) s_type_checks_("bash", false, __VA_ARGS__)

#define s_pt_attacks(...)       s_type_checks_("pt", true, __VA_ARGS__)
#define s_pt_not_attacks(...)   s_type_checks_("pt", false, __VA_ARGS__)

static void
s_type_checks(const char *typename, const struct detect_str *tests, size_t ntests, bool has_attack)
{
    struct detect *detect;

    CU_ASSERT_PTR_NOT_NULL_FATAL(detect = detect_open(typename));
    for (size_t i = 0; i != ntests; i++) {
        uint32_t attack_types;

        CU_ASSERT_EQUAL(detect_start(detect), 0);
        CU_ASSERT_EQUAL(detect_add_data(detect, tests[i].str, tests[i].len, true), 0);
        CU_ASSERT_EQUAL(detect_has_attack(detect, &attack_types), has_attack);
        CU_ASSERT_EQUAL(detect_stop(detect), 0);
    }
    CU_ASSERT_EQUAL(detect_close(detect), 0);
}

static void
Tsimplest(void)
{
    CU_ASSERT_EQUAL(detect_init(), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
    CU_ASSERT_EQUAL(detect_init(), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
}

static void
Topen_after_deinit(void)
{
    struct detect *detect;

    CU_ASSERT_EQUAL(detect_init(), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
    CU_ASSERT_PTR_NULL(detect = detect_open("sqli"));
    if (detect != NULL)
        detect_close(detect);
    CU_ASSERT_EQUAL(detect_init(), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(detect = detect_open("sqli"));
    CU_ASSERT_EQUAL(detect_close(detect), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
}

#define INIT_RACE_THREADS 8
#define INIT_RACE_ROUNDS  50

struct s_init_race {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    bool go;
    unsigned failures;
};

static void *
s_init_race_worker(void *arg)
{
    struct s_init_race *race = arg;
    struct detect *detect;
    bool failed = false;

    pthread_mutex_lock(&race->lock);
    while (!race->go) pthread_cond_wait(&race->cond, &race->lock);
    pthread_mutex_unlock(&race->lock);

    if (detect_init() != 0)
        failed = true;
    else if ((detect = detect_open("sqli")) == NULL)
        failed = true;
    else if (detect_close(detect) != 0)
        failed = true;

    if (failed) {
        pthread_mutex_lock(&race->lock);
        race->failures++;
        pthread_mutex_unlock(&race->lock);
    }
    return (NULL);
}

static void
Tinit_concurrent(void)
{
    struct s_init_race race = {
        .lock = PTHREAD_MUTEX_INITIALIZER,
        .cond = PTHREAD_COND_INITIALIZER,
    };
    pthread_t threads[INIT_RACE_THREADS];

    for (unsigned round = 0; round != INIT_RACE_ROUNDS; round++) {
        race.go = false;
        for (unsigned i = 0; i != INIT_RACE_THREADS; i++)
            CU_ASSERT_EQUAL_FATAL(pthread_create(&threads[i], NULL, s_init_race_worker, &race), 0);
        pthread_mutex_lock(&race.lock);
        race.go = true;
        pthread_cond_broadcast(&race.cond);
        pthread_mutex_unlock(&race.lock);
        for (unsigned i = 0; i != INIT_RACE_THREADS; i++) pthread_join(threads[i], NULL);
        CU_ASSERT_EQUAL(detect_deinit(), 0);
    }
    CU_ASSERT_EQUAL(race.failures, 0);
}

static void
s_stream_check(
    const char *parser_name, const unsigned char *data, size_t len,
    const size_t *steps, size_t nsteps, bool expected)
{
    struct detect *detect;
    size_t pos = 0;
    uint32_t attack_types = 0;

    CU_ASSERT_PTR_NOT_NULL_FATAL(detect = detect_open(parser_name));
    CU_ASSERT_EQUAL(detect_start(detect), 0);
    for (size_t i = 0; i < nsteps; i++) {
        size_t n = steps[i];
        bool fin;

        CU_ASSERT_FATAL(n <= len - pos);
        pos += n;
        fin = (pos == len);
        CU_ASSERT_EQUAL(detect_add_data(detect, data + pos - n, n, fin), 0);
    }
    CU_ASSERT_EQUAL(detect_has_attack(detect, &attack_types), expected);
    CU_ASSERT_EQUAL(detect_stop(detect), 0);
    CU_ASSERT_EQUAL(detect_close(detect), 0);
}

static void
Tstream_bytestream_consistency(void)
{
    static const char *payloads[] = {
        "ct''${",
        "' union select 1--",
        "1' or '1'='1",
        "a${IFS}id",
        "`id`",
        "x=${PATH:-/bin}/sh",
        "'; echo ${x:0:1}''",
        "select 1 from t where a='b''c'${x}",
        "/../../etc/passwd",
    };
    const char *parsers[] = {"sqli", "bash", "pt"};

    CU_ASSERT_EQUAL(detect_init(), 0);
    for (size_t p = 0; p < sizeof(parsers) / sizeof(parsers[0]); p++) {
        for (size_t k = 0; k < sizeof(payloads) / sizeof(payloads[0]); k++) {
            const unsigned char *s = (const unsigned char *)payloads[k];
            size_t len = strlen(payloads[k]);
            size_t steps[256];
            uint32_t single_types = 0;
            struct detect *d;
            bool expected;

            CU_ASSERT_PTR_NOT_NULL_FATAL(d = detect_open(parsers[p]));
            CU_ASSERT_EQUAL(detect_start(d), 0);
            CU_ASSERT_EQUAL(detect_add_data(d, s, len, true), 0);
            expected = detect_has_attack(d, &single_types);
            CU_ASSERT_EQUAL(detect_stop(d), 0);
            CU_ASSERT_EQUAL(detect_close(d), 0);

            /* Every 2-way split plus 1-byte streaming with empty and NULL chunks. */
            for (size_t cut = 0; cut <= len; cut++) {
                struct detect *sd;

                sd = detect_open(parsers[p]);
                CU_ASSERT_PTR_NOT_NULL_FATAL(sd);
                CU_ASSERT_EQUAL(detect_start(sd), 0);
                CU_ASSERT_EQUAL(detect_add_data(sd, s, cut, false), 0);
                CU_ASSERT_EQUAL(detect_add_data(sd, NULL, 0, false), 0);
                CU_ASSERT_EQUAL(detect_add_data(sd, s + cut, len - cut, true), 0);
                {
                    uint32_t st_types = 0;
                    CU_ASSERT_EQUAL(detect_has_attack(sd, &st_types), expected);
                    CU_ASSERT_EQUAL(st_types, single_types);
                }
                CU_ASSERT_EQUAL(detect_stop(sd), 0);
                CU_ASSERT_EQUAL(detect_close(sd), 0);
            }

            for (size_t i = 0; i < len; i++) steps[i] = 1;
            s_stream_check(parsers[p], s, len, steps, len, expected);
        }
    }
    /* Exact 3-chunk regression ("ct''" | "$" | "{") that overflowed tmp_data. */
    {
        static const char *seq[] = {"ct''", "$", "{"};
        for (size_t p = 0; p < sizeof(parsers) / sizeof(parsers[0]); p++) {
            struct detect *d = detect_open(parsers[p]);
            uint32_t t = 0;

            CU_ASSERT_PTR_NOT_NULL_FATAL(d);
            CU_ASSERT_EQUAL(detect_start(d), 0);
            CU_ASSERT_EQUAL(detect_add_data(d, seq[0], 4, false), 0);
            CU_ASSERT_EQUAL(detect_add_data(d, seq[1], 1, false), 0);
            CU_ASSERT_EQUAL(detect_add_data(d, seq[2], 1, true), 0);
            (void)detect_has_attack(d, &t);
            CU_ASSERT_EQUAL(detect_stop(d), 0);
            CU_ASSERT_EQUAL(detect_close(d), 0);
        }
    }
    /* NULL with non-zero size must be rejected with EINVAL, never crash. */
    {
        struct detect *d = detect_open("sqli");
        CU_ASSERT_PTR_NOT_NULL_FATAL(d);
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, NULL, 5, false), EINVAL);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        CU_ASSERT_EQUAL(detect_close(d), 0);
    }
    CU_ASSERT_EQUAL(detect_deinit(), 0);
}

static void
Tsqli_long_token_bypass(void)
{
    struct {
        char *prefix;
        size_t nfill;
        char fill;
        const char *suffix;
        bool expect;
    } cases[] = {
        {NULL, 256, 'a', " union select 1", true},
        {NULL, 257, 'a', " union select 1", true},
        {NULL, 5000, 'a', " union select 1", true},
        {NULL, 257, '1', " union select 1", true},
        {NULL, 300, 'a', " OR 1=1--", true},
        {NULL, 300, 'a', "; DROP TABLE users--", true},
        {"union select 1 ", 300, 'a', "", true},
        {NULL, 5000, 'a', " union select 1", true},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t pl = cases[i].prefix ? strlen(cases[i].prefix) : 0;
        size_t ql = strlen(cases[i].suffix);
        size_t total = pl + cases[i].nfill + ql;
        char *buf = malloc(total + 1);
        struct detect *d;
        uint32_t types = 0;

        CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
        if (pl) memcpy(buf, cases[i].prefix, pl);
        memset(buf + pl, cases[i].fill, cases[i].nfill);
        memcpy(buf + pl + cases[i].nfill, cases[i].suffix, ql);
        buf[total] = 0;

        CU_ASSERT_PTR_NOT_NULL_FATAL(d = detect_open("sqli"));
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, buf, total, true), 0);
        CU_ASSERT_EQUAL(detect_has_attack(d, &types), cases[i].expect);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        CU_ASSERT_EQUAL(detect_close(d), 0);
        free(buf);
    }
    /* Also long hex literal with keyword tail (0x + >2048 hex digits). */
    {
        size_t total = 2 + 5000 + strlen(" union select 1");
        char *buf = malloc(total + 1);
        struct detect *d;
        uint32_t types = 0;

        CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
        memcpy(buf, "0x", 2);
        memset(buf + 2, 'a', 5000);
        strcpy(buf + 5002, " union select 1");
        CU_ASSERT_PTR_NOT_NULL_FATAL(d = detect_open("sqli"));
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, buf, total, true), 0);
        CU_ASSERT_EQUAL(detect_has_attack(d, &types), true);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        CU_ASSERT_EQUAL(detect_close(d), 0);
        free(buf);
    }
}

static void
Tbash_long_token_bypass(void)
{
    struct {
        const char *prefix;
        size_t nfill;
        const char *suffix;
        bool expect;
    } cases[] = {
        {"", 1020, "; cat /etc/passwd", true},
        {"", 1024, "; cat /etc/passwd", true},
        {"", 1025, "; cat /etc/passwd", true},
        {"", 5000, "; cat /etc/passwd", true},
        {"cat /etc/passwd ", 1025, "", true},
        {"$", 1025, "; cat /etc/passwd", true},
        {"${", 1025, "}; cat /etc/passwd", true},
        {"\"", 1025, "\"; cat /etc/passwd", true},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t pl = strlen(cases[i].prefix);
        size_t ql = strlen(cases[i].suffix);
        size_t total = pl + cases[i].nfill + ql;
        char *buf = malloc(total + 1);
        struct detect *d;
        uint32_t types = 0;

        CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
        memcpy(buf, cases[i].prefix, pl);
        memset(buf + pl, 'a', cases[i].nfill);
        memcpy(buf + pl + cases[i].nfill, cases[i].suffix, ql);
        buf[total] = 0;

        CU_ASSERT_PTR_NOT_NULL_FATAL(d = detect_open("bash"));
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, buf, total, true), 0);
        CU_ASSERT_EQUAL(detect_has_attack(d, &types), cases[i].expect);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        CU_ASSERT_EQUAL(detect_close(d), 0);
        free(buf);
    }
}

static int
s_sqli_suite_init(void)
{
    return (detect_init());
}

static int
s_sqli_suite_deinit(void)
{
    return (detect_deinit());
}

static void
Tsqli_simplest(void)
{
    struct detect *detect;

    CU_ASSERT_PTR_NOT_NULL_FATAL(detect = detect_open("sqli"));
    CU_ASSERT_EQUAL(detect_start(detect), 0);
    CU_ASSERT_EQUAL(detect_stop(detect), 0);
    CU_ASSERT_EQUAL(detect_close(detect), 0);
}

static void
Tsqli_rce(void)
{
    struct detect *detect;

    CU_ASSERT_PTR_NOT_NULL_FATAL(detect = detect_open("sqli"));
    CU_ASSERT_EQUAL(detect_start(detect), 0);
    CU_ASSERT_EQUAL(detect_add_data(detect, STR_LEN_ARGS("UP"), true), 0);
    CU_ASSERT_EQUAL(detect_stop(detect), 0);
    CU_ASSERT_EQUAL(detect_start(detect), 0);
    CU_ASSERT_EQUAL(detect_add_data(detect, STR_LEN_ARGS("SELECT SELECT"), true), 0);
    CU_ASSERT_EQUAL(detect_stop(detect), 0);
    printf("Next!\n");
    CU_ASSERT_EQUAL(detect_start(detect), 0);
    CU_ASSERT_EQUAL(detect_add_data(detect, STR_LEN_ARGS("10 + 11 + 12 + 13"), true), 0);
    CU_ASSERT_EQUAL(detect_stop(detect), 0);
    CU_ASSERT_EQUAL(detect_close(detect), 0);
}

static void
Tsqli_inj_in_table_name(void)
{
    s_sqli_attacks({CSTR_LEN("1' where 1=1")});
}

static void
Tsqli_union(void)
{
    s_sqli_attacks(
        {CSTR_LEN("1' union distinct select 1")},
        {CSTR_LEN("1' union exec xp_cmdhshell 'ping127.0.0.1'")}, );
}

static void
Tsqli_operators(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("1' RLIKE '.*'")},
        {CSTR_LEN("1 MOD 1")},
        {CSTR_LEN("1 XOR 1")},
        {CSTR_LEN("1' REGEXP '.*'")},
        {CSTR_LEN("1' + BINARY '1")},
        {CSTR_LEN("1' INTO OUTFILE '1")},
        {CSTR_LEN("1 AND 1 SOUNDS LIKE 1")},
        {CSTR_LEN("1 + MATCH(col) AGAINST('text')")},
        {CSTR_LEN("1 AND EXIST(SELECT 1)")},
        {CSTR_LEN("1 AND xmlelement('user', "
                  "login || ':' || pass).getStringVal()")},
        {CSTR_LEN("1 AND FileToClob('/etc/passwd', "
                  "'server')::html")},
        {CSTR_LEN("1 AND U&'pgsql evade' uescape '!'")},
        {CSTR_LEN("1 NOT BETWEEN 0 AND 1")},
        {CSTR_LEN("1 AND ~1")},
    );
    // clang-format on
}

static void
Tsqli_begin_end(void)
{
    s_sqli_attacks({CSTR_LEN("1'; BEGIN UPDATE table_name SET column1 = value1 END")});
}

static void
Tsqli_waitfor(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("1'; WAITFOR DELAY '02:00'")},
        {CSTR_LEN("1'; WAITFOR TIME '02:00'")},
    );
    // clang-format on
}

static void
Tsqli_top(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT TOP 5 * FROM table_name")});
    s_sqli_attacks({CSTR_LEN("SELECT FIRST 5 * FROM table_name")});
}

static void
Tsqli_identifier_quote(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT * FROM `select`")});
    s_sqli_attacks({CSTR_LEN("SELECT * FROM [select\nfrom]")});
}

static void
Tsqli_whitespace(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("1\vor\v1")},
        {CSTR_LEN("1\u00A0or\u00A01")},
        {CSTR_LEN("1\000or\0001")},
    );
    // clang-format on
}

static void
Tsqli_null(void)
{
    s_sqli_attacks({CSTR_LEN("1-\\N union select 1")});
}

static void
Tsqli_left_func(void)
{
    s_sqli_attacks({CSTR_LEN("1 AND left(a, 2) = 'ab'")});
}

static void
Tsqli_func(void)
{
    s_sqli_not_attacks({CSTR_LEN("1; DBMS_LOCK.SLEEP()")});
}

static void
Tsqli_var_start_with_dollar(void)
{
    s_sqli_attacks({CSTR_LEN("1 AND $func(a, 2) = 'ab'")});
}

static void
Tsqli_create_func(void)
{
    s_sqli_attacks({CSTR_LEN("1; CREATE OR REPLACE FUNCTION SLEEP(int) "
                             "RETURNS int AS '/lib/libc.so.6','sleep' "
                             "language 'C' STRICT")});
}

static void
Tsqli_bit_num(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("0b01UNION SELECT 1")},
        {CSTR_LEN("B01UNION ALL SELECT 1")},
        {CSTR_LEN("0b'01'UNION SELECT 1")},
        {CSTR_LEN("B'01' UNION ALL SELECT 1")},
    );
    // clang-format on
}

static void
Tsqli_join_wo_join_qual(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT * FROM (SELECT * FROM (SELECT 1) "
                             "as t JOIN (SELECT 2)b)a")});
}

static void
Tsqli_empty_schema(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 1 FROM master..sysdatabases")});
}

static void
Tsqli_asc_desc(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("SELECT 1 ORDER BY 1 ASC")},
        {CSTR_LEN("SELECT 1 ORDER BY 1 DESC")},
    );
    // clang-format on
}

static void
Tsqli_shutdown(void)
{
    s_sqli_attacks({CSTR_LEN("1; SHUTDOWN")});
}

static void
Tsqli_into_outfile(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 1 FROM table_name INTO OUTFILE 'file'")});
}

static void
Tsqli_declare(void)
{
    s_sqli_attacks(
        {CSTR_LEN("1; DECLARE name varchar(42)")},
        {CSTR_LEN("1; DECLARE name CURSOR FOR select 1")},
        {CSTR_LEN("1; DECLARE name varchar(42) = 'str'")}, );
}

static void
Tsqli_execute(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("EXEC master.dbo.xp_cmdshell 'cmd'")},
        {CSTR_LEN("EXEC (@s)")},
    );
    // clang-format on
}

static void
Tsqli_nul_in_str(void)
{
    s_sqli_attacks({CSTR_LEN("1\0' OR '")});
}

static void
Tsqli_drop(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("DROP TABLE table_name")},
        {CSTR_LEN("DROP FUNCTION func_name")},
        {CSTR_LEN("DROP DATABASE db_name")},
    );
    // clang-format on
}

static void
Tsqli_select(void)
{
    s_sqli_attacks(
        {CSTR_LEN("(select 1) as t")},
        {CSTR_LEN("SELECT lead(col, 0) OVER (ORDER BY col) FROM table_name")},
        {CSTR_LEN("SELECT listagg(col,', ') WITHIN GROUP "
                  "(ORDER BY col) from table_name")},
        {CSTR_LEN("select 1, open, language, percent")}, );
}

static void
Tsqli_where(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT * FROM (table_name)")});
}

static void
Tsqli_string(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT _latin1 'str' COLLATE latin1_german2_ci a, n'str' b, "
                             "x'str' c, _utf8'str' d")});
}

static void
Tsqli_use(void)
{
    s_sqli_attacks({CSTR_LEN("USE db_name")});
}

static void
Tsqli_delete(void)
{
    s_sqli_attacks({CSTR_LEN("DELETE LOW_PRIORITY "
                             "FROM table_name WHERE 1=1 ORDER BY col ASC LIMIT 42")});
}

static void
Tsqli_0x(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 0x")});
}

static void
Tsqli_print(void)
{
    s_sqli_attacks({CSTR_LEN("print '1'")});
}

static void
Tsqli_load(void)
{
    s_sqli_attacks({CSTR_LEN("LOAD DATA LOW_PRIORITY INFILE 'file'")});
}

static void
Tsqli_procedure_analyse(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT col FROM table_name "
                             "PROCEDURE ANALYSE(7, 42);")});
}

static void
Tsqli_set(void)
{
    s_sqli_not_attacks({CSTR_LEN("SET @t=1")});
}

static void
Tsqli_goto(void)
{
    s_sqli_attacks({CSTR_LEN("1; GOTO label; SELECT 1")});
}

static void
Tsqli_call(void)
{
    s_sqli_attacks({CSTR_LEN("call func()")});
}

static void
Tsqli_for_xml(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 1 FOR XML PATH('')")});
}

static void
Tsqli_insert(void)
{
    s_sqli_attacks(
        {CSTR_LEN("INSERT INTO table_name EXEC xp_cmdshell 'dir'")},
        {CSTR_LEN("INSERT INTO table_name (col) VALUES (1)")}, );
}

static void
Tsqli_var(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT привет#")});
}

static void
Tsqli_open(void)
{
    s_sqli_attacks({CSTR_LEN("OPEN tablecursor")});
}

static void
Tsqli_inner_select(void)
{
    s_sqli_attacks({CSTR_LEN("1 union select 2 where 1=1), 3 where 1=1")});
}

static void
Tsqli_alter_database(void)
{
    s_sqli_attacks({CSTR_LEN("ALTER DATABASE pubs SET RECOVERY SIMPLE")});
}

static void
Tsqli_backslash(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT \\1")});
}

static void
Tsqli_nl_in_str(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT '\n'")});
}

static void
Tsqli_buf(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 0x4445434C415245204054207661726368"
                             "617228323535292C4043207661726368617228343"
                             "0303029204445434C415245205461626C655F4375"
                             "72736F7220435552534F5220464F522073656C656"
                             "37420612E6E616D652C622E6E616D652066726F6D"
                             "207379736F626A6563747320612C737973636F6C7"
                             "56D6E73206220776865726520612E69643D622E69"
                             "6420616E6420612E78747970653D27752720616E6"
                             "42028622E78747970653D3939206F7220622E7874"
                             "7970653D3335206F7220622E78747970653D32333"
                             "1206F7220622E78747970653D31363729204F5045"
                             "4E205461626C655F437572736F722046455443482"
                             "04E4558542046524F4D20205461626C655F437572"
                             "736F7220494E544F2040542C4043205748494C452"
                             "8404046455443485F5354415455533D3029204245"
                             "47494E20657865632827757064617465205B272B4"
                             "0542B275D20736574205B272B40432B275D3D2727"
                             "223E3C2F7469746C653E3C7363726970742073726"
                             "33D22687474703A2F2F777777302E646F7568756E"
                             "716E2E636E2F63737273732F772E6A73223E3C2F7"
                             "363726970743E3C212D2D27272B5B272B40432B27"
                             "5D20776865726520272B40432B27206E6F74206C6"
                             "96B6520272725223E3C2F7469746C653E3C736372"
                             "697074207372633D22687474703A2F2F777777302"
                             "E646F7568756E716E2E636E2F63737273732F772E"
                             "6A73223E3C2F7363726970743E3C212D2D2727272"
                             "94645544348204E4558542046524F4D2020546162"
                             "6C655F437572736F7220494E544F2040542C40432"
                             "0454E4420434C4F5345205461626C655F43757273"
                             "6F72204445414C4C4F43415445205461626C655F4"
                             "37572736F72")});
}

static void
Tsqli_if_else(void)
{
    s_sqli_attacks(
        {CSTR_LEN("1'; IF (1=1) UPDATE table_name SET column1 = value1")},
        {CSTR_LEN("1'; IF (1=1) UPDATE table_name "
                  "SET column1 = value1 ELSE UPDATE "
                  "table_name SET column1 = value1")},
        {CSTR_LEN("SELECT IF(1=1,1, 0)")},
        {CSTR_LEN("IF (1=1) THEN func(5); ELSE func(0); END IF;")}, );
}

static void
Tsqli_while(void)
{
    s_sqli_attacks({CSTR_LEN("WHILE 1=1 SELECT 1")});
}

static void
Tsqli_semicolons_opt(void)
{
    s_sqli_attacks({CSTR_LEN("1 SELECT 1 SELECT 2")});
}

static void
Tsqli_expr(void)
{
    s_sqli_attacks({CSTR_LEN("-(1) WHERE 1=1")});
}

static void
Tsqli_var_start_with_num(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("SELECT 1 FROM schema.1table_name")},
        {CSTR_LEN("SELECT 1eUNION SELECT 1")},
        {CSTR_LEN("SELECT 1e1UNION SELECT 1")},
    );
    // clang-format on
}

static void
Tsqli_dot_e_dot(void)
{
    s_sqli_attacks({CSTR_LEN("SELECT 1 from schema 9.e.table_name")});
}

static void
Tsqli_label(void)
{
    s_sqli_not_attacks({CSTR_LEN("m1:")});
    s_sqli_attacks({CSTR_LEN("m1: select 1")});
}

static void
Tsqli_comment(void)
{
    s_sqli_attacks({CSTR_LEN("/*!SELECT*/ 1")});
}

static void
Tsqli_data_name(void)
{
    // clang-format off
    s_sqli_attacks(
        {CSTR_LEN("SELECT \"1\" '2'")},
        {CSTR_LEN("SELECT col FROM db.table")},
        {CSTR_LEN("SELECT {ts '2013-03-31 00:00:00'}")},
        {CSTR_LEN("SELECT replace('abc','b','d')")},
        {CSTR_LEN("SELECT {db.table_name.id} from db.table_name")},
    );
    // clang-format on
}

static void
Tsqli_regress_zero_realloc(void)
{
    s_sqli_not_attacks({CSTR_LEN("\"''\"")});
}

static void
Tsqli_broken_from_select_list(void)
{
    s_sqli_attacks(
        {CSTR_LEN("1) AS t WHERE 1=1")}, {CSTR_LEN("1) AS t1, table AS t2 WHERE 1=1")},
        {CSTR_LEN("1) AS n FROM db.table WHERE 1=1")},
        {CSTR_LEN("1) AS n1, name AS n2 FROM db.table WHERE 1=1")}, );
}

static void
Tsqli_table_name(void)
{
    s_sqli_attacks(
        {CSTR_LEN("SELECT 1 FROM db:table")}, {CSTR_LEN("SELECT 1 FROM db:owner.object")},
        {CSTR_LEN("SELECT 1 FROM db:owner.object.object")}, );
}

static void
Tbash_constraints(void)
{
    CU_ASSERT_EQUAL(bash_lexer_test(), 0);
}

static void
Tbash_simplest(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("ls -a")},
        {CSTR_LEN("l\"s\" -a")},
        {CSTR_LEN("l's' -a")},
        {CSTR_LEN("l\\s -a")},
        {CSTR_LEN("VAR=VAL ls")},
        {CSTR_LEN("VAR=VAL l$1s")},
        {CSTR_LEN("VAR=VAL l$name's'")},
        {CSTR_LEN("VAR=VAL l${name}s")},
        {CSTR_LEN("$-id")},
        {CSTR_LEN("$*id")},
        {CSTR_LEN("(aa=d;i$aa)")},
        {CSTR_LEN("cat$IFS/etc/os-release")},
    );
    // clang-format on
}

static void
Tbash_comment(void)
{
    s_bash_not_attacks({CSTR_LEN("#ls -a")}, );
}

static void
Tbash_simplelist(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("ls;ls")},
        {CSTR_LEN("ls&ls")},
        {CSTR_LEN("ls&&ls")},
        {CSTR_LEN("ls|ls")},
        {CSTR_LEN("ls|&ls")},
        {CSTR_LEN("ls||ls")},
        {CSTR_LEN("ls|")},
        {CSTR_LEN("time -p -- ls|ls")},
        {CSTR_LEN("! ls|ls")},
    );
    // clang-format on
}

static void
Tbash_commands(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("for test do echo i; done")},
        {CSTR_LEN("for test; { echo i; }")},
        {CSTR_LEN("for i in {1..5}; do echo i; done")},
        {CSTR_LEN("for i in {1..5}; { echo i; }")},
        {CSTR_LEN("for ((i=1; i<=10; ++i)) ; do echo $i ; done")},
        {CSTR_LEN("for ((i=1; i<=10; ++i)) ; { echo $i ; }")},
        {CSTR_LEN("select name do ls ; done")},
        {CSTR_LEN("select name; do ls ; done")},
        {CSTR_LEN("select name; { ls ; }")},
        {CSTR_LEN("case 1 in 1) echo one;; 2) echo two;; esac")},
        {CSTR_LEN("function a () { ( echo aaahh; ) }; a")},
        {CSTR_LEN("coproc tee")},
        {CSTR_LEN("if [ 1 -eq 2 ];  then echo equal ; else echo 'not equal' ; fi")},
        {CSTR_LEN("(ls -a)")},
        {CSTR_LEN("{ ls -a; }")},
        {CSTR_LEN("/proc/self/exe -c id")},
        {CSTR_LEN("sg root -c id")},
    );
    // clang-format on
}

static void
Tbash_redirection(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("ls > file")},
        {CSTR_LEN("ls > file")},
        {CSTR_LEN("ls < file")},
        {CSTR_LEN("ls 1> file")},
        {CSTR_LEN("ls 2< file")},
        {CSTR_LEN("ls {a}> file")},
        {CSTR_LEN("ls {a}< file")},
        {CSTR_LEN("ls >> file")},
        {CSTR_LEN("ls 1>> file")},
        {CSTR_LEN("ls {a}>> file")},
        {CSTR_LEN("ls >| file")},
        {CSTR_LEN("ls 1>| file")},
        {CSTR_LEN("ls {a}>| file")},
        {CSTR_LEN("ls <> file")},
        {CSTR_LEN("ls 3<> file")},
        {CSTR_LEN("ls {a}<> file")},
        {CSTR_LEN("ls << file")},
        {CSTR_LEN("ls 2<< file")},
        {CSTR_LEN("ls {a}<< file")},
        {CSTR_LEN("ls <<- file")},
        {CSTR_LEN("ls 2<<- file")},
        {CSTR_LEN("ls {a}<<- file")},
        {CSTR_LEN("ls <<< file")},
        {CSTR_LEN("ls <& 1")},
        {CSTR_LEN("ls 2<& 1")},
        {CSTR_LEN("ls {a}<& 1")},
        {CSTR_LEN("ls >& 1")},
        {CSTR_LEN("ls 2>& 1")},
        {CSTR_LEN("ls {a}>& 1")},
        {CSTR_LEN("ls <& file")},
        {CSTR_LEN("ls 2<& file")},
        {CSTR_LEN("ls {a}<& file")},
        {CSTR_LEN("ls >& file")},
        {CSTR_LEN("ls 2>& file")},
        {CSTR_LEN("ls {a}>& file")},
        {CSTR_LEN("ls <& -")},
        {CSTR_LEN("ls 2<& -")},
        {CSTR_LEN("ls {a}<& -")},
        {CSTR_LEN("ls >& -")},
        {CSTR_LEN("ls 2>& -")},
        {CSTR_LEN("ls {a}>& -")},
        {CSTR_LEN("ls &> file")},
        {CSTR_LEN("ls 2&> file")},
        {CSTR_LEN("ls {a}&> file")},
    );
    // clang-format on
}

static void
Tbash_inj(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("\nls")},
        {CSTR_LEN("\r\nls")},
        {CSTR_LEN(";ls")},
        {CSTR_LEN("|ls")},
        {CSTR_LEN("||ls")},
        {CSTR_LEN("&ls")},
        {CSTR_LEN("&&ls")},
    );
    // clang-format on
}

static void
Tbash_substitute(void)
{
    // clang-format off
    s_bash_attacks(
        {CSTR_LEN("e$(FOO='BAR BAR BAR' echo ch)o test")},
        {CSTR_LEN("foo <(FOO='BAR BAR BAR' ls)")},
        {CSTR_LEN("c$()at /e??/p?????")},
        {CSTR_LEN(";``id")},
    );
}

static void
Tbash_globbing(void)
{
    s_bash_attacks(
        {CSTR_LEN("/???/??t /???/??ss??")},
        {CSTR_LEN("{cat,/etc/os-release}")},
    );
}

static void
Tbash_globbing_oob_regress(void)
{
    /* Regression test for out-of-bounds memrchr(start, '}', s_len) in the
     * curly-brace expansion loop: strings with braces followed by stray '}'
     * or '{' outside the closing brace used to read past the token buffer,
     * compute a negative length and corrupt the heap in memcpy(). */
    s_bash_not_attacks(
        {CSTR_LEN("{\"invoke_info\":{\"pos_1\":[{}],\"pos_2\":[{}],\"pos_3\":[{}]}}")},
        {CSTR_LEN("{\"}\"}{\"\",\"{\"}{,")},
        {CSTR_LEN("a{b,c}}d")},
        {CSTR_LEN("prefix{a,b}suffix{unclosed")},
    );

    const char *inputs[] = {
        "{\"}\"}{\"\",\"{\"}{,",
        "\"}{},{\"{{{{{\"{\"{{{{\"{{{{{{\"",
        "a{b,{c,d}}e",
        "{{,x}",
        "}{\"a\":1},{\"b\":[{},{}]}{\"c\":\"}\",\"d\":\"{\"}",
    };
    for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
        struct detect *d = detect_open("bash");
        CU_ASSERT_PTR_NOT_NULL_FATAL(d);
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, inputs[i], strlen(inputs[i]), true), 0);
        uint32_t types = 0;
        (void)detect_has_attack(d, &types);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        CU_ASSERT_EQUAL(detect_close(d), 0);
    }
}

static void
Tpt_boot_ini(void)
{
    s_pt_attacks(
        {CSTR_LEN("../dir/../boot.ini")},
    );
}

static void
Tpt_inj_start_with_sep(void)
{
    s_pt_attacks(
        {CSTR_LEN("///../../etc///passwd")},
        {CSTR_LEN("///..\\..\\etc///passwd")},
        {CSTR_LEN("\\../\\../etc/\\passwd")},
    );
}

static void
Tpt_travs_names_root(void)
{
    s_pt_attacks(
        {CSTR_LEN("../\\windows/\\system32/\\drivers/\\etc/\\hosts")},
    );
    // clang-format on
}


struct finish_stats {
    unsigned calls;
    unsigned seen_mask;
    unsigned last_unfinished;
    unsigned max_unfinished;
    unsigned last_by_ctx[8];
};

static int
s_record_finish(struct detect *d, unsigned ctxnum, unsigned n_unfinished, void *arg)
{
    struct finish_stats *st = arg;

    (void)d;
    st->calls++;
    st->last_unfinished = n_unfinished;
    if (n_unfinished > st->max_unfinished)
        st->max_unfinished = n_unfinished;
    if (ctxnum < 8) {
        st->seen_mask |= (1u << ctxnum);
        st->last_by_ctx[ctxnum] = n_unfinished;
    }
    return (0);
}

static void
Tapi_hardening(void)
{
    struct detect *d;

    CU_ASSERT_EQUAL(detect_init(), 0);
    uint32_t types = 0xdeadbeef;

    errno = 0;
    CU_ASSERT_PTR_NULL(detect_open(NULL));
    CU_ASSERT_EQUAL(errno, EINVAL);
    CU_ASSERT_EQUAL(detect_close(NULL), EINVAL);
    CU_ASSERT_EQUAL(detect_start(NULL), EINVAL);
    CU_ASSERT_EQUAL(detect_stop(NULL), EINVAL);
    CU_ASSERT_EQUAL(detect_add_data(NULL, "x", 1, true), EINVAL);
    CU_ASSERT_EQUAL(detect_get_nctx(NULL), 0);
    CU_ASSERT_EQUAL(detect_set_options(NULL, "x"), EINVAL);
    CU_ASSERT_EQUAL(detect_set_finish_cb(NULL, NULL, NULL), EINVAL);
    CU_ASSERT_PTR_NULL(detect_name(NULL));
    CU_ASSERT_PTR_NULL(detect_ctx_get_desc(NULL, 0));
    CU_ASSERT_PTR_NULL(detect_ctx_get_result(NULL, 0));
    CU_ASSERT_EQUAL(detect_ctx_disable(NULL, 0), EINVAL);
    CU_ASSERT_EQUAL(detect_ctx_has_attack(NULL, 0), false);
    types = 0xdeadbeef;
    CU_ASSERT_EQUAL(detect_has_attack(NULL, &types), false);
    CU_ASSERT_EQUAL(types, 0);

    const char *parsers[] = {"sqli", "bash", "pt"};
    for (unsigned i = 0; i < 3; i++) {
        d = detect_open(parsers[i]);
        CU_ASSERT_PTR_NOT_NULL_FATAL(d);
        /* P1-1: out-of-range ctxnum must be rejected before start too. */
        CU_ASSERT_EQUAL(detect_ctx_disable(d, 999), EINVAL);
        CU_ASSERT_EQUAL(detect_ctx_disable(d, detect_get_nctx(d)), EINVAL);
        CU_ASSERT_EQUAL(detect_close(d), 0);
    }

    d = detect_open("sqli");
    CU_ASSERT_PTR_NOT_NULL_FATAL(d);
    CU_ASSERT_EQUAL(detect_has_attack(d, NULL), false);
    CU_ASSERT_EQUAL(detect_start(d), 0);
    CU_ASSERT_EQUAL(detect_add_data(d, "union select 1", 14, true), 0);
    /* NULL attack_types must be tolerated and still return the hit verdict. */
    CU_ASSERT_EQUAL(detect_has_attack(d, NULL), true);
    CU_ASSERT_EQUAL(detect_ctx_disable(d, 999), EINVAL);
    CU_ASSERT_EQUAL(detect_stop(d), 0);
    CU_ASSERT_EQUAL(detect_close(d), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
}

static void
Tfinish_accounting(void)
{
    struct detect *d;
    struct finish_stats st = {0};

    CU_ASSERT_EQUAL(detect_init(), 0);
    d = detect_open("bash");
    unsigned prev_calls = 0;
    CU_ASSERT_PTR_NOT_NULL_FATAL(d);
    CU_ASSERT_EQUAL(detect_set_finish_cb(d, s_record_finish, &st), 0);
    for (unsigned r = 0; r < 3; r++) {
        memset(&st, 0, sizeof(st));
        CU_ASSERT_EQUAL(detect_start(d), 0);
        CU_ASSERT_EQUAL(detect_add_data(d, "cat /etc/passwd", 15, true), 0);
        CU_ASSERT_EQUAL(detect_stop(d), 0);
        /* Both bash contexts must have finished with n_unfinished reaching 0
         * every round, not wrapping unsigned nctx - nctx_finished. */
        CU_ASSERT(st.seen_mask == 0x3);
        CU_ASSERT_EQUAL(st.last_unfinished, 0);
        CU_ASSERT(st.max_unfinished < 2);
        if (r == 0)
            prev_calls = st.calls;
        else
            CU_ASSERT_EQUAL(st.calls, prev_calls);
    }
    CU_ASSERT_EQUAL(detect_close(d), 0);

    /* Pre-start disabled context counts as finished in n_unfinished accounting. */
    d = detect_open("bash");
    memset(&st, 0, sizeof(st));
    CU_ASSERT_PTR_NOT_NULL_FATAL(d);
    CU_ASSERT_EQUAL(detect_ctx_disable(d, 1), 0);
    CU_ASSERT_EQUAL(detect_set_finish_cb(d, s_record_finish, &st), 0);
    CU_ASSERT_EQUAL(detect_start(d), 0);
    CU_ASSERT_EQUAL(detect_add_data(d, "cat /etc/passwd", 15, true), 0);
    CU_ASSERT_EQUAL(detect_stop(d), 0);
    CU_ASSERT(st.seen_mask == 0x1);
    CU_ASSERT_EQUAL(st.last_by_ctx[0], 0);
    CU_ASSERT_EQUAL(st.last_unfinished, 0);
    CU_ASSERT_EQUAL(detect_close(d), 0);
    CU_ASSERT_EQUAL(detect_deinit(), 0);
}

int
main(void)
{
    CU_TestInfo generic_tests[] = {
        {"simplest",          Tsimplest         },
        {"open_after_deinit", Topen_after_deinit},
        {"init_concurrent",   Tinit_concurrent  },
        {"stream_consistency", Tstream_bytestream_consistency},
        {"api_hardening", Tapi_hardening},
        {"finish_accounting", Tfinish_accounting},
        CU_TEST_INFO_NULL
    };
    CU_TestInfo sqli_tests[] = {
        {"simplest",              Tsqli_simplest               },
        {"rce",                   Tsqli_rce                    },
        {"inj_in_table_name",     Tsqli_inj_in_table_name      },
        {"union",                 Tsqli_union                  },
        {"operators",             Tsqli_operators              },
        {"begin_end",             Tsqli_begin_end              },
        {"waitfor",               Tsqli_waitfor                },
        {"top",                   Tsqli_top                    },
        {"identifier_quote",      Tsqli_identifier_quote       },
        {"whitespace",            Tsqli_whitespace             },
        {"null",                  Tsqli_null                   },
        {"left_func",             Tsqli_left_func              },
        {"func",                  Tsqli_func                   },
        {"var_start_with_dollar", Tsqli_var_start_with_dollar  },
        {"create_func",           Tsqli_create_func            },
        {"bit_num",               Tsqli_bit_num                },
        {"join_wo_join_qual",     Tsqli_join_wo_join_qual      },
        {"empty_schema",          Tsqli_empty_schema           },
        {"asc_desc",              Tsqli_asc_desc               },
        {"shutdown",              Tsqli_shutdown               },
        {"into_outfile",          Tsqli_into_outfile           },
        {"declare",               Tsqli_declare                },
        {"execute",               Tsqli_execute                },
        {"nul_in_str",            Tsqli_nul_in_str             },
        {"select",                Tsqli_select                 },
        {"drop",                  Tsqli_drop                   },
        {"where",                 Tsqli_where                  },
        {"string",                Tsqli_string                 },
        {"use",                   Tsqli_use                    },
        {"delete",                Tsqli_delete                 },
        {"0x",                    Tsqli_0x                     },
        {"print",                 Tsqli_print                  },
        {"load",                  Tsqli_load                   },
        {"procedure_analyse",     Tsqli_procedure_analyse      },
        {"set",                   Tsqli_set                    },
        {"goto",                  Tsqli_goto                   },
        {"call",                  Tsqli_call                   },
        {"for_xml",               Tsqli_for_xml                },
        {"insert",                Tsqli_insert                 },
        {"var",                   Tsqli_var                    },
        {"open",                  Tsqli_open                   },
        {"inner_select",          Tsqli_inner_select           },
        {"alter_database",        Tsqli_alter_database         },
        {"backslash",             Tsqli_backslash              },
        {"nl_in_str",             Tsqli_nl_in_str              },
        {"buf",                   Tsqli_buf                    },
        {"if_else",               Tsqli_if_else                },
        {"while",                 Tsqli_while                  },
        {"semicolons_opt",        Tsqli_semicolons_opt         },
        {"expr",                  Tsqli_expr                   },
        {"var_start_with_num",    Tsqli_var_start_with_num     },
        {"dot_e_dot",             Tsqli_dot_e_dot              },
        {"label",                 Tsqli_label                  },
        {"data_name",             Tsqli_data_name              },
        {"regress_zero_realloc",  Tsqli_regress_zero_realloc   },
        {"comment",               Tsqli_comment                },
        {"select_list",           Tsqli_broken_from_select_list},
        {"table_name",            Tsqli_table_name             },
        {"long_token_bypass",     Tsqli_long_token_bypass      },
        CU_TEST_INFO_NULL
    };
    CU_TestInfo bash_tests[] = {
        {"constraints", Tbash_constraints},
        {"simplest",    Tbash_simplest   },
        {"comment",     Tbash_comment    },
        {"simplelist",  Tbash_simplelist },
        {"commands",    Tbash_commands   },
        {"redirection", Tbash_redirection},
        {"inj",         Tbash_inj        },
        {"substitute",  Tbash_substitute },
        {"globbing",    Tbash_globbing   },
        {"globbing_oob_regress", Tbash_globbing_oob_regress},
        {"long_token_bypass", Tbash_long_token_bypass},
        CU_TEST_INFO_NULL
    };
    CU_TestInfo pt_tests[] = {
        {"boot_ini",           Tpt_boot_ini          },
        {"inj_start_with_sep", Tpt_inj_start_with_sep},
        {"travs_names_root",   Tpt_travs_names_root  },
        CU_TEST_INFO_NULL
    };
    // clang-format off
    CU_SuiteInfo suites[] = {
        {.pName = "generic", .pTests = generic_tests},
        {.pName = "sqli", .pTests = sqli_tests,
         .pInitFunc = s_sqli_suite_init, .pCleanupFunc = s_sqli_suite_deinit},
        {.pName = "bash", .pTests = bash_tests,
         .pInitFunc = s_sqli_suite_init, .pCleanupFunc = s_sqli_suite_deinit},
        {.pName = "pt", .pTests = pt_tests,
         .pInitFunc = s_sqli_suite_init, .pCleanupFunc = s_sqli_suite_deinit},
        CU_SUITE_INFO_NULL,
    };
    // clang-format on
    CU_pRunSummary sum;

    if (CU_initialize_registry() != CUE_SUCCESS)
        return (EXIT_FAILURE);
    if (CU_register_suites(suites) != CUE_SUCCESS)
        return (EXIT_FAILURE);
    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();

    if ((sum = CU_get_run_summary()) == NULL || sum->nSuitesFailed || sum->nTestsFailed
        || sum->nAssertsFailed) {
        CU_cleanup_registry();
        return (EXIT_FAILURE);
    }
    CU_cleanup_registry();
    return (EXIT_SUCCESS);
}
