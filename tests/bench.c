/* Latency benchmark. Inputs, order and sample counts are fixed; the times are whatever
 * this machine gives. Built with the same flags as the host. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "fixtures.h"
#include "pt_fds.h"

#define WARMUP 10000u
#define SAMPLES 100000u
#define SWEEP_SAMPLES 51u
#define CALL_SAMPLES 2000u

static uint64_t samples[SAMPLES];

/* Shell sort: in place, no allocation. */
static void sort_samples(size_t n)
{
    size_t gap, i, j;
    for (gap = n / 2; gap > 0; gap /= 2)
        for (i = gap; i < n; i++) {
            uint64_t v = samples[i];
            for (j = i; j >= gap && samples[j - gap] > v; j -= gap)
                samples[j] = samples[j - gap];
            samples[j] = v;
        }
}

/* Nearest-rank percentile of the first n sorted samples, in microseconds. */
static double percentile_us(size_t n, size_t percent)
{
    return (double)samples[(n * percent + 99u) / 100u - 1u] / 1000.0;
}

static bool report(const char *name, size_t n)
{
    sort_samples(n);
    return printf("%-34s median=%.3f us  p99=%.3f us\n", name, percentile_us(n, 50),
                  percentile_us(n, 99)) > 0;
}

static bool report_calls(const char *name)
{
    return report(name, SAMPLES);
}

/* The cost of the two clock reads around every sample. Not subtracted anywhere. */
static bool bench_clock(void)
{
    uint32_t i;
    for (i = 0; i < SAMPLES; i++) {
        uint64_t start = pt_now_ns();
        samples[i] = pt_now_ns() - start;
    }
    return report_calls("clock overhead (included below)");
}

static bool bench_policy(const char *name, pt_policy_t *policy, const pt_request_t *q,
                         pt_status_t want)
{
    pt_decision_t decision;
    uint32_t i;

    for (i = 0; i < WARMUP + SAMPLES; i++) {
        uint64_t start = pt_now_ns(), end;
        pt_status_t got = pt_policy_evaluate(policy, q, start, &decision);
        end = pt_now_ns();
        if (got != want) {
            printf("%s: wanted %s, got %s\n", name, pt_status_name(want), pt_status_name(got));
            return false;
        }
        if (i >= WARMUP)
            samples[i - WARMUP] = end - start;
    }
    return report_calls(name);
}

static bool bench_policies(void)
{
    static pt_policy_t fixture, full;
    pt_task_config_t config;
    pt_policy_rule_t r;
    pt_request_t q;
    uint32_t i;

    fx_task_config(&config, "unused");
    if (pt_policy_init(&fixture, config.intent_tag) != PT_OK ||
        pt_policy_init(&full, config.intent_tag) != PT_OK)
        return false;
    for (i = 0; i < config.policy_rule_count; i++)
        if (pt_policy_add_rule(&fixture, &config.policy_rules[i]) != PT_OK)
            return false;
    pt_policy_seal(&fixture);

    /* Every rule matches up to its allowlist, where all four entries differ from the
     * request only in the last byte. */
    r = config.policy_rules[0];
    r.param_mode = PT_PARAM_ALLOWLIST;
    r.allow_count = PT_MAX_ALLOW;
    for (i = 0; i < PT_MAX_ALLOW; i++)
        pt_copy(r.params[i], sizeof(r.params[i]), "finance@example.com");
    for (i = 0; i < PT_MAX_POLICY; i++)
        if (pt_policy_add_rule(&full, &r) != PT_OK)
            return false;
    pt_policy_seal(&full);

    q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    if (!bench_policy("policy allow, 3 rules", &fixture, &q, PT_OK))
        return false;
    q = fx_request(PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com");
    if (!bench_policy("policy explicit deny, 3 rules", &fixture, &q, PT_ERR_POLICY_DENIED))
        return false;
    q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "finance@example.con");
    return bench_policy("policy default deny, 16 rules", &full, &q, PT_ERR_POLICY_DENIED);
}

/* A whole pt_tunnel_execute in the narrowed invoice session: a permitted read, which runs a
 * tool process, or a refused one, which must not. A session's log holds 128 records, so
 * sessions are replaced as they fill; only the call itself is timed. */
static bool bench_call(const char *name, const char *server, const char *audit_path, bool permitted)
{
    static pt_session_t session;
    static pt_outcome_t found, out;
    pt_task_config_t config;
    uint32_t i, in_session = 0;

    fx_invoice_config(&config, server, true);
    config.audit_path = audit_path;
    for (i = 0; i < CALL_SAMPLES; i++) {
        pt_call_t c;
        uint64_t start;
        uint32_t spawned;
        pt_status_t got;

        if (in_session == 0) {
            c = fx_call(PT_OP_FIND_INVOICES, "customer:C-104", "");
            if (pt_tunnel_open(&session, &config) != PT_OK ||
                pt_tunnel_execute(&session, &c, &found) != PT_OK)
                return false;
        }
        c = fx_bound_call(PT_OP_READ_INVOICE, &found.refs[0]);
        if (!permitted)
            pt_copy(c.resource, sizeof(c.resource), "invoice:INV-2001");
        spawned = session.spawn_count;
        start = pt_now_ns();
        got = pt_tunnel_execute(&session, &c, &out);
        samples[i] = pt_now_ns() - start;
        if (got != (permitted ? PT_OK : PT_ERR_SCOPE_OBJECT) ||
            session.spawn_count != spawned + (permitted ? 1u : 0u))
            return false;
        if (++in_session == 100 || i + 1u == CALL_SAMPLES) {
            in_session = 0;
            if (pt_tunnel_close(&session) != PT_OK)
                return false;
        }
    }
    return report(name, CALL_SAMPLES);
}

static bool bench_calls(const char *server)
{
    char path[] = "/tmp/pt_bench_XXXXXX";
    int fd = mkstemp(path);
    bool ok = fd >= 0 && close(fd) == 0 &&
              bench_call("refused call, log in memory", server, NULL, false) &&
              bench_call("refused call, log in file", server, path, false) &&
              bench_call("whole tool call, log in file", server, path, true);
    return fd >= 0 && unlink(path) == 0 && ok;
}

/* What the child uses where the kernel offers it. The first round also closes any
 * descriptor that was open from 4 up. */
static bool bench_kernel_close(void)
{
    uint32_t i;
    for (i = 0; i < SWEEP_SAMPLES; i++) {
        uint64_t start = pt_now_ns();
        if (!pt_fds_close_kernel(4))
            return puts("kernel bulk close                  not available, the loop is used") >= 0;
        samples[i] = pt_now_ns() - start;
    }
    return report("kernel bulk close, 4 and up", SWEEP_SAMPLES);
}

/* Slots 4 and up are unused here, as they normally are in the child. */
static bool bench_sweep(long bound)
{
    uint32_t i;
    for (i = 0; i < SWEEP_SAMPLES; i++) {
        uint64_t start = pt_now_ns();
        if (!pt_fds_close_loop(4, bound))
            return false;
        samples[i] = pt_now_ns() - start;
    }
    sort_samples(SWEEP_SAMPLES);
    return printf("fallback loop, 4..%-16ld median=%.0f us  min=%.0f us  max=%.0f us\n", bound - 1,
                  percentile_us(SWEEP_SAMPLES, 50), (double)samples[0] / 1000.0,
                  (double)samples[SWEEP_SAMPLES - 1] / 1000.0) > 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: pt_bench TOOL_SERVER\n", stderr);
        return 2;
    }
    if (printf("policy: %u samples after %u warm-up calls; calls: %u; descriptor close: %u\n", SAMPLES,
               WARMUP, CALL_SAMPLES, SWEEP_SAMPLES) < 0 ||
        printf("open-file limit here: %ld\n", sysconf(_SC_OPEN_MAX)) < 0)
        return 1;
    if (!bench_clock() || !bench_policies() || !bench_calls(argv[1]) ||
        !bench_kernel_close() || !bench_sweep(PT_FD_CLOSE_MIN) ||
        !bench_sweep(262144L) || !bench_sweep(PT_FD_CLOSE_MAX)) {
        fputs("bench: failed\n", stderr);
        return 1;
    }
    return 0;
}
