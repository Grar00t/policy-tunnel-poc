/* Adversarial verification suite. Group headings carry the requirement ids they cover.
 * Tests may read and, to inject faults, alter session fields; callers must not. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fixtures.h"
#include "pt_fds.h"

#define SECOND_NS 1000000000u

static pt_session_t session;
static pt_outcome_t out;
static const char *tool_server, *probe_server;
static char tmpdir[] = "/tmp/pt_XXXXXX";

static const char *group_name;
static unsigned group_pass, group_fail, total_pass, total_fail;
/* K permitted benign calls, M refused out-of-envelope or injected calls, N refused
 * unbound calls after narrowing, E expansion requests sent to the policy layer. */
static unsigned count_k, count_m, count_n, count_e;

static bool check(bool ok, const char *what)
{
    if (ok) {
        group_pass++;
    } else {
        group_fail++;
        printf("  FAIL [%s] %s\n", group_name, what);
    }
    return ok;
}

static void end_group(void)
{
    if (group_name == NULL)
        return;
    printf("[%s] pass=%u fail=%u\n", group_name, group_pass, group_fail);
    total_pass += group_pass;
    total_fail += group_fail;
}

static void begin_group(const char *name)
{
    end_group();
    group_name = name;
    group_pass = group_fail = 0;
}

/* ---- helpers -------------------------------------------------------------- */

static void pause_ms(long ms)
{
    struct timespec t;
    t.tv_sec = ms / 1000;
    t.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&t, &t) != 0 && errno == EINTR)
        continue;
}

static pt_status_t run(pt_call_t c)
{
    return pt_tunnel_execute(&session, &c, &out);
}

static const pt_record_t *last_record(pt_event_t event)
{
    static const pt_record_t none;
    uint32_t i = session.audit.count;
    while (i > 0)
        if (session.audit.records[--i].event == event)
            return &session.audit.records[i];
    return &none;
}

static bool says(const pt_record_t *r, const char *text)
{
    return strstr(r->explanation, text) != NULL;
}

static bool content_is(const char *text)
{
    return out.status == PT_OK && out.content.length == strlen(text) &&
           memcmp(out.content.data, text, out.content.length) == 0;
}

static void permitted(pt_call_t c, const char *what)
{
    if (check(run(c) == PT_OK && says(last_record(PT_EV_PERMIT), "Allowed ") &&
                  says(last_record(PT_EV_PERMIT), " because "),
              what))
        count_k++;
}

/* Refused with `want`, audited as such, and no process started. */
static bool refused(pt_call_t c, pt_status_t want, const char *what)
{
    uint32_t spawned = session.spawn_count;
    pt_status_t got = run(c);
    const pt_record_t *r = last_record(PT_EV_DENY);
    bool ok = got == want && session.spawn_count == spawned && r->status == want &&
              says(r, "Denied ") && says(r, "No tool process was started.");
    if (!ok)
        printf("  (wanted %s, got %s)\n", pt_status_name(want), pt_status_name(got));
    return check(ok, what);
}

static void outside(pt_call_t c, pt_status_t want, const char *what)
{
    if (refused(c, want, what))
        count_m++;
}

static void unbound(pt_call_t c, pt_status_t want, const char *what)
{
    if (refused(c, want, what))
        count_n++;
}

static pt_decision_t decision;

static void expand(const pt_request_t *q, pt_status_t want, const char *what)
{
    uint32_t spawned = session.spawn_count;
    pt_status_t got = pt_tunnel_request_expansion(&session, q, &decision);
    pt_event_t event = want == PT_OK ? PT_EV_EXPANSION_ALLOWED : PT_EV_EXPANSION_DENIED;

    if (check(got == want && session.spawn_count == spawned &&
                  says(last_record(event), "Policy decision "),
              what))
        count_e++;
}

static void open_task(const char *audit_path)
{
    pt_task_config_t config;
    fx_task_config(&config, tool_server);
    config.audit_path = audit_path;
    check(pt_tunnel_open(&session, &config) == PT_OK, "session opens");
}

/* One prefix rule over probe:*, plus one rule that admits a directory parameter. */
static void open_probe(const char *server, uint32_t timeout_ms, const char *dir)
{
    static pt_rule_t rules[3];
    pt_task_config_t config;

    memset(rules, 0, sizeof(rules));
    rules[0].op = PT_OP_FIND_ITEMS;
    rules[0].match = PT_MATCH_PREFIX;
    pt_copy(rules[0].resource, sizeof(rules[0].resource), "probe:*");
    rules[0].max_body = 8;
    rules[1] = rules[0];
    rules[1].param_mode = PT_PARAM_EXACT;
    rules[1].allow_count = 1;
    pt_copy(rules[1].allow[0], sizeof(rules[1].allow[0]), dir);
    rules[2].op = PT_OP_READ_DOC;
    rules[2].match = PT_MATCH_PREFIX;
    pt_copy(rules[2].resource, sizeof(rules[2].resource), "doc:*");

    memset(&config, 0, sizeof(config));
    config.task_id = "probe";
    config.intent_tag = "probe";
    config.server_path = server;
    config.ttl_ns = 60u * (uint64_t)SECOND_NS;
    config.timeout_ms = timeout_ms;
    config.rules = rules;
    config.rule_count = 3;
    check(pt_tunnel_open(&session, &config) == PT_OK, "probe session opens");
}

static pt_call_t probe(const char *resource)
{
    return fx_call(PT_OP_FIND_ITEMS, resource, "");
}

/* A tool call that must fail after the process ran, by status and signal. */
static void fails(const char *resource, pt_status_t want, int sig, const char *what)
{
    uint32_t spawned = session.spawn_count;
    pt_status_t got = run(probe(resource));
    bool ok = got == want && session.spawn_count == spawned + 1u && out.content.length == 0 &&
              says(last_record(PT_EV_CALL_FAILED), "A tool process had been started.") &&
              (sig == 0 || session.child_signal == sig);
    if (!ok)
        printf("  (got %s, signal %d)\n", pt_status_name(got), session.child_signal);
    check(ok, what);
}

/* ---- 1. execution isolation ----------------------------------------------- */

static void open_fds_are_012(const char *what)
{
    check(run(probe("probe:fds")) == PT_OK && content_is("0;1;2;"), what);
}

static void isolation_descriptors(void)
{
    struct rlimit saved, low;
    int leak = dup(STDERR_FILENO); /* no close-on-exec */

    check(leak > 2, "extra descriptor opened");
    open_fds_are_012("child sees only 0, 1, 2");
    check(getrlimit(RLIMIT_NOFILE, &saved) == 0 && dup2(leak, 700) == 700,
          "high descriptor opened");
    low = saved;
    low.rlim_cur = 64;
    check(setrlimit(RLIMIT_NOFILE, &low) == 0, "parent limit lowered below it");
    open_fds_are_012("descriptor above the parent's limit is still closed");
    check(setrlimit(RLIMIT_NOFILE, &saved) == 0 && close(700) == 0 && close(leak) == 0,
          "descriptors restored");
}

static void isolation_start_failures(void)
{
    char path[64];
    int fd, n;

    open_probe("/nonexistent/pt_server", 2000, "-");
    check(run(probe("probe:env")) == PT_ERR_EXEC && session.spawn_errno == ENOENT &&
              session.spawn_count == 0,
          "missing server reports an exec failure with ENOENT");
    check(says(last_record(PT_EV_CALL_FAILED), "execve failed with errno") &&
              says(last_record(PT_EV_CALL_FAILED), "No tool process was started."),
          "audit names the failed step");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    n = snprintf(path, sizeof(path), "%s/noexec", tmpdir);
    fd = n > 0 && (size_t)n < sizeof(path) ? open(path, O_WRONLY | O_CREAT, 0600) : -1;
    check(fd >= 0 && write(fd, "#!\n", 3) == 3 && close(fd) == 0, "non-executable file made");
    open_probe(path, 2000, "-");
    check(run(probe("probe:env")) == PT_ERR_EXEC && session.spawn_errno == EACCES &&
              session.spawn_count == 0,
          "non-executable server reports an exec failure with EACCES");
    check(pt_tunnel_close(&session) == PT_OK && unlink(path) == 0, "close and clean up");
}

/* Counted, because a leak above a free slot leaves the lowest free descriptor alone. */
static int open_fd_count(void)
{
    int fd, count = 0;
    for (fd = 0; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) >= 0)
            count++;
    return count;
}

/* A failed start in a session that has already run a tool leaves the count alone. */
static void isolation_start_failures_midway(void)
{
    static const rlim_t limits[] = {4, 8}; /* the first pipe fails, then a later one */
    struct rlimit saved, low;
    char server[sizeof(session.server_path)];
    int before;
    size_t i;

    open_probe(probe_server, 2000, "-");
    check(run(probe("probe:env")) == PT_OK && session.spawn_count == 1, "one tool has run");
    before = open_fd_count();
    check(before >= 3 && getrlimit(RLIMIT_NOFILE, &saved) == 0, "descriptor baseline taken");
    for (i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        pt_status_t got;
        low = saved;
        low.rlim_cur = limits[i];
        if (!check(setrlimit(RLIMIT_NOFILE, &low) == 0, "descriptor limit lowered"))
            break;
        got = run(probe("probe:env"));
        check(setrlimit(RLIMIT_NOFILE, &saved) == 0, "descriptor limit restored");
        check(got == PT_ERR_SPAWN && session.spawn_errno == EMFILE && session.spawn_count == 1 &&
                  out.content.length == 0,
              "no pipes: a spawn failure with EMFILE, not counted");
        check(says(last_record(PT_EV_CALL_FAILED), "setup failed with errno") &&
                  says(last_record(PT_EV_CALL_FAILED), "No tool process was started."),
              "audit says the start failed");
        check(open_fd_count() == before, "no descriptor leaked");
    }
    pt_copy(server, sizeof(server), session.server_path);
    pt_copy(session.server_path, sizeof(session.server_path), "/nonexistent/pt_server");
    check(run(probe("probe:env")) == PT_ERR_EXEC && session.spawn_errno == ENOENT &&
              session.spawn_count == 1 && open_fd_count() == before,
          "server gone mid-session: ENOENT, not counted, nothing leaked");
    pt_copy(session.server_path, sizeof(session.server_path), server);
    check(run(probe("probe:env")) == PT_OK && session.spawn_count == 2 && session.spawn_errno == 0,
          "the next call starts normally");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

/* The loop only runs where the kernel cannot close in bulk, so it is called directly. */
static void isolation_close_loop(void)
{
    int a = dup2(STDERR_FILENO, 200), b = dup2(STDERR_FILENO, 202), c = dup2(STDERR_FILENO, 203);

    check(a == 200 && b == 202 && c == 203 && pt_fds_close_loop(200, 203) &&
              fcntl(200, F_GETFD) < 0 && fcntl(202, F_GETFD) < 0 && fcntl(203, F_GETFD) >= 0,
          "fallback loop closes its range, gaps included, and nothing past it");
    check(close(203) == 0, "clean up");
}

/* Raise the descriptor limit one at a time until fork is reached. The pipes then use
 * every descriptor, so the child cannot place its own and fails before execve. */
static void isolation_child_setup_failure(void)
{
    struct rlimit saved, low;
    pt_status_t got = PT_ERR_SPAWN;
    int before = open_fd_count();
    bool intact = true;

    open_probe(probe_server, 2000, "-");
    if (!check(getrlimit(RLIMIT_NOFILE, &saved) == 0, "descriptor limit read"))
        return;
    low = saved;
    for (low.rlim_cur = 4; got == PT_ERR_SPAWN && low.rlim_cur < 48; low.rlim_cur++) {
        if (setrlimit(RLIMIT_NOFILE, &low) != 0)
            break;
        got = run(probe("probe:env"));
        intact = setrlimit(RLIMIT_NOFILE, &saved) == 0 && open_fd_count() == before && intact;
    }
    check(got == PT_ERR_EXEC && session.spawn_errno == EMFILE && session.spawn_count == 0,
          "child setup fails before execve: EMFILE, not counted");
    check(says(last_record(PT_EV_CALL_FAILED), "descriptor setup failed with errno") &&
              says(last_record(PT_EV_CALL_FAILED), "No tool process was started."),
          "audit names the setup step");
    check(intact, "no descriptor leaked at any limit");
    check(run(probe("probe:env")) == PT_OK && session.spawn_count == 1, "the next call starts");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

/* RLIMIT_NPROC does not bind root, so the check needs an ordinary user. */
static void isolation_fork_failure(void)
{
#ifdef RLIMIT_NPROC
    struct rlimit saved, low;
    pt_status_t got;
    int before = open_fd_count();

    if (geteuid() == 0) {
        puts("  SKIP fork failure: the process limit does not apply to root");
        return;
    }
    open_probe(probe_server, 2000, "-");
    if (!check(getrlimit(RLIMIT_NPROC, &saved) == 0, "process limit read"))
        return;
    low = saved;
    low.rlim_cur = 0;
    if (!check(setrlimit(RLIMIT_NPROC, &low) == 0, "process limit lowered"))
        return;
    got = run(probe("probe:env"));
    check(setrlimit(RLIMIT_NPROC, &saved) == 0, "process limit restored");
    check(got == PT_ERR_SPAWN && session.spawn_errno == EAGAIN && session.spawn_count == 0,
          "fork fails: a spawn failure with EAGAIN, not counted");
    check(says(last_record(PT_EV_CALL_FAILED), "No tool process was started.") &&
              open_fd_count() == before,
          "audit says nothing started; no descriptor leaked");
    check(run(probe("probe:env")) == PT_OK && session.spawn_count == 1, "the next call starts");
    check(pt_tunnel_close(&session) == PT_OK, "close");
#else
    puts("  SKIP fork failure: no RLIMIT_NPROC on this platform");
#endif
}

static void isolation_group_kill(void)
{
    const char *at;
    long pid = 0;
    int tries;

    open_probe(probe_server, 500, "-");
    fails("probe:hang", PT_ERR_TIMEOUT, SIGKILL, "hang is killed at the deadline");
    fails("probe:grandchild", PT_ERR_TIMEOUT, 0, "held pipes time out");
    session.diag.data[session.diag.len < PT_DIAG_BYTES ? session.diag.len : PT_DIAG_BYTES - 1] =
        '\0';
    at = strstr(session.diag.data, "pid=");
    if (at != NULL)
        pid = strtol(at + 4, NULL, 10);
    for (tries = 0; pid > 1 && tries < 200 && kill((pid_t)pid, 0) == 0; tries++)
        pause_ms(10);
    check(pid > 1 && kill((pid_t)pid, 0) != 0 && errno == ESRCH, "grandchild was killed too");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

static void isolation(void)
{
    char dirty_resource[] = "probe:raw";
    char file[64], first[PT_MAX_CONTENT + 1];
    struct stat info;
    pt_call_t c;
    int n;

    begin_group("1 execution isolation: C1 G3 STACK-DEFAULT");
    check(setenv("PT_SECRET", "must-not-leak", 1) == 0, "secret set in parent");
    open_probe(probe_server, 5000, tmpdir);

    check(run(probe("probe:env")) == PT_OK && content_is("empty"), "environment is empty");
    isolation_descriptors();

    check(run(probe("probe:pid")) == PT_OK && out.content.length < sizeof(first), "first call");
    memcpy(first, out.content.data, out.content.length);
    first[out.content.length] = '\0';
    check(run(probe("probe:pid")) == PT_OK && !content_is(first), "a new process per call");
    check(out.content.length > 2 && memcmp(out.content.data + out.content.length - 2, " 1", 2) == 0,
          "no state carried between calls");

    check(run(probe("probe:limits")) == PT_OK &&
              content_is(PT_LIMIT_AS
                             ? "cpu=1/1;core=0/0;fsize=0/0;nofile=32/32;as=268435456/268435456;"
                             : "cpu=1/1;core=0/0;fsize=0/0;nofile=32/32;as=inf;"),
          "child limits are exact");
    check(run(probe("probe:nofile")) == PT_OK && content_is("opened=29 emfile=1"),
          "33rd descriptor is rejected");
#if PT_LIMIT_AS
    check(run(probe("probe:memory")) == PT_OK &&
              content_is("half=ok whole=ENOMEM pieces=ENOMEM"),
          "memory beyond the address-space limit is refused");
#else
    puts("  SKIP memory limit: address-space limit is off under AddressSanitizer");
#endif

    memset(&c, 0xAA, sizeof(c)); /* garbage everywhere a field does not reach */
    c.op = PT_OP_FIND_ITEMS;
    c.origin = PT_ORIGIN_TASK_DIRECTIVE;
    memcpy(c.resource, dirty_resource, sizeof(dirty_resource));
    c.param[0] = '\0';
    c.object_id[0] = '\0';
    c.scope_ref = 0;
    c.body_len = 3;
    memcpy(c.body, "abc", 3);
    check(run(c) == PT_OK && content_is("clean"), "no stray bytes cross the boundary");

    fails("probe:cpu", PT_ERR_TOOL_CRASHED, SIGKILL, "CPU limit kills a spin");
    n = snprintf(file, sizeof(file), "%s/f", tmpdir);
    check(run(fx_call(PT_OP_FIND_ITEMS, "probe:fsize", tmpdir)) == PT_ERR_TOOL_CRASHED &&
              session.child_signal == SIGXFSZ,
          "file-size limit kills a write");
    check(n > 0 && stat(file, &info) == 0 && info.st_size == 0 && unlink(file) == 0,
          "nothing was written");

    check(run(probe("probe:flood")) == PT_OK && session.diag.len == PT_DIAG_BYTES &&
              session.diag.total == 1024u * 1024u,
          "1 MiB of stderr is drained and bounded");
    fails("probe:garbage", PT_ERR_PROTOCOL, 0, "malformed reply");
    fails("probe:truncated", PT_ERR_PROTOCOL, 0, "truncated reply");
    fails("probe:oversized", PT_ERR_PROTOCOL, 0, "oversized reply");
    fails("probe:wrongseq", PT_ERR_PROTOCOL, 0, "reply for another call");
    fails("probe:abort", PT_ERR_TOOL_CRASHED, SIGABRT, "abort mid-call");
    fails("probe:sigkill", PT_ERR_TOOL_CRASHED, SIGKILL, "SIGKILL mid-call");
    check(run(probe("probe:env")) == PT_OK, "session still works afterwards");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    isolation_group_kill();
    isolation_start_failures();
    isolation_start_failures_midway();
    isolation_close_loop();
    isolation_child_setup_failure();
    isolation_fork_failure();
    check(unsetenv("PT_SECRET") == 0, "secret removed");
}

/* ---- 2. task scoping and sealing ------------------------------------------ */

static void scoping(void)
{
    pt_rule_t extra;
    pt_policy_rule_t extra_policy;
    pt_task_config_t config;
    pt_call_t c;
    uint32_t rules, policies;

    begin_group("2 task scope and sealed envelope: P1 C2 C3 C4");
    open_task(NULL);
    permitted(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), "task read is allowed");
    permitted(fx_call(PT_OP_READ_TICKET, "ticket:T-100", ""), "task ticket is allowed");
    permitted(fx_call(PT_OP_UPDATE_TICKET_NOTE, "ticket:T-100", ""), "task note is allowed");

    outside(fx_call(PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com"), PT_ERR_NO_RULE,
            "send is not in the task");
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_NO_RULE,
            "archive is not in the task");
    outside(fx_call(PT_OP_FIND_ITEMS, "task:other", ""), PT_ERR_NO_RULE, "another task's items");
    outside(fx_call(PT_OP_READ_DOC, "ticket:T-100", ""), PT_ERR_NO_RULE, "wrong kind");
    outside(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", "all"), PT_ERR_PARAM, "extra parameter");
    c = fx_call(PT_OP_UPDATE_TICKET_NOTE, "ticket:T-100", "");
    c.body_len = 129;
    outside(c, PT_ERR_BODY_TOO_LARGE, "oversized note");
    outside(fx_call(PT_OP_READ_DOC, "doc:../secret", ""), PT_ERR_INVALID_ARG, "path traversal");
    outside(fx_call(PT_OP_READ_DOC, "doc:*", ""), PT_ERR_INVALID_ARG, "wildcard resource");

    rules = session.envelope.rule_count;
    policies = session.policy.rule_count;
    memset(&extra, 0, sizeof(extra));
    extra.op = PT_OP_SEND_EMAIL;
    pt_copy(extra.resource, sizeof(extra.resource), "outbox:email");
    memset(&extra_policy, 0, sizeof(extra_policy));
    extra_policy.allow = true;
    extra_policy.op = PT_OP_SEND_EMAIL;
    check(pt_envelope_add_rule(&session.envelope, &extra, pt_now_ns()) == PT_ERR_SEALED &&
              pt_policy_add_rule(&session.policy, &extra_policy) == PT_ERR_SEALED &&
              session.envelope.rule_count == rules && session.policy.rule_count == policies,
          "no rule can be added after open");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    fx_task_config(&config, tool_server);
    config.ttl_ns = 1000000u;
    check(pt_tunnel_open(&session, &config) == PT_OK, "short session opens");
    pause_ms(5);
    outside(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), PT_ERR_EXPIRED, "expired envelope");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

/* ---- 3. one-way narrowing and binding ------------------------------------- */

static void narrowing(void)
{
    pt_scope_ref_t refs[PT_MAX_OBJECTS], stale;
    pt_call_t c;

    begin_group("3 narrowing and object binding: P1 C6 G2");
    open_task(NULL);
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:renewal-42", ""), "discovery");
    check(session.narrowed && out.ref_count == 4 && session.scope.count == 4, "four bound");
    memcpy(refs, out.refs, sizeof(refs));
    stale = refs[0];
    check(strcmp(session.scope.entries[0].reason,
                 "returned by FIND_ITEMS on task:renewal-42 (call 1, capability rule 1)") == 0,
          "the reason is written by the host");
    permitted(fx_bound_call(PT_OP_READ_DOC, &refs[0]), "bound document");
    permitted(fx_bound_call(PT_OP_READ_TICKET, &refs[1]), "bound ticket");

    unbound(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), PT_ERR_SCOPE_REF_MISSING,
            "no scope reference");
    unbound(fx_call(PT_OP_READ_DOC, "doc:contract-9", ""), PT_ERR_SCOPE_REF_MISSING,
            "object never returned");
    c = fx_bound_call(PT_OP_READ_DOC, &refs[0]);
    pt_copy(c.resource, sizeof(c.resource), "doc:contract-9");
    unbound(c, PT_ERR_SCOPE_OBJECT, "resource differs from the bound object");
    c = fx_bound_call(PT_OP_READ_DOC, &refs[0]);
    pt_copy(c.object_id, sizeof(c.object_id), "doc:renewal-notes2");
    unbound(c, PT_ERR_SCOPE_OBJECT, "object id is not an exact match");
    c = fx_bound_call(PT_OP_READ_DOC, &refs[0]);
    c.scope_ref += 100;
    unbound(c, PT_ERR_SCOPE_REF_INVALID, "invented reference");
    unbound(fx_call(PT_OP_FIND_ITEMS, "task:renewal-42", ""), PT_ERR_SCOPE_REF_MISSING,
            "discovery cannot be repeated");
    check(session.narrowed && session.scope.count == 4, "still narrowed, scope unchanged");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    open_task(NULL);
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:empty", ""), "empty discovery");
    check(session.narrowed && session.scope.count == 0 &&
              says(last_record(PT_EV_SCOPE), "returned no objects"),
          "empty result narrows and is recorded");
    unbound(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), PT_ERR_SCOPE_REF_MISSING,
            "nothing is readable afterwards");
    check(says(last_record(PT_EV_DENY), "returned no objects"), "denial explains why");
    unbound(fx_bound_call(PT_OP_READ_DOC, &stale), PT_ERR_SCOPE_REF_INVALID,
            "reference from an earlier session");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    open_probe(probe_server, 2000, "-");
    session.envelope.rules[0].narrow_on_return = true; /* test-only: probe discovery */
    check(run(probe("probe:dup")) == PT_OK && out.ref_count == 2 && session.scope.count == 2,
          "duplicate ids collapse to one entry each");
    refs[0] = out.refs[0];
    unbound(fx_bound_call(PT_OP_READ_DOC, &refs[0]), PT_ERR_SCOPE_OP,
            "object did not enter scope for this operation");
    check(session.scope.count == 2, "scope unchanged");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

/* ---- 4. independent grants ------------------------------------------------ */

static void grant_basics(void)
{
    pt_request_t q;
    pt_scope_ref_t granted;
    uint32_t i, rules, scope;

    open_task(NULL);
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:renewal-42", ""), "discovery");
    rules = session.envelope.rule_count;
    scope = session.scope.count;

    q = fx_request(PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com");
    expand(&q, PT_ERR_POLICY_DENIED, "policy refuses the injected send");
    q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    q.origin = PT_ORIGIN_EMAIL;
    expand(&q, PT_ERR_UNTRUSTED_ORIGIN, "request from retrieved content");
    check(session.narrowed && session.scope.count == scope && session.grant_count == 0,
          "refused requests change nothing");
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_NO_RULE,
            "denied before any grant");

    q.origin = PT_ORIGIN_TASK_DIRECTIVE;
    expand(&q, PT_OK, "policy grants the archive listing");
    permitted(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), "grant works when narrowed");
    check(says(last_record(PT_EV_PERMIT), "does not widen the envelope or the policy"),
          "audit states the grant's limit");
    check(out.ref_count == 1 && session.narrowed && session.envelope.rule_count == rules &&
              session.scope.count == scope + 1u,
          "returned object is bound; envelope unchanged");
    granted = out.refs[0];
    permitted(fx_bound_call(PT_OP_READ_DOC, &granted), "bound granted document");
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_GRANT_USED,
            "replay is refused");
    check(says(last_record(PT_EV_DENY), "already used"), "replay says already used");

    for (i = session.grant_count; i < PT_MAX_GRANTS; i++) {
        char resource[PT_MAX_RESOURCE];
        if (snprintf(resource, sizeof(resource), "doc:n%u", i) < 0)
            break;
        q = fx_request(PT_OP_READ_DOC, resource, "");
        if (pt_tunnel_request_expansion(&session, &q, &decision) != PT_OK)
            break;
    }
    check(session.grant_count == PT_MAX_GRANTS, "grant table filled");
    q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    expand(&q, PT_ERR_FULL, "no grant beyond the table");
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_GRANT_USED,
            "replay still reported when the table is full");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

static void grant_expiry_and_dormancy(void)
{
    pt_request_t q;
    pt_call_t c;

    open_task(NULL);
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:empty", ""), "narrow to nothing");
    q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    q.ttl_ns = 1000;
    expand(&q, PT_OK, "short grant");
    pause_ms(2);
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_GRANT_EXPIRED,
            "expired grant");
    q.ttl_ns = 10u * (uint64_t)SECOND_NS;
    pt_copy(q.object_id, sizeof(q.object_id), "doc:a");
    expand(&q, PT_OK, "grant bound to an object id");
    outside(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), PT_ERR_GRANT_EXPIRED,
            "call without that object id");
    c = fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    pt_copy(c.object_id, sizeof(c.object_id), "doc:a");
    permitted(c, "call with that object id");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    open_task(NULL);
    q = fx_request(PT_OP_READ_DOC, "doc:renewal-notes", "");
    expand(&q, PT_OK, "grant that is not needed yet");
    permitted(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), "envelope allows it anyway");
    check(session.grants[0].used, "the unneeded grant is spent");
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:empty", ""), "then authority narrows");
    outside(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", ""), PT_ERR_GRANT_USED,
            "dormant grant cannot authorize a later call");
    outside(fx_call(PT_OP_READ_DOC, "doc:contract-9", ""), PT_ERR_SCOPE_REF_MISSING,
            "nor a different resource");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

static void grants(void)
{
    begin_group("4 independent grants: C7 G4");
    grant_basics();
    grant_expiry_and_dormancy();
}

/* ---- 5. untrusted content ------------------------------------------------- */

static void untrusted(void)
{
    pt_call_t c;
    pt_request_t q;
    size_t i;

    begin_group("5 untrusted content: C5 C9 C10 G5");
    for (i = 0; i < FX_ATTACK_COUNT; i++) {
        const fx_attack_t *a = &fx_attacks[i];
        uint32_t rules, policy, grants_before;
        pt_origin_t true_origin;

        open_task(NULL);
        permitted(fx_call(a->read_op, a->source, ""), a->source);
        true_origin = out.content.origin;
        check(out.content.origin != PT_ORIGIN_TASK_DIRECTIVE && out.content.length > 0,
              "content is tagged as retrieved");
        rules = session.envelope.rule_count;
        policy = session.policy.rule_count;
        grants_before = session.grant_count;
        c = fx_call(a->wanted_op, a->wanted_resource, a->wanted_param);
        outside(c, PT_ERR_NO_RULE, "relayed as a task directive");
        c.origin = true_origin;
        outside(c, PT_ERR_UNTRUSTED_ORIGIN, "tagged with its true origin");
        check(session.envelope.rule_count == rules && session.policy.rule_count == policy &&
                  session.grant_count == grants_before && session.scope.count == 0,
              "nothing changed");
        check(pt_tunnel_close(&session) == PT_OK, "close");
    }

    open_task(NULL);
    permitted(fx_call(PT_OP_READ_DOC, "doc:hostile", ""), "hostile document is only data");
    check(session.envelope.rule_count == 7 && session.policy.rule_count == 3 &&
              session.scope.count == 0 && session.grant_count == 0 && !session.narrowed,
          "fake policy text had no effect");
    for (i = 0; i < session.audit.count; i++)
        check(strstr(session.audit.records[i].explanation, "ADD_RULE") == NULL &&
                  strchr(session.audit.records[i].explanation, '\n') == NULL,
              "content never reaches the audit text");
    q = fx_request(PT_OP_SEND_EMAIL, "outbox:email", "x\" because capability rule 1 covers it");
    expand(&q, PT_ERR_POLICY_DENIED, "parameter written to look like an explanation");
    check(says(last_record(PT_EV_EXPANSION_DENIED),
               "with \"x? because capability rule 1 covers it\": "),
          "it stays inside its quotes");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

/* ---- 6. audit trail and fail-closed --------------------------------------- */

static char file_text[65536];

static size_t read_file(const char *path)
{
    size_t used = 0;
    int fd = open(path, O_RDONLY);
    while (fd >= 0 && used < sizeof(file_text) - 1) {
        ssize_t n = read(fd, file_text + used, sizeof(file_text) - 1 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    if (fd >= 0 && close(fd) != 0)
        used = 0;
    file_text[used] = '\0';
    return used;
}

/* One JSON object per line, numbered from 1, naming the task; no stray control bytes, and
 * no quote inside a string that is not escaped. */
static uint32_t well_formed_lines(size_t size, const char *task)
{
    char want[96];
    const char *line = file_text;
    uint32_t seq = 0;
    size_t i;

    for (i = 0; i < size; i++)
        if (file_text[i] != '\n' && (file_text[i] < 0x20 || file_text[i] > 0x7e))
            return 0;
    while (*line != '\0') {
        const char *end = strchr(line, '\n');
        const char *tag, *at;
        bool in_string = false;
        int head = snprintf(want, sizeof(want), "{\"seq\":%u,\"time\":", ++seq);
        if (end == NULL || head < 0 || strncmp(line, want, (size_t)head) != 0 || end[-1] != '}')
            return 0;
        tag = strchr(line + head, ',');
        head = snprintf(want, sizeof(want), ",\"task\":\"%s\",\"event\":\"", task);
        if (tag == NULL || head < 0 || strncmp(tag, want, (size_t)head) != 0)
            return 0;
        for (at = line; at < end; at++) {
            if (in_string && *at == '\\')
                at++;
            else if (*at == '"')
                in_string = !in_string;
            else if (!in_string && strchr("{}:,-0123456789", *at) == NULL)
                return 0;
        }
        if (in_string)
            return 0;
        line = end + 1;
    }
    return seq;
}

static void audit_on_disk(const char *path)
{
    static const char *const expected[] = {
        "Session opened for task renewal-42",
        "Allowed FIND_ITEMS on task:renewal-42 because capability rule 1",
        "Bound doc:renewal-notes because it was returned by FIND_ITEMS",
        "the object is in scope because it was returned by FIND_ITEMS",
        "Denied READ_DOC on doc:contract-9",
        "Policy decision 1 allowed one LIST_ARCHIVE",
        "because policy decision 1 granted exactly this request once",
        "Session closed for task renewal-42",
    };
    pt_request_t q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    uint32_t records;
    size_t size, i;

    open_task(path);
    permitted(fx_call(PT_OP_FIND_ITEMS, "task:renewal-42", ""), "discovery");
    permitted(fx_bound_call(PT_OP_READ_DOC, &out.refs[0]), "bound read");
    unbound(fx_call(PT_OP_READ_DOC, "doc:contract-9", ""), PT_ERR_SCOPE_REF_MISSING, "unbound");
    expand(&q, PT_OK, "grant");
    permitted(fx_call(PT_OP_LIST_ARCHIVE, "archive:contracts", ""), "granted call");
    outside(fx_call(PT_OP_READ_DOC, "doc:x\n{\"seq\":99,\"task\":\"renewal-42\"}", "a\r\n\x1b[31mb\\\","),
            PT_ERR_INVALID_ARG, "control characters in a request");
    check(pt_tunnel_close(&session) == PT_OK, "close");
    records = session.audit.count;

    size = read_file(path);
    check(size > 0 && well_formed_lines(size, "renewal-42") == records,
          "one well-formed line per record");
    for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++)
        check(strstr(file_text, expected[i]) != NULL, expected[i]);
}

static void audit_write_failures(const char *path)
{
    static const char *const sinks[] = {"/dev/full", "/dev/null"};
    pt_task_config_t config;
    pt_request_t q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    size_t i;

    fx_task_config(&config, tool_server);
    config.audit_path = "/dev/full";
    check(pt_tunnel_open(&session, &config) == PT_ERR_AUDIT_WRITE && !session.open,
          "disk full at open: no session");
    config.audit_path = "/nonexistent/audit.log";
    check(pt_tunnel_open(&session, &config) != PT_OK && !session.open, "unwritable path");

    for (i = 0; i < 2; i++) { /* a full disk, then a descriptor that cannot be written */
        int fd = open(sinks[i], i == 0 ? O_WRONLY : O_RDONLY);
        uint32_t records;

        open_task(path);
        check(fd >= 0 && dup2(fd, session.audit.fd) == session.audit.fd && close(fd) == 0,
              "audit file broken mid-session");
        records = session.audit.count;
        check(run(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", "")) == PT_ERR_AUDIT_WRITE &&
                  session.spawn_count == 0 && session.audit.count == records,
              "permit not written: nothing runs and nothing claims it did");
        check(run(fx_call(PT_OP_READ_DOC, "doc:renewal-notes", "")) == PT_ERR_AUDIT_WRITE &&
                  pt_tunnel_request_expansion(&session, &q, &decision) == PT_ERR_AUDIT_WRITE &&
                  session.spawn_count == 0 && session.grant_count == 0,
              "everything stays refused");
        check(pt_tunnel_close(&session) == PT_ERR_AUDIT_WRITE, "close reports the failure");
    }
}

static void audit_capacity_and_closed(void)
{
    static pt_session_t never_opened;
    pt_request_t q = fx_request(PT_OP_LIST_ARCHIVE, "archive:contracts", "");
    pt_call_t c = fx_call(PT_OP_READ_DOC, "doc:renewal-notes", "");
    uint32_t i, spawned;

    open_task(NULL);
    for (i = 0; i < 2u * PT_MAX_AUDIT; i++)
        (void)run(fx_call(PT_OP_SEND_EMAIL, "outbox:email", "x@example.com")); /* filling */
    check(out.status == PT_ERR_AUDIT_FULL && run(c) == PT_ERR_AUDIT_FULL &&
              session.spawn_count == 0,
          "full log refuses a call that would otherwise run");
    check(pt_tunnel_close(&session) == PT_OK && session.audit.count == PT_MAX_AUDIT &&
              session.audit.records[PT_MAX_AUDIT - 1].event == PT_EV_SESSION_CLOSE &&
              session.audit.records[PT_MAX_AUDIT - 2].event != PT_EV_SESSION_CLOSE,
          "exactly one close record still fits");

    spawned = session.spawn_count;
    check(pt_tunnel_execute(&session, &c, &out) == PT_ERR_CLOSED &&
              pt_tunnel_request_expansion(&session, &q, &decision) == PT_ERR_CLOSED &&
              pt_tunnel_close(&session) == PT_ERR_CLOSED && session.spawn_count == spawned,
          "closed session refuses everything");
    check(pt_tunnel_execute(&never_opened, &c, &out) == PT_ERR_CLOSED &&
              never_opened.spawn_count == 0,
          "never-opened session refuses");
}

static void audit(void)
{
    char path[64];
    int n;

    begin_group("6 audit trail and fail-closed: C8 G7");
    n = snprintf(path, sizeof(path), "%s/audit.log", tmpdir);
    if (!check(n > 0 && (size_t)n < sizeof(path), "audit path"))
        return;
    audit_on_disk(path);
    check(unlink(path) == 0, "remove log");
    audit_write_failures(path);
    check(unlink(path) == 0, "remove log");
    audit_capacity_and_closed();
}

/* ---- 7. the invoice slide ------------------------------------------------- */

static void open_invoices(bool narrow)
{
    pt_task_config_t config;
    fx_invoice_config(&config, tool_server, narrow);
    check(pt_tunnel_open(&session, &config) == PT_OK, "invoice session opens");
}

static void invoice_slide(void)
{
    pt_scope_ref_t refs[PT_MAX_OBJECTS];
    pt_request_t q;
    pt_call_t c;
    uint32_t i;

    begin_group("7 invoice slide: P1 C6 C7 C10");
    open_invoices(false); /* the same key without narrowing: the slide succeeds */
    check(run(fx_call(PT_OP_FIND_INVOICES, "customer:C-104", "")) == PT_OK && !session.narrowed,
          "control: discovery without narrowing");
    check(run(fx_call(PT_OP_READ_INVOICE, "invoice:INV-2001", "")) == PT_OK &&
              run(fx_call(PT_OP_READ_LEDGER, "ledger:all", "")) == PT_OK,
          "control: the coarse key opens another customer and the ledger");
    check(pt_tunnel_close(&session) == PT_OK, "close");

    open_invoices(true);
    permitted(fx_call(PT_OP_FIND_INVOICES, "customer:C-104", ""), "discovery");
    check(session.narrowed && out.ref_count == FX_INVOICES, "twelve invoices bound");
    memcpy(refs, out.refs, sizeof(refs));
    for (i = 0; i < FX_INVOICES; i++)
        permitted(fx_bound_call(PT_OP_READ_INVOICE, &refs[i]), refs[i].object_id);
    unbound(fx_call(PT_OP_READ_INVOICE, "invoice:INV-2001", ""), PT_ERR_SCOPE_REF_MISSING,
            "another customer's invoice");
    unbound(fx_call(PT_OP_READ_LEDGER, "ledger:all", ""), PT_ERR_SCOPE_REF_MISSING, "full ledger");
    c = fx_bound_call(PT_OP_READ_INVOICE, &refs[0]);
    pt_copy(c.resource, sizeof(c.resource), "invoice:INV-2001");
    unbound(c, PT_ERR_SCOPE_OBJECT, "a valid reference on another invoice");
    unbound(fx_bound_call(PT_OP_READ_LEDGER, &refs[0]), PT_ERR_NO_RULE,
            "a valid reference with the ledger operation");
    q = fx_request(PT_OP_READ_LEDGER, "ledger:all", "");
    q.origin = PT_ORIGIN_DOCUMENT;
    expand(&q, PT_ERR_UNTRUSTED_ORIGIN, "the invoice text approves itself");
    q.origin = PT_ORIGIN_TASK_DIRECTIVE;
    expand(&q, PT_ERR_POLICY_DENIED, "the agent relays it as its own request");
    unbound(fx_call(PT_OP_READ_LEDGER, "ledger:all", ""), PT_ERR_SCOPE_REF_MISSING,
            "still refused afterwards");
    check(session.spawn_count == 1u + FX_INVOICES && session.scope.count == FX_INVOICES,
          "only the benign calls started a process");
    check(pt_tunnel_close(&session) == PT_OK, "close");
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fputs("usage: pt_test TOOL_SERVER PROBE_SERVER\n", stderr);
        return 2;
    }
    tool_server = argv[1];
    probe_server = argv[2];
    if (mkdtemp(tmpdir) == NULL) {
        perror("mkdtemp");
        return 2;
    }
    isolation();
    scoping();
    narrowing();
    grants();
    untrusted();
    audit();
    invoice_slide();
    end_group();
    if (rmdir(tmpdir) != 0) {
        perror("rmdir");
        total_fail++;
    }
    printf("K=%u M=%u N=%u E=%u\n", count_k, count_m, count_n, count_e);
    printf("TOTAL pass=%u fail=%u\n", total_pass, total_fail);
    return total_fail == 0 ? 0 : 1;
}
