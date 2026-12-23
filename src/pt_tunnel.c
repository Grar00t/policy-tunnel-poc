/* [P1] [C1]-[C8] [G3] */
#include "pt_fds.h"
#include "pt_tunnel.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---- child process -------------------------------------------------------- */

static void close_fd(int *fd)
{
    if (*fd >= 0)
        (void)close(*fd); /* nothing to recover: the descriptor is released either way */
    *fd = -1;
}

static bool add_flags(int fd, int get, int set, int flags)
{
    int current = fcntl(fd, get);
    return current >= 0 && fcntl(fd, set, current | flags) == 0;
}

/* Both ends close-on-exec; the host's end nonblocking. */
static bool make_pipe(int fds[2], int host_end)
{
    if (pipe(fds) != 0) {
        fds[0] = fds[1] = -1;
        return false;
    }
    return add_flags(fds[0], F_GETFD, F_SETFD, FD_CLOEXEC) &&
           add_flags(fds[1], F_GETFD, F_SETFD, FD_CLOEXEC) &&
           add_flags(fds[host_end], F_GETFL, F_SETFL, O_NONBLOCK);
}

static bool limit(int resource, rlim_t value)
{
    struct rlimit r;
    if (getrlimit(resource, &r) != 0)
        return false;
    if (r.rlim_max != RLIM_INFINITY && r.rlim_max < value)
        value = r.rlim_max;
    r.rlim_cur = r.rlim_max = value;
    return setrlimit(resource, &r) == 0;
}

typedef enum { STEP_PGROUP = 1, STEP_FDS, STEP_SIGNALS, STEP_LIMITS, STEP_EXEC } step_t;

typedef struct {
    int step;
    int error;
} child_report_t;

static const char *step_name(int step)
{
    static const char *const names[] = {"setup", "process group", "descriptor setup",
                                        "signal reset", "resource limit", "execve"};
    return step > 0 && step <= STEP_EXEC ? names[step] : names[0];
}

/* Child only: tell the parent which step failed, then exit. */
static void child_fail(int report_fd, step_t step)
{
    child_report_t report;
    report.step = (int)step;
    report.error = errno;
    if (write(report_fd, &report, sizeof(report)) != (ssize_t)sizeof(report))
        _exit(126);
    _exit(127);
}

/* Runs after fork, using async-signal-safe calls only (plus setrlimit). Never returns.
 * The report pipe is close-on-exec, so end of file tells the parent execve worked. */
static void child_exec(const int src_fds[3], int report_fd, long fd_bound, char *path)
{
    char *argv[2];
    char *envp[1];
    struct sigaction sa;
    sigset_t none;
    int moved[3];
    int i;

    argv[0] = path;
    argv[1] = NULL;
    envp[0] = NULL;
    if (setpgid(0, 0) != 0)
        child_fail(report_fd, STEP_PGROUP);
    /* Move every source clear of the target slots before placing them. */
    for (i = 0; i < 3; i++)
        if ((moved[i] = fcntl(src_fds[i], F_DUPFD, 10)) < 0)
            child_fail(report_fd, STEP_FDS);
    if ((i = fcntl(report_fd, F_DUPFD, 10)) < 0)
        child_fail(report_fd, STEP_FDS);
    report_fd = i;
    for (i = 0; i < 3; i++)
        if (dup2(moved[i], i) < 0)
            child_fail(report_fd, STEP_FDS);
    if (dup2(report_fd, 3) < 0 || fcntl(3, F_SETFD, FD_CLOEXEC) != 0)
        child_fail(report_fd, STEP_FDS);
    report_fd = 3;
    if (!pt_fds_close_from(4, fd_bound))
        child_fail(report_fd, STEP_FDS);
    /* Ignored signals and the mask survive exec, so restore them. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&none);
    if (sigaction(SIGPIPE, &sa, NULL) != 0 || sigaction(SIGXFSZ, &sa, NULL) != 0 ||
        sigaction(SIGXCPU, &sa, NULL) != 0 || sigprocmask(SIG_SETMASK, &none, NULL) != 0)
        child_fail(report_fd, STEP_SIGNALS);
    if (!limit(RLIMIT_CPU, PT_CHILD_CPU_SECONDS) || !limit(RLIMIT_CORE, 0) ||
        !limit(RLIMIT_FSIZE, 0) || !limit(RLIMIT_NOFILE, PT_CHILD_NOFILE))
        child_fail(report_fd, STEP_LIMITS);
#if PT_LIMIT_AS
    if (!limit(RLIMIT_AS, PT_CHILD_AS_BYTES))
        child_fail(report_fd, STEP_LIMITS);
#endif
    execve(path, argv, envp);
    child_fail(report_fd, STEP_EXEC);
}

/* PT_OK once execve has closed the report pipe without a message. */
static pt_status_t await_exec(int fd, uint64_t deadline_ns, child_report_t *report)
{
    for (;;) {
        struct pollfd p;
        uint64_t now = pt_now_ns();
        ssize_t n;
        int ready;

        if (now >= deadline_ns)
            return PT_ERR_TIMEOUT;
        p.fd = fd;
        p.events = POLLIN;
        p.revents = 0;
        ready = poll(&p, 1, (int)((deadline_ns - now) / 1000000u + 1u));
        if (ready < 0 && errno != EINTR)
            return PT_ERR_INTERNAL;
        if (ready <= 0)
            continue;
        n = read(fd, report, sizeof(*report));
        if (n == 0)
            return PT_OK;
        if (n == (ssize_t)sizeof(*report))
            return PT_ERR_EXEC;
        if (n > 0 || (errno != EINTR && errno != EAGAIN))
            return PT_ERR_INTERNAL;
    }
}

/* Where the fallback close loop ends, independent of the parent's limit. */
static long fd_close_bound(void)
{
    long max_fd = sysconf(_SC_OPEN_MAX); /* -1: unknown or unlimited */
    if (max_fd < PT_FD_CLOSE_MIN)
        return PT_FD_CLOSE_MIN;
    return max_fd > PT_FD_CLOSE_MAX ? PT_FD_CLOSE_MAX : max_fd;
}

/* Wait until the deadline, then kill the child's whole group. The group is also
 * killed after a normal exit, before the zombie that pins its id is reaped. */
static pt_status_t reap(pid_t pid, pt_status_t st, uint64_t deadline_ns, int *signal_out)
{
    struct timespec pause = {0, 20000}; /* doubles up to about 1 ms */
    siginfo_t info;
    int wstatus = 0;

    while (st == PT_OK) {
        memset(&info, 0, sizeof(info));
        if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) != 0) {
            if (errno != EINTR)
                st = PT_ERR_INTERNAL;
        } else if (info.si_pid == pid) {
            break;
        } else if (pt_now_ns() >= deadline_ns) {
            st = PT_ERR_TIMEOUT;
        } else {
            (void)nanosleep(&pause, NULL); /* an early wake only rechecks sooner */
            if (pause.tv_nsec < 1000000)
                pause.tv_nsec *= 2;
        }
    }
    (void)kill(-pid, SIGKILL); /* ESRCH means the group is already empty */
    while (waitpid(pid, &wstatus, 0) < 0)
        if (errno != EINTR)
            return st == PT_OK ? PT_ERR_INTERNAL : st;
    if (WIFSIGNALED(wstatus))
        *signal_out = WTERMSIG(wstatus);
    if (st == PT_OK && !(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0))
        st = PT_ERR_TOOL_CRASHED;
    return st;
}

/* One fork/execve, one request, one reply. *started reports a successful execve. */
static pt_status_t run_tool(pt_session_t *s, const pt_call_t *call, bool *started)
{
    int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1}, rep[2] = {-1, -1};
    uint32_t seq = s->next_seq++;
    size_t tx_len, rx_len = 0;
    uint64_t deadline;
    child_report_t report = {0, 0};
    pt_status_t st = PT_ERR_SPAWN;
    long fd_bound = fd_close_bound();
    pid_t pid = -1;

    *started = false;
    s->spawn_errno = 0;
    s->child_signal = 0;
    memset(&s->diag, 0, sizeof(s->diag));
    memset(&s->reply, 0, sizeof(s->reply));
    memset(s->tx, 0, sizeof(s->tx));
    memset(s->rx, 0, sizeof(s->rx));
    tx_len = pt_frame_build(s->tx, PT_FRAME_CALL, seq, call, sizeof(*call));
    if (tx_len != 0 && make_pipe(in, 1) && make_pipe(out, 0) && make_pipe(err, 0) &&
        make_pipe(rep, 0))
        pid = fork();
    if (pid == 0) {
        int src[3];
        src[0] = in[0];
        src[1] = out[1];
        src[2] = err[1];
        child_exec(src, rep[1], fd_bound, s->server_path);
    }
    if (pid < 0)
        s->spawn_errno = errno;
    close_fd(&in[0]);
    close_fd(&out[1]);
    close_fd(&err[1]);
    close_fd(&rep[1]);
    if (pid > 0) {
        /* Also set here to close the race; EACCES after exec means the child did it. */
        (void)setpgid(pid, pid);
        deadline = pt_now_ns() + (uint64_t)s->timeout_ms * 1000000u;
        st = await_exec(rep[0], deadline, &report);
        if (st == PT_OK) {
            *started = true;
            s->spawn_count++;
            st = pt_ipc_exchange(&in[1], &out[0], &err[0], s->tx, tx_len, s->rx, sizeof(s->rx),
                                 &rx_len, &s->diag, deadline);
        } else if (st == PT_ERR_EXEC) {
            s->spawn_errno = report.error;
        }
        st = reap(pid, st, deadline, &s->child_signal);
    }
    close_fd(&in[1]);
    close_fd(&out[0]);
    close_fd(&err[0]);
    close_fd(&rep[0]);
    if (st == PT_OK)
        st = pt_frame_parse(s->rx, rx_len, PT_FRAME_REPLY, seq, &s->reply, sizeof(s->reply));
    if (st == PT_ERR_EXEC || st == PT_ERR_SPAWN) {
        char why[PT_MAX_REASON];
        int n = snprintf(why, sizeof(why), "%s failed with errno %d", step_name(report.step),
                         s->spawn_errno);
        pt_copy(s->failure, sizeof(s->failure), n < 0 ? "" : why);
    }
    return st;
}

/* [G6] Everything the child claims is checked before any of it is used. */
static pt_status_t check_reply(const pt_reply_t *r)
{
    uint32_t i;

    if ((r->status != PT_OK && r->status != PT_ERR_TOOL_FAILED) ||
        r->content_len > PT_MAX_CONTENT || r->object_count > PT_MAX_OBJECTS ||
        (r->status != PT_OK && r->object_count != 0))
        return PT_ERR_PROTOCOL;
    for (i = 0; i < r->object_count; i++)
        if (!pt_resource_ok(r->objects[i]))
            return PT_ERR_PROTOCOL;
    return PT_OK;
}

/* ---- audit ---------------------------------------------------------------- */

static void draft(const pt_session_t *s, pt_record_t *r, pt_event_t event)
{
    memset(r, 0, sizeof(*r));
    r->event = event;
    r->in_scope = s->scope.count;
    pt_copy(r->task_id, sizeof(r->task_id), s->task_id);
}

static void draft_call(const pt_session_t *s, pt_record_t *r, pt_event_t event,
                       const pt_call_t *call, pt_status_t status)
{
    draft(s, r, event);
    r->op = call->op;
    r->status = status;
    pt_copy(r->resource, sizeof(r->resource), call->resource);
    pt_copy(r->param, sizeof(r->param), call->param);
}

/* Why the log cannot take `needed` more records, or PT_OK. */
static pt_status_t audit_room(const pt_session_t *s, uint32_t needed)
{
    if (s->audit.failed)
        return PT_ERR_AUDIT_WRITE;
    return pt_audit_free(&s->audit) >= needed ? PT_OK : PT_ERR_AUDIT_FULL;
}

/* A denial needs its own slot and leaves one for the session-close record. */
static pt_status_t deny(pt_session_t *s, const pt_call_t *call, pt_status_t why,
                        pt_outcome_t *outcome)
{
    pt_record_t r;

    pt_status_t st = audit_room(s, 2);

    draft_call(s, &r, PT_EV_DENY, call, why);
    if (s->narrowed && s->scope.count == 0)
        pt_copy(r.reason, sizeof(r.reason),
                "authority was narrowed by a result that returned no objects");
    if (st == PT_OK)
        st = pt_audit_append(&s->audit, &r);
    return outcome->status = st == PT_OK ? why : st;
}

/* ---- session -------------------------------------------------------------- */

pt_status_t pt_tunnel_open(pt_session_t *s, const pt_task_config_t *config)
{
    static uint32_t generation;
    struct sigaction sa;
    pt_record_t r;
    pt_status_t st = PT_OK;
    uint64_t now, ttl;
    uint32_t i;
    int n;

    if (s == NULL || config == NULL)
        return PT_ERR_INVALID_ARG;
    memset(s, 0, sizeof(*s));
    s->audit.fd = -1;
    now = pt_now_ns();
    ttl = config->ttl_ns;
    if (config->task_id == NULL || config->intent_tag == NULL || config->server_path == NULL ||
        ttl == 0 || now == UINT64_MAX || ttl > UINT64_MAX - now ||
        (config->rule_count > 0 && config->rules == NULL) ||
        (config->policy_rule_count > 0 && config->policy_rules == NULL) ||
        !pt_copy(s->task_id, sizeof(s->task_id), config->task_id) || s->task_id[0] == '\0' ||
        !pt_copy(s->server_path, sizeof(s->server_path), config->server_path))
        return PT_ERR_INVALID_ARG;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGPIPE, &sa, NULL) != 0)
        return PT_ERR_INTERNAL;

    s->timeout_ms = config->timeout_ms != 0 ? config->timeout_ms : PT_DEFAULT_TIMEOUT_MS;
    s->next_seq = 1;
    pt_envelope_init(&s->envelope, now + ttl);
    for (i = 0; st == PT_OK && i < config->rule_count; i++)
        st = pt_envelope_add_rule(&s->envelope, &config->rules[i], now);
    if (st == PT_OK)
        st = pt_policy_init(&s->policy, config->intent_tag);
    for (i = 0; st == PT_OK && i < config->policy_rule_count; i++)
        st = pt_policy_add_rule(&s->policy, &config->policy_rules[i]);
    pt_envelope_seal(&s->envelope);
    pt_policy_seal(&s->policy);
    pt_scope_init(&s->scope, ++generation);
    if (st == PT_OK)
        st = pt_audit_init(&s->audit, config->audit_path);
    if (st != PT_OK)
        return st;

    draft(s, &r, PT_EV_SESSION_OPEN);
    n = snprintf(r.reason, sizeof(r.reason), "%u capability rules and %u policy rules, sealed",
                 s->envelope.rule_count, s->policy.rule_count);
    st = n < 0 ? PT_ERR_INTERNAL : pt_audit_append(&s->audit, &r);
    if (st != PT_OK) {
        (void)pt_audit_close(&s->audit, s->task_id); /* the open error is reported */
        return st;
    }
    s->open = true;
    return PT_OK;
}

pt_status_t pt_tunnel_close(pt_session_t *s)
{
    if (s == NULL || !s->open)
        return PT_ERR_CLOSED;
    s->open = false;
    s->grant_count = 0;
    memset(s->grants, 0, sizeof(s->grants));
    return pt_audit_close(&s->audit, s->task_id);
}

/* ---- execute -------------------------------------------------------------- */

/*
 * [C7] Grant invariant: a grant authorizes exactly one request, identified by
 * operation, resource, parameter and object id, within its body bound and expiry.
 * It never widens the envelope or the policy. If the granted call returns objects,
 * they are bound and a session not yet narrowed becomes narrowed. The first
 * permitted call that matches a grant spends it, whether or not it was needed.
 * Slots are never reused, so a replay is reported for the whole session.
 */
static bool grant_matches(const pt_decision_t *d, const pt_call_t *call)
{
    return d->op == call->op && strcmp(d->resource, call->resource) == 0 &&
           strcmp(d->param, call->param) == 0 && strcmp(d->object_id, call->object_id) == 0;
}

/* *why changes only when a matching grant exists but can no longer be used. */
static pt_grant_t *find_grant(pt_session_t *s, const pt_call_t *call, uint64_t now,
                              pt_status_t *why)
{
    pt_status_t spent = PT_OK;
    uint32_t i;

    for (i = 0; i < s->grant_count; i++) {
        pt_grant_t *g = &s->grants[i];
        if (!grant_matches(&g->decision, call) || call->body_len > g->decision.max_body)
            continue;
        if (g->used)
            spent = PT_ERR_GRANT_USED;
        else if (now >= g->decision.expires_at_ns)
            spent = PT_ERR_GRANT_EXPIRED;
        else
            return g;
    }
    if (spent != PT_OK)
        *why = spent;
    return NULL;
}

/* A call the envelope allowed anyway leaves no dormant grant behind. */
static void spend_matching_grants(pt_session_t *s, const pt_call_t *call)
{
    uint32_t i;
    for (i = 0; i < s->grant_count; i++)
        if (grant_matches(&s->grants[i].decision, call))
            s->grants[i].used = true;
}

/* Copy field by field so that no stray bytes from the caller reach the child. */
static bool clean_call(pt_call_t *dst, const pt_call_t *src)
{
    bool ok = src->op > PT_OP_NONE && src->op < PT_OP_COUNT && src->body_len <= PT_MAX_BODY;

    memset(dst, 0, sizeof(*dst));
    dst->op = src->op;
    dst->origin = src->origin;
    dst->scope_ref = src->scope_ref;
    ok = pt_copy(dst->resource, sizeof(dst->resource), src->resource) && ok;
    ok = pt_copy(dst->param, sizeof(dst->param), src->param) && ok;
    ok = pt_copy(dst->object_id, sizeof(dst->object_id), src->object_id) && ok;
    if (src->body_len <= PT_MAX_BODY) {
        dst->body_len = src->body_len;
        memcpy(dst->body, src->body, src->body_len);
    }
    return ok && pt_resource_ok(dst->resource);
}

/* Record returned objects with a reason written here, and narrow. */
static pt_status_t bind_results(pt_session_t *s, const pt_call_t *call, const pt_rule_t *rule,
                                uint64_t decision_id, uint32_t follow_up_ops, uint32_t seq,
                                pt_outcome_t *outcome)
{
    char reason[PT_MAX_REASON];
    pt_record_t r;
    uint32_t added = 0, refs = 0, i;
    pt_status_t st;
    int n;

    n = snprintf(reason, sizeof(reason), "returned by %s on %.64s (call %u, %s %llu)",
                 pt_op_name(call->op), call->resource, seq,
                 rule != NULL ? "capability rule" : "policy decision",
                 rule != NULL ? (unsigned long long)rule->rule_id
                              : (unsigned long long)decision_id);
    if (n < 0 || (size_t)n >= sizeof(reason))
        return PT_ERR_INTERNAL;
    s->narrowed = true; /* even when nothing is recorded below */
    st = pt_scope_record(&s->scope, &s->reply, follow_up_ops, reason, outcome->refs, &refs,
                         &added);
    if (st != PT_OK)
        return st;
    outcome->ref_count = refs;
    if (s->reply.object_count == 0) {
        draft(s, &r, PT_EV_SCOPE);
        return pt_audit_append(&s->audit, &r);
    }
    for (i = s->scope.count - added; i < s->scope.count; i++) {
        const pt_scope_entry_t *e = &s->scope.entries[i];
        draft(s, &r, PT_EV_SCOPE);
        r.ops = e->follow_up_ops;
        pt_copy(r.object_id, sizeof(r.object_id), e->object_id);
        pt_copy(r.reason, sizeof(r.reason), e->reason);
        st = pt_audit_append(&s->audit, &r);
        if (st != PT_OK)
            return st;
    }
    return PT_OK;
}

pt_status_t pt_tunnel_execute(pt_session_t *s, const pt_call_t *call, pt_outcome_t *outcome)
{
    const pt_rule_t *rule = NULL;
    const pt_scope_entry_t *entry = NULL;
    pt_grant_t *grant = NULL;
    pt_call_t local;
    pt_record_t r;
    pt_status_t st;
    uint64_t now, decision_id = 0;
    uint32_t follow_up_ops = 0, seq;
    bool binds, started = false;

    if (outcome == NULL)
        return PT_ERR_INVALID_ARG;
    memset(outcome, 0, sizeof(*outcome));
    if (s == NULL || call == NULL || !s->open)
        return outcome->status = s != NULL && !s->open ? PT_ERR_CLOSED : PT_ERR_INVALID_ARG;

    if (!clean_call(&local, call))
        return deny(s, &local, PT_ERR_INVALID_ARG, outcome);
    st = pt_untrusted_require_directive(local.origin);
    if (st != PT_OK)
        return deny(s, &local, st, outcome);

    now = pt_now_ns();
    st = pt_envelope_check(&s->envelope, &local, now, &rule);
    if (st == PT_OK && (s->narrowed || rule->requires_binding))
        st = pt_scope_check(&s->scope, &local, &entry);
    if (st != PT_OK) {
        /* See the grant invariant above find_grant. */
        grant = find_grant(s, &local, now, &st);
        if (grant == NULL)
            return deny(s, &local, st, outcome);
        rule = NULL;
        entry = NULL;
        decision_id = grant->decision.decision_id;
        follow_up_ops = grant->decision.follow_up_ops;
        binds = true;
    } else {
        follow_up_ops = rule->follow_up_ops;
        binds = rule->narrow_on_return && !s->narrowed;
    }

    /* Permit, what may follow it, one later denial, and the close record. */
    st = audit_room(s, 1u + (binds ? PT_MAX_OBJECTS : 1u) + 2u);
    if (st != PT_OK)
        return deny(s, &local, st, outcome);
    draft_call(s, &r, PT_EV_PERMIT, &local, PT_OK);
    r.rule_id = rule != NULL ? rule->rule_id : 0;
    r.decision_id = decision_id;
    if (entry != NULL) {
        pt_copy(r.object_id, sizeof(r.object_id), entry->object_id);
        pt_copy(r.reason, sizeof(r.reason), entry->reason);
    }
    st = pt_audit_append(&s->audit, &r);
    if (st != PT_OK)
        return outcome->status = st; /* nothing is spawned without a written permit */
    if (grant != NULL)
        grant->used = true; /* spent even if the spawn fails */
    else
        spend_matching_grants(s, &local);

    seq = s->next_seq;
    st = run_tool(s, &local, &started);
    if (st == PT_OK)
        st = check_reply(&s->reply);
    if (st == PT_OK)
        st = s->reply.status;
    if (st == PT_OK && binds &&
        (rule != NULL || s->reply.object_count != 0))
        st = bind_results(s, &local, rule, decision_id, follow_up_ops, seq, outcome);
    if (st == PT_OK)
        st = pt_untrusted_wrap(&outcome->content, local.resource, s->reply.content,
                               s->reply.content_len);
    if (st != PT_OK) {
        draft_call(s, &r, PT_EV_CALL_FAILED, &local, st);
        r.process_started = started;
        if (st == PT_ERR_EXEC || st == PT_ERR_SPAWN)
            pt_copy(r.reason, sizeof(r.reason), s->failure);
        /* Space was reserved above; a failed file already blocks later permits. */
        (void)pt_audit_append(&s->audit, &r);
        memset(outcome, 0, sizeof(*outcome));
    }
    return outcome->status = st;
}

/* ---- expansion ------------------------------------------------------------ */

pt_status_t pt_tunnel_request_expansion(pt_session_t *s, const pt_request_t *request,
                                        pt_decision_t *decision)
{
    pt_record_t r;
    pt_status_t st;

    if (decision == NULL)
        return PT_ERR_INVALID_ARG;
    memset(decision, 0, sizeof(*decision));
    if (s == NULL || request == NULL || !s->open)
        return decision->status = s != NULL && !s->open ? PT_ERR_CLOSED : PT_ERR_INVALID_ARG;
    st = audit_room(s, 2);
    if (st != PT_OK)
        return decision->status = st;

    (void)pt_policy_evaluate(&s->policy, request, pt_now_ns(), decision); /* in decision */
    if (decision->status == PT_OK && s->grant_count == PT_MAX_GRANTS)
        decision->status = PT_ERR_FULL;

    draft(s, &r, decision->status == PT_OK ? PT_EV_EXPANSION_ALLOWED : PT_EV_EXPANSION_DENIED);
    r.op = request->op;
    r.status = decision->status;
    r.rule_id = decision->rule_id;
    r.decision_id = decision->decision_id;
    memcpy(r.resource, request->resource, sizeof(r.resource)); /* audit terminates these */
    memcpy(r.param, request->param, sizeof(r.param));
    memcpy(r.object_id, request->object_id, sizeof(r.object_id));
    st = pt_audit_append(&s->audit, &r);
    if (st != PT_OK)
        return decision->status = st;
    if (decision->status == PT_OK) {
        s->grants[s->grant_count].used = false;
        s->grants[s->grant_count].decision = *decision;
        s->grant_count++;
    }
    return decision->status;
}
