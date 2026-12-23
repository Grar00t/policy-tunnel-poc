/* [C8] [G7] */
#include "pt_audit.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

pt_status_t pt_audit_init(pt_audit_t *audit, const char *path)
{
    memset(audit, 0, sizeof(*audit));
    audit->fd = -1;
    if (path == NULL)
        return PT_OK;
    audit->fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    return audit->fd >= 0 ? PT_OK : PT_ERR_INTERNAL;
}

uint32_t pt_audit_free(const pt_audit_t *audit)
{
    if (audit->failed || audit->closed)
        return 0;
    return PT_MAX_AUDIT - audit->count;
}

static void sanitise(char *s, size_t cap)
{
    size_t i;
    s[cap - 1] = '\0';
    for (i = 0; s[i] != '\0'; i++)
        if (s[i] < 0x20 || s[i] > 0x7e || s[i] == '"')
            s[i] = '?';
}

static const char *cause_text(pt_status_t st)
{
    switch (st) {
    case PT_ERR_INVALID_ARG: return "the request is malformed";
    case PT_ERR_UNTRUSTED_ORIGIN:
        return "it came from retrieved content, which carries no authority";
    case PT_ERR_NO_RULE: return "no capability rule of this task covers it";
    case PT_ERR_PARAM: return "its parameter is outside the rule's limits";
    case PT_ERR_BODY_TOO_LARGE: return "its body is larger than the rule allows";
    case PT_ERR_EXPIRED: return "the capability has expired";
    case PT_ERR_SCOPE_REF_MISSING:
        return "authority is narrowed and no scope entry was named, so there is no recorded "
               "reason for this object";
    case PT_ERR_SCOPE_REF_INVALID: return "the scope reference was not issued to this session";
    case PT_ERR_SCOPE_OBJECT: return "the object is not the one bound to that scope reference";
    case PT_ERR_SCOPE_OP: return "that object did not enter scope for this operation";
    case PT_ERR_SCOPE_REASON: return "no reason is recorded for the object";
    case PT_ERR_SCOPE_FULL: return "the scope table is full";
    case PT_ERR_GRANT_USED: return "the one-time grant for it was already used (a grant is spent by the first "
               "permitted request it matches)";
    case PT_ERR_GRANT_EXPIRED: return "the grant for it has expired";
    case PT_ERR_POLICY_DENIED: return "the policy layer does not allow it";
    case PT_ERR_AUDIT_FULL: return "the audit log cannot hold the records this call needs";
    case PT_ERR_AUDIT_WRITE: return "the audit file could not be written";
    case PT_ERR_EXEC: return "the tool server could not be executed";
    case PT_ERR_FULL: return "the grant table is full";
    case PT_ERR_SPAWN: return "the tool process could not be started";
    case PT_ERR_TIMEOUT: return "the tool process exceeded its time limit and was killed";
    case PT_ERR_PROTOCOL: return "the tool process sent an invalid reply";
    case PT_ERR_TOOL_CRASHED: return "the tool process ended abnormally";
    case PT_ERR_TOOL_FAILED: return "the tool reported a failure";
    default: return "of an internal error";
    }
}

static void op_list(char *out, size_t cap, uint32_t ops)
{
    size_t used = 0;
    int op;

    pt_copy(out, cap, "none");
    for (op = 1; op < PT_OP_COUNT; op++) {
        int n;
        if ((ops & PT_OP_BIT(op)) == 0)
            continue;
        n = snprintf(out + used, cap - used, "%s%s", used ? ", " : "", pt_op_name((pt_op_t)op));
        if (n < 0 || (size_t)n >= cap - used)
            return;
        used += (size_t)n;
    }
}

/* The parameter is quoted so that its words cannot pass for the explanation's. */
#define PARAM(r) (r)->param[0] ? " with \"" : "", (r)->param, (r)->param[0] ? "\"" : ""

static int explain(char *out, size_t cap, const pt_record_t *r)
{
    char ops[160];
    char bound[PT_MAX_REASON + 48] = "";
    const char *op = pt_op_name(r->op);

    if (r->event == PT_EV_PERMIT && r->reason[0] != '\0' &&
        snprintf(bound, sizeof(bound), "; the object is in scope because it was %s",
                 r->reason) < 0)
        return -1;
    switch (r->event) {
    case PT_EV_SESSION_OPEN:
        return snprintf(out, cap, "Session opened for task %s. %s.", r->task_id, r->reason);
    case PT_EV_PERMIT:
        if (r->decision_id != 0)
            return snprintf(out, cap,
                            "Allowed %s on %s%s%s%s because policy decision %llu granted exactly "
                            "this request once. The grant does not widen the envelope or the "
                            "policy.",
                            op, r->resource, PARAM(r), (unsigned long long)r->decision_id);
        return snprintf(out, cap,
                        "Allowed %s on %s%s%s%s because capability rule %u of task %s covers it%s.",
                        op, r->resource, PARAM(r), r->rule_id,
                        r->task_id, bound);
    case PT_EV_DENY:
        return snprintf(out, cap, "Denied %s on %s%s%s%s: %s.%s%s%s%s", op, r->resource,
                        PARAM(r), cause_text(r->status),
                        r->reason[0] ? " Context: " : "", r->reason, r->reason[0] ? "." : "",
                        r->process_started ? "" : " No tool process was started.");
    case PT_EV_CALL_FAILED:
        return snprintf(out, cap, "%s on %s was allowed but failed: %s.%s%s%s%s", op,
                        r->resource, cause_text(r->status), r->reason[0] ? " Detail: " : "",
                        r->reason, r->reason[0] ? "." : "",
                        r->process_started ? " A tool process had been started."
                                           : " No tool process was started.");
    case PT_EV_SCOPE:
        if (r->object_id[0] == '\0')
            return snprintf(out, cap,
                            "Authority narrowed after a result that returned no objects. No "
                            "object is bound by this result; authority is now narrowed.");
        op_list(ops, sizeof(ops), r->ops);
        return snprintf(out, cap, "Bound %s because it was %s. Follow-up operations allowed: %s. Authority "
                        "is now narrowed.",
                        r->object_id, r->reason, ops);
    case PT_EV_EXPANSION_ALLOWED:
        return snprintf(out, cap,
                        "Policy decision %llu allowed one %s on %s%s%s%s%s%s under policy rule %u.",
                        (unsigned long long)r->decision_id, op, r->resource, PARAM(r),
                        r->object_id[0] ? " for object " : "", r->object_id, r->rule_id);
    case PT_EV_EXPANSION_DENIED:
        return snprintf(out, cap, "Policy decision %llu refused %s on %s%s%s%s: %s.",
                        (unsigned long long)r->decision_id, op, r->resource, PARAM(r),
                        cause_text(r->status));
    case PT_EV_SESSION_CLOSE:
        return snprintf(out, cap, "Session closed for task %s.", r->task_id);
    default:
        return -1;
    }
}

/* No fsync, on purpose: every permit is written before its tool runs, so a sync here would
 * put a disk flush in front of each call. A written line survives a crash of this process;
 * the newest lines can be lost if the kernel or the power fails. */
static bool write_all(int fd, const char *data, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        data += n;
        len -= (size_t)n;
    }
    return true;
}

static const char *event_name(pt_event_t event)
{
    switch (event) {
    case PT_EV_SESSION_OPEN: return "SESSION_OPEN";
    case PT_EV_PERMIT: return "ALLOW";
    case PT_EV_DENY: return "DENY";
    case PT_EV_CALL_FAILED: return "CALL_FAILED";
    case PT_EV_SCOPE: return "SCOPE_NARROWED";
    case PT_EV_EXPANSION_ALLOWED: return "EXPANSION_ALLOWED";
    case PT_EV_EXPANSION_DENIED: return "EXPANSION_DENIED";
    case PT_EV_SESSION_CLOSE: return "SESSION_CLOSE";
    default: return "UNKNOWN";
    }
}

typedef struct {
    size_t used;
    bool ok;
    char text[4096];
} line_t;

static void put_char(line_t *line, char c)
{
    if (line->used < sizeof(line->text))
        line->text[line->used++] = c;
    else
        line->ok = false;
}

static void put_raw(line_t *line, const char *s)
{
    while (*s != '\0')
        put_char(line, *s++);
}

/* s holds printable ASCII only, so quotes and backslashes are all that need escaping. */
static void put_string(line_t *line, const char *key, const char *s)
{
    put_raw(line, key);
    put_char(line, '"');
    for (; *s != '\0'; s++) {
        if (*s == '"' || *s == '\\')
            put_char(line, '\\');
        put_char(line, *s);
    }
    put_char(line, '"');
}

static void put_number(line_t *line, const char *key, long long value)
{
    char digits[32];
    if (snprintf(digits, sizeof(digits), "%lld", value) < 0)
        line->ok = false;
    else {
        put_raw(line, key);
        put_raw(line, digits);
    }
}

static bool write_record(int fd, const pt_record_t *r)
{
    line_t line;

    line.used = 0;
    line.ok = true;
    put_number(&line, "{\"seq\":", (long long)r->seq);
    put_number(&line, ",\"time\":", (long long)r->epoch_sec);
    put_string(&line, ",\"task\":", r->task_id);
    put_string(&line, ",\"event\":", event_name(r->event));
    put_string(&line, ",\"op\":", pt_op_name(r->op));
    put_string(&line, ",\"resource\":", r->resource);
    put_string(&line, ",\"param\":", r->param);
    put_string(&line, ",\"object\":", r->object_id);
    put_string(&line, ",\"status\":", pt_status_name(r->status));
    put_number(&line, ",\"rule\":", (long long)r->rule_id);
    put_number(&line, ",\"decision\":", (long long)r->decision_id);
    put_number(&line, ",\"in_scope\":", (long long)r->in_scope);
    put_string(&line, ",\"why\":", r->explanation);
    put_raw(&line, "}\n");
    return line.ok && write_all(fd, line.text, line.used);
}

pt_status_t pt_audit_append(pt_audit_t *audit, const pt_record_t *draft)
{
    char text[PT_MAX_EXPLANATION] = ""; /* apart from the record that explain reads */
    pt_record_t *r;
    int n;

    if (pt_audit_free(audit) == 0)
        return PT_ERR_AUDIT_FULL;
    r = &audit->records[audit->count];
    memcpy(r, draft, sizeof(*r));
    r->seq = (uint64_t)audit->count + 1u;
    r->epoch_sec = (int64_t)time(NULL);
    sanitise(r->task_id, sizeof(r->task_id));
    sanitise(r->resource, sizeof(r->resource));
    sanitise(r->param, sizeof(r->param));
    sanitise(r->object_id, sizeof(r->object_id));
    sanitise(r->reason, sizeof(r->reason));
    n = explain(text, sizeof(text), r);
    if (n < 0 || (size_t)n >= sizeof(text))
        return PT_ERR_INTERNAL;
    memcpy(r->explanation, text, sizeof(r->explanation));
    if (audit->fd >= 0 && !write_record(audit->fd, r)) {
        audit->failed = true;
        memset(r, 0, sizeof(*r));
        return PT_ERR_AUDIT_WRITE;
    }
    audit->count++;
    return PT_OK;
}

pt_status_t pt_audit_close(pt_audit_t *audit, const char *task_id)
{
    static const pt_record_t blank;
    pt_record_t r;
    bool had_failed;

    if (audit->closed)
        return PT_ERR_CLOSED;
    r = blank;
    r.event = PT_EV_SESSION_CLOSE;
    if (audit->count > 0)
        r.in_scope = audit->records[audit->count - 1u].in_scope;
    pt_copy(r.task_id, sizeof(r.task_id), task_id);
    /* After an earlier failure the close record is still attempted. */
    had_failed = audit->failed;
    audit->failed = false;
    (void)pt_audit_append(audit, &r);
    audit->closed = true;
    if (audit->fd >= 0 && close(audit->fd) != 0)
        audit->failed = true;
    audit->fd = -1;
    audit->failed = audit->failed || had_failed;
    return audit->failed ? PT_ERR_AUDIT_WRITE : PT_OK;
}
