/* [P1] [C1]-[C8] [G3] The only enforcement point and the only spawner. */
#ifndef PT_TUNNEL_H
#define PT_TUNNEL_H

#include "pt_audit.h"
#include "pt_envelope.h"
#include "pt_ipc.h"
#include "pt_policy.h"
#include "pt_scope.h"
#include "pt_untrusted.h"

/* [G3] Child limits. Soft and hard limits are set to the same value. */
#define PT_CHILD_CPU_SECONDS 1
#define PT_CHILD_NOFILE 32
#define PT_DEFAULT_TIMEOUT_MS 2000u
/* The child closes every descriptor from 4 up; 3, the report pipe, closes on exec. Without
 * the kernel's bulk close it loops over 4..bound-1 instead. That bound does not depend on
 * the parent's current limit; a descriptor at or above it keeps only FD_CLOEXEC. */
#define PT_FD_CLOSE_MIN 65536L
#define PT_FD_CLOSE_MAX 1048576L
/* Address-space limit, left off in AddressSanitizer builds (it reserves terabytes). */
#define PT_CHILD_AS_BYTES (256u * 1024u * 1024u)
#if defined(__SANITIZE_ADDRESS__)
#define PT_LIMIT_AS 0
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PT_LIMIT_AS 0
#endif
#endif
#ifndef PT_LIMIT_AS
#define PT_LIMIT_AS 1
#endif
/* RLIMIT_NPROC is deliberately unset: it counts every process of the host user,
 * not this child's. Bounding forks needs a PID namespace or a cgroup. */

typedef struct {
    const char *task_id;
    const char *intent_tag;
    const char *server_path;
    const char *audit_path; /* NULL: memory only */
    uint64_t ttl_ns;
    uint32_t timeout_ms;    /* 0: PT_DEFAULT_TIMEOUT_MS */
    const pt_rule_t *rules;
    uint32_t rule_count;
    const pt_policy_rule_t *policy_rules;
    uint32_t policy_rule_count;
} pt_task_config_t;

typedef struct {
    bool used;
    pt_decision_t decision;
} pt_grant_t;

typedef struct {
    pt_status_t status;
    pt_blob_t content; /* [C5] retrieved content, inert */
    uint32_t ref_count;
    pt_scope_ref_t refs[PT_MAX_OBJECTS];
} pt_outcome_t;

/* Large: give it static storage. Callers treat the fields as read-only. */
typedef struct {
    bool open;
    bool narrowed; /* one-way */
    char task_id[PT_MAX_ID];
    char server_path[512];
    uint32_t timeout_ms;
    uint32_t next_seq;
    uint32_t spawn_count; /* children whose execve succeeded */
    int spawn_errno;      /* why the last child could not be started, else 0 */
    int child_signal;     /* signal that ended the last child, else 0 */
    uint32_t grant_count;
    char failure[PT_MAX_REASON]; /* detail for a failed start */
    pt_envelope_t envelope;
    pt_policy_t policy;
    pt_scope_t scope;
    pt_grant_t grants[PT_MAX_GRANTS];
    pt_audit_t audit;
    pt_diag_t diag; /* stderr of the most recent child */
    pt_reply_t reply;
    uint8_t tx[PT_MAX_FRAME];
    uint8_t rx[PT_MAX_FRAME + 1];
} pt_session_t;

/* Sets SIGPIPE to ignored for the whole process. Rules are sealed before return. */
pt_status_t pt_tunnel_open(pt_session_t *s, const pt_task_config_t *config);
/* Validates origin, envelope, binding or grant; reserves audit space; writes the
 * permit; then spawns. Returns outcome->status. */
pt_status_t pt_tunnel_execute(pt_session_t *s, const pt_call_t *call, pt_outcome_t *outcome);
/* [C7] Asks the policy layer only. A grant still needs its own execute call. */
pt_status_t pt_tunnel_request_expansion(pt_session_t *s, const pt_request_t *request,
                                        pt_decision_t *decision);
/* PT_ERR_AUDIT_WRITE when the audit file is incomplete. */
pt_status_t pt_tunnel_close(pt_session_t *s);

#endif
