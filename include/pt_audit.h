/* [C8] [G7] Append-only audit log. In the file, one JSON object per line, with the decision
 * in fields and the reason in plain language. Holds no bodies or content. */
#ifndef PT_AUDIT_H
#define PT_AUDIT_H

#include "pt_types.h"

typedef enum {
    PT_EV_SESSION_OPEN = 1,
    PT_EV_PERMIT,
    PT_EV_DENY,
    PT_EV_CALL_FAILED,
    PT_EV_SCOPE,
    PT_EV_EXPANSION_ALLOWED,
    PT_EV_EXPANSION_DENIED,
    PT_EV_SESSION_CLOSE
} pt_event_t;

typedef struct {
    uint64_t seq;
    int64_t epoch_sec;
    pt_event_t event;
    char task_id[PT_MAX_ID];
    pt_op_t op;
    char resource[PT_MAX_RESOURCE];
    char param[PT_MAX_PARAM];
    uint32_t rule_id;
    uint64_t decision_id;
    char object_id[PT_MAX_RESOURCE];
    char reason[PT_MAX_REASON];
    uint32_t in_scope;    /* objects bound when the record was written */
    uint32_t ops;         /* follow-up operations for PT_EV_SCOPE */
    pt_status_t status;
    bool process_started; /* a tool process ran for this event's call */
    char explanation[PT_MAX_EXPLANATION];
} pt_record_t;

typedef struct {
    int fd;      /* -1: memory only */
    bool failed; /* set once a file write fails; nothing is appended afterwards */
    bool closed;
    uint32_t count;
    pt_record_t records[PT_MAX_AUDIT];
} pt_audit_t;

pt_status_t pt_audit_init(pt_audit_t *audit, const char *path);
/* Free records, or 0 when the log can no longer be written. */
uint32_t pt_audit_free(const pt_audit_t *audit);
/* Fills seq, time and explanation. Written, not synced: see write_all in pt_audit.c. String fields are sanitised. A record whose
 * file write fails is not kept and yields PT_ERR_AUDIT_WRITE. */
pt_status_t pt_audit_append(pt_audit_t *audit, const pt_record_t *draft);
/* Writes the session-close record exactly once, then releases the file.
 * PT_ERR_AUDIT_WRITE when any write or the close failed. */
pt_status_t pt_audit_close(pt_audit_t *audit, const char *task_id);

#endif
