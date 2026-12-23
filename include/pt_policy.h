/* [C7] [G4] Independent expansion evaluator. It never sees retrieved content and
 * never runs a tool. Separate module, same process as the host. */
#ifndef PT_POLICY_H
#define PT_POLICY_H

#include "pt_types.h"

typedef struct {
    bool allow; /* a matching deny rule overrides every allow rule */
    pt_op_t op;
    pt_match_t match;
    char resource[PT_MAX_RESOURCE];
    pt_param_mode_t param_mode;
    uint32_t allow_count;
    char params[PT_MAX_ALLOW][PT_MAX_PARAM];
    uint32_t max_body;
    uint64_t max_ttl_ns;
    uint32_t follow_up_ops;            /* for objects returned by the granted call */
    char intent_tag[PT_MAX_ID];        /* task intent the rule applies to */
    uint32_t rule_id;                  /* assigned by pt_policy_add_rule */
} pt_policy_rule_t;

typedef struct {
    pt_op_t op;
    pt_origin_t origin;
    char resource[PT_MAX_RESOURCE];
    char param[PT_MAX_PARAM];
    char object_id[PT_MAX_RESOURCE]; /* empty: the call must claim none */
    uint32_t max_body;
    uint64_t ttl_ns;
} pt_request_t;

typedef struct {
    pt_status_t status; /* PT_OK means approved */
    uint64_t decision_id; /* monotonic per session; also the grant id */
    uint32_t rule_id;   /* rule that decided, 0 for default deny */
    pt_op_t op;
    char resource[PT_MAX_RESOURCE];
    char param[PT_MAX_PARAM];
    char object_id[PT_MAX_RESOURCE];
    uint32_t max_body;
    uint64_t expires_at_ns;
    uint32_t follow_up_ops;
} pt_decision_t;

typedef struct {
    bool sealed; /* one-way */
    uint64_t next_decision_id;
    char intent_tag[PT_MAX_ID];
    uint32_t rule_count;
    pt_policy_rule_t rules[PT_MAX_POLICY];
} pt_policy_t;

pt_status_t pt_policy_init(pt_policy_t *policy, const char *intent_tag);
pt_status_t pt_policy_add_rule(pt_policy_t *policy, const pt_policy_rule_t *rule);
void pt_policy_seal(pt_policy_t *policy);
/* Deterministic, default deny. Returns decision->status. */
pt_status_t pt_policy_evaluate(pt_policy_t *policy, const pt_request_t *request, uint64_t now_ns,
                               pt_decision_t *decision);

#endif
