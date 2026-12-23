/* [P1] [C2] [C3] [C4] [G1] Task-scoped capability envelope. */
#ifndef PT_ENVELOPE_H
#define PT_ENVELOPE_H

#include "pt_types.h"

typedef struct {
    pt_op_t op;
    pt_match_t match;
    char resource[PT_MAX_RESOURCE];
    pt_param_mode_t param_mode;
    uint32_t allow_count;
    char allow[PT_MAX_ALLOW][PT_MAX_PARAM];
    uint32_t max_body;
    uint64_t ttl_ns;          /* 0: lives as long as the session */
    uint32_t follow_up_ops;   /* operations allowed later on returned objects */
    bool narrow_on_return;    /* a result under this rule narrows the session */
    bool requires_binding;    /* needs a bound object even before narrowing */
    uint32_t rule_id;         /* assigned by pt_envelope_add_rule */
    uint64_t expires_at_ns;   /* assigned by pt_envelope_add_rule */
} pt_rule_t;

typedef struct {
    bool sealed; /* one-way */
    uint64_t expires_at_ns;
    uint32_t rule_count;
    pt_rule_t rules[PT_MAX_RULES];
} pt_envelope_t;

void pt_envelope_init(pt_envelope_t *env, uint64_t expires_at_ns);
/* [C5] Fails with PT_ERR_SEALED after pt_envelope_seal. */
pt_status_t pt_envelope_add_rule(pt_envelope_t *env, const pt_rule_t *rule, uint64_t now_ns);
void pt_envelope_seal(pt_envelope_t *env);
/* Default deny. On PT_OK, *matched is the first rule that fits every field. */
pt_status_t pt_envelope_check(const pt_envelope_t *env, const pt_call_t *call, uint64_t now_ns,
                              const pt_rule_t **matched);

#endif
