/* [P1] [C2] [C3] [C4] [G1] */
#include "pt_envelope.h"

void pt_envelope_init(pt_envelope_t *env, uint64_t expires_at_ns)
{
    memset(env, 0, sizeof(*env));
    env->expires_at_ns = expires_at_ns;
}

static bool rule_is_well_formed(const pt_rule_t *r)
{
    uint32_t i;

    if (r->op <= PT_OP_NONE || r->op >= PT_OP_COUNT || r->max_body > PT_MAX_BODY ||
        r->allow_count > PT_MAX_ALLOW || !pt_str_ok(r->resource, sizeof(r->resource)))
        return false;
    for (i = 0; i < r->allow_count; i++)
        if (!pt_str_ok(r->allow[i], sizeof(r->allow[i])))
            return false;
    if (r->match == PT_MATCH_EXACT)
        return pt_resource_ok(r->resource);
    if (r->match == PT_MATCH_PREFIX) {
        size_t n = strlen(r->resource);
        return n >= 2 && r->resource[n - 1] == '*';
    }
    return false;
}

pt_status_t pt_envelope_add_rule(pt_envelope_t *env, const pt_rule_t *rule, uint64_t now_ns)
{
    pt_rule_t *slot;

    if (env->sealed)
        return PT_ERR_SEALED;
    if (env->rule_count >= PT_MAX_RULES)
        return PT_ERR_FULL;
    if (!rule_is_well_formed(rule))
        return PT_ERR_INVALID_ARG;
    slot = &env->rules[env->rule_count];
    memcpy(slot, rule, sizeof(*slot));
    slot->rule_id = env->rule_count + 1u;
    slot->expires_at_ns = env->expires_at_ns;
    if (rule->ttl_ns != 0 && now_ns < env->expires_at_ns &&
        rule->ttl_ns < env->expires_at_ns - now_ns)
        slot->expires_at_ns = now_ns + rule->ttl_ns;
    env->rule_count++;
    return PT_OK;
}

void pt_envelope_seal(pt_envelope_t *env)
{
    env->sealed = true;
}

pt_status_t pt_envelope_check(const pt_envelope_t *env, const pt_call_t *call, uint64_t now_ns,
                              const pt_rule_t **matched)
{
    pt_status_t why = PT_ERR_NO_RULE;
    uint32_t i;

    *matched = NULL;
    if (!env->sealed)
        return PT_ERR_NO_RULE;
    if (now_ns >= env->expires_at_ns)
        return PT_ERR_EXPIRED;
    for (i = 0; i < env->rule_count; i++) {
        const pt_rule_t *r = &env->rules[i];
        if (r->op != call->op || !pt_resource_matches(r->match, r->resource, call->resource))
            continue;
        if (now_ns >= r->expires_at_ns)
            why = PT_ERR_EXPIRED;
        else if (!pt_param_matches(r->param_mode, r->allow_count, r->allow, call->param))
            why = PT_ERR_PARAM;
        else if (call->body_len > r->max_body)
            why = PT_ERR_BODY_TOO_LARGE;
        else {
            *matched = r;
            return PT_OK;
        }
    }
    return why;
}
