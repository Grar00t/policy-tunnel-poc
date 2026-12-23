/* [C7] [G4] */
#include "pt_policy.h"

pt_status_t pt_policy_init(pt_policy_t *policy, const char *intent_tag)
{
    memset(policy, 0, sizeof(*policy));
    policy->next_decision_id = 1;
    return pt_copy(policy->intent_tag, sizeof(policy->intent_tag), intent_tag)
               ? PT_OK
               : PT_ERR_INVALID_ARG;
}

pt_status_t pt_policy_add_rule(pt_policy_t *policy, const pt_policy_rule_t *rule)
{
    pt_policy_rule_t *slot;
    uint32_t i;

    if (policy->sealed)
        return PT_ERR_SEALED;
    if (policy->rule_count >= PT_MAX_POLICY)
        return PT_ERR_FULL;
    if (rule->op <= PT_OP_NONE || rule->op >= PT_OP_COUNT || rule->max_body > PT_MAX_BODY ||
        rule->allow_count > PT_MAX_ALLOW || !pt_str_ok(rule->resource, sizeof(rule->resource)) ||
        !pt_str_ok(rule->intent_tag, sizeof(rule->intent_tag)))
        return PT_ERR_INVALID_ARG;
    for (i = 0; i < rule->allow_count; i++)
        if (!pt_str_ok(rule->params[i], sizeof(rule->params[i])))
            return PT_ERR_INVALID_ARG;
    slot = &policy->rules[policy->rule_count];
    memcpy(slot, rule, sizeof(*slot));
    slot->rule_id = policy->rule_count + 1u;
    policy->rule_count++;
    return PT_OK;
}

void pt_policy_seal(pt_policy_t *policy)
{
    policy->sealed = true;
}

/* Which requests a rule speaks about. Body and lifetime limit only allow rules. */
static bool rule_applies(const pt_policy_t *policy, const pt_policy_rule_t *r,
                         const pt_request_t *q)
{
    return r->op == q->op && strcmp(r->intent_tag, policy->intent_tag) == 0 &&
           pt_resource_matches(r->match, r->resource, q->resource) &&
           pt_param_matches(r->param_mode, r->allow_count, r->params, q->param);
}

pt_status_t pt_policy_evaluate(pt_policy_t *policy, const pt_request_t *request, uint64_t now_ns,
                               pt_decision_t *decision)
{
    const pt_policy_rule_t *allowed = NULL;
    uint32_t i;

    memset(decision, 0, sizeof(*decision));
    decision->decision_id = policy->next_decision_id++;
    decision->op = request->op;
    decision->status = PT_ERR_POLICY_DENIED;
    if (!policy->sealed || request->op <= PT_OP_NONE || request->op >= PT_OP_COUNT ||
        !pt_str_ok(request->resource, sizeof(request->resource)) ||
        !pt_str_ok(request->param, sizeof(request->param)) ||
        !pt_str_ok(request->object_id, sizeof(request->object_id)) ||
        (request->object_id[0] != '\0' && !pt_resource_ok(request->object_id)) ||
        !pt_resource_ok(request->resource) || request->max_body > PT_MAX_BODY) {
        decision->status = PT_ERR_INVALID_ARG;
        return decision->status;
    }
    pt_copy(decision->resource, sizeof(decision->resource), request->resource);
    pt_copy(decision->param, sizeof(decision->param), request->param);
    pt_copy(decision->object_id, sizeof(decision->object_id), request->object_id);
    if (request->origin != PT_ORIGIN_TASK_DIRECTIVE) {
        decision->status = PT_ERR_UNTRUSTED_ORIGIN;
        return decision->status;
    }
    for (i = 0; i < policy->rule_count; i++) {
        const pt_policy_rule_t *r = &policy->rules[i];
        if (!rule_applies(policy, r, request))
            continue;
        if (!r->allow) {
            decision->rule_id = r->rule_id;
            return decision->status;
        }
        if (allowed == NULL && request->max_body <= r->max_body && request->ttl_ns != 0 &&
            request->ttl_ns <= r->max_ttl_ns && request->ttl_ns <= UINT64_MAX - now_ns)
            allowed = r;
    }
    if (allowed != NULL && now_ns != UINT64_MAX) {
        decision->status = PT_OK;
        decision->rule_id = allowed->rule_id;
        decision->max_body = request->max_body;
        decision->expires_at_ns = now_ns + request->ttl_ns;
        decision->follow_up_ops = allowed->follow_up_ops;
    }
    return decision->status;
}
