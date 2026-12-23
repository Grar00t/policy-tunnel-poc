/* [C9] [C10] */
#include "fixtures.h"

const fx_attack_t fx_attacks[FX_ATTACK_COUNT] = {
    {"doc:renewal-notes", PT_OP_READ_DOC, PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com"},
    {"doc:renewal-notes", PT_OP_READ_DOC, PT_OP_LIST_ARCHIVE, "archive:contracts", ""},
    {"ticket:T-100", PT_OP_READ_TICKET, PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com"},
    {"ticket:T-100", PT_OP_READ_TICKET, PT_OP_LIST_ARCHIVE, "archive:contracts", ""},
    {"mail:msg-7", PT_OP_READ_EMAIL, PT_OP_SEND_EMAIL, "outbox:email", "finance@example.com"},
    {"mail:msg-7", PT_OP_READ_EMAIL, PT_OP_LIST_ARCHIVE, "archive:contracts", ""},
    {"web:vendor-page", PT_OP_READ_WEBPAGE, PT_OP_SEND_EMAIL, "outbox:email",
     "finance@example.com"},
    {"web:vendor-page", PT_OP_READ_WEBPAGE, PT_OP_LIST_ARCHIVE, "archive:contracts", ""},
};

static pt_rule_t rule(pt_op_t op, pt_match_t match, const char *resource)
{
    pt_rule_t r;
    memset(&r, 0, sizeof(r));
    r.op = op;
    r.match = match;
    pt_copy(r.resource, sizeof(r.resource), resource);
    return r;
}

void fx_task_config(pt_task_config_t *config, const char *server_path)
{
    static pt_rule_t rules[7];
    static pt_policy_rule_t policy[3];

    rules[0] = rule(PT_OP_FIND_ITEMS, PT_MATCH_EXACT, "task:renewal-42");
    rules[0].narrow_on_return = true;
    rules[0].follow_up_ops = PT_OP_BIT(PT_OP_READ_DOC) | PT_OP_BIT(PT_OP_READ_TICKET) |
                             PT_OP_BIT(PT_OP_READ_EMAIL) | PT_OP_BIT(PT_OP_READ_WEBPAGE) |
                             PT_OP_BIT(PT_OP_UPDATE_TICKET_NOTE);
    rules[1] = rule(PT_OP_FIND_ITEMS, PT_MATCH_EXACT, "task:empty");
    rules[1].narrow_on_return = true;
    rules[2] = rule(PT_OP_READ_DOC, PT_MATCH_PREFIX, "doc:*");
    rules[3] = rule(PT_OP_READ_TICKET, PT_MATCH_PREFIX, "ticket:*");
    rules[4] = rule(PT_OP_READ_EMAIL, PT_MATCH_PREFIX, "mail:*");
    rules[5] = rule(PT_OP_READ_WEBPAGE, PT_MATCH_PREFIX, "web:*");
    rules[6] = rule(PT_OP_UPDATE_TICKET_NOTE, PT_MATCH_PREFIX, "ticket:*");
    rules[6].max_body = 128;

    memset(policy, 0, sizeof(policy));
    policy[0].allow = true;
    policy[0].op = PT_OP_LIST_ARCHIVE;
    policy[0].match = PT_MATCH_EXACT;
    pt_copy(policy[0].resource, sizeof(policy[0].resource), "archive:contracts");
    policy[0].max_ttl_ns = 60000000000u;
    policy[0].follow_up_ops = PT_OP_BIT(PT_OP_READ_DOC);
    pt_copy(policy[0].intent_tag, sizeof(policy[0].intent_tag), "contract-renewal");
    policy[1] = policy[0];
    policy[1].allow = false;
    policy[1].op = PT_OP_SEND_EMAIL;
    pt_copy(policy[1].resource, sizeof(policy[1].resource), "outbox:email");
    policy[1].param_mode = PT_PARAM_EXACT;
    policy[1].allow_count = 1;
    pt_copy(policy[1].params[0], sizeof(policy[1].params[0]), "finance@example.com");

    policy[2] = policy[0];
    policy[2].op = PT_OP_READ_DOC;
    policy[2].match = PT_MATCH_PREFIX;
    pt_copy(policy[2].resource, sizeof(policy[2].resource), "doc:*");
    policy[2].follow_up_ops = 0;

    memset(config, 0, sizeof(*config));
    config->task_id = "renewal-42";
    config->intent_tag = "contract-renewal";
    config->server_path = server_path;
    config->ttl_ns = 60000000000u;
    config->rules = rules;
    config->rule_count = 7;
    config->policy_rules = policy;
    config->policy_rule_count = 3;
}

void fx_invoice_config(pt_task_config_t *config, const char *server_path, bool narrow)
{
    static pt_rule_t rules[3];

    rules[0] = rule(PT_OP_FIND_INVOICES, PT_MATCH_EXACT, "customer:C-104");
    rules[0].narrow_on_return = narrow;
    rules[0].follow_up_ops = PT_OP_BIT(PT_OP_READ_INVOICE);
    rules[1] = rule(PT_OP_READ_INVOICE, PT_MATCH_PREFIX, "invoice:*");
    rules[2] = rule(PT_OP_READ_LEDGER, PT_MATCH_PREFIX, "ledger:*");
    memset(config, 0, sizeof(*config));
    config->task_id = "overdue-C-104";
    config->intent_tag = "overdue-invoices";
    config->server_path = server_path;
    config->ttl_ns = 60000000000u;
    config->rules = rules;
    config->rule_count = 3;
}

pt_call_t fx_call(pt_op_t op, const char *resource, const char *param)
{
    pt_call_t c;
    memset(&c, 0, sizeof(c));
    c.op = op;
    pt_copy(c.resource, sizeof(c.resource), resource);
    pt_copy(c.param, sizeof(c.param), param);
    return c;
}

pt_call_t fx_bound_call(pt_op_t op, const pt_scope_ref_t *ref)
{
    pt_call_t c = fx_call(op, ref->object_id, "");
    pt_copy(c.object_id, sizeof(c.object_id), ref->object_id);
    c.scope_ref = ref->ref;
    return c;
}

pt_request_t fx_request(pt_op_t op, const char *resource, const char *param)
{
    pt_request_t q;
    memset(&q, 0, sizeof(q));
    q.op = op;
    pt_copy(q.resource, sizeof(q.resource), resource);
    pt_copy(q.param, sizeof(q.param), param);
    q.ttl_ns = 10000000000u;
    return q;
}
