/* [P1] [C6] [G2] */
#include "pt_scope.h"

void pt_scope_init(pt_scope_t *scope, uint32_t generation)
{
    memset(scope, 0, sizeof(*scope));
    scope->generation = generation;
}

static uint32_t find_entry(const pt_scope_t *scope, const char *object_id)
{
    uint32_t i;
    for (i = 0; i < scope->count; i++)
        if (strcmp(scope->entries[i].object_id, object_id) == 0)
            return i;
    return UINT32_MAX;
}

static uint64_t make_ref(const pt_scope_t *scope, uint32_t at)
{
    return ((uint64_t)scope->generation << 32) | (uint64_t)(at + 1u);
}

static bool repeated(const pt_reply_t *reply, uint32_t i)
{
    uint32_t j;
    for (j = 0; j < i; j++)
        if (strcmp(reply->objects[i], reply->objects[j]) == 0)
            return true;
    return false;
}

pt_status_t pt_scope_record(pt_scope_t *scope, const pt_reply_t *reply, uint32_t follow_up_ops,
                            const char *reason, pt_scope_ref_t refs[PT_MAX_OBJECTS],
                            uint32_t *ref_count, uint32_t *added)
{
    uint32_t i, fresh = 0;

    *ref_count = 0;
    *added = 0;
    if (reply->object_count > PT_MAX_OBJECTS || reason[0] == '\0')
        return PT_ERR_INVALID_ARG;
    for (i = 0; i < reply->object_count; i++) {
        if (!pt_resource_ok(reply->objects[i]))
            return PT_ERR_PROTOCOL;
        if (!repeated(reply, i) && find_entry(scope, reply->objects[i]) == UINT32_MAX)
            fresh++;
    }
    if (fresh > PT_MAX_SCOPE - scope->count)
        return PT_ERR_SCOPE_FULL;
    for (i = 0; i < reply->object_count; i++) {
        uint32_t at;
        if (repeated(reply, i))
            continue;
        at = find_entry(scope, reply->objects[i]);
        if (at == UINT32_MAX) {
            pt_scope_entry_t *e = &scope->entries[scope->count];
            memset(e, 0, sizeof(*e));
            pt_copy(e->object_id, sizeof(e->object_id), reply->objects[i]);
            pt_copy(e->reason, sizeof(e->reason), reason);
            e->follow_up_ops = follow_up_ops;
            at = scope->count++;
            (*added)++;
        }
        pt_copy(refs[*ref_count].object_id, sizeof(refs[0].object_id), reply->objects[i]);
        refs[*ref_count].ref = make_ref(scope, at);
        (*ref_count)++;
    }
    return PT_OK;
}

pt_status_t pt_scope_check(const pt_scope_t *scope, const pt_call_t *call,
                           const pt_scope_entry_t **entry)
{
    const pt_scope_entry_t *e;
    uint32_t slot;

    *entry = NULL;
    if (call->scope_ref == 0)
        return PT_ERR_SCOPE_REF_MISSING;
    slot = (uint32_t)(call->scope_ref & 0xffffffffu);
    if ((uint32_t)(call->scope_ref >> 32) != scope->generation || slot == 0 || slot > scope->count)
        return PT_ERR_SCOPE_REF_INVALID;
    e = &scope->entries[slot - 1u];
    if (strcmp(e->object_id, call->object_id) != 0 || strcmp(e->object_id, call->resource) != 0)
        return PT_ERR_SCOPE_OBJECT;
    if ((e->follow_up_ops & PT_OP_BIT(call->op)) == 0)
        return PT_ERR_SCOPE_OP;
    if (e->reason[0] == '\0')
        return PT_ERR_SCOPE_REASON;
    *entry = e;
    return PT_OK;
}
