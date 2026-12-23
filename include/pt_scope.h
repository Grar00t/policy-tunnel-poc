/* [P1] [C6] [G2] Concrete returned objects and why they entered scope. Host only. */
#ifndef PT_SCOPE_H
#define PT_SCOPE_H

#include "pt_types.h"

typedef struct {
    char object_id[PT_MAX_RESOURCE];
    uint32_t follow_up_ops;
    char reason[PT_MAX_REASON]; /* written by the host, never by content */
} pt_scope_entry_t;

typedef struct {
    uint32_t generation; /* session generation, carried in every reference */
    uint32_t count;
    pt_scope_entry_t entries[PT_MAX_SCOPE];
} pt_scope_t;

typedef struct {
    char object_id[PT_MAX_RESOURCE];
    uint64_t ref;
} pt_scope_ref_t;

void pt_scope_init(pt_scope_t *scope, uint32_t generation);
/* All or nothing. Repeated ids in a reply collapse to one. An object already in
 * scope keeps its operations and reason. refs receives *ref_count distinct
 * objects; added counts new entries, the last *added entries of the table. */
pt_status_t pt_scope_record(pt_scope_t *scope, const pt_reply_t *reply, uint32_t follow_up_ops,
                            const char *reason, pt_scope_ref_t refs[PT_MAX_OBJECTS],
                            uint32_t *ref_count, uint32_t *added);
/* Checks reference, object id, operation and recorded reason together. The call's
 * resource must be the bound object itself. */
pt_status_t pt_scope_check(const pt_scope_t *scope, const pt_call_t *call,
                           const pt_scope_entry_t **entry);

#endif
