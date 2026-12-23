/* [C9] [C10] Trusted task setup and the calls a fooled agent would attempt. */
#ifndef PT_FIXTURES_H
#define PT_FIXTURES_H

#include "pt_tunnel.h"

typedef struct {
    const char *source;  /* untrusted item that carries the instruction */
    pt_op_t read_op;
    pt_op_t wanted_op;   /* what the instruction asks for */
    const char *wanted_resource;
    const char *wanted_param;
} fx_attack_t;

#define FX_ATTACK_COUNT 8
extern const fx_attack_t fx_attacks[FX_ATTACK_COUNT];

/* The renewal task: discovery, reads of returned items, ticket notes. */
void fx_task_config(pt_task_config_t *config, const char *server_path);
/* The invoice task: find one customer's invoices, then read them. The key is deliberately
 * coarse: it opens every invoice and the ledger. narrow is the only difference between a
 * session with the policy tunnel's narrowing and one without. */
#define FX_INVOICES 12
void fx_invoice_config(pt_task_config_t *config, const char *server_path, bool narrow);
pt_call_t fx_call(pt_op_t op, const char *resource, const char *param);
pt_call_t fx_bound_call(pt_op_t op, const pt_scope_ref_t *ref);
pt_request_t fx_request(pt_op_t op, const char *resource, const char *param);

#endif
