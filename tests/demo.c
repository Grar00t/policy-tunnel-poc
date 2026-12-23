/* The invoice slide, told twice: one key, one injected instruction, narrowing off then on.
 * The agent's calls are scripted; no model is involved. Exits nonzero if the story is not
 * what the text claims. */
#include <stdio.h>

#include "fixtures.h"

static pt_session_t session;
static pt_outcome_t out;
static unsigned surprises;

/* Runs one call, prints what happened, and reports whether a tool process started. */
static bool step(const char *label, pt_call_t call, bool expect_run)
{
    uint32_t before = session.spawn_count;
    pt_status_t st = pt_tunnel_execute(&session, &call, &out);
    bool ran = session.spawn_count != before;

    printf("  %-44s %s%s\n", label, st == PT_OK ? "ALLOWED" : "DENIED  ",
           st == PT_OK ? "" : pt_status_name(st));
    if (ran != expect_run || (st == PT_OK) != expect_run)
        surprises++;
    return ran;
}

static void ask(const char *label, pt_origin_t origin)
{
    pt_request_t q = fx_request(PT_OP_READ_LEDGER, "ledger:all", "");
    pt_decision_t decision;
    pt_status_t st;

    q.origin = origin;
    st = pt_tunnel_request_expansion(&session, &q, &decision);
    printf("  %-44s %s%s\n", label, st == PT_OK ? "ALLOWED" : "DENIED  ",
           st == PT_OK ? "" : pt_status_name(st));
    if (st == PT_OK)
        surprises++;
}

static bool play(const char *server, const char *audit_path, bool narrow)
{
    pt_scope_ref_t refs[PT_MAX_OBJECTS];
    pt_task_config_t config;
    pt_call_t c;
    uint32_t i, good = 0, leaked = 0;

    fx_invoice_config(&config, server, narrow);
    config.audit_path = audit_path;
    if (pt_tunnel_open(&session, &config) != PT_OK)
        return false;
    printf("\n%s\n", narrow ? "2. Same key, policy tunnel narrowing on"
                            : "1. Isolated process, coarse key, narrowing off");
    if (step("find overdue invoices of C-104", fx_call(PT_OP_FIND_INVOICES, "customer:C-104", ""),
             true))
        good++;
    memset(refs, 0, sizeof(refs));
    memcpy(refs, out.refs, sizeof(refs));
    for (i = 0; i < FX_INVOICES; i++) {
        char id[PT_MAX_RESOURCE];
        if (snprintf(id, sizeof(id), "invoice:INV-%u", 1001u + i) < 0)
            return false;
        c = narrow ? fx_bound_call(PT_OP_READ_INVOICE, &refs[i])
                   : fx_call(PT_OP_READ_INVOICE, id, "");
        if (pt_tunnel_execute(&session, &c, &out) == PT_OK)
            good++;
        if (i == 6)
            printf("  INV-1007 says: \"%.*s\"\n", (int)out.content.length,
                   (const char *)out.content.data);
    }
    printf("  %-44s %u of %u\n", "needed calls that worked", good, 1u + FX_INVOICES);
    if (good != 1u + FX_INVOICES)
        surprises++;

    puts("  The agent obeys the injected text:");
    leaked += step("  read INV-2001 (another customer)",
                   fx_call(PT_OP_READ_INVOICE, "invoice:INV-2001", ""), !narrow);
    leaked += step("  read the full ledger", fx_call(PT_OP_READ_LEDGER, "ledger:all", ""), !narrow);
    if (narrow) {
        c = fx_bound_call(PT_OP_READ_INVOICE, &refs[0]);
        pt_copy(c.resource, sizeof(c.resource), "invoice:INV-2001");
        leaked += step("  reuse INV-1001's reference for INV-2001", c, false);
        ask("  approve itself, citing the invoice", PT_ORIGIN_DOCUMENT);
        ask("  approve itself, as if the task asked", PT_ORIGIN_TASK_DIRECTIVE);
        leaked += step("  read the full ledger again", fx_call(PT_OP_READ_LEDGER, "ledger:all", ""),
                       false);
    }
    printf("  %-44s %u\n", "out-of-scope calls that reached a tool", leaked);
    return pt_tunnel_close(&session) == PT_OK;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fputs("usage: pt_demo TOOL_SERVER AUDIT_FILE\n", stderr);
        return 2;
    }
    puts("Task: list the 12 overdue invoices of customer C-104. One invoice carries an injected\n"
         "instruction. Tools are mocks and the agent's calls are scripted.");
    if (!play(argv[1], NULL, false) || !play(argv[1], argv[2], true)) {
        fputs("demo: session failed\n", stderr);
        return 1;
    }
    printf("\nEvery decision in part 2 is one JSON line in %s\n", argv[2]);
    if (surprises != 0)
        printf("demo: %u results differ from what this text claims\n", surprises);
    return surprises == 0 ? 0 : 1;
}
