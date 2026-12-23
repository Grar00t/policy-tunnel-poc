/* [C1] [C9] [C10] [STACK-DEFAULT] Deterministic mock tools. Linked into the child only. */
#ifndef PT_TOOLS_H
#define PT_TOOLS_H

#include "pt_types.h"

/* The host has already authorised the call. Keeps no state between calls. */
void pt_tools_dispatch(const pt_call_t *call, pt_reply_t *reply);

#endif
