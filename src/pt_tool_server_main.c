/* [C1] [G3] [G6] One call per process: request on stdin, reply on stdout. */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

#include "pt_ipc.h"
#include "pt_tools.h"

static int fail(const char *why)
{
    (void)fputs(why, stderr); /* diagnostics only; the exit code carries the failure */
    return 1;
}

int main(void)
{
    static uint8_t frame[PT_MAX_FRAME];
    static pt_call_t call;
    static pt_reply_t reply;
    pt_header_t h;
    char extra;
    size_t n;

    if (pt_read_full(STDIN_FILENO, frame, sizeof(pt_header_t) + sizeof(call)) != PT_OK)
        return fail("tool server: short request\n");
    memcpy(&h, frame, sizeof(h));
    if (pt_frame_parse(frame, sizeof(h) + sizeof(call), PT_FRAME_CALL, h.seq, &call,
                       sizeof(call)) != PT_OK ||
        read(STDIN_FILENO, &extra, 1) != 0)
        return fail("tool server: bad request\n");
    if (!pt_str_ok(call.resource, sizeof(call.resource)) ||
        !pt_str_ok(call.param, sizeof(call.param)) || call.body_len > PT_MAX_BODY)
        return fail("tool server: bad fields\n");

    pt_tools_dispatch(&call, &reply);
    n = pt_frame_build(frame, PT_FRAME_REPLY, h.seq, &reply, sizeof(reply));
    if (n == 0 || pt_write_full(STDOUT_FILENO, frame, n) != PT_OK)
        return fail("tool server: reply not written\n");
    return 0;
}
