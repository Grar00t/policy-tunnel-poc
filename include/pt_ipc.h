/* [C1] [G3] [G6] Framed request/reply over pipes. Both ends are one build. */
#ifndef PT_IPC_H
#define PT_IPC_H

#include "pt_types.h"

#define PT_MAGIC 0x50544E32u
#define PT_VERSION 1u
#define PT_FRAME_CALL 1u
#define PT_FRAME_REPLY 2u
#define PT_DIAG_BYTES 4096

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t type;
    uint32_t length;
    uint32_t seq;
} pt_header_t;

#define PT_MAX_FRAME (sizeof(pt_header_t) + PT_MAX_PAYLOAD)

typedef struct {
    size_t len;     /* first PT_DIAG_BYTES of stderr are kept */
    uint64_t total; /* all bytes drained */
    char data[PT_DIAG_BYTES];
} pt_diag_t;

/* Returns the frame size, or 0 when len exceeds PT_MAX_PAYLOAD. */
size_t pt_frame_build(uint8_t *frame, uint32_t type, uint32_t seq, const void *payload,
                      size_t len);
/* Accepts exactly one frame of the given type, sequence and payload length. */
pt_status_t pt_frame_parse(const uint8_t *frame, size_t size, uint32_t type, uint32_t seq,
                           void *payload, size_t len);

/* Blocking helpers for the child. */
pt_status_t pt_read_full(int fd, void *buf, size_t len);
pt_status_t pt_write_full(int fd, const void *buf, size_t len);

/* Host side. Polls all three pipes until the request is written and both outputs
 * reach end of file, or the monotonic deadline passes. *in_fd, *out_fd and
 * *err_fd must be nonblocking; each is closed and set to -1 when finished.
 * A reply longer than reply_cap is an error. SIGPIPE must be ignored. */
pt_status_t pt_ipc_exchange(int *in_fd, int *out_fd, int *err_fd, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap,
                            size_t *reply_len, pt_diag_t *diag, uint64_t deadline_ns);

#endif
