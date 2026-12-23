/* [C1] [G3] [G6] */
#include "pt_ipc.h"

#include <errno.h>
#include <poll.h>
#include <unistd.h>

size_t pt_frame_build(uint8_t *frame, uint32_t type, uint32_t seq, const void *payload,
                      size_t len)
{
    pt_header_t h;

    if (len > PT_MAX_PAYLOAD)
        return 0;
    h.magic = PT_MAGIC;
    h.version = PT_VERSION;
    h.type = type;
    h.length = (uint32_t)len;
    h.seq = seq;
    memcpy(frame, &h, sizeof(h));
    memcpy(frame + sizeof(h), payload, len);
    return sizeof(h) + len;
}

pt_status_t pt_frame_parse(const uint8_t *frame, size_t size, uint32_t type, uint32_t seq,
                           void *payload, size_t len)
{
    pt_header_t h;

    if (len > PT_MAX_PAYLOAD || size != sizeof(h) + len)
        return PT_ERR_PROTOCOL;
    memcpy(&h, frame, sizeof(h));
    if (h.magic != PT_MAGIC || h.version != PT_VERSION || h.type != type ||
        h.length != (uint32_t)len || h.seq != seq)
        return PT_ERR_PROTOCOL;
    memcpy(payload, frame + sizeof(h), len);
    return PT_OK;
}

pt_status_t pt_read_full(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return PT_ERR_PROTOCOL;
        p += n;
        len -= (size_t)n;
    }
    return PT_OK;
}

pt_status_t pt_write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return PT_ERR_PROTOCOL;
        p += n;
        len -= (size_t)n;
    }
    return PT_OK;
}

static void close_fd(int *fd)
{
    if (*fd >= 0)
        (void)close(*fd); /* nothing to recover: the descriptor is released either way */
    *fd = -1;
}

static bool would_retry(void)
{
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

/* One read per call, so that no stream can starve the others or the deadline. */
static void drain_diag(int *fd, pt_diag_t *diag)
{
    char chunk[512];
    ssize_t n = read(*fd, chunk, sizeof(chunk));

    if (n > 0) {
        size_t room = sizeof(diag->data) - diag->len;
        size_t take = (size_t)n < room ? (size_t)n : room;
        memcpy(diag->data + diag->len, chunk, take);
        diag->len += take;
        diag->total += (uint64_t)n;
    } else if (n == 0 || !would_retry()) {
        close_fd(fd);
    }
}

pt_status_t pt_ipc_exchange(int *in_fd, int *out_fd, int *err_fd, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap,
                            size_t *reply_len, pt_diag_t *diag, uint64_t deadline_ns)
{
    size_t sent = 0;
    pt_status_t st = PT_OK;

    *reply_len = 0;
    while (st == PT_OK && (*in_fd >= 0 || *out_fd >= 0 || *err_fd >= 0)) {
        struct pollfd p[3];
        uint64_t now = pt_now_ns();
        uint64_t left_ms;

        if (now >= deadline_ns)
            return PT_ERR_TIMEOUT;
        left_ms = (deadline_ns - now) / 1000000u + 1u;
        p[0].fd = *in_fd; /* poll ignores a negative descriptor */
        p[0].events = POLLOUT;
        p[1].fd = *out_fd;
        p[1].events = POLLIN;
        p[2].fd = *err_fd;
        p[2].events = POLLIN;
        p[0].revents = p[1].revents = p[2].revents = 0;
        if (poll(p, 3, left_ms > 60000u ? 60000 : (int)left_ms) < 0) {
            if (errno == EINTR)
                continue;
            return PT_ERR_PROTOCOL;
        }
        if ((p[0].revents | p[1].revents | p[2].revents) & POLLNVAL)
            return PT_ERR_PROTOCOL;

        if (p[2].revents != 0)
            drain_diag(err_fd, diag);

        if (p[0].revents != 0) {
            ssize_t n = write(*in_fd, request + sent, request_len - sent);
            if (n > 0)
                sent += (size_t)n;
            else if (n < 0 && !would_retry())
                st = PT_ERR_PROTOCOL; /* the child closed stdin early */
            if (sent == request_len)
                close_fd(in_fd);
        }

        if (p[1].revents != 0) {
            if (*reply_len == reply_cap) {
                st = PT_ERR_PROTOCOL; /* more output than one frame */
            } else {
                ssize_t n = read(*out_fd, reply + *reply_len, reply_cap - *reply_len);
                if (n > 0)
                    *reply_len += (size_t)n;
                else if (n == 0)
                    close_fd(out_fd);
                else if (!would_retry())
                    st = PT_ERR_PROTOCOL;
            }
        }
    }
    if (st == PT_OK && sent != request_len)
        st = PT_ERR_PROTOCOL;
    return st;
}
