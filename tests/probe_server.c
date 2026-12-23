/* [C1] [G3] TEST ONLY stand-in tool server. The requested resource picks a behaviour.
 * Never linked into the host or the mock tool server. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

#include "pt_ipc.h"

extern char **environ;

static uint8_t frame[PT_MAX_FRAME];
static pt_call_t call;
static pt_reply_t reply;

static void say(const char *text)
{
    pt_copy((char *)reply.content, sizeof(reply.content), text);
    reply.content_len = (uint32_t)strlen((const char *)reply.content);
}

static void describe_fds(void)
{
    char text[PT_MAX_CONTENT] = "";
    size_t used = 0;
    int fd;
    for (fd = 0; fd < 65536; fd++) {
        int n;
        if (fcntl(fd, F_GETFD) < 0)
            continue;
        n = snprintf(text + used, sizeof(text) - used, "%d;", fd);
        if (n < 0 || (size_t)n >= sizeof(text) - used)
            break;
        used += (size_t)n;
    }
    say(text);
}

static void describe_limits(void)
{
    static const int which[] = {RLIMIT_CPU, RLIMIT_CORE, RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_AS};
    static const char *const names[] = {"cpu", "core", "fsize", "nofile", "as"};
    char text[PT_MAX_CONTENT] = "";
    size_t used = 0, i;

    for (i = 0; i < sizeof(which) / sizeof(which[0]); i++) {
        struct rlimit r;
        int n;
        if (getrlimit(which[i], &r) != 0)
            return;
        if (r.rlim_cur == RLIM_INFINITY)
            n = snprintf(text + used, sizeof(text) - used, "%s=inf;", names[i]);
        else
            n = snprintf(text + used, sizeof(text) - used, "%s=%llu/%llu;", names[i],
                         (unsigned long long)r.rlim_cur, (unsigned long long)r.rlim_max);
        if (n < 0 || (size_t)n >= sizeof(text) - used)
            return;
        used += (size_t)n;
    }
    say(text);
}

static void exhaust_fds(void)
{
    char text[64];
    int opened = 0, full, fd;
    while (open("/dev/null", O_RDONLY) >= 0)
        opened++;
    full = errno == EMFILE;
    for (fd = 3; fd < 3 + opened; fd++) /* a leak checker needs descriptors at exit */
        if (close(fd) != 0)
            return;
    if (snprintf(text, sizeof(text), "opened=%d emfile=%d", opened, full) > 0)
        say(text);
}

/* Maps and touches private zeroed memory. POSIX.1-2008 has no anonymous mapping flag. */
static char *map_zero(int fd, size_t bytes)
{
    char *at = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (at == MAP_FAILED)
        return NULL;
    at[0] = at[bytes - 1] = 1;
    return at;
}

/* Expects a 256 MiB address-space limit: half fits, all of it does not, and small
 * pieces run out before they add up to it. */
static void exhaust_memory(void)
{
    const size_t mib = 1024u * 1024u;
    char text[96];
    char *half, *whole;
    int fd = open("/dev/zero", O_RDWR), whole_errno, pieces = 0, piece_errno;

    if (fd < 0)
        return;
    half = map_zero(fd, 128u * mib);
    if (half != NULL && munmap(half, 128u * mib) != 0)
        return;
    errno = 0;
    whole = map_zero(fd, 256u * mib);
    whole_errno = errno;
    if (whole != NULL && munmap(whole, 256u * mib) != 0)
        return;
    errno = 0;
    while (pieces < 64 && map_zero(fd, 16u * mib) != NULL)
        pieces++;
    piece_errno = errno;
    if (snprintf(text, sizeof(text), "half=%s whole=%s pieces=%s", half != NULL ? "ok" : "refused",
                 whole == NULL && whole_errno == ENOMEM ? "ENOMEM" : "allowed",
                 pieces > 0 && pieces < 16 && piece_errno == ENOMEM ? "ENOMEM" : "allowed") > 0)
        say(text);
}

/* Every byte of the request that carries no field value must be zero. */
static bool request_is_clean(void)
{
    const uint8_t *raw = frame + sizeof(pt_header_t);
    size_t i;

    for (i = strlen(call.resource); i < sizeof(call.resource); i++)
        if (call.resource[i] != 0)
            return false;
    for (i = strlen(call.param); i < sizeof(call.param); i++)
        if (call.param[i] != 0)
            return false;
    for (i = strlen(call.object_id); i < sizeof(call.object_id); i++)
        if (call.object_id[i] != 0)
            return false;
    for (i = call.body_len; i < sizeof(call.body); i++)
        if (call.body[i] != 0)
            return false;
    for (i = offsetof(pt_call_t, object_id) + sizeof(call.object_id);
         i < offsetof(pt_call_t, scope_ref); i++)
        if (raw[i] != 0)
            return false;
    return true;
}

static int write_file_in(const char *dir)
{
    char path[PT_MAX_PARAM + 8];
    int fd, n = snprintf(path, sizeof(path), "%s/f", dir);
    if (n < 0 || (size_t)n >= sizeof(path))
        return 1;
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return 1;
    return write(fd, "x", 1) == 1 ? 0 : 1;
}

/* A grandchild keeps the pipes open; its pid goes to stderr. */
static int leave_grandchild(void)
{
    pid_t pid = fork();
    if (pid == 0)
        for (;;)
            pause();
    return pid > 0 && fprintf(stderr, "pid=%ld\n", (long)pid) > 0 ? 0 : 1;
}

static bool is(const char *name)
{
    return strcmp(call.resource, name) == 0;
}

int main(void)
{
    static uint8_t noise[PT_MAX_FRAME + 128];
    pt_header_t h;
    size_t n;
    int i;

    if (pt_read_full(STDIN_FILENO, frame, sizeof(h) + sizeof(call)) != PT_OK)
        return 1;
    memcpy(&h, frame, sizeof(h));
    memcpy(&call, frame + sizeof(h), sizeof(call));
    memset(&reply, 0, sizeof(reply));
    reply.status = PT_OK;

    if (is("probe:env")) {
        say(environ == NULL || environ[0] == NULL ? "empty" : environ[0]);
    } else if (is("probe:fds")) {
        describe_fds();
    } else if (is("probe:pid")) {
        static int counter;
        char text[64];
        if (snprintf(text, sizeof(text), "%ld %d", (long)getpid(), ++counter) > 0)
            say(text);
    } else if (is("probe:limits")) {
        describe_limits();
    } else if (is("probe:nofile")) {
        exhaust_fds();
    } else if (is("probe:memory")) {
        exhaust_memory();
    } else if (is("probe:raw")) {
        say(request_is_clean() ? "clean" : "dirty");
    } else if (is("probe:cpu")) {
        static volatile unsigned long spin;
        for (;;)
            spin++;
    } else if (is("probe:fsize")) {
        if (write_file_in(call.param) != 0)
            return 1;
    } else if (is("probe:flood")) {
        memset(noise, 'x', 1024);
        for (i = 0; i < 1024; i++)
            if (pt_write_full(STDERR_FILENO, noise, 1024) != PT_OK)
                return 1;
    } else if (is("probe:hang")) {
        for (;;)
            pause();
    } else if (is("probe:grandchild")) {
        return leave_grandchild();
    } else if (is("probe:abort")) {
        abort();
    } else if (is("probe:sigkill")) {
        return raise(SIGKILL);
    } else if (is("probe:garbage")) {
        return pt_write_full(STDOUT_FILENO, "garbage", 7) == PT_OK ? 0 : 1;
    } else if (is("probe:oversized")) {
        /* The host stops reading, so a failed write is the expected outcome. */
        return pt_write_full(STDOUT_FILENO, noise, sizeof(noise)) == PT_OK ? 0 : 1;
    } else if (is("probe:wrongseq")) {
        h.seq++;
    } else if (is("probe:dup")) {
        reply.object_count = 3;
        pt_copy(reply.objects[0], sizeof(reply.objects[0]), "doc:a");
        pt_copy(reply.objects[1], sizeof(reply.objects[1]), "doc:a");
        pt_copy(reply.objects[2], sizeof(reply.objects[2]), "doc:b");
    }

    n = pt_frame_build(frame, PT_FRAME_REPLY, h.seq, &reply, sizeof(reply));
    if (n == 0)
        return 1;
    if (is("probe:truncated"))
        n /= 2;
    return pt_write_full(STDOUT_FILENO, frame, n) == PT_OK ? 0 : 1;
}
