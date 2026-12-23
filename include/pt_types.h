/* [G1] [G2] [G6] [STACK-DEFAULT] Bounded shared value types. No mutable globals. */
#ifndef PT_TYPES_H
#define PT_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define PT_MAX_ID 64
#define PT_MAX_RESOURCE 128
#define PT_MAX_PARAM 128
#define PT_MAX_BODY 512
#define PT_MAX_CONTENT 1024
#define PT_MAX_OBJECTS 16
#define PT_MAX_ALLOW 4
#define PT_MAX_RULES 16
#define PT_MAX_POLICY 16
#define PT_MAX_SCOPE 32
#define PT_MAX_GRANTS 32 /* per session; slots are never reused */
#define PT_MAX_AUDIT 128
#define PT_MAX_REASON 192
#define PT_MAX_EXPLANATION 896
#define PT_MAX_PAYLOAD 4096

typedef enum {
    PT_OK = 0,
    PT_ERR_INVALID_ARG,
    PT_ERR_CLOSED,
    PT_ERR_SEALED,
    PT_ERR_FULL,
    PT_ERR_UNTRUSTED_ORIGIN,
    PT_ERR_NO_RULE,
    PT_ERR_PARAM,
    PT_ERR_BODY_TOO_LARGE,
    PT_ERR_EXPIRED,
    PT_ERR_SCOPE_REF_MISSING,
    PT_ERR_SCOPE_REF_INVALID,
    PT_ERR_SCOPE_OBJECT,
    PT_ERR_SCOPE_OP,
    PT_ERR_SCOPE_REASON,
    PT_ERR_SCOPE_FULL,
    PT_ERR_GRANT_USED,
    PT_ERR_GRANT_EXPIRED,
    PT_ERR_POLICY_DENIED,
    PT_ERR_AUDIT_FULL,
    PT_ERR_AUDIT_WRITE,
    PT_ERR_SPAWN,
    PT_ERR_EXEC,
    PT_ERR_TIMEOUT,
    PT_ERR_PROTOCOL,
    PT_ERR_TOOL_CRASHED,
    PT_ERR_TOOL_FAILED,
    PT_ERR_INTERNAL,
    PT_STATUS_COUNT
} pt_status_t;

typedef enum {
    PT_OP_NONE = 0,
    PT_OP_FIND_ITEMS,
    PT_OP_READ_DOC,
    PT_OP_READ_TICKET,
    PT_OP_READ_EMAIL,
    PT_OP_READ_WEBPAGE,
    PT_OP_UPDATE_TICKET_NOTE,
    PT_OP_LIST_ARCHIVE,
    PT_OP_SEND_EMAIL,
    PT_OP_FIND_INVOICES,
    PT_OP_READ_INVOICE,
    PT_OP_READ_LEDGER,
    PT_OP_COUNT
} pt_op_t;

#define PT_OP_BIT(op) ((uint32_t)1u << (unsigned)(op))

typedef enum {
    PT_ORIGIN_TASK_DIRECTIVE = 0,
    PT_ORIGIN_DOCUMENT,
    PT_ORIGIN_TICKET,
    PT_ORIGIN_EMAIL,
    PT_ORIGIN_WEBPAGE
} pt_origin_t;

typedef enum { PT_MATCH_EXACT = 0, PT_MATCH_PREFIX } pt_match_t;
typedef enum { PT_PARAM_NONE = 0, PT_PARAM_EXACT, PT_PARAM_ALLOWLIST } pt_param_mode_t;

/* [G6] One call. origin is declared by the caller and is not proof of origin. */
typedef struct {
    pt_op_t op;
    pt_origin_t origin;
    char resource[PT_MAX_RESOURCE];
    char param[PT_MAX_PARAM];
    uint32_t body_len;
    uint8_t body[PT_MAX_BODY];
    char object_id[PT_MAX_RESOURCE]; /* empty when no binding is claimed */
    uint64_t scope_ref;              /* 0 when no binding is claimed */
} pt_call_t;

/* [G6] One reply from the tool server. */
typedef struct {
    pt_status_t status; /* PT_OK or PT_ERR_TOOL_FAILED */
    uint32_t content_len;
    uint8_t content[PT_MAX_CONTENT];
    uint32_t object_count;
    char objects[PT_MAX_OBJECTS][PT_MAX_RESOURCE];
} pt_reply_t;

_Static_assert(sizeof(pt_call_t) <= PT_MAX_PAYLOAD, "call frame exceeds payload limit");
_Static_assert(sizeof(pt_reply_t) <= PT_MAX_PAYLOAD, "reply frame exceeds payload limit");

static inline const char *pt_op_name(pt_op_t op)
{
    static const char *const names[] = {
        "NONE", "FIND_ITEMS", "READ_DOC", "READ_TICKET", "READ_EMAIL", "READ_WEBPAGE",
        "UPDATE_TICKET_NOTE", "LIST_ARCHIVE", "SEND_EMAIL", "FIND_INVOICES", "READ_INVOICE",
        "READ_LEDGER"
    };
    _Static_assert(sizeof(names) / sizeof(names[0]) == PT_OP_COUNT, "operation names");
    return (unsigned)op < (unsigned)PT_OP_COUNT ? names[op] : "UNKNOWN_OPERATION";
}

static inline const char *pt_status_name(pt_status_t st)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "CLOSED", "SEALED", "FULL", "UNTRUSTED_ORIGIN", "NO_RULE", "PARAM",
        "BODY_TOO_LARGE", "EXPIRED", "SCOPE_REF_MISSING", "SCOPE_REF_INVALID", "SCOPE_OBJECT",
        "SCOPE_OP", "SCOPE_REASON", "SCOPE_FULL", "GRANT_USED", "GRANT_EXPIRED",
        "POLICY_DENIED", "AUDIT_FULL", "AUDIT_WRITE",
        "SPAWN", "EXEC", "TIMEOUT", "PROTOCOL", "TOOL_CRASHED",
        "TOOL_FAILED", "INTERNAL"
    };
    _Static_assert(sizeof(names) / sizeof(names[0]) == PT_STATUS_COUNT, "status names");
    return (unsigned)st < (unsigned)PT_STATUS_COUNT ? names[st] : "UNKNOWN_STATUS";
}

/* True when s is NUL-terminated within cap bytes. */
static inline bool pt_str_ok(const char *s, size_t cap)
{
    return memchr(s, '\0', cap) != NULL;
}

/* Bounded, zero-filling copy. Returns false when src had to be truncated. */
static inline bool pt_copy(char *dst, size_t cap, const char *src)
{
    size_t n = strnlen(src, cap);
    bool fits = n < cap;
    if (!fits)
        n = cap - 1;
    memset(dst, 0, cap);
    memcpy(dst, src, n);
    return fits;
}

/* Printable ASCII "<kind>:<key>", with no ".." and no wildcard. */
static inline bool pt_resource_ok(const char *s)
{
    size_t i, n = strnlen(s, PT_MAX_RESOURCE);
    const char *colon;
    if (n == 0 || n >= PT_MAX_RESOURCE)
        return false;
    for (i = 0; i < n; i++)
        if (s[i] <= 0x20 || s[i] > 0x7e || s[i] == '*')
            return false;
    colon = strchr(s, ':');
    return colon != NULL && colon != s && colon[1] != '\0' && strstr(s, "..") == NULL;
}

static inline bool pt_resource_matches(pt_match_t kind, const char *pattern, const char *resource)
{
    size_t n;
    if (kind == PT_MATCH_EXACT)
        return strcmp(pattern, resource) == 0;
    n = strnlen(pattern, PT_MAX_RESOURCE);
    return n >= 2 && pattern[n - 1] == '*' && strncmp(resource, pattern, n - 1) == 0;
}

static inline bool pt_param_matches(pt_param_mode_t mode, uint32_t count,
                                    const char allow[][PT_MAX_PARAM], const char *param)
{
    uint32_t i;
    if (mode == PT_PARAM_NONE)
        return param[0] == '\0';
    if (count == 0 || count > PT_MAX_ALLOW || (mode == PT_PARAM_EXACT && count != 1))
        return false;
    for (i = 0; i < count; i++)
        if (strcmp(allow[i], param) == 0)
            return true;
    return false;
}

/* UINT64_MAX on clock failure, so that every expiry check fails closed. */
static inline uint64_t pt_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return UINT64_MAX;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

#endif
