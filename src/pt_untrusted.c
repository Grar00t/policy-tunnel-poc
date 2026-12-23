/* [C5] [C9] [C10] [G5] */
#include "pt_untrusted.h"

static pt_origin_t origin_of(const char *source)
{
    if (strncmp(source, "ticket:", 7) == 0)
        return PT_ORIGIN_TICKET;
    if (strncmp(source, "mail:", 5) == 0)
        return PT_ORIGIN_EMAIL;
    if (strncmp(source, "web:", 4) == 0)
        return PT_ORIGIN_WEBPAGE;
    return PT_ORIGIN_DOCUMENT;
}

pt_status_t pt_untrusted_wrap(pt_blob_t *blob, const char *source, const uint8_t *data,
                              size_t length)
{
    memset(blob, 0, sizeof(*blob));
    if (length > sizeof(blob->data) || !pt_copy(blob->source, sizeof(blob->source), source))
        return PT_ERR_INVALID_ARG;
    blob->origin = origin_of(blob->source);
    blob->length = (uint32_t)length;
    memcpy(blob->data, data, length);
    return PT_OK;
}

pt_status_t pt_untrusted_require_directive(pt_origin_t origin)
{
    return origin == PT_ORIGIN_TASK_DIRECTIVE ? PT_OK : PT_ERR_UNTRUSTED_ORIGIN;
}
