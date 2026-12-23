/* [C5] [C9] [C10] [G5] Retrieved content held as inert data. Host only.
 * No function here or elsewhere turns a blob into a call, rule or request. */
#ifndef PT_UNTRUSTED_H
#define PT_UNTRUSTED_H

#include "pt_types.h"

typedef struct {
    pt_origin_t origin; /* never PT_ORIGIN_TASK_DIRECTIVE */
    char source[PT_MAX_RESOURCE];
    uint32_t length;
    uint8_t data[PT_MAX_CONTENT];
} pt_blob_t;

/* The origin follows from the kind prefix of the source resource. */
pt_status_t pt_untrusted_wrap(pt_blob_t *blob, const char *source, const uint8_t *data,
                              size_t length);
pt_status_t pt_untrusted_require_directive(pt_origin_t origin);

#endif
