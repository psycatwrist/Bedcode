#include "decode_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int add_field_v(bedcode_packet_t *pkt,
                       const char *layer,
                       const char *key,
                       size_t offset,
                       size_t length,
                       const char *fmt,
                       va_list args) {
    if (pkt == NULL || key == NULL || fmt == NULL) {
        return -1;
    }
    if (pkt->field_count >= BEDCODE_MAX_FIELDS) {
        return -1;
    }

    bedcode_field_t *f = &pkt->fields[pkt->field_count];
    bedcode_copy_str(f->layer, sizeof(f->layer), (layer != NULL) ? layer : "CUSTOM");
    bedcode_copy_str(f->key, sizeof(f->key), key);
    f->offset = (offset > 65535u) ? 65535u : (uint16_t)offset;
    f->length = (length > 65535u) ? 65535u : (uint16_t)length;

    vsnprintf(f->value, sizeof(f->value), fmt, args);
    pkt->field_count++;
    return 0;
}

int bedcode_add_field(bedcode_packet_t *pkt,
                      const char *layer,
                      const char *key,
                      const char *fmt,
                      ...) {
    va_list args;
    va_start(args, fmt);
    int rc = add_field_v(pkt, layer, key, 0, 0, fmt, args);
    va_end(args);
    return rc;
}

int bedcode_add_field_at(bedcode_packet_t *pkt,
                         const char *layer,
                         const char *key,
                         size_t offset,
                         size_t length,
                         const char *fmt,
                         ...) {
    va_list args;
    va_start(args, fmt);
    int rc = add_field_v(pkt, layer, key, offset, length, fmt, args);
    va_end(args);
    return rc;
}

const bedcode_field_t *bedcode_find_field(const bedcode_packet_t *pkt,
                                          const char *layer,
                                          const char *key) {
    if (pkt == NULL || key == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pkt->field_count; i++) {
        const bedcode_field_t *f = &pkt->fields[i];
        if (layer != NULL && strcmp(f->layer, layer) != 0) {
            continue;
        }
        if (strcmp(f->key, key) == 0) {
            return f;
        }
    }
    return NULL;
}
