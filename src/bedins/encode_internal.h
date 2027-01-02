#ifndef BEDINS_ENCODE_INTERNAL_H
#define BEDINS_ENCODE_INTERNAL_H

#include "bedins_ast.h"

/*
 * Internal byte-buffer and field-encoding helpers shared across the modular
 * .bedins encoder/schema subsystems:
 *   - encode_value.c : primitive/address/hex/ASCII field encoders
 *   - schema_json.c  : JSON schema & action metadata exporter
 *   - build_packet.c : packet synthesis from builder blocks & TLVs
 */

typedef struct bi_bbuf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      oom;
} bi_bbuf_t;

void bi_bb_init(bi_bbuf_t *bb);
void bi_bb_push(bi_bbuf_t *bb, const uint8_t *src, size_t n);
void bi_bb_push_zeros(bi_bbuf_t *bb, size_t n);

const char *bi_ftype_name(bi_field_kind_t t);
const char *bi_fmt_name(bi_fmt_t f);

int bi_parse_hex_bytes(const char *s, bi_bbuf_t *out);

int bi_encode_value(const bi_stmt_t *st,
                    int big_endian,
                    const char *val,
                    bi_bbuf_t *out,
                    char *errbuf,
                    size_t errbuf_size);

const bi_block_t *bi_active_build_block(const bi_protocol_t *pr);

#endif /* BEDINS_ENCODE_INTERNAL_H */
