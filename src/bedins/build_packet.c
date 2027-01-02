/*
 * build_packet.c — Synthesizes raw wire-format packets from .bedins protocols.
 *
 * Looks up a protocol by numeric `bedcode_id`, walks its `builder { ... }`
 * (or body) statements, encodes fields and TLVs, and supports optional
 * `_prefix_hex` / `_payload_hex` wrappers for custom encapsulation.
 */
#include "encode_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int bi_find_proto_by_id(const bedins_engine_t *eng,
                        uint32_t bedcode_id,
                        size_t *out_file_idx,
                        size_t *out_proto_idx) {
    if (eng == NULL || bedcode_id == 0) return 0;
    for (size_t fi = 0; fi < eng->file_count; fi++) {
        const bi_file_t *f = &eng->files[fi];
        for (size_t pi = 0; pi < f->proto_count; pi++) {
            if (f->protos[pi].id == bedcode_id) {
                if (out_file_idx) *out_file_idx = fi;
                if (out_proto_idx) *out_proto_idx = pi;
                return 1;
            }
        }
    }
    return 0;
}

const bi_block_t *bi_active_build_block(const bi_protocol_t *pr) {
    return pr->has_builder ? &pr->build_body : &pr->body;
}

static const char *kv_find(const bedins_kv_t *kvs, size_t kv_count, const char *key) {
    if (kvs == NULL || key == NULL) return NULL;
    for (size_t i = 0; i < kv_count; i++) {
        if (kvs[i].key != NULL && strcmp(kvs[i].key, key) == 0) {
            return (kvs[i].value != NULL) ? kvs[i].value : "";
        }
    }
    return NULL;
}

static int encode_block(uint32_t proto_id,
                        const bi_block_t *blk,
                        int big_endian,
                        const bedins_kv_t *kvs,
                        size_t kv_count,
                        bi_bbuf_t *out,
                        char *errbuf,
                        size_t errbuf_size) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];

        if (st->kind == BI_STMT_SKIP) {
            if (st->move_expr.has_literal) bi_bb_push_zeros(out, (size_t)st->move_expr.literal);
            continue;
        }
        if (st->kind == BI_STMT_GROUP) {
            if (encode_block(proto_id, &st->group_body, big_endian, kvs, kv_count, out, errbuf, errbuf_size) != 0) {
                return -1;
            }
            continue;
        }
        if (st->kind != BI_STMT_FIELD) continue;
        if (st->ftype == BI_FT_BITS || st->ftype == BI_FT_EXPR) continue;

        const char *val = kv_find(kvs, kv_count, st->name);
        if ((val == NULL || val[0] == '\0') && st->default_val[0] != '\0') {
            val = st->default_val;
        }

        if (st->is_tlv) {
            /* IEEE 802.11 Probe Request (5020) requires Tag 0 (SSID) even when empty (00 00 = wildcard). */
            if (val == NULL || val[0] == '\0') {
                if (proto_id == 5020 && st->tlv_tag == 0) {
                    uint8_t wildcard_ssid[2] = { 0x00, 0x00 };
                    bi_bb_push(out, wildcard_ssid, 2);
                }
                continue;
            }
            bi_bbuf_t tmp;
            bi_bb_init(&tmp);
            if (bi_encode_value(st, big_endian, val, &tmp, errbuf, errbuf_size) != 0) {
                free(tmp.data);
                return -1;
            }
            if (tmp.len > 255) {
                free(tmp.data);
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "TLV '%s' (tag %u) is %zu bytes, exceeding 255-byte limit",
                             st->name, (unsigned)st->tlv_tag, tmp.len);
                }
                return -1;
            }
            if (tmp.len > 0) {
                uint8_t hdr[2] = { st->tlv_tag, (uint8_t)tmp.len };
                bi_bb_push(out, hdr, 2);
                bi_bb_push(out, tmp.data, tmp.len);
            }
            free(tmp.data);
            continue;
        }

        if (bi_encode_value(st, big_endian, val, out, errbuf, errbuf_size) != 0) {
            return -1;
        }
    }
    return out->oom ? -1 : 0;
}

int bedins_build_packet(const bedins_engine_t *engine,
                        uint32_t bedcode_id,
                        const bedins_kv_t *kvs,
                        size_t kv_count,
                        uint8_t **out_bytes,
                        size_t *out_len,
                        char *errbuf,
                        size_t errbuf_size) {
    if (engine == NULL || out_bytes == NULL || out_len == NULL || bedcode_id == 0) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid argument");
        return -1;
    }
    *out_bytes = NULL;
    *out_len = 0;

    size_t fidx = 0, pidx = 0;
    if (!bi_find_proto_by_id(engine, bedcode_id, &fidx, &pidx)) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "bedcode_id %u not found", (unsigned)bedcode_id);
        }
        return -1;
    }

    const bi_protocol_t *pr = &engine->files[fidx].protos[pidx];
    bi_bbuf_t out;
    bi_bb_init(&out);

    const char *prefix_hex = kv_find(kvs, kv_count, "_prefix_hex");
    if (prefix_hex != NULL && prefix_hex[0] != '\0') {
        if (bi_parse_hex_bytes(prefix_hex, &out) != 0) {
            free(out.data);
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid '_prefix_hex'");
            return -1;
        }
    }

    if (encode_block(bedcode_id, bi_active_build_block(pr), pr->big_endian, kvs, kv_count, &out, errbuf, errbuf_size) != 0) {
        free(out.data);
        return -1;
    }

    const char *payload_hex = kv_find(kvs, kv_count, "_payload_hex");
    if (payload_hex != NULL && payload_hex[0] != '\0') {
        if (bi_parse_hex_bytes(payload_hex, &out) != 0) {
            free(out.data);
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid '_payload_hex'");
            return -1;
        }
    }

    if (out.oom) {
        free(out.data);
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "out of memory");
        return -1;
    }

    *out_bytes = out.data;
    *out_len = out.len;
    return 0;
}
