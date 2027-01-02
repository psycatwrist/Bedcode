#include "bedins_ast.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct bbuf {
    uint8_t *data;
    size_t len;
    size_t cap;
    int oom;
} bbuf_t;

static void bb_init(bbuf_t *bb) {
    bb->data = NULL;
    bb->len = 0;
    bb->cap = 0;
    bb->oom = 0;
}

static int bb_reserve(bbuf_t *bb, size_t extra) {
    if (bb->oom) return 0;
    size_t need = bb->len + extra;
    if (need <= bb->cap) return 1;
    size_t ncap = (bb->cap == 0) ? 128 : bb->cap;
    while (ncap < need) ncap *= 2;
    uint8_t *nd = realloc(bb->data, ncap);
    if (nd == NULL) {
        bb->oom = 1;
        return 0;
    }
    bb->data = nd;
    bb->cap = ncap;
    return 1;
}

static void bb_push(bbuf_t *bb, const uint8_t *src, size_t n) {
    if (n == 0 || !bb_reserve(bb, n)) return;
    memcpy(bb->data + bb->len, src, n);
    bb->len += n;
}

static void bb_push_zeros(bbuf_t *bb, size_t n) {
    if (n == 0 || !bb_reserve(bb, n)) return;
    memset(bb->data + bb->len, 0, n);
    bb->len += n;
}

static const char *ftype_name(bi_field_kind_t t) {
    switch (t) {
        case BI_FT_U8:    return "u8";
        case BI_FT_U16:   return "u16";
        case BI_FT_U32:   return "u32";
        case BI_FT_U64:   return "u64";
        case BI_FT_I8:    return "i8";
        case BI_FT_I16:   return "i16";
        case BI_FT_I32:   return "i32";
        case BI_FT_MAC:   return "mac";
        case BI_FT_IPV4:  return "ipv4";
        case BI_FT_IPV6:  return "ipv6";
        case BI_FT_BYTES: return "bytes";
        case BI_FT_ASCII: return "ascii";
        case BI_FT_REST:  return "rest";
        case BI_FT_BITS:  return "bits";
        case BI_FT_EXPR:  return "expr";
        default:          return "unknown";
    }
}

static const char *fmt_name(bi_fmt_t f) {
    switch (f) {
        case BI_FMT_HEX:   return "hex";
        case BI_FMT_DEC:   return "dec";
        case BI_FMT_BIN:   return "bin";
        case BI_FMT_ASCII: return "ascii";
        default:           return "default";
    }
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

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_bytes(const char *s, bbuf_t *out) {
    if (s == NULL) return 0;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    while (*p != '\0') {
        if (*p == ' ' || *p == ':' || *p == '-' || *p == '_' || *p == '\t' || *p == '\n') {
            p++;
            continue;
        }
        int hi = hex_val(*p++);
        if (hi < 0 || *p == '\0') return -1;
        int lo = hex_val(*p++);
        if (lo < 0) return -1;
        uint8_t b = (uint8_t)((hi << 4) | lo);
        bb_push(out, &b, 1);
    }
    return 0;
}

static int parse_mac(const char *s, uint8_t out[6]) {
    memset(out, 0, 6);
    if (s == NULL || s[0] == '\0') return 0;
    bbuf_t tmp;
    bb_init(&tmp);
    int rc = parse_hex_bytes(s, &tmp);
    if (rc != 0 || tmp.len != 6) {
        free(tmp.data);
        return -1;
    }
    memcpy(out, tmp.data, 6);
    free(tmp.data);
    return 0;
}

static int parse_u64_with_enum(const bi_stmt_t *st, const char *s, uint64_t *out) {
    *out = 0;
    if (s == NULL || s[0] == '\0') return 0;
    for (size_t i = 0; i < st->enum_count; i++) {
        if (strcasecmp(st->enums[i].label, s) == 0) {
            *out = st->enums[i].key;
            return 0;
        }
    }
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (end == s) return -1;
    *out = (uint64_t)v;
    return 0;
}

static void write_int(bbuf_t *bb, uint64_t v, size_t width, int big_endian) {
    uint8_t tmp[8];
    if (big_endian) {
        for (size_t i = 0; i < width; i++) {
            tmp[width - 1 - i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
        }
    } else {
        for (size_t i = 0; i < width; i++) {
            tmp[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
        }
    }
    bb_push(bb, tmp, width);
}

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

static const bi_block_t *active_build_block(const bi_protocol_t *pr) {
    return pr->has_builder ? &pr->build_body : &pr->body;
}

static size_t count_block_fields(const bi_block_t *blk) {
    size_t total = 0;
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];
        if (st->kind == BI_STMT_FIELD) {
            if (st->ftype != BI_FT_BITS && st->ftype != BI_FT_EXPR) total++;
        } else if (st->kind == BI_STMT_GROUP) {
            total += count_block_fields(&st->group_body);
        }
    }
    return total;
}

static void derive_category(const bi_protocol_t *pr, const char *path, char *out, size_t out_sz) {
    if (pr->category[0] != '\0') {
        snprintf(out, out_sz, "%s", pr->category);
        return;
    }
    const char *marker = "bedins_lib/";
    const char *p = (path != NULL) ? strstr(path, marker) : NULL;
    if (p != NULL) {
        p += strlen(marker);
        const char *slash = strrchr(p, '/');
        if (slash != NULL && slash > p) {
            size_t n = (size_t)(slash - p);
            if (n >= out_sz) n = out_sz - 1;
            memcpy(out, p, n);
            out[n] = '\0';
            return;
        }
    }
    snprintf(out, out_sz, "Other");
}

static void emit_schema_fields(const bi_block_t *blk,
                               int big_endian,
                               const char *cur_section,
                               bi_jbuf_t *jb,
                               int *first) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];
        if (st->kind == BI_STMT_GROUP) {
            emit_schema_fields(&st->group_body, big_endian, st->group_name, jb, first);
            continue;
        }
        if (st->kind != BI_STMT_FIELD) continue;
        if (st->ftype == BI_FT_BITS || st->ftype == BI_FT_EXPR) continue;

        if (!(*first)) bi_jb_ch(jb, ',');
        *first = 0;

        const char *sec = (st->section[0] != '\0') ? st->section : (cur_section ? cur_section : "");

        bi_jb_str(jb, "{\"name\":");
        bi_jb_json_str(jb, st->name);
        bi_jb_str(jb, ",\"label\":");
        bi_jb_json_str(jb, st->label);
        bi_jb_str(jb, ",\"section\":");
        bi_jb_json_str(jb, sec);
        bi_jb_str(jb, ",\"type\":");
        bi_jb_json_str(jb, ftype_name(st->ftype));
        bi_jb_str(jb, ",\"fmt\":");
        bi_jb_json_str(jb, fmt_name(st->fmt));
        bi_jb_str(jb, ",\"endian\":");
        bi_jb_json_str(jb, big_endian ? "big" : "little");
        bi_jb_str(jb, ",\"hint\":");
        bi_jb_json_str(jb, st->hint);
        bi_jb_str(jb, ",\"default\":");
        bi_jb_json_str(jb, st->default_val);
        bi_jb_fmt(jb, ",\"is_tlv\":%s,\"tlv_tag\":%u,\"fixed_len\":%llu",
                  st->is_tlv ? "true" : "false",
                  (unsigned)st->tlv_tag,
                  (st->has_len_expr && st->len_expr.has_literal)
                      ? (unsigned long long)st->len_expr.literal
                      : 0ULL);

        bi_jb_str(jb, ",\"enums\":[");
        for (size_t j = 0; j < st->enum_count; j++) {
            if (j > 0) bi_jb_ch(jb, ',');
            bi_jb_fmt(jb, "{\"key\":%llu,\"label\":", (unsigned long long)st->enums[j].key);
            bi_jb_json_str(jb, st->enums[j].label);
            bi_jb_str(jb, ",\"desc\":");
            bi_jb_json_str(jb, st->enums[j].desc);
            bi_jb_ch(jb, '}');
        }
        bi_jb_str(jb, "],\"flags\":[");
        for (size_t j = 0; j < st->flag_count; j++) {
            if (j > 0) bi_jb_ch(jb, ',');
            bi_jb_fmt(jb, "{\"key\":%llu,\"label\":", (unsigned long long)st->flags[j].key);
            bi_jb_json_str(jb, st->flags[j].label);
            bi_jb_str(jb, ",\"desc\":");
            bi_jb_json_str(jb, st->flags[j].desc);
            bi_jb_ch(jb, '}');
        }
        bi_jb_str(jb, "]}");
    }
}

static void emit_proto_actions(const bi_protocol_t *pr, bi_jbuf_t *jb) {
    bi_jb_str(jb, ",\"actions\":[");
    for (size_t i = 0; i < pr->action_count; i++) {
        const bi_action_t *a = &pr->actions[i];
        if (i > 0) bi_jb_ch(jb, ',');
        bi_jb_str(jb, "{\"label\":");
        bi_jb_json_str(jb, a->label);
        bi_jb_fmt(jb, ",\"target_id\":%u,\"swap_addrs\":%s,\"clear\":",
                  (unsigned)a->target_id, a->swap_addrs ? "true" : "false");
        bi_jb_json_str(jb, a->clear_fields);
        bi_jb_str(jb, ",\"set\":");
        bi_jb_json_str(jb, a->preset_fields);
        bi_jb_str(jb, ",\"desc\":");
        bi_jb_json_str(jb, a->desc);
        bi_jb_ch(jb, '}');
    }
    bi_jb_ch(jb, ']');
}

int bedins_list_schemas_json(const bedins_engine_t *engine,
                             char **out_json,
                             char *errbuf,
                             size_t errbuf_size) {
    if (engine == NULL || out_json == NULL) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid argument");
        return -1;
    }
    *out_json = NULL;

    bi_jbuf_t jb;
    bi_jb_init(&jb);
    bi_jb_str(&jb, "{\"schemas\":[");
    int first = 1;
    for (size_t fi = 0; fi < engine->file_count; fi++) {
        const bi_file_t *f = &engine->files[fi];
        for (size_t pi = 0; pi < f->proto_count; pi++) {
            const bi_protocol_t *pr = &f->protos[pi];
            if (pr->id == 0) continue;
            if (!first) bi_jb_ch(&jb, ',');
            first = 0;
            char cat[96];
            derive_category(pr, f->path, cat, sizeof(cat));
            bi_jb_fmt(&jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)pr->id);
            bi_jb_json_str(&jb, pr->name);
            bi_jb_str(&jb, ",\"layer\":");
            bi_jb_json_str(&jb, pr->layer);
            bi_jb_str(&jb, ",\"category\":");
            bi_jb_json_str(&jb, cat);
            bi_jb_str(&jb, ",\"short_desc\":");
            bi_jb_json_str(&jb, pr->short_desc);
            bi_jb_str(&jb, ",\"long_desc\":");
            bi_jb_json_str(&jb, pr->long_desc);
            bi_jb_str(&jb, ",\"endian\":");
            bi_jb_json_str(&jb, pr->big_endian ? "big" : "little");
            bi_jb_fmt(&jb, ",\"has_builder\":%s", pr->has_builder ? "true" : "false");
            bi_jb_str(&jb, ",\"file\":");
            bi_jb_json_str(&jb, f->path);
            bi_jb_fmt(&jb, ",\"field_count\":%zu", count_block_fields(active_build_block(pr)));
            emit_proto_actions(pr, &jb);
            bi_jb_ch(&jb, '}');
        }
    }
    bi_jb_str(&jb, "]}");

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}

int bedins_schema_json(const bedins_engine_t *engine,
                       uint32_t bedcode_id,
                       char **out_json,
                       char *errbuf,
                       size_t errbuf_size) {
    if (engine == NULL || out_json == NULL || bedcode_id == 0) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid argument");
        return -1;
    }
    *out_json = NULL;

    size_t fidx = 0, pidx = 0;
    if (!bi_find_proto_by_id(engine, bedcode_id, &fidx, &pidx)) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "bedcode_id %u not found", (unsigned)bedcode_id);
        }
        return -1;
    }

    const bi_file_t *f = &engine->files[fidx];
    const bi_protocol_t *pr = &f->protos[pidx];
    char cat[96];
    derive_category(pr, f->path, cat, sizeof(cat));

    bi_jbuf_t jb;
    bi_jb_init(&jb);
    bi_jb_fmt(&jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)pr->id);
    bi_jb_json_str(&jb, pr->name);
    bi_jb_str(&jb, ",\"layer\":");
    bi_jb_json_str(&jb, pr->layer);
    bi_jb_str(&jb, ",\"category\":");
    bi_jb_json_str(&jb, cat);
    bi_jb_str(&jb, ",\"short_desc\":");
    bi_jb_json_str(&jb, pr->short_desc);
    bi_jb_str(&jb, ",\"long_desc\":");
    bi_jb_json_str(&jb, pr->long_desc);
    bi_jb_str(&jb, ",\"endian\":");
    bi_jb_json_str(&jb, pr->big_endian ? "big" : "little");
    bi_jb_fmt(&jb, ",\"has_builder\":%s", pr->has_builder ? "true" : "false");
    bi_jb_str(&jb, ",\"file\":");
    bi_jb_json_str(&jb, f->path);
    bi_jb_str(&jb, ",\"summary\":");
    bi_jb_json_str(&jb, pr->summary_tmpl);
    bi_jb_str(&jb, ",\"fields\":[");
    int first = 1;
    emit_schema_fields(active_build_block(pr), pr->big_endian, "", &jb, &first);
    bi_jb_ch(&jb, ']');
    emit_proto_actions(pr, &jb);
    bi_jb_ch(&jb, '}');

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}

static int encode_value(const bi_stmt_t *st,
                        int big_endian,
                        const char *val,
                        bbuf_t *out,
                        char *errbuf,
                        size_t errbuf_size) {
    switch (st->ftype) {
        case BI_FT_U8:
        case BI_FT_U16:
        case BI_FT_U32:
        case BI_FT_U64: {
            uint64_t v = 0;
            if (parse_u64_with_enum(st, val, &v) != 0) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid integer for '%s': '%s'", st->name, val);
                }
                return -1;
            }
            size_t w = (st->ftype == BI_FT_U8) ? 1 :
                       (st->ftype == BI_FT_U16) ? 2 :
                       (st->ftype == BI_FT_U32) ? 4 : 8;
            uint64_t max_v = (w == 1) ? 0xFFULL :
                             (w == 2) ? 0xFFFFULL :
                             (w == 4) ? 0xFFFFFFFFULL : UINT64_MAX;
            if (v > max_v) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "value %llu out of range for %s '%s' (max %llu)",
                             (unsigned long long)v, ftype_name(st->ftype), st->name, (unsigned long long)max_v);
                }
                return -1;
            }
            write_int(out, v, w, big_endian);
            return 0;
        }
        case BI_FT_I8:
        case BI_FT_I16:
        case BI_FT_I32: {
            int64_t sv = 0;
            if (val != NULL && val[0] != '\0') {
                char *end = NULL;
                sv = (int64_t)strtoll(val, &end, 0);
                if (end == val) {
                    if (errbuf && errbuf_size > 0) {
                        snprintf(errbuf, errbuf_size, "invalid signed int for '%s': '%s'", st->name, val);
                    }
                    return -1;
                }
            }
            size_t w = (st->ftype == BI_FT_I8) ? 1 : (st->ftype == BI_FT_I16) ? 2 : 4;
            int64_t min_sv = (w == 1) ? INT8_MIN : (w == 2) ? INT16_MIN : INT32_MIN;
            int64_t max_sv = (w == 1) ? INT8_MAX : (w == 2) ? INT16_MAX : INT32_MAX;
            if (sv < min_sv || sv > max_sv) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "value %lld out of range for %s '%s'",
                             (long long)sv, ftype_name(st->ftype), st->name);
                }
                return -1;
            }
            write_int(out, (uint64_t)sv, w, big_endian);
            return 0;
        }
        case BI_FT_MAC: {
            uint8_t mac[6];
            if (parse_mac(val, mac) != 0) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid MAC for '%s': '%s'", st->name, val ? val : "");
                }
                return -1;
            }
            bb_push(out, mac, 6);
            return 0;
        }
        case BI_FT_IPV4: {
            uint8_t addr[4] = {0, 0, 0, 0};
            if (val != NULL && val[0] != '\0' && inet_pton(AF_INET, val, addr) != 1) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid IPv4 for '%s': '%s'", st->name, val);
                }
                return -1;
            }
            bb_push(out, addr, 4);
            return 0;
        }
        case BI_FT_IPV6: {
            uint8_t addr[16];
            memset(addr, 0, sizeof(addr));
            if (val != NULL && val[0] != '\0' && inet_pton(AF_INET6, val, addr) != 1) {
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid IPv6 for '%s': '%s'", st->name, val);
                }
                return -1;
            }
            bb_push(out, addr, 16);
            return 0;
        }
        case BI_FT_ASCII: {
            size_t fixed = (st->has_len_expr && st->len_expr.has_literal)
                               ? (size_t)st->len_expr.literal : 0;
            size_t slen = (val != NULL) ? strlen(val) : 0;
            if (fixed > 0) {
                size_t copy = (slen < fixed) ? slen : fixed;
                bb_push(out, (const uint8_t *)val, copy);
                if (fixed > copy) bb_push_zeros(out, fixed - copy);
            } else if (slen > 0) {
                bb_push(out, (const uint8_t *)val, slen);
            }
            return 0;
        }
        case BI_FT_BYTES: {
            size_t fixed = (st->has_len_expr && st->len_expr.has_literal)
                               ? (size_t)st->len_expr.literal : 0;
            bbuf_t tmp;
            bb_init(&tmp);
            if (val != NULL && val[0] != '\0' && parse_hex_bytes(val, &tmp) != 0) {
                free(tmp.data);
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid hex bytes for '%s': '%s'", st->name, val);
                }
                return -1;
            }
            if (fixed > 0) {
                size_t copy = (tmp.len < fixed) ? tmp.len : fixed;
                bb_push(out, tmp.data, copy);
                if (fixed > copy) bb_push_zeros(out, fixed - copy);
            } else if (tmp.len > 0) {
                bb_push(out, tmp.data, tmp.len);
            }
            free(tmp.data);
            return 0;
        }
        case BI_FT_REST: {
            if (val != NULL && val[0] != '\0') {
                if (st->fmt == BI_FMT_ASCII) {
                    bb_push(out, (const uint8_t *)val, strlen(val));
                } else if (parse_hex_bytes(val, out) != 0) {
                    if (errbuf && errbuf_size > 0) {
                        snprintf(errbuf, errbuf_size, "invalid hex payload for '%s'", st->name);
                    }
                    return -1;
                }
            }
            return 0;
        }
        default:
            return 0;
    }
}

static int encode_block(uint32_t proto_id,
                        const bi_block_t *blk,
                        int big_endian,
                        const bedins_kv_t *kvs,
                        size_t kv_count,
                        bbuf_t *out,
                        char *errbuf,
                        size_t errbuf_size) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];

        if (st->kind == BI_STMT_SKIP) {
            if (st->move_expr.has_literal) bb_push_zeros(out, (size_t)st->move_expr.literal);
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
                    bb_push(out, wildcard_ssid, 2);
                }
                continue;
            }
            bbuf_t tmp;
            bb_init(&tmp);
            if (encode_value(st, big_endian, val, &tmp, errbuf, errbuf_size) != 0) {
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
                bb_push(out, hdr, 2);
                bb_push(out, tmp.data, tmp.len);
            }
            free(tmp.data);
            continue;
        }

        if (encode_value(st, big_endian, val, out, errbuf, errbuf_size) != 0) {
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
    bbuf_t out;
    bb_init(&out);

    const char *prefix_hex = kv_find(kvs, kv_count, "_prefix_hex");
    if (prefix_hex != NULL && prefix_hex[0] != '\0') {
        if (parse_hex_bytes(prefix_hex, &out) != 0) {
            free(out.data);
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid '_prefix_hex'");
            return -1;
        }
    }

    if (encode_block(bedcode_id, active_build_block(pr), pr->big_endian, kvs, kv_count, &out, errbuf, errbuf_size) != 0) {
        free(out.data);
        return -1;
    }

    const char *payload_hex = kv_find(kvs, kv_count, "_payload_hex");
    if (payload_hex != NULL && payload_hex[0] != '\0') {
        if (parse_hex_bytes(payload_hex, &out) != 0) {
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
