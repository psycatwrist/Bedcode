/*
 * encode_value.c — Primitive, address, hex, and ASCII field encoders for .bedins.
 *
 * Converts human-readable key/value inputs (integers, enum labels, MACs,
 * IPv4/IPv6 addresses, hex strings, and ASCII text) into wire-order bytes
 * using the protocol's declared endianness.
 */
#include "encode_internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bi_bb_init(bi_bbuf_t *bb) {
    bb->data = NULL;
    bb->len = 0;
    bb->cap = 0;
    bb->oom = 0;
}

static int bb_reserve(bi_bbuf_t *bb, size_t extra) {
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

void bi_bb_push(bi_bbuf_t *bb, const uint8_t *src, size_t n) {
    if (n == 0 || !bb_reserve(bb, n)) return;
    memcpy(bb->data + bb->len, src, n);
    bb->len += n;
}

void bi_bb_push_zeros(bi_bbuf_t *bb, size_t n) {
    if (n == 0 || !bb_reserve(bb, n)) return;
    memset(bb->data + bb->len, 0, n);
    bb->len += n;
}

const char *bi_ftype_name(bi_field_kind_t t) {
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

const char *bi_fmt_name(bi_fmt_t f) {
    switch (f) {
        case BI_FMT_HEX:   return "hex";
        case BI_FMT_DEC:   return "dec";
        case BI_FMT_BIN:   return "bin";
        case BI_FMT_ASCII: return "ascii";
        default:           return "default";
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int bi_parse_hex_bytes(const char *s, bi_bbuf_t *out) {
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
        bi_bb_push(out, &b, 1);
    }
    return 0;
}

static int parse_mac(const char *s, uint8_t out[6]) {
    memset(out, 0, 6);
    if (s == NULL || s[0] == '\0') return 0;
    bi_bbuf_t tmp;
    bi_bb_init(&tmp);
    int rc = bi_parse_hex_bytes(s, &tmp);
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

static void write_int(bi_bbuf_t *bb, uint64_t v, size_t width, int big_endian) {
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
    bi_bb_push(bb, tmp, width);
}

int bi_encode_value(const bi_stmt_t *st,
                    int big_endian,
                    const char *val,
                    bi_bbuf_t *out,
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
                             (unsigned long long)v, bi_ftype_name(st->ftype), st->name, (unsigned long long)max_v);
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
                             (long long)sv, bi_ftype_name(st->ftype), st->name);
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
            bi_bb_push(out, mac, 6);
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
            bi_bb_push(out, addr, 4);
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
            bi_bb_push(out, addr, 16);
            return 0;
        }
        case BI_FT_ASCII: {
            size_t fixed = (st->has_len_expr && st->len_expr.has_literal)
                               ? (size_t)st->len_expr.literal : 0;
            size_t slen = (val != NULL) ? strlen(val) : 0;
            if (fixed > 0) {
                size_t copy = (slen < fixed) ? slen : fixed;
                bi_bb_push(out, (const uint8_t *)val, copy);
                if (fixed > copy) bi_bb_push_zeros(out, fixed - copy);
            } else if (slen > 0) {
                bi_bb_push(out, (const uint8_t *)val, slen);
            }
            return 0;
        }
        case BI_FT_BYTES: {
            size_t fixed = (st->has_len_expr && st->len_expr.has_literal)
                               ? (size_t)st->len_expr.literal : 0;
            bi_bbuf_t tmp;
            bi_bb_init(&tmp);
            if (val != NULL && val[0] != '\0' && bi_parse_hex_bytes(val, &tmp) != 0) {
                free(tmp.data);
                if (errbuf && errbuf_size > 0) {
                    snprintf(errbuf, errbuf_size, "invalid hex bytes for '%s': '%s'", st->name, val);
                }
                return -1;
            }
            if (fixed > 0) {
                size_t copy = (tmp.len < fixed) ? tmp.len : fixed;
                bi_bb_push(out, tmp.data, copy);
                if (fixed > copy) bi_bb_push_zeros(out, fixed - copy);
            } else if (tmp.len > 0) {
                bi_bb_push(out, tmp.data, tmp.len);
            }
            free(tmp.data);
            return 0;
        }
        case BI_FT_REST: {
            if (val != NULL && val[0] != '\0') {
                if (st->fmt == BI_FMT_ASCII) {
                    bi_bb_push(out, (const uint8_t *)val, strlen(val));
                } else if (bi_parse_hex_bytes(val, out) != 0) {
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
