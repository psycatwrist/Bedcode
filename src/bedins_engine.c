#define _DEFAULT_SOURCE

#include "bedins_ast.h"
#include "decode_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---------------- Small dynamic buffer for JSON output ---------------- */

typedef struct jbuf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} jbuf_t;

static void jb_init(jbuf_t *jb) {
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
    jb->oom = 0;
}

static int jb_reserve(jbuf_t *jb, size_t extra) {
    if (jb->oom) return 0;
    size_t need = jb->len + extra + 1;
    if (need <= jb->cap) return 1;
    size_t ncap = (jb->cap == 0) ? 1024 : jb->cap;
    while (ncap < need) ncap *= 2;
    char *nd = realloc(jb->data, ncap);
    if (nd == NULL) {
        jb->oom = 1;
        return 0;
    }
    jb->data = nd;
    jb->cap = ncap;
    return 1;
}

static void jb_mem(jbuf_t *jb, const char *s, size_t n) {
    if (n == 0 || !jb_reserve(jb, n)) return;
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

static void jb_str(jbuf_t *jb, const char *s) {
    if (s != NULL) jb_mem(jb, s, strlen(s));
}

static void jb_ch(jbuf_t *jb, char c) {
    jb_mem(jb, &c, 1);
}

static void jb_fmt(jbuf_t *jb, const char *fmt, ...) {
    if (jb->oom) return;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (n < 0 || !jb_reserve(jb, (size_t)n)) return;
    va_start(args, fmt);
    vsnprintf(jb->data + jb->len, (size_t)n + 1, fmt, args);
    va_end(args);
    jb->len += (size_t)n;
}

static void jb_json_str(jbuf_t *jb, const char *s) {
    jb_ch(jb, '"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            switch (*p) {
                case '"':  jb_str(jb, "\\\""); break;
                case '\\': jb_str(jb, "\\\\"); break;
                case '\b': jb_str(jb, "\\b"); break;
                case '\f': jb_str(jb, "\\f"); break;
                case '\n': jb_str(jb, "\\n"); break;
                case '\r': jb_str(jb, "\\r"); break;
                case '\t': jb_str(jb, "\\t"); break;
                default:
                    if (*p < 0x20) jb_fmt(jb, "\\u%04x", *p);
                    else jb_ch(jb, (char)*p);
                    break;
            }
        }
    }
    jb_ch(jb, '"');
}

/* ---------------- Runtime Variables & Node Tree ---------------- */

#define BI_MAX_VARS  64
#define BI_MAX_DEPTH 8

typedef struct rt_var {
    char name[BI_IDENT_LEN];
    int is_str;
    uint64_t num;
    char str[128];
} rt_var_t;

typedef struct rt_field {
    char key[BI_IDENT_LEN];
    char label[BI_LABEL_LEN];
    char value[160];
    size_t offset;
    size_t length;
} rt_field_t;

typedef struct rt_node rt_node_t;
struct rt_node {
    uint32_t bedcode_id;
    char name[BI_LABEL_LEN];
    char layer[BI_IDENT_LEN];
    char source[BI_PATH_LEN];
    size_t offset;
    size_t length;

    rt_field_t *fields;
    size_t field_count;
    size_t field_cap;

    rt_node_t **children;
    size_t child_count;
    size_t child_cap;
};

typedef struct rt_ctx {
    const bedins_engine_t *engine;
    const uint8_t *data;
    size_t len;
    size_t offset;
    int big_endian;
    int truncated;
    int depth;

    rt_var_t vars[BI_MAX_VARS];
    size_t var_count;

    uint32_t highest_id;
    uint32_t stack_ids[BEDINS_MAX_STACK_IDS];
    size_t stack_id_count;

    char highest_proto[BI_IDENT_LEN];
    char summary[256];
} rt_ctx_t;

static void rt_node_free(rt_node_t *n) {
    if (n == NULL) return;
    free(n->fields);
    for (size_t i = 0; i < n->child_count; i++) {
        rt_node_free(n->children[i]);
    }
    free(n->children);
    free(n);
}

static rt_node_t *rt_node_new(const char *name, const char *layer, const char *source, size_t offset) {
    rt_node_t *n = calloc(1, sizeof(*n));
    if (n == NULL) return NULL;
    snprintf(n->name, sizeof(n->name), "%s", name ? name : "");
    snprintf(n->layer, sizeof(n->layer), "%s", layer ? layer : "");
    snprintf(n->source, sizeof(n->source), "%s", source ? source : "");
    n->offset = offset;
    return n;
}

static void rt_node_add_field(rt_node_t *n, const char *key, const char *label,
                              const char *val, size_t off, size_t len) {
    if (n->field_count >= n->field_cap) {
        size_t ncap = (n->field_cap == 0) ? 12 : n->field_cap * 2;
        rt_field_t *nf = realloc(n->fields, ncap * sizeof(*nf));
        if (nf == NULL) return;
        n->fields = nf;
        n->field_cap = ncap;
    }
    rt_field_t *f = &n->fields[n->field_count++];
    snprintf(f->key, sizeof(f->key), "%s", key ? key : "");
    snprintf(f->label, sizeof(f->label), "%s", label ? label : "");
    snprintf(f->value, sizeof(f->value), "%s", val ? val : "");
    f->offset = off;
    f->length = len;
}

static void rt_node_add_child(rt_node_t *parent, rt_node_t *child) {
    if (parent->child_count >= parent->child_cap) {
        size_t ncap = (parent->child_cap == 0) ? 4 : parent->child_cap * 2;
        rt_node_t **nc = realloc(parent->children, ncap * sizeof(*nc));
        if (nc == NULL) {
            rt_node_free(child);
            return;
        }
        parent->children = nc;
        parent->child_cap = ncap;
    }
    parent->children[parent->child_count++] = child;
}

static void var_set_num(rt_ctx_t *ctx, const char *name, uint64_t val, const char *str_val) {
    for (size_t i = 0; i < ctx->var_count; i++) {
        if (strcmp(ctx->vars[i].name, name) == 0) {
            ctx->vars[i].is_str = 0;
            ctx->vars[i].num = val;
            if (str_val != NULL) {
                snprintf(ctx->vars[i].str, sizeof(ctx->vars[i].str), "%s", str_val);
            }
            return;
        }
    }
    if (ctx->var_count < BI_MAX_VARS) {
        rt_var_t *v = &ctx->vars[ctx->var_count++];
        snprintf(v->name, sizeof(v->name), "%s", name);
        v->is_str = 0;
        v->num = val;
        snprintf(v->str, sizeof(v->str), "%s", str_val ? str_val : "");
    }
}

static void var_set_str(rt_ctx_t *ctx, const char *name, const char *val) {
    for (size_t i = 0; i < ctx->var_count; i++) {
        if (strcmp(ctx->vars[i].name, name) == 0) {
            ctx->vars[i].is_str = 1;
            ctx->vars[i].num = 0;
            snprintf(ctx->vars[i].str, sizeof(ctx->vars[i].str), "%s", val ? val : "");
            return;
        }
    }
    if (ctx->var_count < BI_MAX_VARS) {
        rt_var_t *v = &ctx->vars[ctx->var_count++];
        snprintf(v->name, sizeof(v->name), "%s", name);
        v->is_str = 1;
        v->num = 0;
        snprintf(v->str, sizeof(v->str), "%s", val ? val : "");
    }
}

static const rt_var_t *var_find(const rt_ctx_t *ctx, const char *name) {
    if (strcmp(name, "avail") == 0) {
        return NULL; /* handled dynamically */
    }
    for (size_t i = 0; i < ctx->var_count; i++) {
        if (strcmp(ctx->vars[i].name, name) == 0) {
            return &ctx->vars[i];
        }
    }
    return NULL;
}

static uint64_t get_num_var(const rt_ctx_t *ctx, const char *name) {
    if (strcmp(name, "avail") == 0) {
        return (ctx->len > ctx->offset) ? (uint64_t)(ctx->len - ctx->offset) : 0;
    }
    if (strcmp(name, "offset") == 0) {
        return (uint64_t)ctx->offset;
    }
    if (strcmp(name, "len") == 0) {
        return (uint64_t)ctx->len;
    }
    const rt_var_t *v = var_find(ctx, name);
    return (v != NULL) ? v->num : 0;
}

static uint64_t eval_expr(const rt_ctx_t *ctx, const bi_expr_t *ex) {
    if (ex->has_literal) return ex->literal;
    uint64_t lhs = get_num_var(ctx, ex->var);
    if (!ex->has_op) return lhs;
    uint64_t rhs = (ex->rhs_var[0] != '\0') ? get_num_var(ctx, ex->rhs_var) : (uint64_t)ex->rhs;
    switch (ex->op) {
        case '+': return lhs + rhs;
        case '-': return (lhs >= rhs) ? (lhs - rhs) : 0;
        case '*': return lhs * rhs;
        case '/': return (rhs != 0) ? (lhs / rhs) : 0;
        case '&': return lhs & rhs;
        default:  return lhs;
    }
}

static int match_bytes_cond(const uint8_t *data, size_t len, size_t base_off,
                            size_t byte_off, size_t byte_len,
                            const uint8_t *pat, size_t pat_len) {
    size_t use_len = (byte_len > 0) ? byte_len : pat_len;
    if (use_len != pat_len) return 0;
    size_t pos = base_off + byte_off;
    if (pos + use_len > len) return 0;
    return memcmp(data + pos, pat, use_len) == 0;
}

static int eval_cond(const rt_ctx_t *ctx, const bi_cond_t *c) {
    if (c->op == BI_OP_BYTES_EQ || c->op == BI_OP_ASCII_EQ) {
        return match_bytes_cond(ctx->data, ctx->len, ctx->offset,
                                c->byte_off, c->byte_len, c->pattern, c->pattern_len);
    }
    if (c->op == BI_OP_BYTES_NE || c->op == BI_OP_ASCII_NE) {
        return !match_bytes_cond(ctx->data, ctx->len, ctx->offset,
                                 c->byte_off, c->byte_len, c->pattern, c->pattern_len);
    }
    if (c->is_string) {
        const rt_var_t *v = var_find(ctx, c->key);
        const char *actual = (v != NULL) ? v->str : "";
        int eq = (strcmp(actual, c->str_val) == 0);
        return (c->op == BI_OP_NE) ? !eq : eq;
    }

    uint64_t actual = get_num_var(ctx, c->key);
    switch (c->op) {
        case BI_OP_EQ:     return actual == c->num_val;
        case BI_OP_NE:     return actual != c->num_val;
        case BI_OP_LT:     return actual <  c->num_val;
        case BI_OP_LE:     return actual <= c->num_val;
        case BI_OP_GT:     return actual >  c->num_val;
        case BI_OP_GE:     return actual >= c->num_val;
        case BI_OP_BIT_NZ: return (actual & c->mask) != 0;
        case BI_OP_BIT_Z:  return (actual & c->mask) == 0;
        default:           return 0;
    }
}

static void render_summary(const rt_ctx_t *ctx, const char *tmpl, char *out, size_t out_size) {
    size_t op = 0;
    for (size_t i = 0; tmpl[i] != '\0' && op + 1 < out_size; i++) {
        if (tmpl[i] == '{') {
            const char *end = strchr(tmpl + i + 1, '}');
            if (end != NULL) {
                char key[BI_IDENT_LEN];
                size_t klen = (size_t)(end - (tmpl + i + 1));
                if (klen >= sizeof(key)) klen = sizeof(key) - 1;
                memcpy(key, tmpl + i + 1, klen);
                key[klen] = '\0';
                const rt_var_t *v = var_find(ctx, key);
                const char *rep = (v != NULL) ? v->str : "";
                int w = snprintf(out + op, out_size - op, "%s", rep);
                if (w > 0) op += (size_t)w;
                if (op >= out_size) op = out_size - 1;
                i = (size_t)(end - tmpl);
                continue;
            }
        }
        out[op++] = tmpl[i];
    }
    out[op] = '\0';
}

/* ---------------- Dispatch Index Lookup ---------------- */

static int index_lookup_bytes(const bedins_engine_t *eng,
                              const uint8_t *data,
                              size_t len,
                              size_t base_off,
                              size_t *out_file_idx,
                              size_t *out_proto_idx) {
    for (size_t i = 0; i < eng->index_count; i++) {
        const bi_index_entry_t *e = &eng->index[i];
        if (e->op != BI_OP_BYTES_EQ && e->op != BI_OP_ASCII_EQ) continue;
        if (match_bytes_cond(data, len, base_off,
                             e->byte_off, e->byte_len, e->pattern, e->pattern_len)) {
            *out_file_idx = e->file_idx;
            *out_proto_idx = e->proto_idx;
            return 1;
        }
    }
    return 0;
}

static int index_lookup(const bedins_engine_t *eng,
                        const char *key,
                        int is_string,
                        uint64_t num_val,
                        const char *str_val,
                        size_t *out_file_idx,
                        size_t *out_proto_idx) {
    for (size_t i = 0; i < eng->index_count; i++) {
        const bi_index_entry_t *e = &eng->index[i];
        if (strcmp(e->cond_key, key) != 0) continue;
        if (e->op != BI_OP_EQ) continue;
        if (e->is_string != is_string) continue;
        if (is_string) {
            if (strcmp(e->str_val, str_val) != 0) continue;
        } else {
            if (e->num_val != num_val) continue;
        }
        *out_file_idx = e->file_idx;
        *out_proto_idx = e->proto_idx;
        return 1;
    }
    return 0;
}

static void format_int_value(const bi_stmt_t *st, uint64_t val, int is_signed,
                             int64_t sval, char *out, size_t out_size) {
    if (st->flag_count > 0) {
        size_t pos = 0;
        out[0] = '\0';
        for (size_t i = 0; i < st->flag_count; i++) {
            if ((val & st->flags[i].key) != 0) {
                int w = snprintf(out + pos, out_size - pos, "%s%s",
                                 (pos > 0) ? ", " : "", st->flags[i].label);
                if (w > 0) pos += (size_t)w;
                if (pos >= out_size) break;
            }
        }
        if (pos == 0) snprintf(out, out_size, "None (0x%llx)", (unsigned long long)val);
        return;
    }
    if (st->enum_count > 0) {
        for (size_t i = 0; i < st->enum_count; i++) {
            if (st->enums[i].key == val) {
                snprintf(out, out_size, "%s (%llu)",
                         st->enums[i].label, (unsigned long long)val);
                return;
            }
        }
    }
    if (st->fmt == BI_FMT_HEX) {
        if (st->ftype == BI_FT_U8) snprintf(out, out_size, "0x%02llx", (unsigned long long)val);
        else if (st->ftype == BI_FT_U16) snprintf(out, out_size, "0x%04llx", (unsigned long long)val);
        else if (st->ftype == BI_FT_U32) snprintf(out, out_size, "0x%08llx", (unsigned long long)val);
        else snprintf(out, out_size, "0x%llx", (unsigned long long)val);
    } else if (st->fmt == BI_FMT_BIN) {
        int bits = (st->ftype == BI_FT_U8) ? 8 : (st->ftype == BI_FT_U16) ? 16 : 32;
        size_t p = 0;
        for (int b = bits - 1; b >= 0 && p + 1 < out_size; b--) {
            out[p++] = ((val >> b) & 1u) ? '1' : '0';
        }
        out[p] = '\0';
    } else if (is_signed) {
        snprintf(out, out_size, "%lld", (long long)sval);
    } else {
        snprintf(out, out_size, "%llu", (unsigned long long)val);
    }
}

static void exec_protocol(rt_ctx_t *ctx, size_t file_idx, size_t proto_idx, rt_node_t *parent);

static void exec_block(rt_ctx_t *ctx, const bi_block_t *blk, rt_node_t *node,
                       const char *source_path) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];

        if (st->kind == BI_STMT_SKIP) {
            size_t n = (size_t)eval_expr(ctx, &st->move_expr);
            ctx->offset = (ctx->offset + n <= ctx->len) ? (ctx->offset + n) : ctx->len;
            continue;
        }
        if (st->kind == BI_STMT_SEEK) {
            size_t target = (size_t)eval_expr(ctx, &st->move_expr);
            ctx->offset = (target <= ctx->len) ? target : ctx->len;
            continue;
        }
        if (st->kind == BI_STMT_IF) {
            if (eval_cond(ctx, &st->cond)) {
                exec_block(ctx, &st->then_body, node, source_path);
            } else if (st->else_body.count > 0) {
                exec_block(ctx, &st->else_body, node, source_path);
            }
            continue;
        }
        if (st->kind == BI_STMT_WHILE) {
            for (int iter = 0; iter < 64 && eval_cond(ctx, &st->cond); iter++) {
                size_t before = ctx->offset;
                exec_block(ctx, &st->then_body, node, source_path);
                if (ctx->offset <= before) break; /* safety: prevent infinite loops */
            }
            continue;
        }
        if (st->kind == BI_STMT_GROUP) {
            size_t gstart = ctx->offset;
            rt_node_t *child = rt_node_new(st->group_name, st->group_name, source_path, gstart);
            if (child != NULL) {
                exec_block(ctx, &st->group_body, child, source_path);
                child->length = (ctx->offset >= gstart) ? (ctx->offset - gstart) : 0;
                rt_node_add_child(node, child);
            }
            continue;
        }
        if (st->kind == BI_STMT_NEXT) {
            if (ctx->depth >= BI_MAX_DEPTH) continue;
            size_t fidx = 0, pidx = 0;
            if (strcmp(st->next_key, "bytes") == 0) {
                if (index_lookup_bytes(ctx->engine, ctx->data, ctx->len, ctx->offset, &fidx, &pidx)) {
                    exec_protocol(ctx, fidx, pidx, node);
                }
                continue;
            }
            uint64_t val = eval_expr(ctx, &st->next_expr);
            var_set_num(ctx, st->next_key, val, NULL);
            if (index_lookup(ctx->engine, st->next_key, 0, val, "", &fidx, &pidx)) {
                exec_protocol(ctx, fidx, pidx, node);
            } else if (strcmp(st->next_key, "port") == 0) {
                /* For server replies (e.g. DNS 53->ephemeral, NTP 123->ephemeral), try src_port. */
                uint64_t sport = get_num_var(ctx, "src_port");
                if (sport != 0 && sport != val &&
                    index_lookup(ctx->engine, "port", 0, sport, "", &fidx, &pidx)) {
                    exec_protocol(ctx, fidx, pidx, node);
                } else if (index_lookup_bytes(ctx->engine, ctx->data, ctx->len, ctx->offset, &fidx, &pidx)) {
                    /* Fall back to byte/hex/ASCII magic rules for payload (e.g. HTTP, SSH, TLS). */
                    exec_protocol(ctx, fidx, pidx, node);
                }
            }
            continue;
        }

        /* BI_STMT_FIELD */
        size_t foff = ctx->offset;
        size_t flen = 0;
        char val_str[160];
        val_str[0] = '\0';

        if (st->ftype == BI_FT_BITS) {
            uint64_t src = get_num_var(ctx, st->val_expr.var);
            uint64_t mask = (st->bit_width >= 64) ? ~0ULL : ((1ULL << st->bit_width) - 1ULL);
            uint64_t val = (src >> st->bit_shift) & mask;
            format_int_value(st, val, 0, 0, val_str, sizeof(val_str));
            var_set_num(ctx, st->name, val, val_str);
            rt_node_add_field(node, st->name, st->label, val_str, foff, 0);
            continue;
        }
        if (st->ftype == BI_FT_EXPR) {
            uint64_t val = eval_expr(ctx, &st->val_expr);
            format_int_value(st, val, 0, 0, val_str, sizeof(val_str));
            var_set_num(ctx, st->name, val, val_str);
            rt_node_add_field(node, st->name, st->label, val_str, foff, 0);
            continue;
        }

        switch (st->ftype) {
            case BI_FT_U8:
            case BI_FT_I8:
                flen = 1; break;
            case BI_FT_U16:
            case BI_FT_I16:
                flen = 2; break;
            case BI_FT_U32:
            case BI_FT_I32:
            case BI_FT_IPV4:
                flen = 4; break;
            case BI_FT_U64:
                flen = 8; break;
            case BI_FT_MAC:
                flen = 6; break;
            case BI_FT_IPV6:
                flen = 16; break;
            case BI_FT_BYTES:
            case BI_FT_ASCII:
                flen = st->has_len_expr ? (size_t)eval_expr(ctx, &st->len_expr) : 1;
                break;
            case BI_FT_REST:
                flen = (ctx->len > ctx->offset) ? (ctx->len - ctx->offset) : 0;
                break;
            default:
                flen = 0; break;
        }

        if (foff + flen > ctx->len) {
            ctx->truncated = 1;
            rt_node_add_field(node, st->name, st->label, "<truncated>", foff,
                              (ctx->len > foff) ? (ctx->len - foff) : 0);
            ctx->offset = ctx->len;
            return;
        }

        const uint8_t *p = ctx->data + foff;
        switch (st->ftype) {
            case BI_FT_U8: {
                uint64_t v = p[0];
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I8: {
                int64_t sv = (int8_t)p[0];
                format_int_value(st, (uint64_t)(uint8_t)p[0], 1, sv, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U16: {
                uint64_t v = ctx->big_endian ? bedcode_read_u16(p) : bedcode_read_u16_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I16: {
                uint16_t raw = ctx->big_endian ? bedcode_read_u16(p) : bedcode_read_u16_le(p);
                int64_t sv = (int16_t)raw;
                format_int_value(st, raw, 1, sv, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U32: {
                uint64_t v = ctx->big_endian ? bedcode_read_u32(p) : bedcode_read_u32_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I32: {
                uint32_t raw = ctx->big_endian ? bedcode_read_u32(p) : bedcode_read_u32_le(p);
                int64_t sv = (int32_t)raw;
                format_int_value(st, raw, 1, sv, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U64: {
                uint64_t v = ctx->big_endian ? bedcode_read_u64(p) : bedcode_read_u64_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_MAC:
                bedcode_format_mac(p, val_str, sizeof(val_str));
                var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_IPV4:
                bedcode_format_ipv4(p, val_str, sizeof(val_str));
                var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_IPV6:
                bedcode_format_ipv6(p, val_str, sizeof(val_str));
                var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_ASCII:
                bedcode_format_ascii_safe(p, flen, val_str, sizeof(val_str));
                var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_BYTES:
            case BI_FT_REST: {
                size_t show = (flen < 32) ? flen : 32;
                if (st->fmt == BI_FMT_ASCII) {
                    bedcode_format_ascii_safe(p, show, val_str, sizeof(val_str));
                } else {
                    bedcode_format_hex(p, show, val_str, sizeof(val_str));
                    if (flen > show) {
                        size_t cur = strlen(val_str);
                        snprintf(val_str + cur, sizeof(val_str) - cur, "...");
                    }
                }
                var_set_str(ctx, st->name, val_str);
                break;
            }
            default:
                break;
        }

        rt_node_add_field(node, st->name, st->label, val_str, foff, flen);
        ctx->offset += flen;
    }
}

static void exec_protocol(rt_ctx_t *ctx, size_t file_idx, size_t proto_idx, rt_node_t *parent) {
    const bi_file_t *file = &ctx->engine->files[file_idx];
    const bi_protocol_t *proto = &file->protos[proto_idx];

    int saved_endian = ctx->big_endian;
    ctx->big_endian = proto->big_endian;
    ctx->depth++;

    size_t start_off = ctx->offset;
    rt_node_t *node = rt_node_new(proto->name, proto->layer, file->path, start_off);
    if (node == NULL) {
        ctx->depth--;
        ctx->big_endian = saved_endian;
        return;
    }
    node->bedcode_id = proto->id;

    if (proto->id != 0) {
        ctx->highest_id = proto->id;
        if (ctx->stack_id_count < BEDINS_MAX_STACK_IDS) {
            ctx->stack_ids[ctx->stack_id_count++] = proto->id;
        }
    }

    snprintf(ctx->highest_proto, sizeof(ctx->highest_proto), "%s", proto->layer);
    exec_block(ctx, &proto->body, node, file->path);
    node->length = (ctx->offset >= start_off) ? (ctx->offset - start_off) : 0;

    if (ctx->summary[0] == '\0' && proto->summary_tmpl[0] != '\0') {
        render_summary(ctx, proto->summary_tmpl, ctx->summary, sizeof(ctx->summary));
    }

    rt_node_add_child(parent, node);
    ctx->depth--;
    ctx->big_endian = saved_endian;
}

static void emit_node_json(const rt_node_t *n, jbuf_t *jb) {
    jb_fmt(jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)n->bedcode_id);
    jb_json_str(jb, n->name);
    jb_str(jb, ",\"layer\":");
    jb_json_str(jb, n->layer);
    jb_str(jb, ",\"source\":");
    jb_json_str(jb, n->source);
    jb_fmt(jb, ",\"offset\":%zu,\"length\":%zu,\"fields\":[", n->offset, n->length);
    for (size_t i = 0; i < n->field_count; i++) {
        if (i > 0) jb_ch(jb, ',');
        const rt_field_t *f = &n->fields[i];
        jb_str(jb, "{\"key\":");
        jb_json_str(jb, f->key);
        jb_str(jb, ",\"label\":");
        jb_json_str(jb, f->label);
        jb_str(jb, ",\"value\":");
        jb_json_str(jb, f->value);
        jb_fmt(jb, ",\"offset\":%zu,\"length\":%zu}", f->offset, f->length);
    }
    jb_str(jb, "],\"children\":[");
    for (size_t i = 0; i < n->child_count; i++) {
        if (i > 0) jb_ch(jb, ',');
        emit_node_json(n->children[i], jb);
    }
    jb_str(jb, "]}");
}

/* ---------------- Remote Fetch / Save / Sync Helpers ---------------- */

#define BI_MAX_FETCH_DEPTH 4

static int is_valid_fetch_url(const char *url) {
    if (url == NULL) return 0;
    size_t len = strlen(url);
    if (len < 10 || len >= BI_URL_LEN) return 0;
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        return 0;
    }
    const char *host = (url[4] == 's') ? (url + 8) : (url + 7);
    if (*host == '\0' || *host == '/' || *host == '?') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int is_valid_fetch_dest(const char *dest) {
    if (dest == NULL) return 0;
    size_t len = strlen(dest);
    if (len <= 7 || len >= BI_PATH_LEN) return 0;
    if (dest[0] == '/' || dest[0] == '-' || dest[0] == '\\') return 0;
    if (strcmp(dest + len - 7, ".bedins") != 0) return 0;

    const char *seg_start = dest;
    for (size_t i = 0; i <= len; i++) {
        char c = dest[i];
        if (c == '/' || c == '\0') {
            size_t slen = (size_t)((dest + i) - seg_start);
            if (slen == 0) return 0; /* empty segment or trailing slash */
            if (slen == 1 && seg_start[0] == '.') return 0;
            if (slen == 2 && seg_start[0] == '.' && seg_start[1] == '.') return 0;
            seg_start = dest + i + 1;
            continue;
        }
        unsigned char uc = (unsigned char)c;
        if (!((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
              (uc >= '0' && uc <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int mkdir_p(const char *dir_path) {
    if (dir_path == NULL || dir_path[0] == '\0') return 0;
    char tmp[BI_PATH_LEN * 2];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir_path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;

    size_t start = (tmp[0] == '/') ? 1 : 0;
    for (char *p = tmp + start; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int mkdir_p_parent(const char *file_path) {
    char parent[BI_PATH_LEN * 2];
    int n = snprintf(parent, sizeof(parent), "%s", file_path);
    if (n < 0 || (size_t)n >= sizeof(parent)) return -1;
    char *slash = strrchr(parent, '/');
    if (slash == NULL) return 0;
    if (slash == parent) return 0;
    *slash = '\0';
    return mkdir_p(parent);
}

static void dirname_into(const char *path, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) return;
    if (path == NULL || path[0] == '\0') {
        snprintf(out, out_size, ".");
        return;
    }
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        snprintf(out, out_size, ".");
        return;
    }
    size_t len = (size_t)(slash - path);
    if (len == 0) {
        snprintf(out, out_size, "/");
        return;
    }
    if (len >= out_size) len = out_size - 1;
    memcpy(out, path, len);
    out[len] = '\0';
}

static int file_already_loaded(const bedins_engine_t *engine, const char *path) {
    for (size_t i = 0; i < engine->file_count; i++) {
        if (strcmp(engine->files[i].path, path) == 0) {
            return 1;
        }
    }
    return 0;
}

static int download_file_atomic(const char *url,
                                const char *dest_path,
                                char *errbuf,
                                size_t errbuf_size) {
    if (mkdir_p_parent(dest_path) != 0) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to create parent directory for '%s': %s",
                     dest_path, strerror(errno));
        }
        return -1;
    }

    char tmp_path[BI_PATH_LEN * 2 + 32];
    int tw = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", dest_path, (long)getpid());
    if (tw < 0 || (size_t)tw >= sizeof(tmp_path)) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "destination path too long");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "fork failed for download: %s", strerror(errno));
        }
        return -1;
    }
    if (pid == 0) {
        /* Execute curl directly without a shell; restrict protocols to http/https only. */
        char *args[] = {
            "curl",
            "-fsSL",
            "--max-time", "30",
            "--max-filesize", "4194304",
            "--proto", "=http,https",
            "--output", tmp_path,
            "--",
            (char *)url,
            NULL
        };
        execvp("curl", args);
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            unlink(tmp_path);
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "waitpid failed");
            return -1;
        }
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            if (code == 127) {
                snprintf(errbuf, errbuf_size, "'curl' is not installed (required for .bedins download)");
            } else {
                snprintf(errbuf, errbuf_size, "failed to download '%s' (curl exit %d)", url, code);
            }
        }
        return -1;
    }

    struct stat st;
    if (stat(tmp_path, &st) != 0 || st.st_size <= 0) {
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "downloaded file from '%s' is empty", url);
        }
        return -1;
    }

    if (rename(tmp_path, dest_path) != 0) {
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to save '%s': %s", dest_path, strerror(errno));
        }
        return -1;
    }

    return 0;
}

static int execute_fetches(bedins_engine_t *engine,
                           const char *manifest_path,
                           const bi_fetch_t *fetches,
                           size_t fetch_count,
                           char *errbuf,
                           size_t errbuf_size) {
    if (fetch_count == 0) return 0;

    /* Always validate all fetch directives up front (even if fetch execution is disabled). */
    for (size_t i = 0; i < fetch_count; i++) {
        if (!is_valid_fetch_url(fetches[i].url)) {
            if (errbuf && errbuf_size > 0) {
                snprintf(errbuf, errbuf_size, "%s: invalid download URL '%s' (http:// or https:// only)",
                         manifest_path, fetches[i].url);
            }
            return -1;
        }
        if (!is_valid_fetch_dest(fetches[i].dest)) {
            if (errbuf && errbuf_size > 0) {
                snprintf(errbuf, errbuf_size,
                         "%s: invalid save path '%s' (must be safe relative *.bedins path)",
                         manifest_path, fetches[i].dest);
            }
            return -1;
        }
    }

    if (!engine->fetch_enabled) return 0;
    if (engine->fetch_depth >= BI_MAX_FETCH_DEPTH) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "%s: max nested download depth (%d) exceeded",
                     manifest_path, BI_MAX_FETCH_DEPTH);
        }
        return -1;
    }

    char base[BI_PATH_LEN];
    if (engine->base_dir[0] != '\0') {
        snprintf(base, sizeof(base), "%s", engine->base_dir);
    } else {
        dirname_into(manifest_path, base, sizeof(base));
    }

    for (size_t i = 0; i < fetch_count; i++) {
        char full_dest[BI_PATH_LEN * 2];
        int w = snprintf(full_dest, sizeof(full_dest), "%s/%s", base, fetches[i].dest);
        if (w < 0 || (size_t)w >= sizeof(full_dest)) {
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "destination path too long");
            return -1;
        }

        if (download_file_atomic(fetches[i].url, full_dest, errbuf, errbuf_size) != 0) {
            return -1;
        }
        engine->fetched_count++;

        if (fetches[i].do_sync && !file_already_loaded(engine, full_dest)) {
            engine->fetch_depth++;
            int rc = bedins_add_file(engine, full_dest, errbuf, errbuf_size);
            engine->fetch_depth--;
            if (rc != 0) {
                return -1;
            }
        }
    }
    return 0;
}

/* ---------------- Public API ---------------- */

bedins_engine_t *bedins_create(void) {
    bedins_engine_t *eng = calloc(1, sizeof(bedins_engine_t));
    if (eng != NULL) {
        eng->fetch_enabled = 1;
    }
    return eng;
}

int bedins_set_base_dir(bedins_engine_t *engine, const char *dir_path) {
    if (engine == NULL) return -1;
    if (dir_path == NULL || dir_path[0] == '\0') {
        engine->base_dir[0] = '\0';
        return 0;
    }
    int n = snprintf(engine->base_dir, sizeof(engine->base_dir), "%s", dir_path);
    if (n < 0 || (size_t)n >= sizeof(engine->base_dir)) return -1;
    /* Strip trailing slash unless root "/" */
    size_t len = strlen(engine->base_dir);
    while (len > 1 && engine->base_dir[len - 1] == '/') {
        engine->base_dir[--len] = '\0';
    }
    return 0;
}

void bedins_set_fetch_enabled(bedins_engine_t *engine, int enabled) {
    if (engine != NULL) {
        engine->fetch_enabled = enabled ? 1 : 0;
    }
}

size_t bedins_fetched_count(const bedins_engine_t *engine) {
    return (engine != NULL) ? engine->fetched_count : 0;
}

void bedins_destroy(bedins_engine_t *engine) {
    if (engine == NULL) return;
    for (size_t i = 0; i < engine->file_count; i++) {
        bi_free_file(&engine->files[i]);
    }
    free(engine->files);
    free(engine->index);
    free(engine);
}

int bedins_add_file(bedins_engine_t *engine,
                    const char *file_path,
                    char *errbuf,
                    size_t errbuf_size) {
    if (engine == NULL || file_path == NULL || file_path[0] == '\0') {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "invalid argument");
        }
        return -1;
    }

    bi_file_t parsed;
    if (bi_parse_file(file_path, &parsed, errbuf, errbuf_size) != 0) {
        return -1;
    }

    /* Copy any fetch directives before registering/recursing (realloc safety). */
    bi_fetch_t *fetches_copy = NULL;
    size_t fetch_n = parsed.fetch_count;
    if (fetch_n > 0) {
        fetches_copy = malloc(fetch_n * sizeof(*fetches_copy));
        if (fetches_copy == NULL) {
            bi_free_file(&parsed);
            return -1;
        }
        memcpy(fetches_copy, parsed.fetches, fetch_n * sizeof(*fetches_copy));
    }

    if (engine->file_count >= engine->file_cap) {
        size_t ncap = (engine->file_cap == 0) ? 8 : engine->file_cap * 2;
        bi_file_t *nf = realloc(engine->files, ncap * sizeof(*nf));
        if (nf == NULL) {
            free(fetches_copy);
            bi_free_file(&parsed);
            return -1;
        }
        engine->files = nf;
        engine->file_cap = ncap;
    }

    size_t fidx = engine->file_count++;
    engine->files[fidx] = parsed;

    /* Index every `when` condition from every protocol scheme in this file. */
    for (size_t pi = 0; pi < parsed.proto_count; pi++) {
        const bi_protocol_t *pr = &parsed.protos[pi];
        for (size_t wi = 0; wi < pr->when_count; wi++) {
            const bi_cond_t *c = &pr->whens[wi];
            if (engine->index_count >= engine->index_cap) {
                size_t ncap = (engine->index_cap == 0) ? 16 : engine->index_cap * 2;
                bi_index_entry_t *ni = realloc(engine->index, ncap * sizeof(*ni));
                if (ni == NULL) {
                    free(fetches_copy);
                    return -1;
                }
                engine->index = ni;
                engine->index_cap = ncap;
            }
            bi_index_entry_t *e = &engine->index[engine->index_count++];
            memset(e, 0, sizeof(*e));
            e->bedcode_id = pr->id;
            snprintf(e->cond_key, sizeof(e->cond_key), "%s", c->key);
            e->op = c->op;
            e->is_string = c->is_string;
            e->num_val = c->num_val;
            snprintf(e->str_val, sizeof(e->str_val), "%s", c->str_val);
            e->byte_off = c->byte_off;
            e->byte_len = c->byte_len;
            memcpy(e->pattern, c->pattern, sizeof(e->pattern));
            e->pattern_len = c->pattern_len;
            e->file_idx = fidx;
            e->proto_idx = pi;
        }
    }

    int frc = 0;
    if (fetch_n > 0) {
        frc = execute_fetches(engine, file_path, fetches_copy, fetch_n, errbuf, errbuf_size);
        free(fetches_copy);
    }

    return frc;
}

static int add_dir_recursive(bedins_engine_t *engine,
                             const char *dir_path,
                             int depth,
                             char *errbuf,
                             size_t errbuf_size) {
    if (depth > 8) return 0;
    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to open directory '%s'", dir_path);
        }
        return -1;
    }

    int loaded = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        char full[BI_PATH_LEN];
        int w = snprintf(full, sizeof(full), "%s/%s", dir_path, name);
        if (w < 0 || (size_t)w >= sizeof(full)) {
            continue;
        }

        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            int sub = add_dir_recursive(engine, full, depth + 1, errbuf, errbuf_size);
            if (sub < 0) {
                closedir(dir);
                return -1;
            }
            loaded += sub;
            continue;
        }

        size_t nlen = strlen(name);
        if (nlen <= 7 || strcmp(name + nlen - 7, ".bedins") != 0) {
            continue;
        }
        if (bedins_add_file(engine, full, errbuf, errbuf_size) != 0) {
            closedir(dir);
            return -1;
        }
        loaded++;
    }

    closedir(dir);
    return loaded;
}

int bedins_add_dir(bedins_engine_t *engine,
                   const char *dir_path,
                   char *errbuf,
                   size_t errbuf_size) {
    if (engine == NULL || dir_path == NULL || dir_path[0] == '\0') {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "invalid directory path");
        }
        return -1;
    }
    if (engine->base_dir[0] == '\0') {
        bedins_set_base_dir(engine, dir_path);
    }
    return add_dir_recursive(engine, dir_path, 0, errbuf, errbuf_size);
}

size_t bedins_index_count(const bedins_engine_t *engine) {
    return (engine != NULL) ? engine->index_count : 0;
}

size_t bedins_file_count(const bedins_engine_t *engine) {
    return (engine != NULL) ? engine->file_count : 0;
}

int bedins_index_entry_info(const bedins_engine_t *engine,
                            size_t idx,
                            char *out_cond, size_t cond_sz,
                            char *out_proto, size_t proto_sz,
                            char *out_file, size_t file_sz) {
    if (engine == NULL || idx >= engine->index_count) return -1;
    const bi_index_entry_t *e = &engine->index[idx];
    const bi_file_t *f = &engine->files[e->file_idx];
    const bi_protocol_t *p = &f->protos[e->proto_idx];

    if (out_cond != NULL && cond_sz > 0) {
        if (e->op == BI_OP_BYTES_EQ || e->op == BI_OP_BYTES_NE) {
            char hex[BI_PAT_MAX * 2 + 1];
            bedcode_format_hex(e->pattern, e->pattern_len, hex, sizeof(hex));
            snprintf(out_cond, cond_sz, "bytes[%zu,%zu] %s 0x%s",
                     e->byte_off, e->byte_len,
                     (e->op == BI_OP_BYTES_EQ) ? "==" : "!=", hex);
        } else if (e->op == BI_OP_ASCII_EQ || e->op == BI_OP_ASCII_NE) {
            snprintf(out_cond, cond_sz, "ascii[%zu,%zu] %s \"%s\"",
                     e->byte_off, e->byte_len,
                     (e->op == BI_OP_ASCII_EQ) ? "==" : "!=", e->str_val);
        } else if (e->is_string) {
            snprintf(out_cond, cond_sz, "%s == \"%s\"", e->cond_key, e->str_val);
        } else {
            snprintf(out_cond, cond_sz, "%s == 0x%llx",
                     e->cond_key, (unsigned long long)e->num_val);
        }
    }
    if (out_proto != NULL && proto_sz > 0) {
        snprintf(out_proto, proto_sz, "%s", p->name);
    }
    if (out_file != NULL && file_sz > 0) {
        snprintf(out_file, file_sz, "%s", f->path);
    }
    return 0;
}

uint32_t bedins_index_entry_id(const bedins_engine_t *engine, size_t idx) {
    if (engine == NULL || idx >= engine->index_count) return 0;
    return engine->index[idx].bedcode_id;
}

static void flatten_node(const rt_node_t *n, bedins_parsed_t *out) {
    for (size_t i = 0; i < n->field_count && out->field_count < BEDINS_MAX_FIELDS; i++) {
        bedins_flat_field_t *dst = &out->fields[out->field_count++];
        snprintf(dst->layer, sizeof(dst->layer), "%s", n->layer);
        snprintf(dst->key, sizeof(dst->key), "%s", n->fields[i].key);
        snprintf(dst->value, sizeof(dst->value), "%s", n->fields[i].value);
        dst->offset = n->fields[i].offset;
        dst->length = n->fields[i].length;
    }
    for (size_t i = 0; i < n->child_count; i++) {
        flatten_node(n->children[i], out);
    }
}

int bedins_parse_packet(const bedins_engine_t *engine,
                        const uint8_t *data,
                        size_t len,
                        const char *link_name,
                        bedins_parsed_t *out) {
    if (engine == NULL || data == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    rt_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    ctx.data = data;
    ctx.len = len;
    ctx.big_endian = 1;
    snprintf(ctx.highest_proto, sizeof(ctx.highest_proto), "UNKNOWN");
    var_set_str(&ctx, "link", (link_name != NULL) ? link_name : "UNKNOWN");

    rt_node_t *root = rt_node_new("Frame", "FRAME", "<packet>", 0);
    if (root == NULL) return -1;
    root->length = len;

    size_t fidx = 0, pidx = 0;
    if (link_name != NULL && index_lookup(engine, "link", 1, 0, link_name, &fidx, &pidx)) {
        exec_protocol(&ctx, fidx, pidx, root);
    } else if (index_lookup_bytes(engine, data, len, 0, &fidx, &pidx)) {
        exec_protocol(&ctx, fidx, pidx, root);
    }

    out->bedcode_id = ctx.highest_id;
    out->bedcode_id_count = ctx.stack_id_count;
    memcpy(out->bedcode_ids, ctx.stack_ids, ctx.stack_id_count * sizeof(uint32_t));
    snprintf(out->protocol, sizeof(out->protocol), "%s", ctx.highest_proto);
    snprintf(out->summary, sizeof(out->summary), "%s",
             ctx.summary[0] ? ctx.summary : ctx.highest_proto);
    out->truncated = ctx.truncated;
    flatten_node(root, out);

    rt_node_free(root);
    return 0;
}

int bedins_parse_to_json(const bedins_engine_t *engine,
                         const uint8_t *data,
                         size_t len,
                         const char *link_name,
                         char **out_json,
                         char *errbuf,
                         size_t errbuf_size) {
    if (engine == NULL || data == NULL || out_json == NULL) {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "invalid argument");
        }
        return -1;
    }
    *out_json = NULL;

    rt_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    ctx.data = data;
    ctx.len = len;
    ctx.big_endian = 1;
    snprintf(ctx.highest_proto, sizeof(ctx.highest_proto), "UNKNOWN");
    var_set_str(&ctx, "link", (link_name != NULL) ? link_name : "UNKNOWN");

    rt_node_t *root = rt_node_new("Frame", "FRAME", "<packet>", 0);
    if (root == NULL) return -1;
    root->length = len;

    size_t fidx = 0, pidx = 0;
    if (link_name != NULL && index_lookup(engine, "link", 1, 0, link_name, &fidx, &pidx)) {
        exec_protocol(&ctx, fidx, pidx, root);
    } else if (index_lookup_bytes(engine, data, len, 0, &fidx, &pidx)) {
        exec_protocol(&ctx, fidx, pidx, root);
    }

    jbuf_t jb;
    jb_init(&jb);
    jb_fmt(&jb, "{\"bedcode_id\":%u,\"bedcode_ids\":[", (unsigned)ctx.highest_id);
    for (size_t i = 0; i < ctx.stack_id_count; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_fmt(&jb, "%u", (unsigned)ctx.stack_ids[i]);
    }
    jb_str(&jb, "],\"protocol\":");
    jb_json_str(&jb, ctx.highest_proto);
    jb_fmt(&jb, ",\"length\":%zu,\"truncated\":%s,\"summary\":",
           len, ctx.truncated ? "true" : "false");
    jb_json_str(&jb, ctx.summary[0] ? ctx.summary : ctx.highest_proto);
    jb_str(&jb, ",\"nodes\":[");
    for (size_t i = 0; i < root->child_count; i++) {
        if (i > 0) jb_ch(&jb, ',');
        emit_node_json(root->children[i], &jb);
    }
    jb_str(&jb, "]}");

    rt_node_free(root);

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}
