#include "bedins_ast.h"

#include <stdio.h>
#include <string.h>

void bi_var_set_num(bi_rt_ctx_t *ctx, const char *name, uint64_t val, const char *str_val) {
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
        bi_rt_var_t *v = &ctx->vars[ctx->var_count++];
        snprintf(v->name, sizeof(v->name), "%s", name);
        v->is_str = 0;
        v->num = val;
        snprintf(v->str, sizeof(v->str), "%s", str_val ? str_val : "");
    }
}

void bi_var_set_str(bi_rt_ctx_t *ctx, const char *name, const char *val) {
    for (size_t i = 0; i < ctx->var_count; i++) {
        if (strcmp(ctx->vars[i].name, name) == 0) {
            ctx->vars[i].is_str = 1;
            ctx->vars[i].num = 0;
            snprintf(ctx->vars[i].str, sizeof(ctx->vars[i].str), "%s", val ? val : "");
            return;
        }
    }
    if (ctx->var_count < BI_MAX_VARS) {
        bi_rt_var_t *v = &ctx->vars[ctx->var_count++];
        snprintf(v->name, sizeof(v->name), "%s", name);
        v->is_str = 1;
        v->num = 0;
        snprintf(v->str, sizeof(v->str), "%s", val ? val : "");
    }
}

const bi_rt_var_t *bi_var_find(const bi_rt_ctx_t *ctx, const char *name) {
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

uint64_t bi_get_num_var(const bi_rt_ctx_t *ctx, const char *name) {
    if (strcmp(name, "avail") == 0) {
        return (ctx->len > ctx->offset) ? (uint64_t)(ctx->len - ctx->offset) : 0;
    }
    if (strcmp(name, "offset") == 0) {
        return (uint64_t)ctx->offset;
    }
    if (strcmp(name, "len") == 0) {
        return (uint64_t)ctx->len;
    }
    const bi_rt_var_t *v = bi_var_find(ctx, name);
    return (v != NULL) ? v->num : 0;
}

uint64_t bi_eval_expr(const bi_rt_ctx_t *ctx, const bi_expr_t *ex) {
    if (ex->has_literal) return ex->literal;
    uint64_t lhs = bi_get_num_var(ctx, ex->var);
    if (!ex->has_op) return lhs;
    uint64_t rhs = (ex->rhs_var[0] != '\0') ? bi_get_num_var(ctx, ex->rhs_var) : (uint64_t)ex->rhs;
    switch (ex->op) {
        case '+': return lhs + rhs;
        case '-': return (lhs >= rhs) ? (lhs - rhs) : 0;
        case '*': return lhs * rhs;
        case '/': return (rhs != 0) ? (lhs / rhs) : 0;
        case '&': return lhs & rhs;
        default:  return lhs;
    }
}

int bi_match_bytes_cond(const uint8_t *data, size_t len, size_t base_off,
                        size_t byte_off, size_t byte_len,
                        const uint8_t *pat, size_t pat_len) {
    size_t use_len = (byte_len > 0) ? byte_len : pat_len;
    if (use_len != pat_len) return 0;
    size_t pos = base_off + byte_off;
    if (pos + use_len > len) return 0;
    return memcmp(data + pos, pat, use_len) == 0;
}

int bi_eval_cond(const bi_rt_ctx_t *ctx, const bi_cond_t *c) {
    if (c->op == BI_OP_BYTES_EQ || c->op == BI_OP_ASCII_EQ) {
        return bi_match_bytes_cond(ctx->data, ctx->len, ctx->offset,
                                   c->byte_off, c->byte_len, c->pattern, c->pattern_len);
    }
    if (c->op == BI_OP_BYTES_NE || c->op == BI_OP_ASCII_NE) {
        return !bi_match_bytes_cond(ctx->data, ctx->len, ctx->offset,
                                    c->byte_off, c->byte_len, c->pattern, c->pattern_len);
    }
    if (c->is_string) {
        const bi_rt_var_t *v = bi_var_find(ctx, c->key);
        const char *actual = (v != NULL) ? v->str : "";
        int eq = (strcmp(actual, c->str_val) == 0);
        return (c->op == BI_OP_NE) ? !eq : eq;
    }

    uint64_t actual = bi_get_num_var(ctx, c->key);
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

void bi_render_summary(const bi_rt_ctx_t *ctx, const char *tmpl, char *out, size_t out_size) {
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
                const bi_rt_var_t *v = bi_var_find(ctx, key);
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
