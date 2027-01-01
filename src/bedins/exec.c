#include "bedins_ast.h"
#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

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

static void exec_block(bi_rt_ctx_t *ctx, const bi_block_t *blk, bi_rt_node_t *node,
                       const char *source_path) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];

        if (st->kind == BI_STMT_SKIP) {
            size_t n = (size_t)bi_eval_expr(ctx, &st->move_expr);
            ctx->offset = (ctx->offset + n <= ctx->len) ? (ctx->offset + n) : ctx->len;
            continue;
        }
        if (st->kind == BI_STMT_SEEK) {
            size_t target = (size_t)bi_eval_expr(ctx, &st->move_expr);
            ctx->offset = (target <= ctx->len) ? target : ctx->len;
            continue;
        }
        if (st->kind == BI_STMT_IF) {
            if (bi_eval_cond(ctx, &st->cond)) {
                exec_block(ctx, &st->then_body, node, source_path);
            } else if (st->else_body.count > 0) {
                exec_block(ctx, &st->else_body, node, source_path);
            }
            continue;
        }
        if (st->kind == BI_STMT_WHILE) {
            for (int iter = 0; iter < 64 && bi_eval_cond(ctx, &st->cond); iter++) {
                size_t before = ctx->offset;
                exec_block(ctx, &st->then_body, node, source_path);
                if (ctx->offset <= before) break; /* safety: prevent infinite loops */
            }
            continue;
        }
        if (st->kind == BI_STMT_GROUP) {
            size_t gstart = ctx->offset;
            bi_rt_node_t *child = bi_rt_node_new(st->group_name, st->group_name, source_path, gstart);
            if (child != NULL) {
                exec_block(ctx, &st->group_body, child, source_path);
                child->length = (ctx->offset >= gstart) ? (ctx->offset - gstart) : 0;
                bi_rt_node_add_child(node, child);
            }
            continue;
        }
        if (st->kind == BI_STMT_NEXT) {
            if (ctx->depth >= BI_MAX_DEPTH) continue;
            size_t fidx = 0, pidx = 0;
            if (strcmp(st->next_key, "bytes") == 0) {
                if (bi_index_lookup_bytes(ctx->engine, ctx->data, ctx->len, ctx->offset, &fidx, &pidx)) {
                    bi_exec_protocol(ctx, fidx, pidx, node);
                }
                continue;
            }
            uint64_t val = bi_eval_expr(ctx, &st->next_expr);
            bi_var_set_num(ctx, st->next_key, val, NULL);
            if (bi_index_lookup(ctx->engine, st->next_key, 0, val, "", &fidx, &pidx)) {
                bi_exec_protocol(ctx, fidx, pidx, node);
            } else if (strcmp(st->next_key, "port") == 0) {
                /* For server replies (e.g. DNS 53->ephemeral, NTP 123->ephemeral), try src_port. */
                uint64_t sport = bi_get_num_var(ctx, "src_port");
                if (sport != 0 && sport != val &&
                    bi_index_lookup(ctx->engine, "port", 0, sport, "", &fidx, &pidx)) {
                    bi_exec_protocol(ctx, fidx, pidx, node);
                } else if (bi_index_lookup_bytes(ctx->engine, ctx->data, ctx->len, ctx->offset, &fidx, &pidx)) {
                    /* Fall back to byte/hex/ASCII magic rules for payload (e.g. HTTP, SSH, TLS). */
                    bi_exec_protocol(ctx, fidx, pidx, node);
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
            uint64_t src = bi_get_num_var(ctx, st->val_expr.var);
            uint64_t mask = (st->bit_width >= 64) ? ~0ULL : ((1ULL << st->bit_width) - 1ULL);
            uint64_t val = (src >> st->bit_shift) & mask;
            format_int_value(st, val, 0, 0, val_str, sizeof(val_str));
            bi_var_set_num(ctx, st->name, val, val_str);
            bi_rt_node_add_field(node, st->name, st->label, val_str, foff, 0);
            continue;
        }
        if (st->ftype == BI_FT_EXPR) {
            uint64_t val = bi_eval_expr(ctx, &st->val_expr);
            format_int_value(st, val, 0, 0, val_str, sizeof(val_str));
            bi_var_set_num(ctx, st->name, val, val_str);
            bi_rt_node_add_field(node, st->name, st->label, val_str, foff, 0);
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
                flen = st->has_len_expr ? (size_t)bi_eval_expr(ctx, &st->len_expr) : 1;
                break;
            case BI_FT_REST:
                flen = (ctx->len > ctx->offset) ? (ctx->len - ctx->offset) : 0;
                break;
            default:
                flen = 0; break;
        }

        if (foff + flen > ctx->len) {
            ctx->truncated = 1;
            bi_rt_node_add_field(node, st->name, st->label, "<truncated>", foff,
                                 (ctx->len > foff) ? (ctx->len - foff) : 0);
            ctx->offset = ctx->len;
            return;
        }

        const uint8_t *p = ctx->data + foff;
        switch (st->ftype) {
            case BI_FT_U8: {
                uint64_t v = p[0];
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I8: {
                int64_t sv = (int8_t)p[0];
                format_int_value(st, (uint64_t)(uint8_t)p[0], 1, sv, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U16: {
                uint64_t v = ctx->big_endian ? bedcode_read_u16(p) : bedcode_read_u16_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I16: {
                uint16_t raw = ctx->big_endian ? bedcode_read_u16(p) : bedcode_read_u16_le(p);
                int64_t sv = (int16_t)raw;
                format_int_value(st, raw, 1, sv, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U32: {
                uint64_t v = ctx->big_endian ? bedcode_read_u32(p) : bedcode_read_u32_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_I32: {
                uint32_t raw = ctx->big_endian ? bedcode_read_u32(p) : bedcode_read_u32_le(p);
                int64_t sv = (int32_t)raw;
                format_int_value(st, raw, 1, sv, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, (uint64_t)sv, val_str);
                break;
            }
            case BI_FT_U64: {
                uint64_t v = ctx->big_endian ? bedcode_read_u64(p) : bedcode_read_u64_le(p);
                format_int_value(st, v, 0, 0, val_str, sizeof(val_str));
                bi_var_set_num(ctx, st->name, v, val_str);
                break;
            }
            case BI_FT_MAC:
                bedcode_format_mac(p, val_str, sizeof(val_str));
                bi_var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_IPV4:
                bedcode_format_ipv4(p, val_str, sizeof(val_str));
                bi_var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_IPV6:
                bedcode_format_ipv6(p, val_str, sizeof(val_str));
                bi_var_set_str(ctx, st->name, val_str);
                break;
            case BI_FT_ASCII:
                bedcode_format_ascii_safe(p, flen, val_str, sizeof(val_str));
                bi_var_set_str(ctx, st->name, val_str);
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
                bi_var_set_str(ctx, st->name, val_str);
                break;
            }
            default:
                break;
        }

        bi_rt_node_add_field(node, st->name, st->label, val_str, foff, flen);
        ctx->offset += flen;
    }
}

void bi_exec_protocol(bi_rt_ctx_t *ctx, size_t file_idx, size_t proto_idx, bi_rt_node_t *parent) {
    const bi_file_t *file = &ctx->engine->files[file_idx];
    const bi_protocol_t *proto = &file->protos[proto_idx];

    int saved_endian = ctx->big_endian;
    ctx->big_endian = proto->big_endian;
    ctx->depth++;

    size_t start_off = ctx->offset;
    bi_rt_node_t *node = bi_rt_node_new(proto->name, proto->layer, file->path, start_off);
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
        bi_render_summary(ctx, proto->summary_tmpl, ctx->summary, sizeof(ctx->summary));
    }

    bi_rt_node_add_child(parent, node);
    ctx->depth--;
    ctx->big_endian = saved_endian;
}
