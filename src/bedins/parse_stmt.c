#include "bedins_ast.h"

#include <stdlib.h>
#include <string.h>

static int push_stmt(bi_block_t *blk, const bi_stmt_t *st) {
    if (blk->count >= blk->cap) {
        size_t ncap = (blk->cap == 0) ? 8 : blk->cap * 2;
        bi_stmt_t *nitems = realloc(blk->items, ncap * sizeof(*nitems));
        if (nitems == NULL) return -1;
        blk->items = nitems;
        blk->cap = ncap;
    }
    blk->items[blk->count++] = *st;
    return 0;
}

static int parse_map_block(bi_parser_t *ps, bi_map_entry_t **out_items, size_t *out_count) {
    if (bi_expect(ps, TOK_LBRACE, "'{'") != 0) return -1;
    bi_advance(ps);

    bi_map_entry_t *items = NULL;
    size_t count = 0;
    size_t cap = 0;

    while (ps->cur.kind != TOK_RBRACE && ps->cur.kind != TOK_EOF) {
        if (bi_expect(ps, TOK_NUM, "numeric enum/flag key") != 0) {
            free(items);
            return -1;
        }
        uint64_t key = ps->cur.num;
        bi_advance(ps);
        if (bi_expect(ps, TOK_COLON, "':'") != 0) {
            free(items);
            return -1;
        }
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "label string") != 0) {
            free(items);
            return -1;
        }
        if (count >= cap) {
            size_t ncap = (cap == 0) ? 8 : cap * 2;
            bi_map_entry_t *ni = realloc(items, ncap * sizeof(*ni));
            if (ni == NULL) {
                free(items);
                return -1;
            }
            items = ni;
            cap = ncap;
        }
        items[count].key = key;
        bi_copy_str(items[count].label, sizeof(items[count].label), ps->cur.text);
        items[count].desc[0] = '\0';
        bi_advance(ps);
        /* Optional layman description string right after label: 0x0001: "ESS" "Standard AP" */
        if (ps->cur.kind == TOK_STRING) {
            bi_copy_str(items[count].desc, sizeof(items[count].desc), ps->cur.text);
            bi_advance(ps);
        }
        count++;
        if (ps->cur.kind == TOK_COMMA) {
            bi_advance(ps);
        }
    }

    if (bi_expect(ps, TOK_RBRACE, "'}'") != 0) {
        free(items);
        return -1;
    }
    bi_advance(ps);
    *out_items = items;
    *out_count = count;
    return 0;
}

static int parse_field_stmt_ex(bi_parser_t *ps, bi_stmt_t *st, int is_tlv) {
    memset(st, 0, sizeof(*st));
    st->kind = BI_STMT_FIELD;
    st->is_tlv = is_tlv;
    bi_advance(ps); /* consume 'field' or 'tlv' */

    if (is_tlv) {
        if (bi_expect(ps, TOK_NUM, "TLV numeric tag") != 0) return -1;
        st->tlv_tag = (uint8_t)ps->cur.num;
        bi_advance(ps);
    }

    if (bi_expect(ps, TOK_IDENT, "field name") != 0) return -1;
    bi_copy_str(st->name, sizeof(st->name), ps->cur.text);
    bi_copy_str(st->label, sizeof(st->label), ps->cur.text);
    bi_advance(ps);

    if (bi_expect(ps, TOK_IDENT, "field type") != 0) return -1;
    const char *tk = ps->cur.text;

    if (strcmp(tk, "u8") == 0) st->ftype = BI_FT_U8;
    else if (strcmp(tk, "u16") == 0) st->ftype = BI_FT_U16;
    else if (strcmp(tk, "u32") == 0) st->ftype = BI_FT_U32;
    else if (strcmp(tk, "u64") == 0) st->ftype = BI_FT_U64;
    else if (strcmp(tk, "i8") == 0)  st->ftype = BI_FT_I8;
    else if (strcmp(tk, "i16") == 0) st->ftype = BI_FT_I16;
    else if (strcmp(tk, "i32") == 0) st->ftype = BI_FT_I32;
    else if (strcmp(tk, "mac") == 0) st->ftype = BI_FT_MAC;
    else if (strcmp(tk, "ipv4") == 0) st->ftype = BI_FT_IPV4;
    else if (strcmp(tk, "ipv6") == 0) st->ftype = BI_FT_IPV6;
    else if (strcmp(tk, "bytes") == 0) st->ftype = BI_FT_BYTES;
    else if (strcmp(tk, "ascii") == 0) st->ftype = BI_FT_ASCII;
    else if (strcmp(tk, "rest") == 0) st->ftype = BI_FT_REST;
    else if (strcmp(tk, "bits") == 0) st->ftype = BI_FT_BITS;
    else if (strcmp(tk, "expr") == 0) st->ftype = BI_FT_EXPR;
    else {
        bi_lex_err(&ps->lx, ps->cur.line, "unknown field type '%s'", tk);
        return -1;
    }
    bi_advance(ps);

    if (st->ftype == BI_FT_BITS) {
        if (bi_expect(ps, TOK_LPAREN, "'('") != 0) return -1;
        bi_advance(ps);
        if (bi_expect(ps, TOK_IDENT, "source variable") != 0) return -1;
        bi_copy_str(st->val_expr.var, sizeof(st->val_expr.var), ps->cur.text);
        bi_advance(ps);
        if (bi_expect(ps, TOK_COMMA, "','") != 0) return -1;
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "bit shift") != 0) return -1;
        st->bit_shift = (int)ps->cur.num;
        bi_advance(ps);
        if (bi_expect(ps, TOK_COMMA, "','") != 0) return -1;
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "bit width") != 0) return -1;
        st->bit_width = (int)ps->cur.num;
        bi_advance(ps);
        if (bi_expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        bi_advance(ps);
    } else if (st->ftype == BI_FT_EXPR) {
        if (bi_expect(ps, TOK_LPAREN, "'('") != 0) return -1;
        bi_advance(ps);
        if (bi_parse_expr(ps, &st->val_expr) != 0) return -1;
        if (bi_expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        bi_advance(ps);
    } else if (ps->cur.kind == TOK_LBRACK) {
        bi_advance(ps);
        if (bi_parse_expr(ps, &st->len_expr) != 0) return -1;
        st->has_len_expr = 1;
        if (bi_expect(ps, TOK_RBRACK, "']'") != 0) return -1;
        bi_advance(ps);
    }

    /* Optional modifiers: label "...", hint "...", format hex|dec|bin|ascii, enum { ... }, flags { ... } */
    while (ps->cur.kind == TOK_IDENT) {
        if (strcmp(ps->cur.text, "label") == 0) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_STRING, "label string") != 0) return -1;
            bi_copy_str(st->label, sizeof(st->label), ps->cur.text);
            bi_advance(ps);
        } else if (strcmp(ps->cur.text, "hint") == 0 || strcmp(ps->cur.text, "clue") == 0) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_STRING, "hint/clue string") != 0) return -1;
            bi_copy_str(st->hint, sizeof(st->hint), ps->cur.text);
            bi_advance(ps);
        } else if (strcmp(ps->cur.text, "default") == 0) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_STRING, "default value string") != 0) return -1;
            bi_copy_str(st->default_val, sizeof(st->default_val), ps->cur.text);
            bi_advance(ps);
        } else if (strcmp(ps->cur.text, "section") == 0) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_STRING, "section name string") != 0) return -1;
            bi_copy_str(st->section, sizeof(st->section), ps->cur.text);
            bi_advance(ps);
        } else if (strcmp(ps->cur.text, "format") == 0) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_IDENT, "format name (hex|dec|bin|ascii)") != 0) return -1;
            if (strcmp(ps->cur.text, "hex") == 0) st->fmt = BI_FMT_HEX;
            else if (strcmp(ps->cur.text, "dec") == 0) st->fmt = BI_FMT_DEC;
            else if (strcmp(ps->cur.text, "bin") == 0) st->fmt = BI_FMT_BIN;
            else if (strcmp(ps->cur.text, "ascii") == 0) st->fmt = BI_FMT_ASCII;
            else {
                bi_lex_err(&ps->lx, ps->cur.line, "unknown format '%s'", ps->cur.text);
                return -1;
            }
            bi_advance(ps);
        } else if (strcmp(ps->cur.text, "enum") == 0) {
            bi_advance(ps);
            if (parse_map_block(ps, &st->enums, &st->enum_count) != 0) return -1;
        } else if (strcmp(ps->cur.text, "flags") == 0) {
            bi_advance(ps);
            if (parse_map_block(ps, &st->flags, &st->flag_count) != 0) return -1;
        } else {
            break;
        }
    }

    return 0;
}

static int parse_stmt(bi_parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt) {
    if (ps->cur.kind != TOK_IDENT) {
        bi_lex_err(&ps->lx, ps->cur.line, "expected statement keyword");
        return -1;
    }

    const char *kw = ps->cur.text;

    /* Protocol-level header directives allowed at top of protocol block */
    if (proto_opt != NULL && strcmp(kw, "id") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "numeric bedcode-id") != 0) return -1;
        proto_opt->id = (uint32_t)ps->cur.num;
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "when") == 0) {
        bi_advance(ps);
        bi_cond_t c;
        if (bi_parse_cond(ps, &c) != 0) return -1;
        bi_cond_t *nw = realloc(proto_opt->whens, (proto_opt->when_count + 1) * sizeof(*nw));
        if (nw == NULL) return -1;
        proto_opt->whens = nw;
        proto_opt->whens[proto_opt->when_count++] = c;
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "layer") == 0 && ps->cur.kind == TOK_IDENT) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "layer name string") != 0) return -1;
        bi_copy_str(proto_opt->layer, sizeof(proto_opt->layer), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "endian") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_IDENT, "'big' or 'little'") != 0) return -1;
        if (strcmp(ps->cur.text, "big") == 0) proto_opt->big_endian = 1;
        else if (strcmp(ps->cur.text, "little") == 0) proto_opt->big_endian = 0;
        else {
            bi_lex_err(&ps->lx, ps->cur.line, "expected 'big' or 'little'");
            return -1;
        }
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "summary") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "summary template string") != 0) return -1;
        bi_copy_str(proto_opt->summary_tmpl, sizeof(proto_opt->summary_tmpl), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "category") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "hierarchy category string") != 0) return -1;
        bi_copy_str(proto_opt->category, sizeof(proto_opt->category), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && (strcmp(kw, "short") == 0 || strcmp(kw, "desc") == 0)) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "short description string") != 0) return -1;
        bi_copy_str(proto_opt->short_desc, sizeof(proto_opt->short_desc), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "long") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "long explanation string") != 0) return -1;
        bi_copy_str(proto_opt->long_desc, sizeof(proto_opt->long_desc), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "builder") == 0) {
        bi_advance(ps);
        proto_opt->has_builder = 1;
        return bi_parse_block(ps, &proto_opt->build_body, NULL);
    }
    if (proto_opt != NULL && strcmp(kw, "action") == 0) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "action label") != 0) return -1;
        bi_action_t act;
        memset(&act, 0, sizeof(act));
        bi_copy_str(act.label, sizeof(act.label), ps->cur.text);
        bi_advance(ps);

        if (ps->cur.kind != TOK_IDENT || strcmp(ps->cur.text, "target") != 0) {
            bi_lex_err(&ps->lx, ps->cur.line, "expected 'target <bedcode_id>' after action label");
            return -1;
        }
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "target bedcode_id") != 0) return -1;
        act.target_id = (uint32_t)ps->cur.num;
        bi_advance(ps);

        while (ps->cur.kind == TOK_IDENT) {
            const char *opt = ps->cur.text;
            if (strcmp(opt, "swap") == 0) {
                act.swap_addrs = 1;
                bi_advance(ps);
            } else if (strcmp(opt, "clear") == 0) {
                bi_advance(ps);
                if (bi_expect(ps, TOK_STRING, "comma-separated clear fields") != 0) return -1;
                bi_copy_str(act.clear_fields, sizeof(act.clear_fields), ps->cur.text);
                bi_advance(ps);
            } else if (strcmp(opt, "set") == 0) {
                bi_advance(ps);
                if (bi_expect(ps, TOK_STRING, "comma-separated k=v preset fields") != 0) return -1;
                bi_copy_str(act.preset_fields, sizeof(act.preset_fields), ps->cur.text);
                bi_advance(ps);
            } else if (strcmp(opt, "desc") == 0) {
                bi_advance(ps);
                if (bi_expect(ps, TOK_STRING, "action description") != 0) return -1;
                bi_copy_str(act.desc, sizeof(act.desc), ps->cur.text);
                bi_advance(ps);
            } else {
                break;
            }
        }
        bi_action_t *na = realloc(proto_opt->actions, (proto_opt->action_count + 1) * sizeof(*na));
        if (na == NULL) return -1;
        na[proto_opt->action_count++] = act;
        proto_opt->actions = na;
        return 0;
    }

    bi_stmt_t st;
    memset(&st, 0, sizeof(st));

    if (strcmp(kw, "field") == 0) {
        if (parse_field_stmt_ex(ps, &st, 0) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "tlv") == 0) {
        if (parse_field_stmt_ex(ps, &st, 1) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "skip") == 0 || strcmp(kw, "seek") == 0) {
        st.kind = (strcmp(kw, "skip") == 0) ? BI_STMT_SKIP : BI_STMT_SEEK;
        bi_advance(ps);
        if (bi_parse_expr(ps, &st.move_expr) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "next") == 0) {
        st.kind = BI_STMT_NEXT;
        bi_advance(ps);
        if (bi_expect(ps, TOK_IDENT, "dispatch key name") != 0) return -1;
        bi_copy_str(st.next_key, sizeof(st.next_key), ps->cur.text);
        bi_advance(ps);
        if (bi_expect(ps, TOK_EQ, "'='") != 0) return -1;
        bi_advance(ps);
        if (bi_parse_expr(ps, &st.next_expr) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "if") == 0) {
        st.kind = BI_STMT_IF;
        bi_advance(ps);
        if (bi_parse_cond(ps, &st.cond) != 0) return -1;
        if (bi_parse_block(ps, &st.then_body, NULL) != 0) {
            bi_free_block(&st.then_body);
            return -1;
        }
        if (ps->cur.kind == TOK_IDENT && strcmp(ps->cur.text, "else") == 0) {
            bi_advance(ps);
            if (bi_parse_block(ps, &st.else_body, NULL) != 0) {
                bi_free_block(&st.then_body);
                bi_free_block(&st.else_body);
                return -1;
            }
        }
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "while") == 0) {
        st.kind = BI_STMT_WHILE;
        bi_advance(ps);
        if (bi_parse_cond(ps, &st.cond) != 0) return -1;
        if (bi_parse_block(ps, &st.then_body, NULL) != 0) {
            bi_free_block(&st.then_body);
            return -1;
        }
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "group") == 0) {
        st.kind = BI_STMT_GROUP;
        bi_advance(ps);
        if (bi_expect(ps, TOK_STRING, "group name string") != 0) return -1;
        bi_copy_str(st.group_name, sizeof(st.group_name), ps->cur.text);
        bi_advance(ps);
        if (bi_parse_block(ps, &st.group_body, NULL) != 0) {
            bi_free_block(&st.group_body);
            return -1;
        }
        return push_stmt(blk, &st);
    }

    bi_lex_err(&ps->lx, ps->cur.line, "unknown statement '%s'", kw);
    return -1;
}

int bi_parse_block(bi_parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt) {
    if (bi_expect(ps, TOK_LBRACE, "'{'") != 0) return -1;
    bi_advance(ps);
    while (ps->cur.kind != TOK_RBRACE && ps->cur.kind != TOK_EOF && ps->cur.kind != TOK_ERR) {
        if (parse_stmt(ps, blk, proto_opt) != 0) return -1;
    }
    if (ps->cur.kind == TOK_ERR) return -1;
    if (bi_expect(ps, TOK_RBRACE, "'}'") != 0) return -1;
    bi_advance(ps);
    return 0;
}

void bi_free_block(bi_block_t *blk) {
    if (blk == NULL) return;
    for (size_t i = 0; i < blk->count; i++) {
        bi_stmt_t *st = &blk->items[i];
        free(st->enums);
        free(st->flags);
        bi_free_block(&st->then_body);
        bi_free_block(&st->else_body);
        bi_free_block(&st->group_body);
    }
    free(blk->items);
    blk->items = NULL;
    blk->count = 0;
    blk->cap = 0;
}
