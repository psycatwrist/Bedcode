#define _DEFAULT_SOURCE

#include "bedins_ast.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct lexer {
    const char *src;
    size_t pos;
    int line;
    const char *path;
    char *errbuf;
    size_t errbuf_size;
} lexer_t;

typedef enum tok_kind {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_STRING,
    TOK_NUM,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_LBRACK,
    TOK_RBRACK,
    TOK_COLON,
    TOK_COMMA,
    TOK_EQ,
    TOK_EQEQ,
    TOK_NE,
    TOK_LT,
    TOK_LE,
    TOK_GT,
    TOK_GE,
    TOK_AMP,
    TOK_PLUS,
    TOK_MINUS,
    TOK_STAR,
    TOK_SLASH,
    TOK_ERR
} tok_kind_t;

typedef struct token {
    tok_kind_t kind;
    char text[192];
    uint64_t num;
    int line;
} token_t;

static void lex_err(lexer_t *lx, int line, const char *fmt, ...) {
    if (lx->errbuf == NULL || lx->errbuf_size == 0) {
        return;
    }
    int prefix = snprintf(lx->errbuf, lx->errbuf_size, "%s:%d: ", lx->path, line);
    if (prefix < 0 || (size_t)prefix >= lx->errbuf_size) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(lx->errbuf + prefix, lx->errbuf_size - (size_t)prefix, fmt, args);
    va_end(args);
}

static void skip_ws_and_comments(lexer_t *lx) {
    while (lx->src[lx->pos] != '\0') {
        char c = lx->src[lx->pos];
        if (c == '\n') {
            lx->line++;
            lx->pos++;
        } else if (isspace((unsigned char)c) || c == ';') {
            lx->pos++;
        } else if (c == '#') {
            while (lx->src[lx->pos] != '\0' && lx->src[lx->pos] != '\n') {
                lx->pos++;
            }
        } else if (c == '/' && lx->src[lx->pos + 1] == '/') {
            while (lx->src[lx->pos] != '\0' && lx->src[lx->pos] != '\n') {
                lx->pos++;
            }
        } else {
            break;
        }
    }
}

static token_t next_token(lexer_t *lx) {
    skip_ws_and_comments(lx);
    token_t t;
    memset(&t, 0, sizeof(t));
    t.line = lx->line;

    char c = lx->src[lx->pos];
    if (c == '\0') {
        t.kind = TOK_EOF;
        return t;
    }

    if (c == '"') {
        lx->pos++;
        size_t i = 0;
        while (lx->src[lx->pos] != '\0' && lx->src[lx->pos] != '"') {
            char ch = lx->src[lx->pos++];
            if (ch == '\\' && lx->src[lx->pos] != '\0') {
                char e = lx->src[lx->pos++];
                if (e == 'n') ch = '\n';
                else if (e == 't') ch = '\t';
                else if (e == 'r') ch = '\r';
                else ch = e;
            }
            if (ch == '\n') lx->line++;
            if (i + 1 < sizeof(t.text)) t.text[i++] = ch;
        }
        if (lx->src[lx->pos] != '"') {
            lex_err(lx, t.line, "unterminated string literal");
            t.kind = TOK_ERR;
            return t;
        }
        lx->pos++;
        t.text[i] = '\0';
        t.kind = TOK_STRING;
        return t;
    }

    if (isdigit((unsigned char)c)) {
        char *end = NULL;
        t.num = (uint64_t)strtoull(lx->src + lx->pos, &end, 0);
        size_t n = (size_t)(end - (lx->src + lx->pos));
        if (n >= sizeof(t.text)) n = sizeof(t.text) - 1;
        memcpy(t.text, lx->src + lx->pos, n);
        t.text[n] = '\0';
        lx->pos += (size_t)(end - (lx->src + lx->pos));
        t.kind = TOK_NUM;
        return t;
    }

    if (isalpha((unsigned char)c) || c == '_') {
        size_t i = 0;
        while (isalnum((unsigned char)lx->src[lx->pos]) ||
               lx->src[lx->pos] == '_' || lx->src[lx->pos] == '.') {
            if (i + 1 < sizeof(t.text)) t.text[i++] = lx->src[lx->pos];
            lx->pos++;
        }
        t.text[i] = '\0';
        t.kind = TOK_IDENT;
        return t;
    }

    char next = lx->src[lx->pos + 1];
    if (c == '=' && next == '=') { lx->pos += 2; t.kind = TOK_EQEQ; return t; }
    if (c == '!' && next == '=') { lx->pos += 2; t.kind = TOK_NE; return t; }
    if (c == '<' && next == '=') { lx->pos += 2; t.kind = TOK_LE; return t; }
    if (c == '>' && next == '=') { lx->pos += 2; t.kind = TOK_GE; return t; }

    lx->pos++;
    switch (c) {
        case '{': t.kind = TOK_LBRACE; break;
        case '}': t.kind = TOK_RBRACE; break;
        case '(': t.kind = TOK_LPAREN; break;
        case ')': t.kind = TOK_RPAREN; break;
        case '[': t.kind = TOK_LBRACK; break;
        case ']': t.kind = TOK_RBRACK; break;
        case ':': t.kind = TOK_COLON;  break;
        case ',': t.kind = TOK_COMMA;  break;
        case '=': t.kind = TOK_EQ;     break;
        case '<': t.kind = TOK_LT;     break;
        case '>': t.kind = TOK_GT;     break;
        case '&': t.kind = TOK_AMP;    break;
        case '+': t.kind = TOK_PLUS;   break;
        case '-': t.kind = TOK_MINUS;  break;
        case '*': t.kind = TOK_STAR;   break;
        case '/': t.kind = TOK_SLASH;  break;
        default:
            lex_err(lx, t.line, "unexpected character '%c'", c);
            t.kind = TOK_ERR;
            break;
    }
    return t;
}

typedef struct parser {
    lexer_t lx;
    token_t cur;
} parser_t;

static void copy_str(char *dst, size_t dst_size, const char *src) {
    size_t n = strlen(src);
    if (n >= dst_size) n = dst_size - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void advance(parser_t *ps) {
    ps->cur = next_token(&ps->lx);
}

static int expect(parser_t *ps, tok_kind_t k, const char *what) {
    if (ps->cur.kind != k) {
        lex_err(&ps->lx, ps->cur.line, "expected %s", what);
        return -1;
    }
    return 0;
}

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

static int parse_expr(parser_t *ps, bi_expr_t *out) {
    memset(out, 0, sizeof(*out));
    if (ps->cur.kind == TOK_NUM) {
        out->has_literal = 1;
        out->literal = ps->cur.num;
        advance(ps);
        return 0;
    }
    if (ps->cur.kind != TOK_IDENT) {
        lex_err(&ps->lx, ps->cur.line, "expected expression (variable or number)");
        return -1;
    }
    copy_str(out->var, sizeof(out->var), ps->cur.text);
    advance(ps);

    if (ps->cur.kind == TOK_PLUS || ps->cur.kind == TOK_MINUS ||
        ps->cur.kind == TOK_STAR || ps->cur.kind == TOK_SLASH ||
        ps->cur.kind == TOK_AMP) {
        out->has_op = 1;
        switch (ps->cur.kind) {
            case TOK_PLUS:  out->op = '+'; break;
            case TOK_MINUS: out->op = '-'; break;
            case TOK_STAR:  out->op = '*'; break;
            case TOK_SLASH: out->op = '/'; break;
            case TOK_AMP:   out->op = '&'; break;
            default: break;
        }
        advance(ps);
        if (ps->cur.kind == TOK_NUM) {
            out->rhs = (int64_t)ps->cur.num;
            advance(ps);
        } else if (ps->cur.kind == TOK_IDENT) {
            copy_str(out->rhs_var, sizeof(out->rhs_var), ps->cur.text);
            advance(ps);
        } else {
            lex_err(&ps->lx, ps->cur.line, "expected operand after operator '%c'", out->op);
            return -1;
        }
    }
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_pattern_str(const char *s, uint8_t *out, size_t max_out, size_t *out_len) {
    size_t n = 0;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    while (*p != '\0') {
        if (*p == ' ' || *p == ':' || *p == '-' || *p == '_') { p++; continue; }
        int hi = hex_nibble(*p++);
        if (hi < 0 || *p == '\0') return -1;
        int lo = hex_nibble(*p++);
        if (lo < 0) return -1;
        if (n >= max_out) return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return (n > 0) ? 0 : -1;
}

static int parse_cond(parser_t *ps, bi_cond_t *out) {
    memset(out, 0, sizeof(*out));

    /* Byte / hex / ASCII offset condition:
       bytes[offset, len] == 0x0806   or   bytes[offset, len] == "aa bb cc"
       ascii[offset, len] == "GET " */
    if (ps->cur.kind == TOK_IDENT &&
        (strcmp(ps->cur.text, "bytes") == 0 ||
         strcmp(ps->cur.text, "hex") == 0 ||
         strcmp(ps->cur.text, "ascii") == 0)) {
        int is_ascii = (strcmp(ps->cur.text, "ascii") == 0);
        copy_str(out->key, sizeof(out->key), is_ascii ? "ascii" : "bytes");
        advance(ps);
        if (expect(ps, TOK_LBRACK, "'['") != 0) return -1;
        advance(ps);
        if (expect(ps, TOK_NUM, "byte offset") != 0) return -1;
        out->byte_off = (size_t)ps->cur.num;
        advance(ps);
        if (ps->cur.kind == TOK_COMMA || ps->cur.kind == TOK_COLON) {
            advance(ps);
            if (expect(ps, TOK_NUM, "byte length") != 0) return -1;
            out->byte_len = (size_t)ps->cur.num;
            advance(ps);
        } else {
            out->byte_len = 0; /* infer from pattern */
        }
        if (expect(ps, TOK_RBRACK, "']'") != 0) return -1;
        advance(ps);

        int is_ne = 0;
        if (ps->cur.kind == TOK_EQEQ) is_ne = 0;
        else if (ps->cur.kind == TOK_NE) is_ne = 1;
        else {
            lex_err(&ps->lx, ps->cur.line, "expected '==' or '!=' after byte slice");
            return -1;
        }
        advance(ps);

        if (is_ascii) {
            if (expect(ps, TOK_STRING, "ASCII string pattern") != 0) return -1;
            size_t slen = strlen(ps->cur.text);
            if (slen == 0 || slen > BI_PAT_MAX) {
                lex_err(&ps->lx, ps->cur.line, "ASCII pattern must be 1..%d bytes", BI_PAT_MAX);
                return -1;
            }
            memcpy(out->pattern, ps->cur.text, slen);
            out->pattern_len = slen;
            if (out->byte_len == 0) out->byte_len = slen;
            copy_str(out->str_val, sizeof(out->str_val), ps->cur.text);
            out->op = is_ne ? BI_OP_ASCII_NE : BI_OP_ASCII_EQ;
            out->is_string = 1;
            advance(ps);
            return 0;
        }

        if (ps->cur.kind == TOK_NUM) {
            const char *txt = ps->cur.text;
            if (txt[0] == '0' && (txt[1] == 'x' || txt[1] == 'X')) {
                if (parse_hex_pattern_str(txt, out->pattern, BI_PAT_MAX, &out->pattern_len) != 0) {
                    lex_err(&ps->lx, ps->cur.line, "invalid hex byte pattern '%s'", txt);
                    return -1;
                }
            } else {
                size_t len = (out->byte_len > 0) ? out->byte_len : 1;
                if (len > BI_PAT_MAX) {
                    lex_err(&ps->lx, ps->cur.line, "byte length exceeds %d", BI_PAT_MAX);
                    return -1;
                }
                for (size_t i = 0; i < len; i++) {
                    out->pattern[len - 1 - i] = (uint8_t)((ps->cur.num >> (i * 8)) & 0xFFu);
                }
                out->pattern_len = len;
            }
            if (out->byte_len == 0) out->byte_len = out->pattern_len;
            out->op = is_ne ? BI_OP_BYTES_NE : BI_OP_BYTES_EQ;
            advance(ps);
            return 0;
        }
        if (ps->cur.kind == TOK_STRING) {
            if (parse_hex_pattern_str(ps->cur.text, out->pattern, BI_PAT_MAX, &out->pattern_len) != 0) {
                lex_err(&ps->lx, ps->cur.line, "invalid hex string '%s'", ps->cur.text);
                return -1;
            }
            if (out->byte_len == 0) out->byte_len = out->pattern_len;
            out->op = is_ne ? BI_OP_BYTES_NE : BI_OP_BYTES_EQ;
            advance(ps);
            return 0;
        }

        lex_err(&ps->lx, ps->cur.line, "expected hex literal or string after byte comparison");
        return -1;
    }

    /* Parenthesized bit test: (flags & 0x10) != 0 */
    if (ps->cur.kind == TOK_LPAREN) {
        advance(ps);
        if (expect(ps, TOK_IDENT, "variable name") != 0) return -1;
        copy_str(out->key, sizeof(out->key), ps->cur.text);
        advance(ps);
        if (expect(ps, TOK_AMP, "'&'") != 0) return -1;
        advance(ps);
        if (expect(ps, TOK_NUM, "bitmask") != 0) return -1;
        out->mask = ps->cur.num;
        advance(ps);
        if (expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        advance(ps);
        if (ps->cur.kind == TOK_NE) {
            out->op = BI_OP_BIT_NZ;
        } else if (ps->cur.kind == TOK_EQEQ) {
            out->op = BI_OP_BIT_Z;
        } else {
            lex_err(&ps->lx, ps->cur.line, "expected '==' or '!=' after bitmask expression");
            return -1;
        }
        advance(ps);
        if (expect(ps, TOK_NUM, "0") != 0) return -1;
        advance(ps);
        return 0;
    }

    if (expect(ps, TOK_IDENT, "condition key") != 0) return -1;
    copy_str(out->key, sizeof(out->key), ps->cur.text);
    advance(ps);

    switch (ps->cur.kind) {
        case TOK_EQEQ: out->op = BI_OP_EQ; break;
        case TOK_NE:   out->op = BI_OP_NE; break;
        case TOK_LT:   out->op = BI_OP_LT; break;
        case TOK_LE:   out->op = BI_OP_LE; break;
        case TOK_GT:   out->op = BI_OP_GT; break;
        case TOK_GE:   out->op = BI_OP_GE; break;
        default:
            lex_err(&ps->lx, ps->cur.line, "expected comparison operator (==, !=, <, <=, >, >=)");
            return -1;
    }
    advance(ps);

    if (ps->cur.kind == TOK_STRING) {
        out->is_string = 1;
        copy_str(out->str_val, sizeof(out->str_val), ps->cur.text);
        advance(ps);
        return 0;
    }
    if (ps->cur.kind == TOK_NUM) {
        out->is_string = 0;
        out->num_val = ps->cur.num;
        advance(ps);
        return 0;
    }

    lex_err(&ps->lx, ps->cur.line, "expected number or string value in condition");
    return -1;
}

static int parse_map_block(parser_t *ps, bi_map_entry_t **out_items, size_t *out_count) {
    if (expect(ps, TOK_LBRACE, "'{'") != 0) return -1;
    advance(ps);

    bi_map_entry_t *items = NULL;
    size_t count = 0;
    size_t cap = 0;

    while (ps->cur.kind != TOK_RBRACE && ps->cur.kind != TOK_EOF) {
        if (expect(ps, TOK_NUM, "numeric enum/flag key") != 0) {
            free(items);
            return -1;
        }
        uint64_t key = ps->cur.num;
        advance(ps);
        if (expect(ps, TOK_COLON, "':'") != 0) {
            free(items);
            return -1;
        }
        advance(ps);
        if (expect(ps, TOK_STRING, "label string") != 0) {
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
        copy_str(items[count].label, sizeof(items[count].label), ps->cur.text);
        count++;
        advance(ps);
        if (ps->cur.kind == TOK_COMMA) {
            advance(ps);
        }
    }

    if (expect(ps, TOK_RBRACE, "'}'") != 0) {
        free(items);
        return -1;
    }
    advance(ps);
    *out_items = items;
    *out_count = count;
    return 0;
}

static int parse_field_stmt(parser_t *ps, bi_stmt_t *st) {
    memset(st, 0, sizeof(*st));
    st->kind = BI_STMT_FIELD;
    advance(ps); /* consume 'field' */

    if (expect(ps, TOK_IDENT, "field name") != 0) return -1;
    copy_str(st->name, sizeof(st->name), ps->cur.text);
    copy_str(st->label, sizeof(st->label), ps->cur.text);
    advance(ps);

    if (expect(ps, TOK_IDENT, "field type") != 0) return -1;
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
        lex_err(&ps->lx, ps->cur.line, "unknown field type '%s'", tk);
        return -1;
    }
    advance(ps);

    if (st->ftype == BI_FT_BITS) {
        if (expect(ps, TOK_LPAREN, "'('") != 0) return -1;
        advance(ps);
        if (expect(ps, TOK_IDENT, "source variable") != 0) return -1;
        copy_str(st->val_expr.var, sizeof(st->val_expr.var), ps->cur.text);
        advance(ps);
        if (expect(ps, TOK_COMMA, "','") != 0) return -1;
        advance(ps);
        if (expect(ps, TOK_NUM, "bit shift") != 0) return -1;
        st->bit_shift = (int)ps->cur.num;
        advance(ps);
        if (expect(ps, TOK_COMMA, "','") != 0) return -1;
        advance(ps);
        if (expect(ps, TOK_NUM, "bit width") != 0) return -1;
        st->bit_width = (int)ps->cur.num;
        advance(ps);
        if (expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        advance(ps);
    } else if (st->ftype == BI_FT_EXPR) {
        if (expect(ps, TOK_LPAREN, "'('") != 0) return -1;
        advance(ps);
        if (parse_expr(ps, &st->val_expr) != 0) return -1;
        if (expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        advance(ps);
    } else if (ps->cur.kind == TOK_LBRACK) {
        advance(ps);
        if (parse_expr(ps, &st->len_expr) != 0) return -1;
        st->has_len_expr = 1;
        if (expect(ps, TOK_RBRACK, "']'") != 0) return -1;
        advance(ps);
    }

    /* Optional modifiers: label "...", format hex|dec|bin|ascii, enum { ... }, flags { ... } */
    while (ps->cur.kind == TOK_IDENT) {
        if (strcmp(ps->cur.text, "label") == 0) {
            advance(ps);
            if (expect(ps, TOK_STRING, "label string") != 0) return -1;
            copy_str(st->label, sizeof(st->label), ps->cur.text);
            advance(ps);
        } else if (strcmp(ps->cur.text, "format") == 0) {
            advance(ps);
            if (expect(ps, TOK_IDENT, "format name (hex|dec|bin|ascii)") != 0) return -1;
            if (strcmp(ps->cur.text, "hex") == 0) st->fmt = BI_FMT_HEX;
            else if (strcmp(ps->cur.text, "dec") == 0) st->fmt = BI_FMT_DEC;
            else if (strcmp(ps->cur.text, "bin") == 0) st->fmt = BI_FMT_BIN;
            else if (strcmp(ps->cur.text, "ascii") == 0) st->fmt = BI_FMT_ASCII;
            else {
                lex_err(&ps->lx, ps->cur.line, "unknown format '%s'", ps->cur.text);
                return -1;
            }
            advance(ps);
        } else if (strcmp(ps->cur.text, "enum") == 0) {
            advance(ps);
            if (parse_map_block(ps, &st->enums, &st->enum_count) != 0) return -1;
        } else if (strcmp(ps->cur.text, "flags") == 0) {
            advance(ps);
            if (parse_map_block(ps, &st->flags, &st->flag_count) != 0) return -1;
        } else {
            break;
        }
    }

    return 0;
}

static int parse_block(parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt);

static int parse_stmt(parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt) {
    if (ps->cur.kind != TOK_IDENT) {
        lex_err(&ps->lx, ps->cur.line, "expected statement keyword");
        return -1;
    }

    const char *kw = ps->cur.text;

    /* Protocol-level header directives allowed at top of protocol block */
    if (proto_opt != NULL && strcmp(kw, "id") == 0) {
        advance(ps);
        if (expect(ps, TOK_NUM, "numeric bedcode-id") != 0) return -1;
        proto_opt->id = (uint32_t)ps->cur.num;
        advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "when") == 0) {
        advance(ps);
        bi_cond_t c;
        if (parse_cond(ps, &c) != 0) return -1;
        bi_cond_t *nw = realloc(proto_opt->whens, (proto_opt->when_count + 1) * sizeof(*nw));
        if (nw == NULL) return -1;
        proto_opt->whens = nw;
        proto_opt->whens[proto_opt->when_count++] = c;
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "layer") == 0 && ps->cur.kind == TOK_IDENT) {
        /* Peek: `layer "NAME"` sets protocol layer; `group "NAME" { ... }` creates nested node. */
        advance(ps);
        if (expect(ps, TOK_STRING, "layer name string") != 0) return -1;
        copy_str(proto_opt->layer, sizeof(proto_opt->layer), ps->cur.text);
        advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "endian") == 0) {
        advance(ps);
        if (expect(ps, TOK_IDENT, "'big' or 'little'") != 0) return -1;
        if (strcmp(ps->cur.text, "big") == 0) proto_opt->big_endian = 1;
        else if (strcmp(ps->cur.text, "little") == 0) proto_opt->big_endian = 0;
        else {
            lex_err(&ps->lx, ps->cur.line, "expected 'big' or 'little'");
            return -1;
        }
        advance(ps);
        return 0;
    }
    if (proto_opt != NULL && strcmp(kw, "summary") == 0) {
        advance(ps);
        if (expect(ps, TOK_STRING, "summary template string") != 0) return -1;
        copy_str(proto_opt->summary_tmpl, sizeof(proto_opt->summary_tmpl), ps->cur.text);
        advance(ps);
        return 0;
    }

    bi_stmt_t st;
    memset(&st, 0, sizeof(st));

    if (strcmp(kw, "field") == 0) {
        if (parse_field_stmt(ps, &st) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "skip") == 0 || strcmp(kw, "seek") == 0) {
        st.kind = (strcmp(kw, "skip") == 0) ? BI_STMT_SKIP : BI_STMT_SEEK;
        advance(ps);
        if (parse_expr(ps, &st.move_expr) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "next") == 0) {
        st.kind = BI_STMT_NEXT;
        advance(ps);
        if (expect(ps, TOK_IDENT, "dispatch key name") != 0) return -1;
        copy_str(st.next_key, sizeof(st.next_key), ps->cur.text);
        advance(ps);
        if (expect(ps, TOK_EQ, "'='") != 0) return -1;
        advance(ps);
        if (parse_expr(ps, &st.next_expr) != 0) return -1;
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "if") == 0) {
        st.kind = BI_STMT_IF;
        advance(ps);
        if (parse_cond(ps, &st.cond) != 0) return -1;
        if (parse_block(ps, &st.then_body, NULL) != 0) {
            bi_free_block(&st.then_body);
            return -1;
        }
        if (ps->cur.kind == TOK_IDENT && strcmp(ps->cur.text, "else") == 0) {
            advance(ps);
            if (parse_block(ps, &st.else_body, NULL) != 0) {
                bi_free_block(&st.then_body);
                bi_free_block(&st.else_body);
                return -1;
            }
        }
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "while") == 0) {
        st.kind = BI_STMT_WHILE;
        advance(ps);
        if (parse_cond(ps, &st.cond) != 0) return -1;
        if (parse_block(ps, &st.then_body, NULL) != 0) {
            bi_free_block(&st.then_body);
            return -1;
        }
        return push_stmt(blk, &st);
    }
    if (strcmp(kw, "group") == 0) {
        st.kind = BI_STMT_GROUP;
        advance(ps);
        if (expect(ps, TOK_STRING, "group name string") != 0) return -1;
        copy_str(st.group_name, sizeof(st.group_name), ps->cur.text);
        advance(ps);
        if (parse_block(ps, &st.group_body, NULL) != 0) {
            bi_free_block(&st.group_body);
            return -1;
        }
        return push_stmt(blk, &st);
    }

    lex_err(&ps->lx, ps->cur.line, "unknown statement '%s'", kw);
    return -1;
}

static int parse_block(parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt) {
    if (expect(ps, TOK_LBRACE, "'{'") != 0) return -1;
    advance(ps);
    while (ps->cur.kind != TOK_RBRACE && ps->cur.kind != TOK_EOF && ps->cur.kind != TOK_ERR) {
        if (parse_stmt(ps, blk, proto_opt) != 0) return -1;
    }
    if (ps->cur.kind == TOK_ERR) return -1;
    if (expect(ps, TOK_RBRACE, "'}'") != 0) return -1;
    advance(ps);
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

void bi_free_file(bi_file_t *file) {
    if (file == NULL) return;
    free(file->fetches);
    file->fetches = NULL;
    file->fetch_count = 0;
    file->fetch_cap = 0;
    for (size_t i = 0; i < file->proto_count; i++) {
        free(file->protos[i].whens);
        bi_free_block(&file->protos[i].body);
    }
    free(file->protos);
    file->protos = NULL;
    file->proto_count = 0;
    file->proto_cap = 0;
}

int bi_parse_file(const char *path, bi_file_t *out_file, char *errbuf, size_t errbuf_size) {
    memset(out_file, 0, sizeof(*out_file));
    snprintf(out_file->path, sizeof(out_file->path), "%s", path);

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to open '%s'", path);
        }
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0) {
        fclose(fp);
        return -1;
    }

    char *src = malloc((size_t)sz + 1);
    if (src == NULL) {
        fclose(fp);
        return -1;
    }
    size_t read_n = fread(src, 1, (size_t)sz, fp);
    src[read_n] = '\0';
    fclose(fp);

    parser_t ps;
    memset(&ps, 0, sizeof(ps));
    ps.lx.src = src;
    ps.lx.line = 1;
    ps.lx.path = path;
    ps.lx.errbuf = errbuf;
    ps.lx.errbuf_size = errbuf_size;
    advance(&ps);

    while (ps.cur.kind != TOK_EOF && ps.cur.kind != TOK_ERR) {
        /* Top-level remote directive:
           download "https://..." save "IP/TCP/FTP/ftp.bedins" [sync|nosync]
           fetch    "https://..." to   "IP/TCP/SSH/ssh.bedins" [sync|nosync] */
        if (ps.cur.kind == TOK_IDENT &&
            (strcmp(ps.cur.text, "download") == 0 || strcmp(ps.cur.text, "fetch") == 0)) {
            bi_fetch_t fe;
            memset(&fe, 0, sizeof(fe));
            fe.do_sync = 1; /* sync immediately into bedcode by default */
            advance(&ps);

            if (expect(&ps, TOK_STRING, "download URL string") != 0) {
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            copy_str(fe.url, sizeof(fe.url), ps.cur.text);
            advance(&ps);

            if (ps.cur.kind != TOK_IDENT ||
                (strcmp(ps.cur.text, "save") != 0 && strcmp(ps.cur.text, "to") != 0)) {
                lex_err(&ps.lx, ps.cur.line, "expected 'save' or 'to' after download URL");
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            advance(&ps);

            if (expect(&ps, TOK_STRING, "destination relative .bedins path") != 0) {
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            copy_str(fe.dest, sizeof(fe.dest), ps.cur.text);
            advance(&ps);

            if (ps.cur.kind == TOK_IDENT && strcmp(ps.cur.text, "sync") == 0) {
                fe.do_sync = 1;
                advance(&ps);
            } else if (ps.cur.kind == TOK_IDENT && strcmp(ps.cur.text, "nosync") == 0) {
                fe.do_sync = 0;
                advance(&ps);
            }

            if (out_file->fetch_count >= out_file->fetch_cap) {
                size_t ncap = (out_file->fetch_cap == 0) ? 4 : out_file->fetch_cap * 2;
                bi_fetch_t *nf = realloc(out_file->fetches, ncap * sizeof(*nf));
                if (nf == NULL) {
                    bi_free_file(out_file);
                    free(src);
                    return -1;
                }
                out_file->fetches = nf;
                out_file->fetch_cap = ncap;
            }
            out_file->fetches[out_file->fetch_count++] = fe;
            continue;
        }

        if (ps.cur.kind != TOK_IDENT || strcmp(ps.cur.text, "protocol") != 0) {
            lex_err(&ps.lx, ps.cur.line, "expected 'protocol', 'download', or 'fetch'");
            bi_free_file(out_file);
            free(src);
            return -1;
        }
        advance(&ps);

        if (expect(&ps, TOK_IDENT, "protocol name") != 0) {
            bi_free_file(out_file);
            free(src);
            return -1;
        }

        bi_protocol_t proto;
        memset(&proto, 0, sizeof(proto));
        proto.big_endian = 1;
        copy_str(proto.name, sizeof(proto.name), ps.cur.text);
        copy_str(proto.layer, sizeof(proto.layer), ps.cur.text);
        advance(&ps);

        if (parse_block(&ps, &proto.body, &proto) != 0) {
            free(proto.whens);
            bi_free_block(&proto.body);
            bi_free_file(out_file);
            free(src);
            return -1;
        }

        if (out_file->proto_count >= out_file->proto_cap) {
            size_t ncap = (out_file->proto_cap == 0) ? 4 : out_file->proto_cap * 2;
            bi_protocol_t *np = realloc(out_file->protos, ncap * sizeof(*np));
            if (np == NULL) {
                free(proto.whens);
                bi_free_block(&proto.body);
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            out_file->protos = np;
            out_file->proto_cap = ncap;
        }
        out_file->protos[out_file->proto_count++] = proto;
    }

    int failed = (ps.cur.kind == TOK_ERR);
    if (failed) {
        bi_free_file(out_file);
    }
    free(src);
    return failed ? -1 : 0;
}
