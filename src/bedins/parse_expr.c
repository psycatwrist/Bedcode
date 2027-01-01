#include "bedins_ast.h"

#include <string.h>

int bi_parse_expr(bi_parser_t *ps, bi_expr_t *out) {
    memset(out, 0, sizeof(*out));
    if (ps->cur.kind == TOK_NUM) {
        out->has_literal = 1;
        out->literal = ps->cur.num;
        bi_advance(ps);
        return 0;
    }
    if (ps->cur.kind != TOK_IDENT) {
        bi_lex_err(&ps->lx, ps->cur.line, "expected expression (variable or number)");
        return -1;
    }
    bi_copy_str(out->var, sizeof(out->var), ps->cur.text);
    bi_advance(ps);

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
        bi_advance(ps);
        if (ps->cur.kind == TOK_NUM) {
            out->rhs = (int64_t)ps->cur.num;
            bi_advance(ps);
        } else if (ps->cur.kind == TOK_IDENT) {
            bi_copy_str(out->rhs_var, sizeof(out->rhs_var), ps->cur.text);
            bi_advance(ps);
        } else {
            bi_lex_err(&ps->lx, ps->cur.line, "expected operand after operator '%c'", out->op);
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

int bi_parse_cond(bi_parser_t *ps, bi_cond_t *out) {
    memset(out, 0, sizeof(*out));

    /* Byte / hex / ASCII offset condition:
       bytes[offset, len] == 0x0806   or   bytes[offset, len] == "aa bb cc"
       ascii[offset, len] == "GET " */
    if (ps->cur.kind == TOK_IDENT &&
        (strcmp(ps->cur.text, "bytes") == 0 ||
         strcmp(ps->cur.text, "hex") == 0 ||
         strcmp(ps->cur.text, "ascii") == 0)) {
        int is_ascii = (strcmp(ps->cur.text, "ascii") == 0);
        bi_copy_str(out->key, sizeof(out->key), is_ascii ? "ascii" : "bytes");
        bi_advance(ps);
        if (bi_expect(ps, TOK_LBRACK, "'['") != 0) return -1;
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "byte offset") != 0) return -1;
        out->byte_off = (size_t)ps->cur.num;
        bi_advance(ps);
        if (ps->cur.kind == TOK_COMMA || ps->cur.kind == TOK_COLON) {
            bi_advance(ps);
            if (bi_expect(ps, TOK_NUM, "byte length") != 0) return -1;
            out->byte_len = (size_t)ps->cur.num;
            bi_advance(ps);
        } else {
            out->byte_len = 0; /* infer from pattern */
        }
        if (bi_expect(ps, TOK_RBRACK, "']'") != 0) return -1;
        bi_advance(ps);

        int is_ne = 0;
        if (ps->cur.kind == TOK_EQEQ) is_ne = 0;
        else if (ps->cur.kind == TOK_NE) is_ne = 1;
        else {
            bi_lex_err(&ps->lx, ps->cur.line, "expected '==' or '!=' after byte slice");
            return -1;
        }
        bi_advance(ps);

        if (is_ascii) {
            if (bi_expect(ps, TOK_STRING, "ASCII string pattern") != 0) return -1;
            size_t slen = strlen(ps->cur.text);
            if (slen == 0 || slen > BI_PAT_MAX) {
                bi_lex_err(&ps->lx, ps->cur.line, "ASCII pattern must be 1..%d bytes", BI_PAT_MAX);
                return -1;
            }
            memcpy(out->pattern, ps->cur.text, slen);
            out->pattern_len = slen;
            if (out->byte_len == 0) out->byte_len = slen;
            bi_copy_str(out->str_val, sizeof(out->str_val), ps->cur.text);
            out->op = is_ne ? BI_OP_ASCII_NE : BI_OP_ASCII_EQ;
            out->is_string = 1;
            bi_advance(ps);
            return 0;
        }

        if (ps->cur.kind == TOK_NUM) {
            const char *txt = ps->cur.text;
            if (txt[0] == '0' && (txt[1] == 'x' || txt[1] == 'X')) {
                if (parse_hex_pattern_str(txt, out->pattern, BI_PAT_MAX, &out->pattern_len) != 0) {
                    bi_lex_err(&ps->lx, ps->cur.line, "invalid hex byte pattern '%s'", txt);
                    return -1;
                }
            } else {
                size_t len = (out->byte_len > 0) ? out->byte_len : 1;
                if (len > BI_PAT_MAX) {
                    bi_lex_err(&ps->lx, ps->cur.line, "byte length exceeds %d", BI_PAT_MAX);
                    return -1;
                }
                for (size_t i = 0; i < len; i++) {
                    out->pattern[len - 1 - i] = (uint8_t)((ps->cur.num >> (i * 8)) & 0xFFu);
                }
                out->pattern_len = len;
            }
            if (out->byte_len == 0) out->byte_len = out->pattern_len;
            out->op = is_ne ? BI_OP_BYTES_NE : BI_OP_BYTES_EQ;
            bi_advance(ps);
            return 0;
        }
        if (ps->cur.kind == TOK_STRING) {
            if (parse_hex_pattern_str(ps->cur.text, out->pattern, BI_PAT_MAX, &out->pattern_len) != 0) {
                bi_lex_err(&ps->lx, ps->cur.line, "invalid hex string '%s'", ps->cur.text);
                return -1;
            }
            if (out->byte_len == 0) out->byte_len = out->pattern_len;
            out->op = is_ne ? BI_OP_BYTES_NE : BI_OP_BYTES_EQ;
            bi_advance(ps);
            return 0;
        }

        bi_lex_err(&ps->lx, ps->cur.line, "expected hex literal or string after byte comparison");
        return -1;
    }

    /* Parenthesized bit test: (flags & 0x10) != 0 */
    if (ps->cur.kind == TOK_LPAREN) {
        bi_advance(ps);
        if (bi_expect(ps, TOK_IDENT, "variable name") != 0) return -1;
        bi_copy_str(out->key, sizeof(out->key), ps->cur.text);
        bi_advance(ps);
        if (bi_expect(ps, TOK_AMP, "'&'") != 0) return -1;
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "bitmask") != 0) return -1;
        out->mask = ps->cur.num;
        bi_advance(ps);
        if (bi_expect(ps, TOK_RPAREN, "')'") != 0) return -1;
        bi_advance(ps);
        if (ps->cur.kind == TOK_NE) {
            out->op = BI_OP_BIT_NZ;
        } else if (ps->cur.kind == TOK_EQEQ) {
            out->op = BI_OP_BIT_Z;
        } else {
            bi_lex_err(&ps->lx, ps->cur.line, "expected '==' or '!=' after bitmask expression");
            return -1;
        }
        bi_advance(ps);
        if (bi_expect(ps, TOK_NUM, "0") != 0) return -1;
        bi_advance(ps);
        return 0;
    }

    if (bi_expect(ps, TOK_IDENT, "condition key") != 0) return -1;
    bi_copy_str(out->key, sizeof(out->key), ps->cur.text);
    bi_advance(ps);

    switch (ps->cur.kind) {
        case TOK_EQEQ: out->op = BI_OP_EQ; break;
        case TOK_NE:   out->op = BI_OP_NE; break;
        case TOK_LT:   out->op = BI_OP_LT; break;
        case TOK_LE:   out->op = BI_OP_LE; break;
        case TOK_GT:   out->op = BI_OP_GT; break;
        case TOK_GE:   out->op = BI_OP_GE; break;
        default:
            bi_lex_err(&ps->lx, ps->cur.line, "expected comparison operator (==, !=, <, <=, >, >=)");
            return -1;
    }
    bi_advance(ps);

    if (ps->cur.kind == TOK_STRING) {
        out->is_string = 1;
        bi_copy_str(out->str_val, sizeof(out->str_val), ps->cur.text);
        bi_advance(ps);
        return 0;
    }
    if (ps->cur.kind == TOK_NUM) {
        out->is_string = 0;
        out->num_val = ps->cur.num;
        bi_advance(ps);
        return 0;
    }

    bi_lex_err(&ps->lx, ps->cur.line, "expected number or string value in condition");
    return -1;
}
