#include "bedins_ast.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bi_lex_err(bi_lexer_t *lx, int line, const char *fmt, ...) {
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

static void skip_ws_and_comments(bi_lexer_t *lx) {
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

bi_token_t bi_next_token(bi_lexer_t *lx) {
    skip_ws_and_comments(lx);
    bi_token_t t;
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
            bi_lex_err(lx, t.line, "unterminated string literal");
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
            bi_lex_err(lx, t.line, "unexpected character '%c'", c);
            t.kind = TOK_ERR;
            break;
    }
    return t;
}

void bi_copy_str(char *dst, size_t dst_size, const char *src) {
    size_t n = strlen(src);
    if (n >= dst_size) n = dst_size - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void bi_advance(bi_parser_t *ps) {
    ps->cur = bi_next_token(&ps->lx);
}

int bi_expect(bi_parser_t *ps, bi_tok_kind_t k, const char *what) {
    if (ps->cur.kind != k) {
        bi_lex_err(&ps->lx, ps->cur.line, "expected %s", what);
        return -1;
    }
    return 0;
}
