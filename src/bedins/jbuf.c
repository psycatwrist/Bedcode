#include "bedins_ast.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bi_jb_init(bi_jbuf_t *jb) {
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
    jb->oom = 0;
}

int bi_jb_reserve(bi_jbuf_t *jb, size_t extra) {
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

void bi_jb_mem(bi_jbuf_t *jb, const char *s, size_t n) {
    if (n == 0 || !bi_jb_reserve(jb, n)) return;
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

void bi_jb_str(bi_jbuf_t *jb, const char *s) {
    if (s != NULL) bi_jb_mem(jb, s, strlen(s));
}

void bi_jb_ch(bi_jbuf_t *jb, char c) {
    bi_jb_mem(jb, &c, 1);
}

void bi_jb_fmt(bi_jbuf_t *jb, const char *fmt, ...) {
    if (jb->oom) return;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (n < 0 || !bi_jb_reserve(jb, (size_t)n)) return;
    va_start(args, fmt);
    vsnprintf(jb->data + jb->len, (size_t)n + 1, fmt, args);
    va_end(args);
    jb->len += (size_t)n;
}

void bi_jb_json_str(bi_jbuf_t *jb, const char *s) {
    bi_jb_ch(jb, '"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            switch (*p) {
                case '"':  bi_jb_str(jb, "\\\""); break;
                case '\\': bi_jb_str(jb, "\\\\"); break;
                case '\b': bi_jb_str(jb, "\\b"); break;
                case '\f': bi_jb_str(jb, "\\f"); break;
                case '\n': bi_jb_str(jb, "\\n"); break;
                case '\r': bi_jb_str(jb, "\\r"); break;
                case '\t': bi_jb_str(jb, "\\t"); break;
                default:
                    if (*p < 0x20) bi_jb_fmt(jb, "\\u%04x", *p);
                    else bi_jb_ch(jb, (char)*p);
                    break;
            }
        }
    }
    bi_jb_ch(jb, '"');
}
