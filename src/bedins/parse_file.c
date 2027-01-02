#include "bedins_ast.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bi_free_file(bi_file_t *file) {
    if (file == NULL) return;
    free(file->fetches);
    file->fetches = NULL;
    file->fetch_count = 0;
    file->fetch_cap = 0;
    for (size_t i = 0; i < file->proto_count; i++) {
        free(file->protos[i].whens);
        free(file->protos[i].actions);
        bi_free_block(&file->protos[i].body);
        bi_free_block(&file->protos[i].build_body);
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

    bi_parser_t ps;
    memset(&ps, 0, sizeof(ps));
    ps.lx.src = src;
    ps.lx.line = 1;
    ps.lx.path = path;
    ps.lx.errbuf = errbuf;
    ps.lx.errbuf_size = errbuf_size;
    bi_advance(&ps);

    while (ps.cur.kind != TOK_EOF && ps.cur.kind != TOK_ERR) {
        /* Top-level remote directive:
           download "https://..." save "IP/TCP/FTP/ftp.bedins" [sync|nosync]
           fetch    "https://..." to   "IP/TCP/SSH/ssh.bedins" [sync|nosync] */
        if (ps.cur.kind == TOK_IDENT &&
            (strcmp(ps.cur.text, "download") == 0 || strcmp(ps.cur.text, "fetch") == 0)) {
            bi_fetch_t fe;
            memset(&fe, 0, sizeof(fe));
            fe.do_sync = 1; /* sync immediately into bedcode by default */
            bi_advance(&ps);

            if (bi_expect(&ps, TOK_STRING, "download URL string") != 0) {
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            bi_copy_str(fe.url, sizeof(fe.url), ps.cur.text);
            bi_advance(&ps);

            if (ps.cur.kind != TOK_IDENT ||
                (strcmp(ps.cur.text, "save") != 0 && strcmp(ps.cur.text, "to") != 0)) {
                bi_lex_err(&ps.lx, ps.cur.line, "expected 'save' or 'to' after download URL");
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            bi_advance(&ps);

            if (bi_expect(&ps, TOK_STRING, "destination relative .bedins path") != 0) {
                bi_free_file(out_file);
                free(src);
                return -1;
            }
            bi_copy_str(fe.dest, sizeof(fe.dest), ps.cur.text);
            bi_advance(&ps);

            if (ps.cur.kind == TOK_IDENT && strcmp(ps.cur.text, "sync") == 0) {
                fe.do_sync = 1;
                bi_advance(&ps);
            } else if (ps.cur.kind == TOK_IDENT && strcmp(ps.cur.text, "nosync") == 0) {
                fe.do_sync = 0;
                bi_advance(&ps);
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
            bi_lex_err(&ps.lx, ps.cur.line, "expected 'protocol', 'download', or 'fetch'");
            bi_free_file(out_file);
            free(src);
            return -1;
        }
        bi_advance(&ps);

        if (bi_expect(&ps, TOK_IDENT, "protocol name") != 0) {
            bi_free_file(out_file);
            free(src);
            return -1;
        }

        bi_protocol_t proto;
        memset(&proto, 0, sizeof(proto));
        proto.big_endian = 1;
        bi_copy_str(proto.name, sizeof(proto.name), ps.cur.text);
        bi_copy_str(proto.layer, sizeof(proto.layer), ps.cur.text);
        bi_advance(&ps);

        if (bi_parse_block(&ps, &proto.body, &proto) != 0) {
            free(proto.whens);
            free(proto.actions);
            bi_free_block(&proto.body);
            bi_free_block(&proto.build_body);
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
