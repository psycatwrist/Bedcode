#include "bedins_ast.h"
#include "decode_internal.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int bi_index_lookup_bytes(const bedins_engine_t *eng,
                          const uint8_t *data,
                          size_t len,
                          size_t base_off,
                          size_t *out_file_idx,
                          size_t *out_proto_idx) {
    for (size_t i = 0; i < eng->index_count; i++) {
        const bi_index_entry_t *e = &eng->index[i];
        if (e->op != BI_OP_BYTES_EQ && e->op != BI_OP_ASCII_EQ) continue;
        if (bi_match_bytes_cond(data, len, base_off,
                                e->byte_off, e->byte_len, e->pattern, e->pattern_len)) {
            *out_file_idx = e->file_idx;
            *out_proto_idx = e->proto_idx;
            return 1;
        }
    }
    return 0;
}

int bi_index_lookup(const bedins_engine_t *eng,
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
        frc = bi_execute_fetches(engine, file_path, fetches_copy, fetch_n, errbuf, errbuf_size);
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
