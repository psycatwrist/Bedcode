/*
 * schema_json.c — Exports loaded .bedins protocol schemas, field metadata,
 * enums/flags descriptions, and paired packet actions as JSON.
 */
#include "encode_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t count_block_fields(const bi_block_t *blk) {
    size_t total = 0;
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];
        if (st->kind == BI_STMT_FIELD) {
            if (st->ftype != BI_FT_BITS && st->ftype != BI_FT_EXPR) total++;
        } else if (st->kind == BI_STMT_GROUP) {
            total += count_block_fields(&st->group_body);
        }
    }
    return total;
}

static void derive_category(const bi_protocol_t *pr, const char *path, char *out, size_t out_sz) {
    if (pr->category[0] != '\0') {
        snprintf(out, out_sz, "%s", pr->category);
        return;
    }
    const char *marker = "bedins_lib/";
    const char *p = (path != NULL) ? strstr(path, marker) : NULL;
    if (p != NULL) {
        p += strlen(marker);
        const char *slash = strrchr(p, '/');
        if (slash != NULL && slash > p) {
            size_t n = (size_t)(slash - p);
            if (n >= out_sz) n = out_sz - 1;
            memcpy(out, p, n);
            out[n] = '\0';
            return;
        }
    }
    snprintf(out, out_sz, "Other");
}

static void emit_schema_fields(const bi_block_t *blk,
                               int big_endian,
                               const char *cur_section,
                               bi_jbuf_t *jb,
                               int *first) {
    for (size_t i = 0; i < blk->count; i++) {
        const bi_stmt_t *st = &blk->items[i];
        if (st->kind == BI_STMT_GROUP) {
            emit_schema_fields(&st->group_body, big_endian, st->group_name, jb, first);
            continue;
        }
        if (st->kind != BI_STMT_FIELD) continue;
        if (st->ftype == BI_FT_BITS || st->ftype == BI_FT_EXPR) continue;

        if (!(*first)) bi_jb_ch(jb, ',');
        *first = 0;

        const char *sec = (st->section[0] != '\0') ? st->section : (cur_section ? cur_section : "");

        bi_jb_str(jb, "{\"name\":");
        bi_jb_json_str(jb, st->name);
        bi_jb_str(jb, ",\"label\":");
        bi_jb_json_str(jb, st->label);
        bi_jb_str(jb, ",\"section\":");
        bi_jb_json_str(jb, sec);
        bi_jb_str(jb, ",\"type\":");
        bi_jb_json_str(jb, bi_ftype_name(st->ftype));
        bi_jb_str(jb, ",\"fmt\":");
        bi_jb_json_str(jb, bi_fmt_name(st->fmt));
        bi_jb_str(jb, ",\"endian\":");
        bi_jb_json_str(jb, big_endian ? "big" : "little");
        bi_jb_str(jb, ",\"hint\":");
        bi_jb_json_str(jb, st->hint);
        bi_jb_str(jb, ",\"default\":");
        bi_jb_json_str(jb, st->default_val);
        bi_jb_fmt(jb, ",\"is_tlv\":%s,\"tlv_tag\":%u,\"fixed_len\":%llu",
                  st->is_tlv ? "true" : "false",
                  (unsigned)st->tlv_tag,
                  (st->has_len_expr && st->len_expr.has_literal)
                      ? (unsigned long long)st->len_expr.literal
                      : 0ULL);

        bi_jb_str(jb, ",\"enums\":[");
        for (size_t j = 0; j < st->enum_count; j++) {
            if (j > 0) bi_jb_ch(jb, ',');
            bi_jb_fmt(jb, "{\"key\":%llu,\"label\":", (unsigned long long)st->enums[j].key);
            bi_jb_json_str(jb, st->enums[j].label);
            bi_jb_str(jb, ",\"desc\":");
            bi_jb_json_str(jb, st->enums[j].desc);
            bi_jb_ch(jb, '}');
        }
        bi_jb_str(jb, "],\"flags\":[");
        for (size_t j = 0; j < st->flag_count; j++) {
            if (j > 0) bi_jb_ch(jb, ',');
            bi_jb_fmt(jb, "{\"key\":%llu,\"label\":", (unsigned long long)st->flags[j].key);
            bi_jb_json_str(jb, st->flags[j].label);
            bi_jb_str(jb, ",\"desc\":");
            bi_jb_json_str(jb, st->flags[j].desc);
            bi_jb_ch(jb, '}');
        }
        bi_jb_str(jb, "]}");
    }
}

static void emit_proto_actions(const bi_protocol_t *pr, bi_jbuf_t *jb) {
    bi_jb_str(jb, ",\"actions\":[");
    for (size_t i = 0; i < pr->action_count; i++) {
        const bi_action_t *a = &pr->actions[i];
        if (i > 0) bi_jb_ch(jb, ',');
        bi_jb_str(jb, "{\"label\":");
        bi_jb_json_str(jb, a->label);
        bi_jb_fmt(jb, ",\"target_id\":%u,\"swap_addrs\":%s,\"clear\":",
                  (unsigned)a->target_id, a->swap_addrs ? "true" : "false");
        bi_jb_json_str(jb, a->clear_fields);
        bi_jb_str(jb, ",\"set\":");
        bi_jb_json_str(jb, a->preset_fields);
        bi_jb_str(jb, ",\"desc\":");
        bi_jb_json_str(jb, a->desc);
        bi_jb_ch(jb, '}');
    }
    bi_jb_ch(jb, ']');
}

int bedins_list_schemas_json(const bedins_engine_t *engine,
                             char **out_json,
                             char *errbuf,
                             size_t errbuf_size) {
    if (engine == NULL || out_json == NULL) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid argument");
        return -1;
    }
    *out_json = NULL;

    bi_jbuf_t jb;
    bi_jb_init(&jb);
    bi_jb_str(&jb, "{\"schemas\":[");
    int first = 1;
    for (size_t fi = 0; fi < engine->file_count; fi++) {
        const bi_file_t *f = &engine->files[fi];
        for (size_t pi = 0; pi < f->proto_count; pi++) {
            const bi_protocol_t *pr = &f->protos[pi];
            if (pr->id == 0) continue;
            if (!first) bi_jb_ch(&jb, ',');
            first = 0;
            char cat[96];
            derive_category(pr, f->path, cat, sizeof(cat));
            bi_jb_fmt(&jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)pr->id);
            bi_jb_json_str(&jb, pr->name);
            bi_jb_str(&jb, ",\"layer\":");
            bi_jb_json_str(&jb, pr->layer);
            bi_jb_str(&jb, ",\"category\":");
            bi_jb_json_str(&jb, cat);
            bi_jb_str(&jb, ",\"short_desc\":");
            bi_jb_json_str(&jb, pr->short_desc);
            bi_jb_str(&jb, ",\"long_desc\":");
            bi_jb_json_str(&jb, pr->long_desc);
            bi_jb_str(&jb, ",\"endian\":");
            bi_jb_json_str(&jb, pr->big_endian ? "big" : "little");
            bi_jb_fmt(&jb, ",\"has_builder\":%s", pr->has_builder ? "true" : "false");
            bi_jb_str(&jb, ",\"file\":");
            bi_jb_json_str(&jb, f->path);
            bi_jb_fmt(&jb, ",\"field_count\":%zu", count_block_fields(bi_active_build_block(pr)));
            emit_proto_actions(pr, &jb);
            bi_jb_ch(&jb, '}');
        }
    }
    bi_jb_str(&jb, "]}");

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}

int bedins_schema_json(const bedins_engine_t *engine,
                       uint32_t bedcode_id,
                       char **out_json,
                       char *errbuf,
                       size_t errbuf_size) {
    if (engine == NULL || out_json == NULL || bedcode_id == 0) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "invalid argument");
        return -1;
    }
    *out_json = NULL;

    size_t fidx = 0, pidx = 0;
    if (!bi_find_proto_by_id(engine, bedcode_id, &fidx, &pidx)) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "bedcode_id %u not found", (unsigned)bedcode_id);
        }
        return -1;
    }

    const bi_file_t *f = &engine->files[fidx];
    const bi_protocol_t *pr = &f->protos[pidx];
    char cat[96];
    derive_category(pr, f->path, cat, sizeof(cat));

    bi_jbuf_t jb;
    bi_jb_init(&jb);
    bi_jb_fmt(&jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)pr->id);
    bi_jb_json_str(&jb, pr->name);
    bi_jb_str(&jb, ",\"layer\":");
    bi_jb_json_str(&jb, pr->layer);
    bi_jb_str(&jb, ",\"category\":");
    bi_jb_json_str(&jb, cat);
    bi_jb_str(&jb, ",\"short_desc\":");
    bi_jb_json_str(&jb, pr->short_desc);
    bi_jb_str(&jb, ",\"long_desc\":");
    bi_jb_json_str(&jb, pr->long_desc);
    bi_jb_str(&jb, ",\"endian\":");
    bi_jb_json_str(&jb, pr->big_endian ? "big" : "little");
    bi_jb_fmt(&jb, ",\"has_builder\":%s", pr->has_builder ? "true" : "false");
    bi_jb_str(&jb, ",\"file\":");
    bi_jb_json_str(&jb, f->path);
    bi_jb_str(&jb, ",\"summary\":");
    bi_jb_json_str(&jb, pr->summary_tmpl);
    bi_jb_str(&jb, ",\"fields\":[");
    int first = 1;
    emit_schema_fields(bi_active_build_block(pr), pr->big_endian, "", &jb, &first);
    bi_jb_ch(&jb, ']');
    emit_proto_actions(pr, &jb);
    bi_jb_ch(&jb, '}');

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}
