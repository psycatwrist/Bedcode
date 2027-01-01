#include "bedins_ast.h"

#include <stdio.h>
#include <stdlib.h>

void bi_rt_node_free(bi_rt_node_t *n) {
    if (n == NULL) return;
    free(n->fields);
    for (size_t i = 0; i < n->child_count; i++) {
        bi_rt_node_free(n->children[i]);
    }
    free(n->children);
    free(n);
}

bi_rt_node_t *bi_rt_node_new(const char *name, const char *layer, const char *source, size_t offset) {
    bi_rt_node_t *n = calloc(1, sizeof(*n));
    if (n == NULL) return NULL;
    snprintf(n->name, sizeof(n->name), "%s", name ? name : "");
    snprintf(n->layer, sizeof(n->layer), "%s", layer ? layer : "");
    snprintf(n->source, sizeof(n->source), "%s", source ? source : "");
    n->offset = offset;
    return n;
}

void bi_rt_node_add_field(bi_rt_node_t *n, const char *key, const char *label,
                          const char *val, size_t off, size_t len) {
    if (n->field_count >= n->field_cap) {
        size_t ncap = (n->field_cap == 0) ? 12 : n->field_cap * 2;
        bi_rt_field_t *nf = realloc(n->fields, ncap * sizeof(*nf));
        if (nf == NULL) return;
        n->fields = nf;
        n->field_cap = ncap;
    }
    bi_rt_field_t *f = &n->fields[n->field_count++];
    snprintf(f->key, sizeof(f->key), "%s", key ? key : "");
    snprintf(f->label, sizeof(f->label), "%s", label ? label : "");
    snprintf(f->value, sizeof(f->value), "%s", val ? val : "");
    f->offset = off;
    f->length = len;
}

void bi_rt_node_add_child(bi_rt_node_t *parent, bi_rt_node_t *child) {
    if (parent->child_count >= parent->child_cap) {
        size_t ncap = (parent->child_cap == 0) ? 4 : parent->child_cap * 2;
        bi_rt_node_t **nc = realloc(parent->children, ncap * sizeof(*nc));
        if (nc == NULL) {
            bi_rt_node_free(child);
            return;
        }
        parent->children = nc;
        parent->child_cap = ncap;
    }
    parent->children[parent->child_count++] = child;
}

void bi_emit_node_json(const bi_rt_node_t *n, bi_jbuf_t *jb) {
    bi_jb_fmt(jb, "{\"bedcode_id\":%u,\"name\":", (unsigned)n->bedcode_id);
    bi_jb_json_str(jb, n->name);
    bi_jb_str(jb, ",\"layer\":");
    bi_jb_json_str(jb, n->layer);
    bi_jb_str(jb, ",\"source\":");
    bi_jb_json_str(jb, n->source);
    bi_jb_fmt(jb, ",\"offset\":%zu,\"length\":%zu,\"fields\":[", n->offset, n->length);
    for (size_t i = 0; i < n->field_count; i++) {
        if (i > 0) bi_jb_ch(jb, ',');
        const bi_rt_field_t *f = &n->fields[i];
        bi_jb_str(jb, "{\"key\":");
        bi_jb_json_str(jb, f->key);
        bi_jb_str(jb, ",\"label\":");
        bi_jb_json_str(jb, f->label);
        bi_jb_str(jb, ",\"value\":");
        bi_jb_json_str(jb, f->value);
        bi_jb_fmt(jb, ",\"offset\":%zu,\"length\":%zu}", f->offset, f->length);
    }
    bi_jb_str(jb, "],\"children\":[");
    for (size_t i = 0; i < n->child_count; i++) {
        if (i > 0) bi_jb_ch(jb, ',');
        bi_emit_node_json(n->children[i], jb);
    }
    bi_jb_str(jb, "]}");
}

void bi_flatten_node(const bi_rt_node_t *n, bedins_parsed_t *out) {
    for (size_t i = 0; i < n->field_count && out->field_count < BEDINS_MAX_FIELDS; i++) {
        bedins_flat_field_t *dst = &out->fields[out->field_count++];
        snprintf(dst->layer, sizeof(dst->layer), "%s", n->layer);
        snprintf(dst->key, sizeof(dst->key), "%s", n->fields[i].key);
        snprintf(dst->value, sizeof(dst->value), "%s", n->fields[i].value);
        dst->offset = n->fields[i].offset;
        dst->length = n->fields[i].length;
    }
    for (size_t i = 0; i < n->child_count; i++) {
        bi_flatten_node(n->children[i], out);
    }
}
