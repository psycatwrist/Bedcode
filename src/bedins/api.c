#include "bedins_ast.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bi_rt_node_t *run_root_parse(const bedins_engine_t *engine,
                                    const uint8_t *data,
                                    size_t len,
                                    const char *link_name,
                                    bi_rt_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->engine = engine;
    ctx->data = data;
    ctx->len = len;
    ctx->big_endian = 1;
    snprintf(ctx->highest_proto, sizeof(ctx->highest_proto), "UNKNOWN");
    bi_var_set_str(ctx, "link", (link_name != NULL) ? link_name : "UNKNOWN");

    bi_rt_node_t *root = bi_rt_node_new("Frame", "FRAME", "<packet>", 0);
    if (root == NULL) return NULL;
    root->length = len;

    size_t fidx = 0, pidx = 0;
    if (link_name != NULL && bi_index_lookup(engine, "link", 1, 0, link_name, &fidx, &pidx)) {
        bi_exec_protocol(ctx, fidx, pidx, root);
    } else if (bi_index_lookup_bytes(engine, data, len, 0, &fidx, &pidx)) {
        bi_exec_protocol(ctx, fidx, pidx, root);
    }
    return root;
}

int bedins_parse_packet(const bedins_engine_t *engine,
                        const uint8_t *data,
                        size_t len,
                        const char *link_name,
                        bedins_parsed_t *out) {
    if (engine == NULL || data == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    bi_rt_ctx_t ctx;
    bi_rt_node_t *root = run_root_parse(engine, data, len, link_name, &ctx);
    if (root == NULL) return -1;

    out->bedcode_id = ctx.highest_id;
    out->bedcode_id_count = ctx.stack_id_count;
    memcpy(out->bedcode_ids, ctx.stack_ids, ctx.stack_id_count * sizeof(uint32_t));
    snprintf(out->protocol, sizeof(out->protocol), "%s", ctx.highest_proto);
    snprintf(out->summary, sizeof(out->summary), "%s",
             ctx.summary[0] ? ctx.summary : ctx.highest_proto);
    out->truncated = ctx.truncated;
    bi_flatten_node(root, out);

    bi_rt_node_free(root);
    return 0;
}

int bedins_parse_to_json(const bedins_engine_t *engine,
                         const uint8_t *data,
                         size_t len,
                         const char *link_name,
                         char **out_json,
                         char *errbuf,
                         size_t errbuf_size) {
    if (engine == NULL || data == NULL || out_json == NULL) {
        if (errbuf != NULL && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "invalid argument");
        }
        return -1;
    }
    *out_json = NULL;

    bi_rt_ctx_t ctx;
    bi_rt_node_t *root = run_root_parse(engine, data, len, link_name, &ctx);
    if (root == NULL) return -1;

    bi_jbuf_t jb;
    bi_jb_init(&jb);
    bi_jb_fmt(&jb, "{\"bedcode_id\":%u,\"bedcode_ids\":[", (unsigned)ctx.highest_id);
    for (size_t i = 0; i < ctx.stack_id_count; i++) {
        if (i > 0) bi_jb_ch(&jb, ',');
        bi_jb_fmt(&jb, "%u", (unsigned)ctx.stack_ids[i]);
    }
    bi_jb_str(&jb, "],\"protocol\":");
    bi_jb_json_str(&jb, ctx.highest_proto);
    bi_jb_fmt(&jb, ",\"length\":%zu,\"truncated\":%s,\"summary\":",
              len, ctx.truncated ? "true" : "false");
    bi_jb_json_str(&jb, ctx.summary[0] ? ctx.summary : ctx.highest_proto);
    bi_jb_str(&jb, ",\"nodes\":[");
    for (size_t i = 0; i < root->child_count; i++) {
        if (i > 0) bi_jb_ch(&jb, ',');
        bi_emit_node_json(root->children[i], &jb);
    }
    bi_jb_str(&jb, "]}");

    bi_rt_node_free(root);

    if (jb.oom) {
        free(jb.data);
        return -1;
    }
    *out_json = jb.data;
    return 0;
}
