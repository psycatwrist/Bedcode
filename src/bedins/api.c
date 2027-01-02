#include "bedins_ast.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t radiotap_effective_len(const uint8_t *data, size_t len, const char *link_name) {
    if (link_name == NULL || strcmp(link_name, "IEEE802_11_RADIO") != 0 || len < 8) {
        return len;
    }
    uint16_t rt_len = (uint16_t)data[2] | ((uint16_t)data[3] << 8);
    if (rt_len < 8 || rt_len > len) {
        return len;
    }
    uint32_t present0 = (uint32_t)data[4] |
                        ((uint32_t)data[5] << 8) |
                        ((uint32_t)data[6] << 16) |
                        ((uint32_t)data[7] << 24);
    size_t pos = 8;
    uint32_t cur = present0;
    while ((cur & 0x80000000u) != 0 && pos + 4 <= rt_len) {
        cur = (uint32_t)data[pos] |
              ((uint32_t)data[pos + 1] << 8) |
              ((uint32_t)data[pos + 2] << 16) |
              ((uint32_t)data[pos + 3] << 24);
        pos += 4;
    }
    if (present0 & (1u << 0)) { /* TSFT: 8-byte aligned */
        size_t rem = pos % 8;
        if (rem != 0) pos += (8 - rem);
        pos += 8;
    }
    if ((present0 & (1u << 1)) && pos < rt_len) { /* Flags */
        uint8_t flags = data[pos];
        if ((flags & 0x10u) != 0 && len >= (size_t)rt_len + 4) {
            return len - 4; /* Strip trailing 4-byte 802.11 FCS */
        }
    }
    return len;
}

static bi_rt_node_t *run_root_parse(const bedins_engine_t *engine,
                                    const uint8_t *data,
                                    size_t len,
                                    const char *link_name,
                                    bi_rt_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->engine = engine;
    ctx->data = data;
    ctx->len = radiotap_effective_len(data, len, link_name);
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
