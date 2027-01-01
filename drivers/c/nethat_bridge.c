#include "nethat_bridge.h"

#include <stdlib.h>

int nethat_bridge_decode(const bedins_engine_t *engine,
                         const char *datalink_name,
                         const bedrock_packet_t *raw_pkt,
                         bedcode_packet_t *out_c_decoded,
                         bedins_parsed_t *out_bedins) {
    if (raw_pkt == NULL || raw_pkt->data == NULL) {
        return -1;
    }

    if (out_c_decoded != NULL) {
        bedcode_link_t link = bedcode_link_from_name(datalink_name);
        bedcode_decode(raw_pkt->data, raw_pkt->captured_len, link, out_c_decoded);
    }

    if (out_bedins != NULL && engine != NULL) {
        return bedins_parse_packet(engine, raw_pkt->data, raw_pkt->captured_len,
                                   datalink_name, out_bedins);
    }

    return 0;
}

bedrock_status_t nethat_bridge_build_and_send(const bedins_engine_t *engine,
                                              bedrock_session_t *session,
                                              uint32_t bedcode_id,
                                              const bedins_kv_t *kvs,
                                              size_t kv_count,
                                              size_t *out_sent_len,
                                              char *errbuf,
                                              size_t errbuf_size) {
    uint8_t *raw = NULL;
    size_t len = 0;

    if (bedins_build_packet(engine, bedcode_id, kvs, kv_count,
                            &raw, &len, errbuf, errbuf_size) != 0) {
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_status_t st = bedrock_send(session, raw, len, errbuf, errbuf_size);
    if (st == BEDROCK_OK && out_sent_len != NULL) {
        *out_sent_len = len;
    }
    free(raw);
    return st;
}
