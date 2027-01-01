#ifndef NETHAT_BRIDGE_H
#define NETHAT_BRIDGE_H

#include "bedcode.h"
#include "bedins.h"
#include "bedrock.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Decodes a Bedrock packet using both the compiled C decoder (bedcode.h)
 * and the declarative .bedins engine (bedins.h).
 */
int nethat_bridge_decode(const bedins_engine_t *engine,
                         const char *datalink_name,
                         const bedrock_packet_t *raw_pkt,
                         bedcode_packet_t *out_c_decoded,
                         bedins_parsed_t *out_bedins);

/**
 * Synthesizes a raw packet from a .bedins `bedcode_id` + key/value fields
 * (via Bedcode) and immediately transmits it on an open live Bedrock session.
 */
bedrock_status_t nethat_bridge_build_and_send(const bedins_engine_t *engine,
                                              bedrock_session_t *session,
                                              uint32_t bedcode_id,
                                              const bedins_kv_t *kvs,
                                              size_t kv_count,
                                              size_t *out_sent_len,
                                              char *errbuf,
                                              size_t errbuf_size);

#ifdef __cplusplus
}
#endif

#endif /* NETHAT_BRIDGE_H */
