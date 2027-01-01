#include "decode_internal.h"

#include <stdio.h>

#define EAPOL_HDR_LEN 4

static const char *eapol_type_name(uint8_t t) {
    switch (t) {
        case 0:  return "EAP-Packet";
        case 1:  return "EAPOL-Start";
        case 2:  return "EAPOL-Logoff";
        case 3:  return "EAPOL-Key";
        case 4:  return "EAPOL-Encap-ASF-Alert";
        default: return "Unknown";
    }
}

void bedcode_decode_eapol(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "EAPOL");

    if (len < offset + EAPOL_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "EAPOL", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated EAPOL header");
        return;
    }

    const uint8_t *p = data + offset;
    uint8_t version = p[0];
    uint8_t type = p[1];
    uint16_t body_len = bedcode_read_u16(p + 2);

    bedcode_add_field_at(out, "EAPOL", "Version", offset + 0, 1, "%u (%s)",
                         version, (version == 1) ? "802.1X-2001" : (version == 2) ? "802.1X-2004" : "802.1X-2010+");
    bedcode_add_field_at(out, "EAPOL", "Type", offset + 1, 1, "%s (%u)", eapol_type_name(type), type);
    bedcode_add_field_at(out, "EAPOL", "Body Len", offset + 2, 2, "%u bytes", body_len);

    size_t body_off = offset + EAPOL_HDR_LEN;
    size_t avail = (len > body_off) ? (len - body_off) : 0;
    size_t body_avail = (body_len < avail) ? body_len : avail;
    out->payload_offset = body_off;
    out->payload_len = body_avail;

    if (type == 0) {
        bedcode_decode_eap_packet(data + body_off, body_off, body_avail, out);
        return;
    }
    if (type == 3) {
        bedcode_decode_eapol_key(data, len, body_off, body_avail, out);
        return;
    }

    snprintf(out->summary, sizeof(out->summary), "%s (%s -> %s)",
             eapol_type_name(type), out->src_addr, out->dst_addr);
}
