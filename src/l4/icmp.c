#include "decode_internal.h"

#include <stdio.h>

#define ICMP_MIN_HDR_LEN 4

static const char *icmp_type_name(uint8_t type) {
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:  return "Destination Unreachable";
        case 5:  return "Redirect";
        case 8:  return "Echo Request";
        case 11: return "Time Exceeded";
        default: return "Other";
    }
}

void bedcode_decode_icmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ICMP");

    if (len < offset + ICMP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "ICMP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated ICMP header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmp_type_name(type);

    bedcode_add_field_at(out, "ICMP", "Type", offset + 0, 1, "%s (%u)", label, type);
    bedcode_add_field_at(out, "ICMP", "Code", offset + 1, 1, "%u", code);
    bedcode_add_field_at(out, "ICMP", "Checksum", offset + 2, 2, "0x%04x", checksum);

    if ((type == 0 || type == 8) && len >= offset + 8) {
        uint16_t id = bedcode_read_u16(icmp + 4);
        uint16_t seq = bedcode_read_u16(icmp + 6);
        bedcode_add_field_at(out, "ICMP", "Echo ID", offset + 4, 2, "%u", id);
        bedcode_add_field_at(out, "ICMP", "Echo Seq", offset + 6, 2, "%u", seq);
        snprintf(out->summary, sizeof(out->summary),
                 "%s -> %s %s id=%u seq=%u",
                 out->src_addr, out->dst_addr, label, id, seq);
    } else {
        snprintf(out->summary, sizeof(out->summary),
                 "%s -> %s %s (code %u)",
                 out->src_addr, out->dst_addr, label, code);
    }

    out->payload_offset = offset + ((len >= offset + 8) ? 8 : ICMP_MIN_HDR_LEN);
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
}
