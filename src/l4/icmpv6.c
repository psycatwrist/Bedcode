#include "decode_internal.h"

#include <stdio.h>

#define ICMPV6_MIN_HDR_LEN 4

static const char *icmpv6_type_name(uint8_t type) {
    switch (type) {
        case 1:   return "Destination Unreachable";
        case 3:   return "Time Exceeded";
        case 128: return "Echo Request";
        case 129: return "Echo Reply";
        case 133: return "Router Solicitation";
        case 134: return "Router Advertisement";
        case 135: return "Neighbor Solicitation";
        case 136: return "Neighbor Advertisement";
        default:  return "Other";
    }
}

void bedcode_decode_icmpv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ICMPv6");

    if (len < offset + ICMPV6_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "ICMPv6", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated ICMPv6 header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmpv6_type_name(type);

    bedcode_add_field_at(out, "ICMPv6", "Type", offset + 0, 1, "%s (%u)", label, type);
    bedcode_add_field_at(out, "ICMPv6", "Code", offset + 1, 1, "%u", code);
    bedcode_add_field_at(out, "ICMPv6", "Checksum", offset + 2, 2, "0x%04x", checksum);

    snprintf(out->summary, sizeof(out->summary),
             "%s -> %s %s (code %u)",
             out->src_addr, out->dst_addr, label, code);

    out->payload_offset = offset + ICMPV6_MIN_HDR_LEN;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
}
