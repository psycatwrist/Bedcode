#include "decode_internal.h"

#include <stdio.h>

#define IGMP_MIN_LEN 8

static const char *igmp_type_name(uint8_t type) {
    switch (type) {
        case 0x11: return "Membership Query";
        case 0x12: return "v1 Membership Report";
        case 0x16: return "v2 Membership Report";
        case 0x17: return "Leave Group";
        case 0x22: return "v3 Membership Report";
        default:   return "Other";
    }
}

void bedcode_decode_igmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "IGMP");
    if (len < offset + IGMP_MIN_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "IGMP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated IGMP message");
        return;
    }

    const uint8_t *igmp = data + offset;
    uint8_t type = igmp[0];
    uint8_t max_resp = igmp[1];
    uint16_t checksum = bedcode_read_u16(igmp + 2);
    char group[16];
    bedcode_format_ipv4(igmp + 4, group, sizeof(group));

    bedcode_add_field_at(out, "IGMP", "Type", offset + 0, 1, "%s (0x%02x)", igmp_type_name(type), type);
    bedcode_add_field_at(out, "IGMP", "Max Resp Time", offset + 1, 1, "%u (%.1f s)", max_resp, max_resp / 10.0);
    bedcode_add_field_at(out, "IGMP", "Checksum", offset + 2, 2, "0x%04x", checksum);
    bedcode_add_field_at(out, "IGMP", "Group Addr", offset + 4, 4, "%s", group);

    snprintf(out->summary, sizeof(out->summary),
             "IGMP %s group=%s", igmp_type_name(type), group);
}
