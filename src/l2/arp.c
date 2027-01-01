#include "decode_internal.h"

#include <stdio.h>

#define ARP_ETH_IP_LEN 28
#define ETHERTYPE_IPV4 0x0800

static const char *arp_op_name(uint16_t op) {
    switch (op) {
        case 1:  return "Request";
        case 2:  return "Reply";
        default: return "Other";
    }
}

void bedcode_decode_arp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ARP");
    if (len < offset + ARP_ETH_IP_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "ARP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated ARP packet");
        return;
    }

    const uint8_t *arp = data + offset;
    uint16_t htype = bedcode_read_u16(arp);
    uint16_t ptype = bedcode_read_u16(arp + 2);
    uint8_t hlen = arp[4];
    uint8_t plen = arp[5];
    uint16_t op = bedcode_read_u16(arp + 6);

    bedcode_add_field_at(out, "ARP", "Hardware Type", offset + 0, 2, "%u (%s)", htype, (htype == 1) ? "Ethernet" : "Other");
    bedcode_add_field_at(out, "ARP", "Protocol Type", offset + 2, 2, "0x%04x (%s)", ptype, bedcode_ethertype_name(ptype));
    bedcode_add_field_at(out, "ARP", "Operation", offset + 6, 2, "%s (%u)", arp_op_name(op), op);

    if (htype == 1 && ptype == ETHERTYPE_IPV4 && hlen == 6 && plen == 4) {
        char sha[18], spa[16], tha[18], tpa[16];
        bedcode_format_mac(arp + 8, sha, sizeof(sha));
        bedcode_format_ipv4(arp + 14, spa, sizeof(spa));
        bedcode_format_mac(arp + 18, tha, sizeof(tha));
        bedcode_format_ipv4(arp + 24, tpa, sizeof(tpa));

        bedcode_copy_str(out->src_addr, sizeof(out->src_addr), spa);
        bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), tpa);

        bedcode_add_field_at(out, "ARP", "Sender MAC", offset + 8, 6, "%s", sha);
        bedcode_add_field_at(out, "ARP", "Sender IP", offset + 14, 4, "%s", spa);
        bedcode_add_field_at(out, "ARP", "Target MAC", offset + 18, 6, "%s", tha);
        bedcode_add_field_at(out, "ARP", "Target IP", offset + 24, 4, "%s", tpa);

        if (op == 1) {
            snprintf(out->summary, sizeof(out->summary), "Who has %s? Tell %s", tpa, spa);
        } else if (op == 2) {
            snprintf(out->summary, sizeof(out->summary), "%s is at %s", spa, sha);
        }
    }

    out->payload_offset = offset + ARP_ETH_IP_LEN;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
}
