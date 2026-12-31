#include "decode_internal.h"

#include <stdio.h>

#define ETH_HDR_LEN     14
#define VLAN_TAG_LEN    4
#define SLL_HDR_LEN     16
#define ARP_ETH_IP_LEN  28

#define ETHERTYPE_IPV4  0x0800
#define ETHERTYPE_ARP   0x0806
#define ETHERTYPE_VLAN  0x8100
#define ETHERTYPE_IPV6  0x86DD
#define ETHERTYPE_EAPOL 0x888E

static const char *ethertype_name(uint16_t ethertype) {
    switch (ethertype) {
        case ETHERTYPE_IPV4:  return "IPv4";
        case ETHERTYPE_ARP:   return "ARP";
        case ETHERTYPE_VLAN:  return "VLAN";
        case ETHERTYPE_IPV6:  return "IPv6";
        case ETHERTYPE_EAPOL: return "EAPOL";
        default:              return "Other";
    }
}

static const char *arp_op_name(uint16_t op) {
    switch (op) {
        case 1:  return "Request";
        case 2:  return "Reply";
        default: return "Other";
    }
}

void bedcode_dispatch_ethertype(uint16_t ethertype,
                                const uint8_t *data,
                                size_t len,
                                size_t offset,
                                bedcode_packet_t *out) {
    out->payload_offset = offset;
    out->payload_len = (len > offset) ? (len - offset) : 0;

    switch (ethertype) {
        case ETHERTYPE_IPV4:
            bedcode_decode_ipv4(data, len, offset, out);
            break;
        case ETHERTYPE_IPV6:
            bedcode_decode_ipv6(data, len, offset, out);
            break;
        case ETHERTYPE_ARP:
            bedcode_decode_arp(data + offset, len - offset, out);
            break;
        case ETHERTYPE_EAPOL:
            bedcode_decode_eapol(data, len, offset, out);
            break;
        default:
            bedcode_set_proto(out, "ETH");
            break;
    }
}

void bedcode_decode_ethernet(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    if (len < ETH_HDR_LEN) {
        out->truncated = 1;
        bedcode_set_proto(out, "ETH");
        bedcode_add_field(out, "ETH", "Status", "Truncated Ethernet header (%zu bytes)", len);
        return;
    }

    char dst_mac[18];
    char src_mac[18];
    bedcode_format_mac(data, dst_mac, sizeof(dst_mac));
    bedcode_format_mac(data + 6, src_mac, sizeof(src_mac));
    uint16_t ethertype = bedcode_read_u16(data + 12);

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), src_mac);
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), dst_mac);
    bedcode_set_proto(out, "ETH");

    bedcode_add_field(out, "ETH", "Src MAC", "%s", src_mac);
    bedcode_add_field(out, "ETH", "Dst MAC", "%s", dst_mac);

    size_t offset = ETH_HDR_LEN;
    if (ethertype == ETHERTYPE_VLAN) {
        if (len < ETH_HDR_LEN + VLAN_TAG_LEN) {
            out->truncated = 1;
            bedcode_add_field(out, "VLAN", "Status", "Truncated 802.1Q tag");
            return;
        }
        uint16_t tci = bedcode_read_u16(data + ETH_HDR_LEN);
        uint16_t vlan_id = (uint16_t)(tci & 0x0FFFu);
        ethertype = bedcode_read_u16(data + ETH_HDR_LEN + 2);
        offset += VLAN_TAG_LEN;
        bedcode_add_field(out, "VLAN", "VLAN ID", "%u", vlan_id);
    }

    bedcode_add_field(out, "ETH", "EtherType", "%s (0x%04x)",
                      ethertype_name(ethertype), ethertype);

    bedcode_dispatch_ethertype(ethertype, data, len, offset, out);
}

void bedcode_decode_linux_sll(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    if (len < SLL_HDR_LEN) {
        out->truncated = 1;
        bedcode_set_proto(out, "SLL");
        bedcode_add_field(out, "SLL", "Status", "Truncated Linux SLL header (%zu bytes)", len);
        return;
    }

    uint16_t pkt_type = bedcode_read_u16(data);
    uint16_t addr_len = bedcode_read_u16(data + 4);
    uint16_t proto = bedcode_read_u16(data + 14);

    bedcode_set_proto(out, "SLL");
    bedcode_add_field(out, "SLL", "Packet Type", "%u", pkt_type);
    if (addr_len == 6) {
        char mac[18];
        bedcode_format_mac(data + 6, mac, sizeof(mac));
        bedcode_copy_str(out->src_addr, sizeof(out->src_addr), mac);
        bedcode_add_field(out, "SLL", "Src MAC", "%s", mac);
    }
    bedcode_add_field(out, "SLL", "Protocol", "%s (0x%04x)", ethertype_name(proto), proto);

    bedcode_dispatch_ethertype(proto, data, len, SLL_HDR_LEN, out);
}

void bedcode_decode_arp(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ARP");
    if (len < ARP_ETH_IP_LEN) {
        out->truncated = 1;
        bedcode_add_field(out, "ARP", "Status", "Truncated ARP packet (%zu bytes)", len);
        return;
    }

    uint16_t htype = bedcode_read_u16(data);
    uint16_t ptype = bedcode_read_u16(data + 2);
    uint8_t hlen = data[4];
    uint8_t plen = data[5];
    uint16_t op = bedcode_read_u16(data + 6);

    bedcode_add_field(out, "ARP", "Operation", "%s (%u)", arp_op_name(op), op);

    if (htype == 1 && ptype == ETHERTYPE_IPV4 && hlen == 6 && plen == 4) {
        char sha[18], spa[16], tha[18], tpa[16];
        bedcode_format_mac(data + 8, sha, sizeof(sha));
        bedcode_format_ipv4(data + 14, spa, sizeof(spa));
        bedcode_format_mac(data + 18, tha, sizeof(tha));
        bedcode_format_ipv4(data + 24, tpa, sizeof(tpa));

        bedcode_copy_str(out->src_addr, sizeof(out->src_addr), spa);
        bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), tpa);

        bedcode_add_field(out, "ARP", "Sender MAC", "%s", sha);
        bedcode_add_field(out, "ARP", "Sender IP", "%s", spa);
        bedcode_add_field(out, "ARP", "Target MAC", "%s", tha);
        bedcode_add_field(out, "ARP", "Target IP", "%s", tpa);

        if (op == 1) {
            snprintf(out->summary, sizeof(out->summary),
                     "Who has %s? Tell %s", tpa, spa);
        } else if (op == 2) {
            snprintf(out->summary, sizeof(out->summary),
                     "%s is at %s", spa, sha);
        }
    }

    out->payload_offset += ARP_ETH_IP_LEN;
    out->payload_len = (len > ARP_ETH_IP_LEN) ? (len - ARP_ETH_IP_LEN) : 0;
}
