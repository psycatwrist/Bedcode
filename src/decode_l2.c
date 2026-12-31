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

static const char *mac_scope(const uint8_t *mac) {
    if (mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff &&
        mac[3] == 0xff && mac[4] == 0xff && mac[5] == 0xff) {
        return " [Broadcast]";
    }
    if (mac[0] & 0x01u) return " [Multicast]";
    if (mac[0] & 0x02u) return " [Local]";
    return "";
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
            bedcode_decode_arp(data, len, offset, out);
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
        bedcode_add_field_at(out, "ETH", "Status", 0, len, "Truncated Ethernet header (%zu bytes)", len);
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

    bedcode_add_field_at(out, "ETH", "Dst MAC", 0, 6, "%s%s", dst_mac, mac_scope(data));
    bedcode_add_field_at(out, "ETH", "Src MAC", 6, 6, "%s%s", src_mac, mac_scope(data + 6));

    size_t et_off = 12;
    size_t offset = ETH_HDR_LEN;
    if (ethertype == ETHERTYPE_VLAN) {
        if (len < ETH_HDR_LEN + VLAN_TAG_LEN) {
            out->truncated = 1;
            bedcode_add_field_at(out, "VLAN", "Status", ETH_HDR_LEN, len - ETH_HDR_LEN, "Truncated 802.1Q tag");
            return;
        }
        uint16_t tci = bedcode_read_u16(data + ETH_HDR_LEN);
        uint16_t pcp = (uint16_t)((tci >> 13) & 0x07u);
        uint16_t dei = (uint16_t)((tci >> 12) & 0x01u);
        uint16_t vlan_id = (uint16_t)(tci & 0x0FFFu);
        ethertype = bedcode_read_u16(data + ETH_HDR_LEN + 2);
        bedcode_add_field_at(out, "VLAN", "TPID", 12, 2, "0x8100 (802.1Q)");
        bedcode_add_field_at(out, "VLAN", "VLAN ID", 14, 2, "%u (PCP=%u, DEI=%u)", vlan_id, pcp, dei);
        et_off = 16;
        offset += VLAN_TAG_LEN;
    }

    bedcode_add_field_at(out, "ETH", "EtherType", et_off, 2, "%s (0x%04x)",
                         ethertype_name(ethertype), ethertype);

    bedcode_dispatch_ethertype(ethertype, data, len, offset, out);
}

void bedcode_decode_linux_sll(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    if (len < SLL_HDR_LEN) {
        out->truncated = 1;
        bedcode_set_proto(out, "SLL");
        bedcode_add_field_at(out, "SLL", "Status", 0, len, "Truncated Linux SLL header (%zu bytes)", len);
        return;
    }

    uint16_t pkt_type = bedcode_read_u16(data);
    uint16_t arphrd = bedcode_read_u16(data + 2);
    uint16_t addr_len = bedcode_read_u16(data + 4);
    uint16_t proto = bedcode_read_u16(data + 14);

    bedcode_set_proto(out, "SLL");
    bedcode_add_field_at(out, "SLL", "Packet Type", 0, 2, "%u", pkt_type);
    bedcode_add_field_at(out, "SLL", "ARPHRD Type", 2, 2, "%u", arphrd);
    if (addr_len == 6) {
        char mac[18];
        bedcode_format_mac(data + 6, mac, sizeof(mac));
        bedcode_copy_str(out->src_addr, sizeof(out->src_addr), mac);
        bedcode_add_field_at(out, "SLL", "Src MAC", 6, 6, "%s", mac);
    }
    bedcode_add_field_at(out, "SLL", "Protocol", 14, 2, "%s (0x%04x)", ethertype_name(proto), proto);

    bedcode_dispatch_ethertype(proto, data, len, SLL_HDR_LEN, out);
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
    bedcode_add_field_at(out, "ARP", "Protocol Type", offset + 2, 2, "0x%04x (%s)", ptype, ethertype_name(ptype));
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
