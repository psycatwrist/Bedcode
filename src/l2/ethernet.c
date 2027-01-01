#include "decode_internal.h"

#define ETH_HDR_LEN     14
#define VLAN_TAG_LEN    4
#define ETHERTYPE_IPV4  0x0800
#define ETHERTYPE_ARP   0x0806
#define ETHERTYPE_VLAN  0x8100
#define ETHERTYPE_IPV6  0x86DD
#define ETHERTYPE_EAPOL 0x888E

const char *bedcode_ethertype_name(uint16_t ethertype) {
    switch (ethertype) {
        case ETHERTYPE_IPV4:  return "IPv4";
        case ETHERTYPE_ARP:   return "ARP";
        case ETHERTYPE_VLAN:  return "VLAN";
        case ETHERTYPE_IPV6:  return "IPv6";
        case ETHERTYPE_EAPOL: return "EAPOL";
        default:              return "Other";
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
                         bedcode_ethertype_name(ethertype), ethertype);

    bedcode_dispatch_ethertype(ethertype, data, len, offset, out);
}
