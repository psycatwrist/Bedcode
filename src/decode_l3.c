#include "decode_internal.h"

#include <stdio.h>

#define IPV4_MIN_HDR_LEN 20
#define IPV6_HDR_LEN     40

#define IP_PROTO_ICMP    1
#define IP_PROTO_IGMP    2
#define IP_PROTO_TCP     6
#define IP_PROTO_UDP     17
#define IP_PROTO_ICMPV6  58

static const char *ip_proto_name(uint8_t proto) {
    switch (proto) {
        case IP_PROTO_ICMP:   return "ICMP";
        case IP_PROTO_IGMP:   return "IGMP";
        case IP_PROTO_TCP:    return "TCP";
        case IP_PROTO_UDP:    return "UDP";
        case IP_PROTO_ICMPV6: return "ICMPv6";
        default:              return "Other";
    }
}

void bedcode_dispatch_ip_proto(uint8_t proto,
                               const uint8_t *data,
                               size_t len,
                               size_t offset,
                               bedcode_packet_t *out) {
    out->payload_offset = offset;
    out->payload_len = (len > offset) ? (len - offset) : 0;

    switch (proto) {
        case IP_PROTO_TCP:
            bedcode_decode_tcp(data, len, offset, out);
            break;
        case IP_PROTO_UDP:
            bedcode_decode_udp(data, len, offset, out);
            break;
        case IP_PROTO_ICMP:
            bedcode_decode_icmp(data, len, offset, out);
            break;
        case IP_PROTO_ICMPV6:
            bedcode_decode_icmpv6(data, len, offset, out);
            break;
        case IP_PROTO_IGMP:
            bedcode_decode_igmp(data, len, offset, out);
            break;
        default:
            break;
    }
}

void bedcode_decode_ipv4(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "IPv4");

    if (len < offset + IPV4_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "IPv4", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated IPv4 header");
        return;
    }

    const uint8_t *ip = data + offset;
    uint8_t version = (uint8_t)(ip[0] >> 4);
    size_t ihl = (size_t)(ip[0] & 0x0Fu) * 4u;
    uint8_t dscp = (uint8_t)(ip[1] >> 2);
    uint8_t ecn = (uint8_t)(ip[1] & 0x03u);
    uint16_t total_len = bedcode_read_u16(ip + 2);
    uint16_t ident = bedcode_read_u16(ip + 4);
    uint16_t flags_frag = bedcode_read_u16(ip + 6);
    int flag_df = (flags_frag & 0x4000u) != 0;
    int flag_mf = (flags_frag & 0x2000u) != 0;
    uint16_t frag_off = (uint16_t)((flags_frag & 0x1FFFu) * 8u);
    uint8_t ttl = ip[8];
    uint8_t proto = ip[9];
    uint16_t checksum = bedcode_read_u16(ip + 10);

    if (version != 4 || ihl < IPV4_MIN_HDR_LEN || len < offset + ihl) {
        out->truncated = 1;
        bedcode_add_field_at(out, "IPv4", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Invalid or truncated IPv4 header (ihl=%zu)", ihl);
        return;
    }

    char src[16], dst[16];
    bedcode_format_ipv4(ip + 12, src, sizeof(src));
    bedcode_format_ipv4(ip + 16, dst, sizeof(dst));

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), src);
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), dst);

    bedcode_add_field_at(out, "IPv4", "Version / IHL", offset + 0, 1, "IPv4, %zu bytes", ihl);
    bedcode_add_field_at(out, "IPv4", "DSCP / ECN", offset + 1, 1, "DSCP=%u, ECN=%u", dscp, ecn);
    bedcode_add_field_at(out, "IPv4", "Total Len", offset + 2, 2, "%u bytes", total_len);
    bedcode_add_field_at(out, "IPv4", "Identification", offset + 4, 2, "0x%04x (%u)", ident, ident);
    bedcode_add_field_at(out, "IPv4", "Flags / Frag", offset + 6, 2, "%s%s offset=%u",
                         flag_df ? "DF " : "", flag_mf ? "MF " : (flag_df ? "" : "None"), frag_off);
    bedcode_add_field_at(out, "IPv4", "TTL", offset + 8, 1, "%u", ttl);
    bedcode_add_field_at(out, "IPv4", "Protocol", offset + 9, 1, "%s (%u)", ip_proto_name(proto), proto);
    bedcode_add_field_at(out, "IPv4", "Checksum", offset + 10, 2, "0x%04x", checksum);
    bedcode_add_field_at(out, "IPv4", "Src IP", offset + 12, 4, "%s", src);
    bedcode_add_field_at(out, "IPv4", "Dst IP", offset + 16, 4, "%s", dst);

    if (ihl > IPV4_MIN_HDR_LEN) {
        bedcode_add_field_at(out, "IPv4", "Options", offset + 20, ihl - 20, "%zu bytes", ihl - 20);
    }

    size_t ip_end = offset + (size_t)total_len;
    size_t effective_len = (total_len >= ihl && ip_end < len) ? ip_end : len;

    bedcode_dispatch_ip_proto(proto, data, effective_len, offset + ihl, out);
}

void bedcode_decode_ipv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "IPv6");

    if (len < offset + IPV6_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "IPv6", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated IPv6 header");
        return;
    }

    const uint8_t *ip6 = data + offset;
    uint32_t vtf = bedcode_read_u32(ip6);
    uint8_t tc = (uint8_t)((vtf >> 20) & 0xFFu);
    uint32_t flow = vtf & 0xFFFFFu;
    uint16_t payload_len = bedcode_read_u16(ip6 + 4);
    uint8_t next_hdr = ip6[6];
    uint8_t hop_limit = ip6[7];

    char src[BEDCODE_ADDR_LEN], dst[BEDCODE_ADDR_LEN];
    bedcode_format_ipv6(ip6 + 8, src, sizeof(src));
    bedcode_format_ipv6(ip6 + 24, dst, sizeof(dst));

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), src);
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), dst);

    bedcode_add_field_at(out, "IPv6", "Ver / TC / Flow", offset + 0, 4, "IPv6, TC=0x%02x, Flow=0x%05x", tc, flow);
    bedcode_add_field_at(out, "IPv6", "Payload Len", offset + 4, 2, "%u bytes", payload_len);
    bedcode_add_field_at(out, "IPv6", "Next Header", offset + 6, 1, "%s (%u)", ip_proto_name(next_hdr), next_hdr);
    bedcode_add_field_at(out, "IPv6", "Hop Limit", offset + 7, 1, "%u", hop_limit);
    bedcode_add_field_at(out, "IPv6", "Src IP", offset + 8, 16, "%s", src);
    bedcode_add_field_at(out, "IPv6", "Dst IP", offset + 24, 16, "%s", dst);

    size_t ip6_end = offset + IPV6_HDR_LEN + (size_t)payload_len;
    size_t effective_len = (payload_len > 0 && ip6_end < len) ? ip6_end : len;

    bedcode_dispatch_ip_proto(next_hdr, data, effective_len, offset + IPV6_HDR_LEN, out);
}
