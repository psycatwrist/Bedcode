#include "decode_internal.h"

#define IPV6_HDR_LEN 40

extern const char *bedcode_ip_proto_name(uint8_t proto);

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
    bedcode_add_field_at(out, "IPv6", "Next Header", offset + 6, 1, "%s (%u)", bedcode_ip_proto_name(next_hdr), next_hdr);
    bedcode_add_field_at(out, "IPv6", "Hop Limit", offset + 7, 1, "%u", hop_limit);
    bedcode_add_field_at(out, "IPv6", "Src IP", offset + 8, 16, "%s", src);
    bedcode_add_field_at(out, "IPv6", "Dst IP", offset + 24, 16, "%s", dst);

    size_t ip6_end = offset + IPV6_HDR_LEN + (size_t)payload_len;
    size_t effective_len = (payload_len > 0 && ip6_end < len) ? ip6_end : len;

    bedcode_dispatch_ip_proto(next_hdr, data, effective_len, offset + IPV6_HDR_LEN, out);
}
