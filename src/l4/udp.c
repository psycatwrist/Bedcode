#include "decode_internal.h"

#define UDP_HDR_LEN 8

void bedcode_decode_udp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "UDP");

    if (len < offset + UDP_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "UDP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated UDP header");
        return;
    }

    const uint8_t *udp = data + offset;
    uint16_t src_port = bedcode_read_u16(udp);
    uint16_t dst_port = bedcode_read_u16(udp + 2);
    uint16_t udp_len = bedcode_read_u16(udp + 4);
    uint16_t checksum = bedcode_read_u16(udp + 6);

    out->src_port = src_port;
    out->dst_port = dst_port;
    out->has_ports = 1;
    out->payload_offset = offset + UDP_HDR_LEN;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;

    bedcode_add_field_at(out, "UDP", "Src Port", offset + 0, 2, "%u", src_port);
    bedcode_add_field_at(out, "UDP", "Dst Port", offset + 2, 2, "%u", dst_port);
    bedcode_add_field_at(out, "UDP", "Length", offset + 4, 2, "%u bytes", udp_len);
    bedcode_add_field_at(out, "UDP", "Checksum", offset + 6, 2, "0x%04x", checksum);

    if (out->payload_len > 0) {
        bedcode_add_field_at(out, "PAYLOAD", "Length", out->payload_offset, out->payload_len,
                             "%zu bytes", out->payload_len);
        bedcode_decode_l7_udp(data, len, out->payload_offset, src_port, dst_port, out);
    }
}
