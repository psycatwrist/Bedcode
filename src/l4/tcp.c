#include "decode_internal.h"

#include <stdio.h>

#define TCP_MIN_HDR_LEN 20

static void format_tcp_flags(uint8_t flags, char *buf, size_t buf_size) {
    struct flag_entry {
        uint8_t mask;
        const char *name;
    };
    static const struct flag_entry table[] = {
        {0x02, "SYN"},
        {0x10, "ACK"},
        {0x01, "FIN"},
        {0x04, "RST"},
        {0x08, "PSH"},
        {0x20, "URG"},
        {0x40, "ECE"},
        {0x80, "CWR"}
    };

    size_t pos = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((flags & table[i].mask) == 0) continue;
        int written = snprintf(buf + pos, buf_size - pos, "%s%s",
                               (pos > 0) ? ", " : "", table[i].name);
        if (written < 0 || (size_t)written >= buf_size - pos) break;
        pos += (size_t)written;
    }

    if (pos == 0) {
        bedcode_copy_str(buf, buf_size, "NONE");
    }
}

void bedcode_decode_tcp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "TCP");

    if (len < offset + TCP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "TCP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated TCP header");
        return;
    }

    const uint8_t *tcp = data + offset;
    uint16_t src_port = bedcode_read_u16(tcp);
    uint16_t dst_port = bedcode_read_u16(tcp + 2);
    uint32_t seq = bedcode_read_u32(tcp + 4);
    uint32_t ack = bedcode_read_u32(tcp + 8);
    size_t hdr_len = (size_t)(tcp[12] >> 4) * 4u;
    uint8_t flags = tcp[13];
    uint16_t window = bedcode_read_u16(tcp + 14);
    uint16_t checksum = bedcode_read_u16(tcp + 16);
    uint16_t urg_ptr = bedcode_read_u16(tcp + 18);

    if (hdr_len < TCP_MIN_HDR_LEN || len < offset + hdr_len) {
        out->truncated = 1;
        hdr_len = (len > offset) ? (len - offset) : 0;
    }

    char flags_str[48];
    format_tcp_flags(flags, flags_str, sizeof(flags_str));

    out->src_port = src_port;
    out->dst_port = dst_port;
    out->has_ports = 1;
    out->payload_offset = offset + hdr_len;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;

    bedcode_add_field_at(out, "TCP", "Src Port", offset + 0, 2, "%u", src_port);
    bedcode_add_field_at(out, "TCP", "Dst Port", offset + 2, 2, "%u", dst_port);
    bedcode_add_field_at(out, "TCP", "Seq", offset + 4, 4, "%u", seq);
    bedcode_add_field_at(out, "TCP", "Ack", offset + 8, 4, "%u", ack);
    bedcode_add_field_at(out, "TCP", "Header Len", offset + 12, 1, "%zu bytes", hdr_len);
    bedcode_add_field_at(out, "TCP", "Flags", offset + 13, 1, "%s", flags_str);
    bedcode_add_field_at(out, "TCP", "Window", offset + 14, 2, "%u", window);
    bedcode_add_field_at(out, "TCP", "Checksum", offset + 16, 2, "0x%04x", checksum);
    if (urg_ptr != 0 || (flags & 0x20u)) {
        bedcode_add_field_at(out, "TCP", "Urgent Ptr", offset + 18, 2, "%u", urg_ptr);
    }
    if (hdr_len > TCP_MIN_HDR_LEN) {
        bedcode_add_field_at(out, "TCP", "Options", offset + 20, hdr_len - 20, "%zu bytes", hdr_len - 20);
    }

    if (out->payload_len > 0) {
        bedcode_add_field_at(out, "PAYLOAD", "Length", out->payload_offset, out->payload_len,
                             "%zu bytes", out->payload_len);
        bedcode_decode_l7_tcp(data, len, out->payload_offset, src_port, dst_port, out);
    }
}
