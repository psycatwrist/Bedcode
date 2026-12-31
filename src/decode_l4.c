#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

#define TCP_MIN_HDR_LEN  20
#define UDP_HDR_LEN      8
#define ICMP_MIN_HDR_LEN 4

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
        if ((flags & table[i].mask) == 0) {
            continue;
        }
        int written = snprintf(buf + pos, buf_size - pos, "%s%s",
                               (pos > 0) ? ", " : "", table[i].name);
        if (written < 0 || (size_t)written >= buf_size - pos) {
            break;
        }
        pos += (size_t)written;
    }

    if (pos == 0) {
        bedcode_copy_str(buf, buf_size, "NONE");
    }
}

static const char *icmp_type_name(uint8_t type) {
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:  return "Destination Unreachable";
        case 5:  return "Redirect";
        case 8:  return "Echo Request";
        case 11: return "Time Exceeded";
        default: return "Other";
    }
}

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

void bedcode_decode_tcp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "TCP");

    if (len < offset + TCP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field(out, "TCP", "Status", "Truncated TCP header");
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

    bedcode_add_field(out, "TCP", "Src Port", "%u", src_port);
    bedcode_add_field(out, "TCP", "Dst Port", "%u", dst_port);
    bedcode_add_field(out, "TCP", "Seq", "%u", seq);
    bedcode_add_field(out, "TCP", "Ack", "%u", ack);
    bedcode_add_field(out, "TCP", "Flags", "%s", flags_str);
    bedcode_add_field(out, "TCP", "Window", "%u", window);
    bedcode_add_field(out, "TCP", "Header Len", "%zu bytes", hdr_len);

    if (out->payload_len > 0) {
        bedcode_add_field(out, "PAYLOAD", "Length", "%zu bytes", out->payload_len);
        bedcode_decode_l7_tcp(data, len, out->payload_offset, src_port, dst_port, out);
    }
}

void bedcode_decode_udp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "UDP");

    if (len < offset + UDP_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field(out, "UDP", "Status", "Truncated UDP header");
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

    bedcode_add_field(out, "UDP", "Src Port", "%u", src_port);
    bedcode_add_field(out, "UDP", "Dst Port", "%u", dst_port);
    bedcode_add_field(out, "UDP", "Length", "%u bytes", udp_len);
    bedcode_add_field(out, "UDP", "Checksum", "0x%04x", checksum);

    if (out->payload_len > 0) {
        bedcode_add_field(out, "PAYLOAD", "Length", "%zu bytes", out->payload_len);
        bedcode_decode_l7_udp(data, len, out->payload_offset, src_port, dst_port, out);
    }
}

void bedcode_decode_icmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ICMP");

    if (len < offset + ICMP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field(out, "ICMP", "Status", "Truncated ICMP header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmp_type_name(type);

    bedcode_add_field(out, "ICMP", "Type", "%s (%u)", label, type);
    bedcode_add_field(out, "ICMP", "Code", "%u", code);
    bedcode_add_field(out, "ICMP", "Checksum", "0x%04x", checksum);

    if ((type == 0 || type == 8) && len >= offset + 8) {
        uint16_t id = bedcode_read_u16(icmp + 4);
        uint16_t seq = bedcode_read_u16(icmp + 6);
        bedcode_add_field(out, "ICMP", "Echo ID", "%u", id);
        bedcode_add_field(out, "ICMP", "Echo Seq", "%u", seq);
        snprintf(out->summary, sizeof(out->summary),
                 "%s -> %s %s id=%u seq=%u",
                 out->src_addr, out->dst_addr, label, id, seq);
    } else {
        snprintf(out->summary, sizeof(out->summary),
                 "%s -> %s %s (code %u)",
                 out->src_addr, out->dst_addr, label, code);
    }

    out->payload_offset = offset + ((len >= offset + 8) ? 8 : ICMP_MIN_HDR_LEN);
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
}

void bedcode_decode_icmpv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ICMPv6");

    if (len < offset + ICMP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field(out, "ICMPv6", "Status", "Truncated ICMPv6 header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmpv6_type_name(type);

    bedcode_add_field(out, "ICMPv6", "Type", "%s (%u)", label, type);
    bedcode_add_field(out, "ICMPv6", "Code", "%u", code);
    bedcode_add_field(out, "ICMPv6", "Checksum", "0x%04x", checksum);

    snprintf(out->summary, sizeof(out->summary),
             "%s -> %s %s (code %u)",
             out->src_addr, out->dst_addr, label, code);

    out->payload_offset = offset + ICMP_MIN_HDR_LEN;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
}
