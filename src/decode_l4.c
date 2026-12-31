#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

#define TCP_MIN_HDR_LEN  20
#define UDP_HDR_LEN      8
#define ICMP_MIN_HDR_LEN 4
#define IGMP_MIN_LEN     8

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

void bedcode_decode_icmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out) {
    bedcode_set_proto(out, "ICMP");

    if (len < offset + ICMP_MIN_HDR_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "ICMP", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated ICMP header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmp_type_name(type);

    bedcode_add_field_at(out, "ICMP", "Type", offset + 0, 1, "%s (%u)", label, type);
    bedcode_add_field_at(out, "ICMP", "Code", offset + 1, 1, "%u", code);
    bedcode_add_field_at(out, "ICMP", "Checksum", offset + 2, 2, "0x%04x", checksum);

    if ((type == 0 || type == 8) && len >= offset + 8) {
        uint16_t id = bedcode_read_u16(icmp + 4);
        uint16_t seq = bedcode_read_u16(icmp + 6);
        bedcode_add_field_at(out, "ICMP", "Echo ID", offset + 4, 2, "%u", id);
        bedcode_add_field_at(out, "ICMP", "Echo Seq", offset + 6, 2, "%u", seq);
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
        bedcode_add_field_at(out, "ICMPv6", "Status", offset, (len > offset) ? (len - offset) : 0,
                             "Truncated ICMPv6 header");
        return;
    }

    const uint8_t *icmp = data + offset;
    uint8_t type = icmp[0];
    uint8_t code = icmp[1];
    uint16_t checksum = bedcode_read_u16(icmp + 2);
    const char *label = icmpv6_type_name(type);

    bedcode_add_field_at(out, "ICMPv6", "Type", offset + 0, 1, "%s (%u)", label, type);
    bedcode_add_field_at(out, "ICMPv6", "Code", offset + 1, 1, "%u", code);
    bedcode_add_field_at(out, "ICMPv6", "Checksum", offset + 2, 2, "0x%04x", checksum);

    snprintf(out->summary, sizeof(out->summary),
             "%s -> %s %s (code %u)",
             out->src_addr, out->dst_addr, label, code);

    out->payload_offset = offset + ICMP_MIN_HDR_LEN;
    out->payload_len = (len > out->payload_offset) ? (len - out->payload_offset) : 0;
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
