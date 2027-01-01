#include "decode_internal.h"

#include <arpa/inet.h>
#include <stdio.h>

void bedcode_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    snprintf(dst, dst_size, "%s", (src != NULL) ? src : "");
}

void bedcode_set_proto(bedcode_packet_t *out, const char *proto) {
    bedcode_copy_str(out->protocol, sizeof(out->protocol), proto);
}

void bedcode_format_mac(const uint8_t *mac, char *buf, size_t len) {
    snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void bedcode_format_ipv4(const uint8_t *ip, char *buf, size_t len) {
    snprintf(buf, len, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void bedcode_format_ipv6(const uint8_t *ip, char *buf, size_t len) {
    if (inet_ntop(AF_INET6, ip, buf, (socklen_t)len) == NULL) {
        bedcode_copy_str(buf, len, "::");
    }
}

void bedcode_format_hex(const uint8_t *bytes, size_t n, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0) {
        return;
    }
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 2 < buf_size; i++) {
        int written = snprintf(buf + pos, buf_size - pos, "%02x", bytes[i]);
        if (written < 0) {
            break;
        }
        pos += (size_t)written;
    }
    buf[pos] = '\0';
}

void bedcode_format_ascii_safe(const uint8_t *bytes, size_t n, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0) {
        return;
    }
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 1 < buf_size; i++) {
        uint8_t c = bytes[i];
        buf[pos++] = (c >= 32 && c <= 126) ? (char)c : '.';
    }
    buf[pos] = '\0';
}
