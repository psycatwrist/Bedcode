#define _DEFAULT_SOURCE

#include "decode_internal.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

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

bedcode_link_t bedcode_link_from_name(const char *datalink_name) {
    if (datalink_name == NULL) {
        return BEDCODE_LINK_UNKNOWN;
    }
    if (strcmp(datalink_name, "EN10MB") == 0) {
        return BEDCODE_LINK_ETHERNET;
    }
    if (strcmp(datalink_name, "LINUX_SLL") == 0) {
        return BEDCODE_LINK_LINUX_SLL;
    }
    if (strcmp(datalink_name, "RAW") == 0 || strcmp(datalink_name, "RAWIP") == 0) {
        return BEDCODE_LINK_RAW;
    }
    if (strcmp(datalink_name, "IEEE802_11_RADIO") == 0) {
        return BEDCODE_LINK_RADIOTAP;
    }
    return BEDCODE_LINK_UNKNOWN;
}

static int add_field_v(bedcode_packet_t *pkt,
                       const char *layer,
                       const char *key,
                       size_t offset,
                       size_t length,
                       const char *fmt,
                       va_list args) {
    if (pkt == NULL || key == NULL || fmt == NULL) {
        return -1;
    }
    if (pkt->field_count >= BEDCODE_MAX_FIELDS) {
        return -1;
    }

    bedcode_field_t *f = &pkt->fields[pkt->field_count];
    bedcode_copy_str(f->layer, sizeof(f->layer), (layer != NULL) ? layer : "CUSTOM");
    bedcode_copy_str(f->key, sizeof(f->key), key);
    f->offset = (offset > 65535u) ? 65535u : (uint16_t)offset;
    f->length = (length > 65535u) ? 65535u : (uint16_t)length;

    vsnprintf(f->value, sizeof(f->value), fmt, args);
    pkt->field_count++;
    return 0;
}

int bedcode_add_field(bedcode_packet_t *pkt,
                      const char *layer,
                      const char *key,
                      const char *fmt,
                      ...) {
    va_list args;
    va_start(args, fmt);
    int rc = add_field_v(pkt, layer, key, 0, 0, fmt, args);
    va_end(args);
    return rc;
}

int bedcode_add_field_at(bedcode_packet_t *pkt,
                         const char *layer,
                         const char *key,
                         size_t offset,
                         size_t length,
                         const char *fmt,
                         ...) {
    va_list args;
    va_start(args, fmt);
    int rc = add_field_v(pkt, layer, key, offset, length, fmt, args);
    va_end(args);
    return rc;
}

const bedcode_field_t *bedcode_find_field(const bedcode_packet_t *pkt,
                                          const char *layer,
                                          const char *key) {
    if (pkt == NULL || key == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pkt->field_count; i++) {
        const bedcode_field_t *f = &pkt->fields[i];
        if (layer != NULL && strcmp(f->layer, layer) != 0) {
            continue;
        }
        if (strcmp(f->key, key) == 0) {
            return f;
        }
    }
    return NULL;
}

static void build_summary(bedcode_packet_t *out) {
    /* Sub-decoders like ARP/ICMP may already provide a tailored summary. */
    if (out->summary[0] != '\0') {
        return;
    }

    if (out->has_ports) {
        const bedcode_field_t *flags = bedcode_find_field(out, "TCP", "Flags");
        if (flags != NULL) {
            snprintf(out->summary, sizeof(out->summary),
                     "%s:%u -> %s:%u [%s] len=%zu",
                     out->src_addr, out->src_port,
                     out->dst_addr, out->dst_port,
                     flags->value, out->payload_len);
        } else {
            snprintf(out->summary, sizeof(out->summary),
                     "%s:%u -> %s:%u len=%zu",
                     out->src_addr, out->src_port,
                     out->dst_addr, out->dst_port,
                     out->payload_len);
        }
        return;
    }

    if (out->src_addr[0] != '\0' && out->dst_addr[0] != '\0') {
        snprintf(out->summary, sizeof(out->summary),
                 "%s %s -> %s (%zu bytes)",
                 out->protocol, out->src_addr, out->dst_addr, out->wire_or_cap_len);
        return;
    }

    snprintf(out->summary, sizeof(out->summary),
             "%s (%zu bytes)%s",
             out->protocol, out->wire_or_cap_len,
             out->truncated ? " [truncated]" : "");
}

int bedcode_decode(const uint8_t *data,
                   size_t len,
                   bedcode_link_t link_type,
                   bedcode_packet_t *out) {
    if (data == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->wire_or_cap_len = len;
    out->payload_len = len;
    bedcode_set_proto(out, "UNKNOWN");

    switch (link_type) {
        case BEDCODE_LINK_ETHERNET:
            bedcode_decode_ethernet(data, len, out);
            break;
        case BEDCODE_LINK_LINUX_SLL:
            bedcode_decode_linux_sll(data, len, out);
            break;
        case BEDCODE_LINK_RADIOTAP:
            bedcode_decode_radiotap(data, len, out);
            break;
        case BEDCODE_LINK_RAW:
            if (len >= 1) {
                uint8_t version = (uint8_t)(data[0] >> 4);
                if (version == 4) {
                    bedcode_decode_ipv4(data, len, 0, out);
                } else if (version == 6) {
                    bedcode_decode_ipv6(data, len, 0, out);
                }
            } else {
                out->truncated = 1;
            }
            break;
        case BEDCODE_LINK_UNKNOWN:
        default:
            bedcode_add_field(out, "LINK", "Status", "Unsupported link type");
            break;
    }

    build_summary(out);
    return 0;
}
