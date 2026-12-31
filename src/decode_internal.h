#ifndef BEDCODE_DECODE_INTERNAL_H
#define BEDCODE_DECODE_INTERNAL_H

#include "bedcode.h"

/* Big-endian (network byte order) readers — safe against unaligned pointers. */
static inline uint16_t bedcode_read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t bedcode_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

/* Formatting helpers (implemented in bedcode.c). */
void bedcode_copy_str(char *dst, size_t dst_size, const char *src);
void bedcode_set_proto(bedcode_packet_t *out, const char *proto);
void bedcode_format_mac(const uint8_t *mac, char *buf, size_t len);
void bedcode_format_ipv4(const uint8_t *ip, char *buf, size_t len);
void bedcode_format_ipv6(const uint8_t *ip, char *buf, size_t len);

/* Layer 2 decoders (decode_l2.c) */
void bedcode_decode_ethernet(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_linux_sll(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_arp(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_dispatch_ethertype(uint16_t ethertype,
                                const uint8_t *data,
                                size_t len,
                                size_t offset,
                                bedcode_packet_t *out);

/* Layer 3 decoders (decode_l3.c) */
void bedcode_decode_ipv4(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_ipv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_dispatch_ip_proto(uint8_t proto,
                               const uint8_t *data,
                               size_t len,
                               size_t offset,
                               bedcode_packet_t *out);

/* Layer 4 decoders (decode_l4.c) */
void bedcode_decode_tcp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_udp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_icmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_icmpv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);

#endif /* BEDCODE_DECODE_INTERNAL_H */
