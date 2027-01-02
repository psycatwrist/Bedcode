#ifndef BEDCODE_DECODE_INTERNAL_H
#define BEDCODE_DECODE_INTERNAL_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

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

static inline uint64_t bedcode_read_u64(const uint8_t *p) {
    return ((uint64_t)bedcode_read_u32(p) << 32) |
           ((uint64_t)bedcode_read_u32(p + 4));
}

/* Little-endian readers (used by Radiotap and IEEE 802.11). */
static inline uint16_t bedcode_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t bedcode_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t bedcode_read_u64_le(const uint8_t *p) {
    return (uint64_t)bedcode_read_u32_le(p) |
           ((uint64_t)bedcode_read_u32_le(p + 4) << 32);
}

/* core/format.c */
void bedcode_copy_str(char *dst, size_t dst_size, const char *src);
void bedcode_set_proto(bedcode_packet_t *out, const char *proto);
void bedcode_format_mac(const uint8_t *mac, char *buf, size_t len);
void bedcode_format_ipv4(const uint8_t *ip, char *buf, size_t len);
void bedcode_format_ipv6(const uint8_t *ip, char *buf, size_t len);
void bedcode_format_hex(const uint8_t *bytes, size_t n, char *buf, size_t buf_size);
void bedcode_format_ascii_safe(const uint8_t *bytes, size_t n, char *buf, size_t buf_size);

/* l2/ */
const char *bedcode_ethertype_name(uint16_t ethertype);
void bedcode_decode_ethernet(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_linux_sll(const uint8_t *data, size_t len, bedcode_packet_t *out);

/* bus/ & bt/ */
void bedcode_decode_dbus(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_bt_hci(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_bt_mon(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_arp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_dispatch_ethertype(uint16_t ethertype,
                                const uint8_t *data,
                                size_t len,
                                size_t offset,
                                bedcode_packet_t *out);

/* wifi/ */
void bedcode_decode_radiotap(const uint8_t *data, size_t len, bedcode_packet_t *out);
void bedcode_decode_80211_frame(const uint8_t *data, size_t len, size_t offset,
                                int rt_has_fcs, int rt_chan, int rt_dbm,
                                bedcode_packet_t *out);
void bedcode_decode_wifi_ies(const uint8_t *ies,
                             size_t ies_base_off,
                             size_t ies_len,
                             bedcode_packet_t *out,
                             char *out_ssid,
                             size_t ssid_sz,
                             char *out_sec,
                             size_t sec_sz,
                             int *out_chan);

/* eapol/ */
void bedcode_decode_eapol(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_eapol_key(const uint8_t *data, size_t len, size_t body_off,
                              size_t body_avail, bedcode_packet_t *out);
void bedcode_decode_eap_packet(const uint8_t *p, size_t base_off, size_t len,
                               bedcode_packet_t *out);

/* l3/ */
void bedcode_decode_ipv4(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_ipv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_dispatch_ip_proto(uint8_t proto,
                               const uint8_t *data,
                               size_t len,
                               size_t offset,
                               bedcode_packet_t *out);

/* l4/ */
void bedcode_decode_tcp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_udp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_icmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_icmpv6(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);
void bedcode_decode_igmp(const uint8_t *data, size_t len, size_t offset, bedcode_packet_t *out);

/* l7/ */
int bedcode_extract_line(const uint8_t *p, size_t len, char *out, size_t out_size);
int bedcode_decode_dns(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
int bedcode_decode_dhcp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
int bedcode_decode_ntp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
int bedcode_decode_http(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
int bedcode_decode_ssh(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
int bedcode_decode_text_service(const uint8_t *p, size_t base_off, size_t len,
                                uint16_t src_port, uint16_t dst_port,
                                bedcode_packet_t *out);
int bedcode_decode_tls(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out);
void bedcode_decode_l7_udp(const uint8_t *data, size_t len, size_t offset,
                           uint16_t src_port, uint16_t dst_port, bedcode_packet_t *out);
void bedcode_decode_l7_tcp(const uint8_t *data, size_t len, size_t offset,
                           uint16_t src_port, uint16_t dst_port, bedcode_packet_t *out);

#endif /* BEDCODE_DECODE_INTERNAL_H */
