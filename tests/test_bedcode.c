#include "bedcode.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void print_fields(const bedcode_packet_t *pkt) {
    printf("  Summary: %s\n", pkt->summary);
    for (size_t i = 0; i < pkt->field_count; i++) {
        printf("    [%-6s] %-12s = %s\n",
               pkt->fields[i].layer,
               pkt->fields[i].key,
               pkt->fields[i].value);
    }
}

static void test_tcp_ipv4(void) {
    uint8_t frame[14 + 20 + 20 + 5];
    memset(frame, 0, sizeof(frame));

    /* Ethernet: dst aa:bb:cc:dd:ee:ff, src 11:22:33:44:55:66, IPv4 */
    frame[0] = 0xaa; frame[1] = 0xbb; frame[2] = 0xcc;
    frame[3] = 0xdd; frame[4] = 0xee; frame[5] = 0xff;
    frame[6] = 0x11; frame[7] = 0x22; frame[8] = 0x33;
    frame[9] = 0x44; frame[10] = 0x55; frame[11] = 0x66;
    frame[12] = 0x08; frame[13] = 0x00;

    /* IPv4: 192.168.1.10 -> 93.184.216.34, TCP, TTL=64, total_len=45 */
    uint8_t *ip = frame + 14;
    ip[0] = 0x45;
    ip[2] = 0x00; ip[3] = 45;
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 192; ip[13] = 168; ip[14] = 1; ip[15] = 10;
    ip[16] = 93;  ip[17] = 184; ip[18] = 216; ip[19] = 34;

    /* TCP: 54321 -> 443, SYN+ACK (0x12), window=4096 */
    uint8_t *tcp = ip + 20;
    tcp[0] = 0xd4; tcp[1] = 0x31; /* 54321 */
    tcp[2] = 0x01; tcp[3] = 0xbb; /* 443 */
    tcp[12] = 0x50; /* 20-byte header */
    tcp[13] = 0x12; /* SYN | ACK */
    tcp[14] = 0x10; tcp[15] = 0x00; /* 4096 */
    memcpy(tcp + 20, "hello", 5);

    bedcode_packet_t pkt;
    assert(bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "TCP") == 0);
    assert(strcmp(pkt.src_addr, "192.168.1.10") == 0);
    assert(strcmp(pkt.dst_addr, "93.184.216.34") == 0);
    assert(pkt.has_ports == 1 && pkt.src_port == 54321 && pkt.dst_port == 443);
    assert(pkt.payload_len == 5 && pkt.truncated == 0);

    const bedcode_field_t *flags = bedcode_find_field(&pkt, "TCP", "Flags");
    assert(flags != NULL && strcmp(flags->value, "SYN, ACK") == 0);
    assert(flags->offset == 47 && flags->length == 1);

    const bedcode_field_t *dst_mac = bedcode_find_field(&pkt, "ETH", "Dst MAC");
    assert(dst_mac != NULL && dst_mac->offset == 0 && dst_mac->length == 6);
    const bedcode_field_t *ttl = bedcode_find_field(&pkt, "IPv4", "TTL");
    assert(ttl != NULL && ttl->offset == 22 && ttl->length == 1);

    /* Personalized caller-supplied field */
    assert(bedcode_add_field(&pkt, "CUSTOM", "Service", "HTTPS") == 0);
    const bedcode_field_t *svc = bedcode_find_field(&pkt, "CUSTOM", "Service");
    assert(svc != NULL && strcmp(svc->value, "HTTPS") == 0);

    printf("[PASS] test_tcp_ipv4\n");
    print_fields(&pkt);
}

static void test_arp(void) {
    uint8_t frame[14 + 28];
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08; frame[13] = 0x06; /* ARP */

    uint8_t *arp = frame + 14;
    arp[1] = 1;    /* Ethernet */
    arp[2] = 0x08; /* IPv4 */
    arp[4] = 6;    /* MAC len */
    arp[5] = 4;    /* IP len */
    arp[7] = 1;    /* Request */
    arp[8] = 0xde; arp[9] = 0xad; arp[10] = 0xbe;
    arp[11] = 0xef; arp[12] = 0x00; arp[13] = 0x01;
    arp[14] = 10; arp[15] = 0; arp[16] = 0; arp[17] = 5;
    arp[24] = 10; arp[25] = 0; arp[26] = 0; arp[27] = 1;

    bedcode_packet_t pkt;
    assert(bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "ARP") == 0);
    assert(strcmp(pkt.summary, "Who has 10.0.0.1? Tell 10.0.0.5") == 0);
    assert(bedcode_find_field(&pkt, "ARP", "Operation") != NULL);

    printf("[PASS] test_arp\n");
    print_fields(&pkt);
}

static void test_vlan_ipv6_icmpv6(void) {
    uint8_t frame[14 + 4 + 40 + 8];
    memset(frame, 0, sizeof(frame));

    /* Ethernet + 802.1Q VLAN ID 42 + IPv6 */
    frame[12] = 0x81; frame[13] = 0x00;
    frame[14] = 0x00; frame[15] = 42;
    frame[16] = 0x86; frame[17] = 0xdd;

    uint8_t *ip6 = frame + 18;
    ip6[0] = 0x60; /* Version 6 */
    ip6[5] = 8;    /* Payload len */
    ip6[6] = 58;   /* ICMPv6 */
    ip6[7] = 64;   /* Hop limit */
    ip6[23] = 1;   /* src ::1 */
    ip6[39] = 2;   /* dst ::2 */

    uint8_t *icmp6 = ip6 + 40;
    icmp6[0] = 128; /* Echo Request */

    bedcode_packet_t pkt;
    assert(bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "ICMPv6") == 0);
    assert(strcmp(pkt.src_addr, "::1") == 0);
    assert(strcmp(pkt.dst_addr, "::2") == 0);
    const bedcode_field_t *vlan = bedcode_find_field(&pkt, "VLAN", "VLAN ID");
    assert(vlan != NULL && strncmp(vlan->value, "42", 2) == 0);
    assert(vlan->offset == 14 && vlan->length == 2);

    printf("[PASS] test_vlan_ipv6_icmpv6\n");
    print_fields(&pkt);
}

static void test_icmp_and_udp_and_truncation(void) {
    /* UDP */
    uint8_t udp_frame[14 + 20 + 8 + 4];
    memset(udp_frame, 0, sizeof(udp_frame));
    udp_frame[12] = 0x08;
    udp_frame[14] = 0x45;
    udp_frame[17] = 32;
    udp_frame[23] = 17; /* UDP */
    udp_frame[26] = 127; udp_frame[29] = 1;
    udp_frame[30] = 127; udp_frame[33] = 1;
    udp_frame[36] = 0x00; udp_frame[37] = 53;
    udp_frame[38] = 0x00; udp_frame[39] = 12;

    bedcode_packet_t pkt;
    assert(bedcode_decode(udp_frame, sizeof(udp_frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "UDP") == 0 && pkt.dst_port == 53 && pkt.payload_len == 4);

    /* ICMP Echo Request */
    uint8_t icmp_frame[14 + 20 + 8];
    memset(icmp_frame, 0, sizeof(icmp_frame));
    icmp_frame[12] = 0x08;
    icmp_frame[14] = 0x45;
    icmp_frame[17] = 28;
    icmp_frame[23] = 1; /* ICMP */
    icmp_frame[26] = 127; icmp_frame[29] = 1;
    icmp_frame[30] = 127; icmp_frame[33] = 1;
    icmp_frame[34] = 8; /* Echo Request */
    icmp_frame[39] = 7; /* ID = 7 */
    icmp_frame[41] = 3; /* Seq = 3 */

    assert(bedcode_decode(icmp_frame, sizeof(icmp_frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "ICMP") == 0);
    assert(strcmp(pkt.summary, "127.0.0.1 -> 127.0.0.1 Echo Request id=7 seq=3") == 0);

    /* Truncated Ethernet frame */
    uint8_t tiny[5] = {1, 2, 3, 4, 5};
    assert(bedcode_decode(tiny, sizeof(tiny), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(pkt.truncated == 1);

    /* Link mapping helper */
    assert(bedcode_link_from_name("EN10MB") == BEDCODE_LINK_ETHERNET);
    assert(bedcode_link_from_name("LINUX_SLL") == BEDCODE_LINK_LINUX_SLL);
    assert(bedcode_link_from_name("RAW") == BEDCODE_LINK_RAW);
    assert(bedcode_link_from_name("NOPE") == BEDCODE_LINK_UNKNOWN);

    /* Null argument safety */
    assert(bedcode_decode(NULL, 0, BEDCODE_LINK_ETHERNET, &pkt) == -1);
    assert(bedcode_decode(tiny, sizeof(tiny), BEDCODE_LINK_ETHERNET, NULL) == -1);

    printf("[PASS] test_icmp_and_udp_and_truncation\n");
}

static void test_user_wifi_beacon(void) {
    /* Exact Radiotap + 802.11 Beacon frame pasted by the user (Airtel_deep_6999) */
    static const uint8_t frame[] = {
        0x00,0x00,0x26,0x00,0x2f,0x40,0x00,0xa0,0x20,0x08,0x00,0xa0,0x20,0x08,0x00,0x00,
        0xa5,0x66,0x9c,0x02,0x00,0x00,0x00,0x00,0x10,0x0c,0x6c,0x09,0xc0,0x00,0xa2,0x00,
        0x00,0x00,0xa2,0x00,0x9f,0x01,0x80,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,
        0x6e,0x22,0xf7,0xfb,0x1c,0x7c,0x6e,0x22,0xf7,0xfb,0x1c,0x7c,0xf0,0x25,0x14,0xd3,
        0x35,0xe0,0x1d,0x01,0x00,0x00,0x64,0x00,0x11,0x14,0x00,0x10,0x41,0x69,0x72,0x74,
        0x65,0x6c,0x5f,0x64,0x65,0x65,0x70,0x5f,0x36,0x39,0x39,0x39,0x01,0x08,0x8c,0x12,
        0x98,0x24,0xb0,0x48,0x60,0x6c,0x03,0x01,0x01,0x05,0x04,0x00,0x01,0x00,0x00,0x07,
        0x06,0x49,0x4e,0x20,0x01,0x0d,0x1e,0x2a,0x01,0x04,0x30,0x14,0x01,0x00,0x00,0x0f,
        0xac,0x04,0x01,0x00,0x00,0x0f,0xac,0x04,0x01,0x00,0x00,0x0f,0xac,0x02,0x0c,0x00,
        0x0b,0x05,0x00,0x00,0x3c,0x00,0x00,0x46,0x05,0x72,0x00,0x00,0x00,0x00,0x3b,0x02,
        0x51,0x00,0x2d,0x1a,0xed,0x09,0x13,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,0x0e,
        0x14,0x00,0x0a,0x00,0x2c,0x01,0xc8,0x00,0x14,0x00,0x05,0x00,0x19,0x00,0x3d,0x16,
        0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0x0a,0x05,0x00,0x08,0x02,0x01,0x00,0x01,0x40,
        0x00,0x40,0xbf,0x0c,0x92,0x39,0xc9,0x33,0xf5,0xff,0x9c,0x00,0xf5,0xff,0x9c,0x20
    };

    bedcode_packet_t pkt;
    assert(bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_RADIOTAP, &pkt) == 0);
    assert(strcmp(pkt.protocol, "BEACON") == 0);

    const bedcode_field_t *ssid = bedcode_find_field(&pkt, "802.11", "SSID");
    assert(ssid != NULL && strcmp(ssid->value, "Airtel_deep_6999") == 0);
    assert(ssid->offset == 76 && ssid->length == 16);
    const bedcode_field_t *sig = bedcode_find_field(&pkt, "RADIOTAP", "Signal");
    assert(sig != NULL && strcmp(sig->value, "-94 dBm") == 0);
    assert(sig->offset == 30 && sig->length == 1);
    const bedcode_field_t *sec = bedcode_find_field(&pkt, "RSN", "Security");
    assert(sec != NULL && strstr(sec->value, "PSK") != NULL);
    const bedcode_field_t *ch = bedcode_find_field(&pkt, "802.11", "DS Channel");
    assert(ch != NULL && strcmp(ch->value, "1") == 0);

    printf("[PASS] test_user_wifi_beacon\n");
    print_fields(&pkt);
}

static void test_eapol_handshake(void) {
    /* Ethernet + EAPOL-Key (Message 2 of 4, SNonce + MIC + unencrypted RSN IE) */
    uint8_t frame[14 + 4 + 95 + 22];
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x88; frame[13] = 0x8E; /* EAPOL */

    uint8_t *eapol = frame + 14;
    eapol[0] = 2;    /* 802.1X-2004 */
    eapol[1] = 3;    /* EAPOL-Key */
    eapol[2] = 0x00; eapol[3] = 95 + 22;

    uint8_t *k = eapol + 4;
    k[0] = 2;                   /* RSN */
    k[1] = 0x01; k[2] = 0x0A;   /* MIC | Pairwise | Ver 2 (HMAC-SHA1/AES) */
    k[3] = 0x00; k[4] = 16;     /* Key length */
    k[12] = 1;                  /* Replay counter = 1 */
    k[13] = 0xaa; k[14] = 0xbb; /* SNonce non-zero */
    k[77] = 0xde; k[78] = 0xad; /* MIC non-zero */
    k[93] = 0x00; k[94] = 22;   /* Key Data len */

    uint8_t *rsn = k + 95;
    rsn[0] = 0x30; rsn[1] = 20;
    rsn[2] = 1; rsn[3] = 0;     /* Version 1 */
    rsn[4] = 0x00; rsn[5] = 0x0f; rsn[6] = 0xac; rsn[7] = 4;  /* Group CCMP */
    rsn[8] = 1; rsn[9] = 0;     /* 1 pairwise */
    rsn[10] = 0x00; rsn[11] = 0x0f; rsn[12] = 0xac; rsn[13] = 4; /* Pairwise CCMP */
    rsn[14] = 1; rsn[15] = 0;   /* 1 AKM */
    rsn[16] = 0x00; rsn[17] = 0x0f; rsn[18] = 0xac; rsn[19] = 2; /* PSK */

    bedcode_packet_t pkt;
    assert(bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "EAPOL") == 0);
    const bedcode_field_t *hs = bedcode_find_field(&pkt, "EAPOL-Key", "Handshake");
    assert(hs != NULL && strstr(hs->value, "Message 2 of 4") != NULL);
    const bedcode_field_t *snonce = bedcode_find_field(&pkt, "EAPOL-Key", "SNonce");
    assert(snonce != NULL && snonce->offset == 31 && snonce->length == 32);
    assert(bedcode_find_field(&pkt, "EAPOL-Key", "Key MIC") != NULL);
    assert(bedcode_find_field(&pkt, "EAPOL-Key", "AKM Suite") != NULL);

    printf("[PASS] test_eapol_handshake\n");
    print_fields(&pkt);
}

static void test_dns_http_tls(void) {
    /* 1. DNS Query over UDP/53 for "example.com" (A) */
    uint8_t dns_frame[14 + 20 + 8 + 12 + 13 + 4];
    memset(dns_frame, 0, sizeof(dns_frame));
    dns_frame[12] = 0x08;
    dns_frame[14] = 0x45;
    dns_frame[17] = sizeof(dns_frame) - 14;
    dns_frame[23] = 17; /* UDP */
    dns_frame[26] = 10; dns_frame[29] = 2;
    dns_frame[30] = 8;  dns_frame[31] = 8; dns_frame[32] = 8; dns_frame[33] = 8;
    dns_frame[36] = 0x00; dns_frame[37] = 53;
    dns_frame[38] = 0x00; dns_frame[39] = 8 + 12 + 13 + 4;
    uint8_t *dns = dns_frame + 42;
    dns[0] = 0x12; dns[1] = 0x34; /* TXID */
    dns[5] = 1; /* QDCOUNT=1 */
    static const uint8_t qname[] = {7,'e','x','a','m','p','l','e',3,'c','o','m',0, 0,1, 0,1};
    memcpy(dns + 12, qname, sizeof(qname));

    bedcode_packet_t pkt;
    assert(bedcode_decode(dns_frame, sizeof(dns_frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "DNS") == 0);
    const bedcode_field_t *q = bedcode_find_field(&pkt, "DNS", "Query");
    assert(q != NULL && strcmp(q->value, "example.com (A)") == 0);

    /* 2. HTTP GET request */
    const char *http = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    size_t hlen = strlen(http);
    uint8_t http_frame[14 + 20 + 20 + 64];
    memset(http_frame, 0, sizeof(http_frame));
    http_frame[12] = 0x08;
    http_frame[14] = 0x45;
    http_frame[17] = (uint8_t)(40 + hlen);
    http_frame[23] = 6; /* TCP */
    http_frame[36] = 0x00; http_frame[37] = 80;
    http_frame[46] = 0x50;
    memcpy(http_frame + 54, http, hlen);
    assert(bedcode_decode(http_frame, 54 + hlen, BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "HTTP") == 0);
    const bedcode_field_t *host = bedcode_find_field(&pkt, "HTTP", "Host");
    assert(host != NULL && strcmp(host->value, "example.com") == 0);

    /* 3. TLS ClientHello with SNI "example.com" */
    uint8_t tls_rec[9 + 34 + 1 + 4 + 2 + 2 + 20];
    memset(tls_rec, 0, sizeof(tls_rec));
    tls_rec[0] = 22; tls_rec[1] = 0x03; tls_rec[2] = 0x01;
    tls_rec[4] = sizeof(tls_rec) - 5;
    tls_rec[5] = 1; /* ClientHello */
    size_t p = 9 + 34;
    tls_rec[p++] = 0; /* sid_len */
    tls_rec[p++] = 0; tls_rec[p++] = 2; tls_rec[p++] = 0x13; tls_rec[p++] = 0x01; /* ciphers */
    tls_rec[p++] = 1; tls_rec[p++] = 0; /* comp */
    tls_rec[p++] = 0; tls_rec[p++] = 20; /* ext_total */
    tls_rec[p++] = 0; tls_rec[p++] = 0;  /* SNI ext */
    tls_rec[p++] = 0; tls_rec[p++] = 16; /* ext_len */
    tls_rec[p++] = 0; tls_rec[p++] = 14; /* list_len */
    tls_rec[p++] = 0;                    /* host_name */
    tls_rec[p++] = 0; tls_rec[p++] = 11; /* name_len */
    memcpy(tls_rec + p, "example.com", 11);

    uint8_t tls_frame[14 + 20 + 20 + sizeof(tls_rec)];
    memset(tls_frame, 0, sizeof(tls_frame));
    tls_frame[12] = 0x08;
    tls_frame[14] = 0x45;
    tls_frame[17] = (uint8_t)(40 + sizeof(tls_rec));
    tls_frame[23] = 6;
    tls_frame[36] = 0x01; tls_frame[37] = 0xbb; /* 443 */
    tls_frame[46] = 0x50;
    memcpy(tls_frame + 54, tls_rec, sizeof(tls_rec));

    assert(bedcode_decode(tls_frame, sizeof(tls_frame), BEDCODE_LINK_ETHERNET, &pkt) == 0);
    assert(strcmp(pkt.protocol, "TLS") == 0);
    const bedcode_field_t *sni = bedcode_find_field(&pkt, "TLS", "SNI Host");
    assert(sni != NULL && strcmp(sni->value, "example.com") == 0);

    printf("[PASS] test_dns_http_tls\n");
}

int main(void) {
    test_tcp_ipv4();
    test_arp();
    test_vlan_ipv6_icmpv6();
    test_icmp_and_udp_and_truncation();
    test_user_wifi_beacon();
    test_eapol_handshake();
    test_dns_http_tls();
    printf("All bedcode tests passed!\n");
    return 0;
}
