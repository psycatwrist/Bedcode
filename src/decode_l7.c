#define _DEFAULT_SOURCE

#include "decode_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* ---------------- DNS (UDP/TCP 53, mDNS 5353) ---------------- */

static const char *dns_qtype_name(uint16_t qt) {
    switch (qt) {
        case 1:   return "A";
        case 2:   return "NS";
        case 5:   return "CNAME";
        case 12:  return "PTR";
        case 15:  return "MX";
        case 16:  return "TXT";
        case 28:  return "AAAA";
        case 33:  return "SRV";
        case 255: return "ANY";
        default:  return "OTHER";
    }
}

static const char *dns_rcode_name(uint8_t rc) {
    switch (rc) {
        case 0:  return "NOERROR";
        case 1:  return "FORMERR";
        case 2:  return "SERVFAIL";
        case 3:  return "NXDOMAIN";
        case 4:  return "NOTIMP";
        case 5:  return "REFUSED";
        default: return "OTHER";
    }
}

static size_t dns_read_name(const uint8_t *msg, size_t msg_len, size_t off,
                            char *out, size_t out_size) {
    size_t orig_end = 0;
    size_t pos = off;
    size_t opos = 0;
    int jumps = 0;

    out[0] = '\0';
    while (pos < msg_len && jumps < 10) {
        uint8_t len = msg[pos];
        if (len == 0) {
            if (orig_end == 0) orig_end = pos + 1;
            break;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= msg_len) break;
            if (orig_end == 0) orig_end = pos + 2;
            pos = ((size_t)(len & 0x3Fu) << 8) | msg[pos + 1];
            jumps++;
            continue;
        }
        pos++;
        if (pos + len > msg_len) break;
        if (opos > 0 && opos + 1 < out_size) out[opos++] = '.';
        for (uint8_t i = 0; i < len && opos + 1 < out_size; i++) {
            uint8_t c = msg[pos + i];
            out[opos++] = (c >= 32 && c <= 126) ? (char)c : '?';
        }
        pos += len;
    }
    out[opos] = '\0';
    return (orig_end != 0) ? orig_end : pos;
}

static int decode_dns(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 12) return 0;

    uint16_t txid = bedcode_read_u16(p);
    uint16_t flags = bedcode_read_u16(p + 2);
    int is_resp = (flags & 0x8000u) != 0;
    uint8_t rcode = (uint8_t)(flags & 0x000Fu);
    uint16_t qdcount = bedcode_read_u16(p + 4);
    uint16_t ancount = bedcode_read_u16(p + 6);

    bedcode_set_proto(out, "DNS");
    bedcode_add_field_at(out, "DNS", "Transaction ID", base_off + 0, 2, "0x%04x", txid);
    bedcode_add_field_at(out, "DNS", "Flags", base_off + 2, 2, "0x%04x (%s%s%s)",
                         flags, is_resp ? "Response" : "Query",
                         (flags & 0x0100u) ? ", RD" : "",
                         (flags & 0x0080u) ? ", RA" : "");
    if (is_resp) {
        bedcode_add_field_at(out, "DNS", "Status", base_off + 3, 1, "%s (%u)", dns_rcode_name(rcode), rcode);
    }
    bedcode_add_field_at(out, "DNS", "Counts", base_off + 4, 8, "Q=%u, A=%u", qdcount, ancount);

    size_t pos = 12;
    char qname[96] = "";
    uint16_t qtype = 0;
    if (qdcount > 0 && pos < len) {
        size_t qstart = pos;
        pos = dns_read_name(p, len, pos, qname, sizeof(qname));
        if (pos + 4 <= len) {
            qtype = bedcode_read_u16(p + pos);
            pos += 4;
            bedcode_add_field_at(out, "DNS", "Query", base_off + qstart, pos - qstart,
                                 "%s (%s)", qname, dns_qtype_name(qtype));
        }
    }

    char ans_ip[BEDCODE_ADDR_LEN] = "";
    if (is_resp && ancount > 0 && pos < len) {
        char aname[64];
        size_t apos = dns_read_name(p, len, pos, aname, sizeof(aname));
        if (apos + 10 <= len) {
            uint16_t atype = bedcode_read_u16(p + apos);
            uint16_t rdlen = bedcode_read_u16(p + apos + 8);
            const uint8_t *rdata = p + apos + 10;
            if (apos + 10 + rdlen <= len) {
                if (atype == 1 && rdlen == 4) {
                    bedcode_format_ipv4(rdata, ans_ip, sizeof(ans_ip));
                    bedcode_add_field_at(out, "DNS", "Answer (A)", base_off + apos + 10, 4, "%s", ans_ip);
                } else if (atype == 28 && rdlen == 16) {
                    bedcode_format_ipv6(rdata, ans_ip, sizeof(ans_ip));
                    bedcode_add_field_at(out, "DNS", "Answer (AAAA)", base_off + apos + 10, 16, "%s", ans_ip);
                }
            }
        }
    }

    if (is_resp) {
        snprintf(out->summary, sizeof(out->summary),
                 "DNS Response %s %s -> %s",
                 dns_qtype_name(qtype), qname,
                 ans_ip[0] ? ans_ip : dns_rcode_name(rcode));
    } else {
        snprintf(out->summary, sizeof(out->summary),
                 "DNS Query %s %s", dns_qtype_name(qtype), qname);
    }
    return 1;
}

/* ---------------- DHCP / BOOTP (UDP 67/68) ---------------- */

static const char *dhcp_msg_name(uint8_t t) {
    switch (t) {
        case 1: return "DISCOVER";
        case 2: return "OFFER";
        case 3: return "REQUEST";
        case 4: return "DECLINE";
        case 5: return "ACK";
        case 6: return "NAK";
        case 7: return "RELEASE";
        case 8: return "INFORM";
        default: return "UNKNOWN";
    }
}

static int decode_dhcp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 240) return 0;
    if (p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99) return 0;

    bedcode_set_proto(out, "DHCP");
    uint32_t xid = bedcode_read_u32(p + 4);
    char yiaddr[16], chaddr[18];
    bedcode_format_ipv4(p + 16, yiaddr, sizeof(yiaddr));
    bedcode_format_mac(p + 28, chaddr, sizeof(chaddr));

    bedcode_add_field_at(out, "DHCP", "Transaction ID", base_off + 4, 4, "0x%08x", xid);
    bedcode_add_field_at(out, "DHCP", "Client MAC", base_off + 28, 6, "%s", chaddr);
    if (p[16] || p[17] || p[18] || p[19]) {
        bedcode_add_field_at(out, "DHCP", "Your IP", base_off + 16, 4, "%s", yiaddr);
    }

    const char *msg_type = "BOOTP";
    size_t pos = 240;
    while (pos < len) {
        uint8_t opt = p[pos++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (pos >= len) break;
        uint8_t olen = p[pos++];
        if (pos + olen > len) break;
        const uint8_t *val = p + pos;

        if (opt == 53 && olen == 1) {
            msg_type = dhcp_msg_name(val[0]);
            bedcode_add_field_at(out, "DHCP", "Message Type", base_off + pos, 1, "%s (%u)", msg_type, val[0]);
        } else if (opt == 12 && olen > 0) {
            char host[64];
            bedcode_format_ascii_safe(val, olen, host, sizeof(host));
            bedcode_add_field_at(out, "DHCP", "Hostname", base_off + pos, olen, "%s", host);
        } else if (opt == 50 && olen == 4) {
            char rip[16];
            bedcode_format_ipv4(val, rip, sizeof(rip));
            bedcode_add_field_at(out, "DHCP", "Requested IP", base_off + pos, 4, "%s", rip);
        } else if (opt == 54 && olen == 4) {
            char sip[16];
            bedcode_format_ipv4(val, sip, sizeof(sip));
            bedcode_add_field_at(out, "DHCP", "Server ID", base_off + pos, 4, "%s", sip);
        } else if (opt == 51 && olen == 4) {
            bedcode_add_field_at(out, "DHCP", "Lease Time", base_off + pos, 4, "%u s", bedcode_read_u32(val));
        }
        pos += olen;
    }

    snprintf(out->summary, sizeof(out->summary), "DHCP %s (client %s)", msg_type, chaddr);
    return 1;
}

/* ---------------- NTP (UDP 123) ---------------- */

static int decode_ntp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 48) return 0;
    uint8_t vn = (uint8_t)((p[0] >> 3) & 0x07u);
    uint8_t mode = (uint8_t)(p[0] & 0x07u);
    const char *mname = (mode == 3) ? "Client" : (mode == 4) ? "Server" : (mode == 5) ? "Broadcast" : "Other";

    bedcode_set_proto(out, "NTP");
    bedcode_add_field_at(out, "NTP", "Version / Mode", base_off + 0, 1, "NTPv%u %s (%u)", vn, mname, mode);
    bedcode_add_field_at(out, "NTP", "Stratum", base_off + 1, 1, "%u", p[1]);
    bedcode_add_field_at(out, "NTP", "Poll / Precision", base_off + 2, 2, "%u / %d", p[2], (int8_t)p[3]);
    snprintf(out->summary, sizeof(out->summary), "NTPv%u %s (stratum %u)", vn, mname, p[1]);
    return 1;
}

/* ---------------- Text Protocols: HTTP, SSH, FTP, SMTP, POP3, IMAP ---------------- */

static int extract_line(const uint8_t *p, size_t len, char *out, size_t out_size) {
    size_t i = 0;
    while (i < len && i + 1 < out_size && p[i] != '\r' && p[i] != '\n') {
        out[i] = (p[i] >= 32 && p[i] <= 126) ? (char)p[i] : '.';
        i++;
    }
    out[i] = '\0';
    return (int)i;
}

static int decode_http(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 12) return 0;
    int is_req =
        memcmp(p, "GET ", 4) == 0 || memcmp(p, "POST ", 5) == 0 ||
        memcmp(p, "PUT ", 4) == 0 || memcmp(p, "DELETE ", 7) == 0 ||
        memcmp(p, "HEAD ", 5) == 0 || memcmp(p, "OPTIONS ", 8) == 0 ||
        memcmp(p, "PATCH ", 6) == 0;
    int is_resp = memcmp(p, "HTTP/1.", 7) == 0;
    if (!is_req && !is_resp) return 0;

    bedcode_set_proto(out, "HTTP");
    char first_line[128];
    int fl = extract_line(p, len, first_line, sizeof(first_line));
    bedcode_add_field_at(out, "HTTP", is_req ? "Request" : "Response",
                         base_off, (size_t)fl, "%s", first_line);

    size_t pos = 0;
    while (pos < len) {
        while (pos < len && (p[pos] == '\r' || p[pos] == '\n')) pos++;
        if (pos >= len) break;
        char line[128];
        int ll = extract_line(p + pos, len - pos, line, sizeof(line));
        if (ll <= 0) break;
        if (strncasecmp(line, "Host:", 5) == 0) {
            bedcode_add_field_at(out, "HTTP", "Host", base_off + pos, (size_t)ll, "%s", line + 6);
        } else if (strncasecmp(line, "Content-Type:", 13) == 0) {
            bedcode_add_field_at(out, "HTTP", "Content-Type", base_off + pos, (size_t)ll, "%s", line + 14);
        } else if (strncasecmp(line, "User-Agent:", 11) == 0) {
            bedcode_add_field_at(out, "HTTP", "User-Agent", base_off + pos, (size_t)ll, "%s", line + 12);
        }
        pos += (size_t)ll;
    }

    snprintf(out->summary, sizeof(out->summary), "HTTP %s", first_line);
    return 1;
}

static int decode_ssh(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 6 || memcmp(p, "SSH-", 4) != 0) return 0;
    char banner[128];
    int bl = extract_line(p, len, banner, sizeof(banner));
    bedcode_set_proto(out, "SSH");
    bedcode_add_field_at(out, "SSH", "Protocol Banner", base_off, (size_t)bl, "%s", banner);
    snprintf(out->summary, sizeof(out->summary), "SSH %s", banner);
    return 1;
}

static int decode_text_service(const uint8_t *p, size_t base_off, size_t len,
                               uint16_t src_port, uint16_t dst_port,
                               bedcode_packet_t *out) {
    const char *proto = NULL;
    if (src_port == 21 || dst_port == 21) proto = "FTP";
    else if (src_port == 25 || dst_port == 25 || src_port == 587 || dst_port == 587) proto = "SMTP";
    else if (src_port == 110 || dst_port == 110) proto = "POP3";
    else if (src_port == 143 || dst_port == 143) proto = "IMAP";
    if (proto == NULL || len < 3 || !isprint(p[0])) return 0;

    char line[128];
    int ll = extract_line(p, len, line, sizeof(line));
    if (ll <= 0) return 0;
    bedcode_set_proto(out, proto);
    bedcode_add_field_at(out, proto, "Message", base_off, (size_t)ll, "%s", line);
    snprintf(out->summary, sizeof(out->summary), "%s %s", proto, line);
    return 1;
}

/* ---------------- TLS (Record Layer + ClientHello SNI) ---------------- */

static const char *tls_ver_name(uint16_t v) {
    switch (v) {
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2/1.3";
        default:     return "TLS";
    }
}

static void parse_client_hello_sni(const uint8_t *ch, size_t ch_base, size_t ch_len, bedcode_packet_t *out) {
    size_t pos = 34;
    if (pos + 1 > ch_len) return;
    pos += 1 + ch[pos];
    if (pos + 2 > ch_len) return;
    pos += 2 + bedcode_read_u16(ch + pos);
    if (pos + 1 > ch_len) return;
    pos += 1 + ch[pos];
    if (pos + 2 > ch_len) return;
    uint16_t ext_total = bedcode_read_u16(ch + pos);
    pos += 2;
    size_t ext_end = (pos + ext_total < ch_len) ? (pos + ext_total) : ch_len;

    while (pos + 4 <= ext_end) {
        uint16_t etype = bedcode_read_u16(ch + pos);
        uint16_t elen = bedcode_read_u16(ch + pos + 2);
        pos += 4;
        if (pos + elen > ext_end) break;
        if (etype == 0 && elen >= 5) {
            uint16_t nlen = bedcode_read_u16(ch + pos + 3);
            if (5 + nlen <= elen) {
                char sni[96];
                bedcode_format_ascii_safe(ch + pos + 5, nlen, sni, sizeof(sni));
                bedcode_add_field_at(out, "TLS", "SNI Host", ch_base + pos + 5, nlen, "%s", sni);
                snprintf(out->summary, sizeof(out->summary), "TLS ClientHello -> %s", sni);
            }
            return;
        }
        pos += elen;
    }
}

static int decode_tls(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 5) return 0;
    uint8_t ctype = p[0];
    uint16_t rec_ver = bedcode_read_u16(p + 1);
    uint16_t rec_len = bedcode_read_u16(p + 3);
    if (rec_ver < 0x0300 || rec_ver > 0x0304) return 0;
    if (ctype < 20 || ctype > 23) return 0;

    bedcode_set_proto(out, "TLS");
    const char *cname = (ctype == 22) ? "Handshake" :
                        (ctype == 23) ? "Application Data" :
                        (ctype == 21) ? "Alert" : "ChangeCipherSpec";
    bedcode_add_field_at(out, "TLS", "Record Type", base_off + 0, 1, "%s (%u)", cname, ctype);
    bedcode_add_field_at(out, "TLS", "Version", base_off + 1, 2, "%s (0x%04x)", tls_ver_name(rec_ver), rec_ver);
    bedcode_add_field_at(out, "TLS", "Record Len", base_off + 3, 2, "%u bytes", rec_len);

    if (ctype == 22 && len >= 9) {
        uint8_t hs_type = p[5];
        const char *hname = (hs_type == 1) ? "ClientHello" :
                            (hs_type == 2) ? "ServerHello" :
                            (hs_type == 11) ? "Certificate" : "Handshake";
        bedcode_add_field_at(out, "TLS", "Handshake", base_off + 5, 1, "%s", hname);
        snprintf(out->summary, sizeof(out->summary), "%s %s (%s:%u -> %s:%u)",
                 tls_ver_name(rec_ver), hname, out->src_addr, out->src_port,
                 out->dst_addr, out->dst_port);
        if (hs_type == 1) {
            parse_client_hello_sni(p + 9, base_off + 9, len - 9, out);
        }
    } else {
        snprintf(out->summary, sizeof(out->summary), "%s %s (%u B)",
                 tls_ver_name(rec_ver), cname, rec_len);
    }
    return 1;
}

static void add_ascii_preview_if_printable(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len == 0) return;
    size_t printable = 0;
    size_t sample = (len < 64) ? len : 64;
    for (size_t i = 0; i < sample; i++) {
        if (isprint(p[i]) || p[i] == '\r' || p[i] == '\n' || p[i] == '\t') {
            printable++;
        }
    }
    if (sample >= 4 && printable * 10 >= sample * 8) {
        size_t show = (len < 48) ? len : 48;
        char preview[64];
        bedcode_format_ascii_safe(p, show, preview, sizeof(preview));
        bedcode_add_field_at(out, "PAYLOAD", "Text Preview", base_off, show, "%s", preview);
    }
}

void bedcode_decode_l7_udp(const uint8_t *data, size_t len, size_t offset,
                           uint16_t src_port, uint16_t dst_port, bedcode_packet_t *out) {
    if (len <= offset) return;
    const uint8_t *p = data + offset;
    size_t plen = len - offset;

    if (src_port == 53 || dst_port == 53 || src_port == 5353 || dst_port == 5353) {
        if (decode_dns(p, offset, plen, out)) return;
    }
    if (src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68) {
        if (decode_dhcp(p, offset, plen, out)) return;
    }
    if (src_port == 123 || dst_port == 123) {
        if (decode_ntp(p, offset, plen, out)) return;
    }
    add_ascii_preview_if_printable(p, offset, plen, out);
}

void bedcode_decode_l7_tcp(const uint8_t *data, size_t len, size_t offset,
                           uint16_t src_port, uint16_t dst_port, bedcode_packet_t *out) {
    if (len <= offset) return;
    const uint8_t *p = data + offset;
    size_t plen = len - offset;

    if (decode_http(p, offset, plen, out)) return;
    if (decode_ssh(p, offset, plen, out)) return;
    if (src_port == 443 || dst_port == 443 || src_port == 8443 || dst_port == 8443) {
        if (decode_tls(p, offset, plen, out)) return;
    }
    if (plen >= 14 && (src_port == 53 || dst_port == 53)) {
        if (decode_dns(p + 2, offset + 2, plen - 2, out)) return;
    }
    if (decode_text_service(p, offset, plen, src_port, dst_port, out)) return;
    add_ascii_preview_if_printable(p, offset, plen, out);
}
