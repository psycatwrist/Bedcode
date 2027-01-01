#include "decode_internal.h"

#include <stdio.h>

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
    size_t orig_end = 0, pos = off, opos = 0;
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

int bedcode_decode_dns(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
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
