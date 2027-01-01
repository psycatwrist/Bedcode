#include "decode_internal.h"

#include <stdio.h>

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

int bedcode_decode_tls(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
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
