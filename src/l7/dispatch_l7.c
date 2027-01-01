#include "decode_internal.h"

#include <ctype.h>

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
        if (bedcode_decode_dns(p, offset, plen, out)) return;
    }
    if (src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68) {
        if (bedcode_decode_dhcp(p, offset, plen, out)) return;
    }
    if (src_port == 123 || dst_port == 123) {
        if (bedcode_decode_ntp(p, offset, plen, out)) return;
    }
    add_ascii_preview_if_printable(p, offset, plen, out);
}

void bedcode_decode_l7_tcp(const uint8_t *data, size_t len, size_t offset,
                           uint16_t src_port, uint16_t dst_port, bedcode_packet_t *out) {
    if (len <= offset) return;
    const uint8_t *p = data + offset;
    size_t plen = len - offset;

    if (bedcode_decode_http(p, offset, plen, out)) return;
    if (bedcode_decode_ssh(p, offset, plen, out)) return;
    if (src_port == 443 || dst_port == 443 || src_port == 8443 || dst_port == 8443) {
        if (bedcode_decode_tls(p, offset, plen, out)) return;
    }
    if (plen >= 14 && (src_port == 53 || dst_port == 53)) {
        if (bedcode_decode_dns(p + 2, offset + 2, plen - 2, out)) return;
    }
    if (bedcode_decode_text_service(p, offset, plen, src_port, dst_port, out)) return;
    add_ascii_preview_if_printable(p, offset, plen, out);
}
