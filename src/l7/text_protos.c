#include "decode_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int bedcode_extract_line(const uint8_t *p, size_t len, char *out, size_t out_size) {
    size_t i = 0;
    while (i < len && i + 1 < out_size && p[i] != '\r' && p[i] != '\n') {
        out[i] = (p[i] >= 32 && p[i] <= 126) ? (char)p[i] : '.';
        i++;
    }
    out[i] = '\0';
    return (int)i;
}

int bedcode_decode_ssh(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 6 || memcmp(p, "SSH-", 4) != 0) return 0;
    char banner[128];
    int bl = bedcode_extract_line(p, len, banner, sizeof(banner));
    bedcode_set_proto(out, "SSH");
    bedcode_add_field_at(out, "SSH", "Protocol Banner", base_off, (size_t)bl, "%s", banner);
    snprintf(out->summary, sizeof(out->summary), "SSH %s", banner);
    return 1;
}

int bedcode_decode_text_service(const uint8_t *p, size_t base_off, size_t len,
                                uint16_t src_port, uint16_t dst_port,
                                bedcode_packet_t *out) {
    const char *proto = NULL;
    if (src_port == 21 || dst_port == 21) proto = "FTP";
    else if (src_port == 25 || dst_port == 25 || src_port == 587 || dst_port == 587) proto = "SMTP";
    else if (src_port == 110 || dst_port == 110) proto = "POP3";
    else if (src_port == 143 || dst_port == 143) proto = "IMAP";
    if (proto == NULL || len < 3 || !isprint(p[0])) return 0;

    char line[128];
    int ll = bedcode_extract_line(p, len, line, sizeof(line));
    if (ll <= 0) return 0;
    bedcode_set_proto(out, proto);
    bedcode_add_field_at(out, proto, "Message", base_off, (size_t)ll, "%s", line);
    snprintf(out->summary, sizeof(out->summary), "%s %s", proto, line);
    return 1;
}
