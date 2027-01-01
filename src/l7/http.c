#include "decode_internal.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

int bedcode_decode_http(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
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
    int fl = bedcode_extract_line(p, len, first_line, sizeof(first_line));
    bedcode_add_field_at(out, "HTTP", is_req ? "Request" : "Response",
                         base_off, (size_t)fl, "%s", first_line);

    size_t pos = 0;
    while (pos < len) {
        while (pos < len && (p[pos] == '\r' || p[pos] == '\n')) pos++;
        if (pos >= len) break;
        char line[128];
        int ll = bedcode_extract_line(p + pos, len - pos, line, sizeof(line));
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
