#include "decode_internal.h"

#include <stdio.h>

int bedcode_decode_ntp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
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
