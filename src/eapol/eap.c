#include "decode_internal.h"

#include <stdio.h>

static const char *eap_code_name(uint8_t c) {
    switch (c) {
        case 1:  return "Request";
        case 2:  return "Response";
        case 3:  return "Success";
        case 4:  return "Failure";
        default: return "Unknown";
    }
}

static const char *eap_type_name(uint8_t t) {
    switch (t) {
        case 1:  return "Identity";
        case 2:  return "Notification";
        case 3:  return "NAK";
        case 4:  return "MD5-Challenge";
        case 13: return "EAP-TLS";
        case 17: return "LEAP";
        case 21: return "EAP-TTLS";
        case 25: return "PEAP";
        case 43: return "EAP-FAST";
        case 52: return "EAP-PWD";
        default: return "Other";
    }
}

void bedcode_decode_eap_packet(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 4) {
        out->truncated = 1;
        bedcode_add_field_at(out, "EAP", "Status", base_off, len, "Truncated EAP packet");
        return;
    }
    uint8_t code = p[0];
    uint8_t id = p[1];
    uint16_t eap_len = bedcode_read_u16(p + 2);

    bedcode_add_field_at(out, "EAP", "Code", base_off + 0, 1, "%s (%u)", eap_code_name(code), code);
    bedcode_add_field_at(out, "EAP", "Identifier", base_off + 1, 1, "%u", id);
    bedcode_add_field_at(out, "EAP", "Length", base_off + 2, 2, "%u bytes", eap_len);

    if ((code == 1 || code == 2) && len >= 5) {
        uint8_t etype = p[4];
        bedcode_add_field_at(out, "EAP", "Type", base_off + 4, 1, "%s (%u)", eap_type_name(etype), etype);
        if (etype == 1 && len > 5) {
            char ident[64];
            size_t ilen = (len - 5 < sizeof(ident) - 1) ? (len - 5) : (sizeof(ident) - 1);
            bedcode_format_ascii_safe(p + 5, ilen, ident, sizeof(ident));
            bedcode_add_field_at(out, "EAP", "Identity", base_off + 5, len - 5, "%s", ident);
            snprintf(out->summary, sizeof(out->summary),
                     "EAP %s Identity: %s", eap_code_name(code), ident);
            return;
        }
        snprintf(out->summary, sizeof(out->summary),
                 "EAP %s %s (id=%u)", eap_code_name(code), eap_type_name(etype), id);
    } else {
        snprintf(out->summary, sizeof(out->summary),
                 "EAP %s (id=%u)", eap_code_name(code), id);
    }
}
