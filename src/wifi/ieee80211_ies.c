#include "decode_internal.h"

#include <stdio.h>

static const char *rsn_cipher_name(uint8_t type) {
    switch (type) {
        case 1: return "WEP-40";
        case 2: return "TKIP";
        case 4: return "CCMP";
        case 5: return "WEP-104";
        case 8: return "GCMP-128";
        case 9: return "GCMP-256";
        default: return "Other";
    }
}

static const char *rsn_akm_name(uint8_t type) {
    switch (type) {
        case 1: return "802.1X";
        case 2: return "PSK (WPA2)";
        case 4: return "FT-PSK";
        case 6: return "PSK-SHA256";
        case 8: return "SAE (WPA3)";
        default: return "Other";
    }
}

void bedcode_decode_wifi_ies(const uint8_t *ies,
                             size_t ies_base_off,
                             size_t ies_len,
                             bedcode_packet_t *out,
                             char *out_ssid,
                             size_t ssid_sz,
                             char *out_sec,
                             size_t sec_sz,
                             int *out_chan) {
    size_t pos = 0;
    int has_ht = 0, has_vht = 0, has_he = 0;

    while (pos + 2 <= ies_len) {
        uint8_t tag = ies[pos];
        uint8_t tlen = ies[pos + 1];
        if (pos + 2 + tlen > ies_len) break;
        const uint8_t *val = ies + pos + 2;
        size_t tag_off = ies_base_off + pos;
        size_t val_off = tag_off + 2;

        if (tag == 0) {
            if (tlen == 0) {
                bedcode_copy_str(out_ssid, ssid_sz, "<hidden>");
                bedcode_add_field_at(out, "802.11", "SSID", tag_off, 2, "<hidden>");
            } else {
                size_t n = (tlen < ssid_sz - 1) ? tlen : (ssid_sz - 1);
                bedcode_format_ascii_safe(val, n, out_ssid, ssid_sz);
                bedcode_add_field_at(out, "802.11", "SSID", val_off, tlen, "%s", out_ssid);
            }
        } else if (tag == 1 && tlen > 0) {
            char rates[96];
            size_t rp = 0;
            rates[0] = '\0';
            for (size_t i = 0; i < tlen && rp + 8 < sizeof(rates); i++) {
                uint8_t r = val[i] & 0x7Fu;
                int basic = (val[i] & 0x80u) != 0;
                int w = snprintf(rates + rp, sizeof(rates) - rp, "%s%u%s%s",
                                 (rp > 0) ? ", " : "", r / 2, (r & 1) ? ".5" : "",
                                 basic ? "*" : "");
                if (w > 0) rp += (size_t)w;
            }
            bedcode_add_field_at(out, "802.11", "Rates (Mbps)", val_off, tlen, "%s", rates);
        } else if (tag == 3 && tlen == 1) {
            *out_chan = val[0];
            bedcode_add_field_at(out, "802.11", "DS Channel", val_off, 1, "%u", val[0]);
        } else if (tag == 7 && tlen >= 6) {
            char cc[4] = {(char)val[0], (char)val[1], '\0', '\0'};
            bedcode_add_field_at(out, "802.11", "Country", val_off, tlen,
                                 "%s (ch %u-%u, max %u dBm)",
                                 cc, val[3], (unsigned)(val[3] + val[4] - 1), val[5]);
        } else if (tag == 11 && tlen >= 5) {
            uint16_t stas = bedcode_read_u16_le(val);
            uint8_t util = val[2];
            bedcode_add_field_at(out, "802.11", "BSS Load", val_off, tlen,
                                 "%u clients, %.1f%% ch util",
                                 stas, (util * 100.0) / 255.0);
        } else if (tag == 48 && tlen >= 8) {
            const char *group = rsn_cipher_name(val[5]);
            const char *pairwise = (tlen >= 12) ? rsn_cipher_name(val[11]) : "—";
            const char *akm = "Unknown";
            uint16_t pcount = bedcode_read_u16_le(val + 6);
            size_t aoff = 8 + (size_t)pcount * 4;
            if (aoff + 6 <= tlen && bedcode_read_u16_le(val + aoff) > 0) {
                akm = rsn_akm_name(val[aoff + 5]);
            }
            snprintf(out_sec, sec_sz, "%s / %s", akm, pairwise);
            bedcode_add_field_at(out, "RSN", "Security", tag_off, (size_t)tlen + 2, "%s", out_sec);
            bedcode_add_field_at(out, "RSN", "Group Cipher", val_off + 2, 4, "%s", group);
        } else if (tag == 45) {
            has_ht = 1;
        } else if (tag == 61 && tlen >= 1 && *out_chan == 0) {
            *out_chan = val[0];
        } else if (tag == 191) {
            has_vht = 1;
        } else if (tag == 221 && tlen >= 4) {
            if (val[0] == 0x00 && val[1] == 0x50 && val[2] == 0xf2) {
                if (val[3] == 1 && out_sec[0] == '\0') {
                    bedcode_copy_str(out_sec, sec_sz, "WPA1");
                    bedcode_add_field_at(out, "WPA", "Security", tag_off, (size_t)tlen + 2, "WPA1 (Legacy)");
                } else if (val[3] == 4) {
                    bedcode_add_field_at(out, "WPS", "Enabled", tag_off, (size_t)tlen + 2, "Yes");
                }
            }
        } else if (tag == 255 && tlen >= 1 && val[0] == 35) {
            has_he = 1;
        }

        pos += 2 + tlen;
    }

    if (has_ht || has_vht || has_he) {
        char gen[64];
        snprintf(gen, sizeof(gen), "%s%s%s",
                 has_ht ? "Wi-Fi 4 (802.11n)" : "",
                 (has_ht && has_vht) ? ", Wi-Fi 5 (ac)" : (has_vht ? "Wi-Fi 5 (ac)" : ""),
                 has_he ? ", Wi-Fi 6 (ax)" : "");
        bedcode_add_field(out, "802.11", "PHY Modes", "%s", gen);
    }
}
