#include "decode_internal.h"

#include <stdio.h>

#define EAPOL_KEY_MIN_LEN 95

static const char *key_desc_version_name(uint8_t v) {
    switch (v) {
        case 1:  return "HMAC-MD5 / RC4 (WPA1)";
        case 2:  return "HMAC-SHA1 / AES (WPA2)";
        case 3:  return "AES-128-CMAC (802.11w/WPA3)";
        default: return "Unknown";
    }
}

static const char *akm_name(uint8_t type) {
    switch (type) {
        case 1:  return "802.1X";
        case 2:  return "PSK";
        case 3:  return "FT-802.1X";
        case 4:  return "FT-PSK";
        case 5:  return "802.1X-SHA256";
        case 6:  return "PSK-SHA256";
        case 8:  return "SAE (WPA3)";
        case 9:  return "FT-SAE";
        default: return "Other";
    }
}

static const char *cipher_name(uint8_t type) {
    switch (type) {
        case 1:  return "WEP-40";
        case 2:  return "TKIP";
        case 4:  return "CCMP-128 (AES)";
        case 5:  return "WEP-104";
        case 6:  return "BIP-CMAC-128";
        case 8:  return "GCMP-128";
        case 9:  return "GCMP-256";
        default: return "Other";
    }
}

static void format_key_info_flags(uint16_t ki, char *buf, size_t buf_size) {
    struct flag { uint16_t mask; const char *name; };
    static const struct flag table[] = {
        {0x0008, "Pairwise"}, {0x0040, "Install"}, {0x0080, "ACK"},
        {0x0100, "MIC"}, {0x0200, "Secure"}, {0x0400, "Error"},
        {0x0800, "Request"}, {0x1000, "Encrypted-Data"}, {0x2000, "SMK"}
    };

    size_t pos = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((ki & table[i].mask) == 0) continue;
        int w = snprintf(buf + pos, buf_size - pos, "%s%s",
                         (pos > 0) ? ", " : "", table[i].name);
        if (w < 0 || (size_t)w >= buf_size - pos) break;
        pos += (size_t)w;
    }
    if (pos == 0) bedcode_copy_str(buf, buf_size, "None");
}

static const char *detect_handshake_msg(uint16_t ki) {
    int pairwise = (ki & 0x0008) != 0;
    int install  = (ki & 0x0040) != 0;
    int ack      = (ki & 0x0080) != 0;
    int mic      = (ki & 0x0100) != 0;
    int secure   = (ki & 0x0200) != 0;

    if (pairwise) {
        if (ack && !mic && !install) return "4-Way Handshake Message 1 of 4 (AP -> STA, ANonce)";
        if (mic && !ack && !secure)  return "4-Way Handshake Message 2 of 4 (STA -> AP, SNonce + MIC)";
        if (ack && mic && install)   return "4-Way Handshake Message 3 of 4 (AP -> STA, GTK + MIC)";
        if (mic && !ack && secure)   return "4-Way Handshake Message 4 of 4 (STA -> AP, Confirm)";
    } else if (ack && mic && secure) {
        return "Group Key Handshake Message 1 of 2 (AP -> STA)";
    } else if (!ack && mic && secure) {
        return "Group Key Handshake Message 2 of 2 (STA -> AP)";
    }
    return "Key Exchange";
}

static int is_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static void decode_key_data(const uint8_t *kd, size_t kd_off, size_t kd_len,
                            int encrypted, bedcode_packet_t *out) {
    if (kd_len == 0) return;
    if (encrypted) {
        char preview[80];
        size_t n = (kd_len < 16) ? kd_len : 16;
        bedcode_format_hex(kd, n, preview, sizeof(preview));
        bedcode_add_field_at(out, "EAPOL-Key", "Key Data", kd_off, kd_len,
                             "Encrypted (%zu bytes): %s%s",
                             kd_len, preview, (kd_len > 16) ? "..." : "");
        return;
    }

    size_t pos = 0;
    while (pos + 2 <= kd_len) {
        uint8_t tag = kd[pos];
        uint8_t tlen = kd[pos + 1];
        if (pos + 2 + tlen > kd_len) break;
        const uint8_t *val = kd + pos + 2;
        size_t base = kd_off + pos;

        if (tag == 0x30 && tlen >= 8) {
            uint16_t ver = bedcode_read_u16_le(val);
            bedcode_add_field_at(out, "EAPOL-Key", "RSN IE", base, (size_t)tlen + 2,
                                 "v%u, Group=%s", ver, cipher_name(val[5]));
            if (tlen >= 12) {
                uint16_t pcount = bedcode_read_u16_le(val + 6);
                size_t aoff = 8 + (size_t)pcount * 4;
                if (pcount > 0) {
                    bedcode_add_field_at(out, "EAPOL-Key", "Pairwise Cipher", base + 10, 4,
                                         "%s", cipher_name(val[11]));
                }
                if (aoff + 6 <= tlen && bedcode_read_u16_le(val + aoff) > 0) {
                    bedcode_add_field_at(out, "EAPOL-Key", "AKM Suite", base + 2 + aoff + 2, 4,
                                         "%s", akm_name(val[aoff + 5]));
                }
            }
        } else if (tag == 0xDD && tlen >= 4 &&
                   val[0] == 0x00 && val[1] == 0x0f && val[2] == 0xac) {
            if (val[3] == 4 && tlen >= 20) {
                char pmkid[40];
                bedcode_format_hex(val + 4, 16, pmkid, sizeof(pmkid));
                bedcode_add_field_at(out, "EAPOL-Key", "PMKID", base + 6, 16, "%s", pmkid);
            } else if (val[3] == 1 && tlen >= 6) {
                bedcode_add_field_at(out, "EAPOL-Key", "GTK KDE", base, (size_t)tlen + 2,
                                     "KeyID=%u (%u bytes)", val[4] & 0x03u, (unsigned)(tlen - 6));
            }
        }
        pos += 2 + tlen;
    }
}

void bedcode_decode_eapol_key(const uint8_t *data, size_t len, size_t body_off,
                              size_t body_avail, bedcode_packet_t *out) {
    if (body_avail < EAPOL_KEY_MIN_LEN) {
        out->truncated = 1;
        bedcode_add_field_at(out, "EAPOL-Key", "Status", body_off, body_avail,
                             "Truncated EAPOL-Key body (%zu of %u bytes)", body_avail, EAPOL_KEY_MIN_LEN);
        snprintf(out->summary, sizeof(out->summary), "EAPOL-Key [truncated %zu B]", body_avail);
        return;
    }

    const uint8_t *k = data + body_off;
    uint8_t desc_type = k[0];
    uint16_t key_info = bedcode_read_u16(k + 1);
    uint8_t key_desc_ver = (uint8_t)(key_info & 0x0007u);
    uint16_t key_len = bedcode_read_u16(k + 3);
    uint64_t replay = bedcode_read_u64(k + 5);
    const uint8_t *nonce = k + 13;
    const uint8_t *key_iv = k + 45;
    const uint8_t *rsc = k + 61;
    const uint8_t *key_id = k + 69;
    const uint8_t *mic = k + 77;
    uint16_t kd_len = bedcode_read_u16(k + 93);

    char flags_str[96];
    format_key_info_flags(key_info, flags_str, sizeof(flags_str));
    const char *hs_msg = detect_handshake_msg(key_info);

    bedcode_add_field_at(out, "EAPOL-Key", "Handshake", body_off + 1, 2, "%s", hs_msg);
    bedcode_add_field_at(out, "EAPOL-Key", "Descriptor", body_off + 0, 1, "%s (%u)",
                         (desc_type == 2) ? "RSN / IEEE 802.11i" : (desc_type == 254) ? "WPA" : "Other",
                         desc_type);
    bedcode_add_field_at(out, "EAPOL-Key", "Key Version", body_off + 1, 2, "%u — %s",
                         key_desc_ver, key_desc_version_name(key_desc_ver));
    bedcode_add_field_at(out, "EAPOL-Key", "Key Info", body_off + 1, 2, "0x%04x [%s]", key_info, flags_str);
    bedcode_add_field_at(out, "EAPOL-Key", "Key Len", body_off + 3, 2, "%u bytes", key_len);
    bedcode_add_field_at(out, "EAPOL-Key", "Replay Counter", body_off + 5, 8, "%llu", (unsigned long long)replay);

    if (!is_all_zero(nonce, 32)) {
        char hex[72];
        bedcode_format_hex(nonce, 32, hex, sizeof(hex));
        bedcode_add_field_at(out, "EAPOL-Key", (key_info & 0x0080) ? "ANonce" : "SNonce", body_off + 13, 32, "%s", hex);
    }
    if (!is_all_zero(key_iv, 16)) {
        char hex[40];
        bedcode_format_hex(key_iv, 16, hex, sizeof(hex));
        bedcode_add_field_at(out, "EAPOL-Key", "Key IV", body_off + 45, 16, "%s", hex);
    }
    if (!is_all_zero(rsc, 8)) {
        char hex[24];
        bedcode_format_hex(rsc, 8, hex, sizeof(hex));
        bedcode_add_field_at(out, "EAPOL-Key", "Key RSC", body_off + 61, 8, "%s", hex);
    }
    if (!is_all_zero(key_id, 8)) {
        char hex[24];
        bedcode_format_hex(key_id, 8, hex, sizeof(hex));
        bedcode_add_field_at(out, "EAPOL-Key", "Key ID", body_off + 69, 8, "%s", hex);
    }
    if ((key_info & 0x0100) || !is_all_zero(mic, 16)) {
        char hex[40];
        bedcode_format_hex(mic, 16, hex, sizeof(hex));
        bedcode_add_field_at(out, "EAPOL-Key", "Key MIC", body_off + 77, 16, "%s", hex);
    }

    bedcode_add_field_at(out, "EAPOL-Key", "Key Data Len", body_off + 93, 2, "%u bytes", kd_len);

    size_t kd_off = body_off + EAPOL_KEY_MIN_LEN;
    size_t kd_avail = (len > kd_off) ? (len - kd_off) : 0;
    size_t kd_use = (kd_len < kd_avail) ? kd_len : kd_avail;
    if (kd_use > 0) {
        decode_key_data(data + kd_off, kd_off, kd_use, (key_info & 0x1000) != 0, out);
    }

    snprintf(out->summary, sizeof(out->summary), "%s (%s -> %s)",
             hs_msg, out->src_addr, out->dst_addr);
}
