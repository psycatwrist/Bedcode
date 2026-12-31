#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

static int freq_to_channel(uint16_t freq) {
    if (freq == 2484) return 14;
    if (freq >= 2412 && freq <= 2472) return (freq - 2407) / 5;
    if (freq >= 5180 && freq <= 5825) return (freq - 5000) / 5;
    if (freq >= 5955 && freq <= 7115) return (freq - 5950) / 5;
    return 0;
}

static size_t align_up(size_t offset, size_t align) {
    size_t rem = offset % align;
    return (rem == 0) ? offset : (offset + (align - rem));
}

static const char *mgmt_subtype_name(uint8_t st) {
    switch (st) {
        case 0:  return "Assoc Request";
        case 1:  return "Assoc Response";
        case 2:  return "Reassoc Request";
        case 3:  return "Reassoc Response";
        case 4:  return "Probe Request";
        case 5:  return "Probe Response";
        case 8:  return "Beacon";
        case 9:  return "ATIM";
        case 10: return "Disassociation";
        case 11: return "Authentication";
        case 12: return "Deauthentication";
        case 13: return "Action";
        default: return "Management";
    }
}

static const char *ctrl_subtype_name(uint8_t st) {
    switch (st) {
        case 8:  return "Block Ack Req";
        case 9:  return "Block Ack";
        case 10: return "PS-Poll";
        case 11: return "RTS";
        case 12: return "CTS";
        case 13: return "ACK";
        case 14: return "CF-End";
        default: return "Control";
    }
}

static const char *deauth_reason_name(uint16_t code) {
    switch (code) {
        case 1:  return "Unspecified";
        case 2:  return "Previous auth invalid";
        case 3:  return "STA leaving BSS";
        case 4:  return "Inactivity";
        case 6:  return "Class 2 frame from nonauth STA";
        case 7:  return "Class 3 frame from nonassoc STA";
        case 8:  return "STA leaving";
        case 14: return "MIC failure";
        case 15: return "4-Way Handshake timeout";
        case 16: return "Group Key update timeout";
        default: return "Other";
    }
}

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

static void decode_wifi_ies(const uint8_t *ies,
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

        if (tag == 0) {
            if (tlen == 0) {
                bedcode_copy_str(out_ssid, ssid_sz, "<hidden>");
                bedcode_add_field(out, "802.11", "SSID", "<hidden>");
            } else {
                size_t n = (tlen < ssid_sz - 1) ? tlen : (ssid_sz - 1);
                bedcode_format_ascii_safe(val, n, out_ssid, ssid_sz);
                bedcode_add_field(out, "802.11", "SSID", "%s", out_ssid);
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
            bedcode_add_field(out, "802.11", "Rates (Mbps)", "%s", rates);
        } else if (tag == 3 && tlen == 1) {
            *out_chan = val[0];
            bedcode_add_field(out, "802.11", "DS Channel", "%u", val[0]);
        } else if (tag == 7 && tlen >= 6) {
            char cc[4] = {(char)val[0], (char)val[1], '\0', '\0'};
            bedcode_add_field(out, "802.11", "Country", "%s (ch %u-%u, max %u dBm)",
                              cc, val[3], (unsigned)(val[3] + val[4] - 1), val[5]);
        } else if (tag == 11 && tlen >= 5) {
            uint16_t stas = bedcode_read_u16_le(val);
            uint8_t util = val[2];
            bedcode_add_field(out, "802.11", "BSS Load", "%u clients, %.1f%% ch util",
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
            bedcode_add_field(out, "RSN", "Security", "%s", out_sec);
            bedcode_add_field(out, "RSN", "Group Cipher", "%s", group);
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
                    bedcode_add_field(out, "WPA", "Security", "WPA1 (Legacy)");
                } else if (val[3] == 4) {
                    bedcode_add_field(out, "WPS", "Enabled", "Yes");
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

static void decode_80211_frame(const uint8_t *data, size_t len, size_t offset,
                               int rt_has_fcs, int rt_chan, int rt_dbm,
                               bedcode_packet_t *out) {
    /* Strip trailing 4-byte FCS if Radiotap indicated it is present. */
    size_t end = (rt_has_fcs && len > offset + 4) ? (len - 4) : len;
    if (end < offset + 10) {
        out->truncated = 1;
        bedcode_set_proto(out, "802.11");
        bedcode_add_field(out, "802.11", "Status", "Truncated 802.11 frame");
        return;
    }

    const uint8_t *f = data + offset;
    uint8_t fc0 = f[0];
    uint8_t fc1 = f[1];
    uint8_t ftype = (uint8_t)((fc0 >> 2) & 0x03u);
    uint8_t subtype = (uint8_t)((fc0 >> 4) & 0x0Fu);
    int to_ds = (fc1 & 0x01u) != 0;
    int from_ds = (fc1 & 0x02u) != 0;
    int retry = (fc1 & 0x08u) != 0;
    int prot = (fc1 & 0x40u) != 0;

    char ra[18];
    bedcode_format_mac(f + 4, ra, sizeof(ra));
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), ra);

    if (ftype == 1) {
        /* Control frame (ACK, CTS, RTS, Block Ack...) */
        const char *name = ctrl_subtype_name(subtype);
        bedcode_set_proto(out, "802.11");
        bedcode_add_field(out, "802.11", "Frame Type", "Control — %s", name);
        bedcode_add_field(out, "802.11", "Receiver", "%s", ra);
        if (end >= offset + 16 && (subtype == 11 || subtype == 8 || subtype == 9)) {
            char ta[18];
            bedcode_format_mac(f + 10, ta, sizeof(ta));
            bedcode_copy_str(out->src_addr, sizeof(out->src_addr), ta);
            bedcode_add_field(out, "802.11", "Transmitter", "%s", ta);
        }
        snprintf(out->summary, sizeof(out->summary), "802.11 %s -> %s", name, ra);
        return;
    }

    if (end < offset + 24) {
        out->truncated = 1;
        bedcode_set_proto(out, "802.11");
        bedcode_add_field(out, "802.11", "Status", "Truncated 802.11 header");
        return;
    }

    char ta[18], bssid[18];
    bedcode_format_mac(f + 10, ta, sizeof(ta));
    bedcode_format_mac(f + 16, bssid, sizeof(bssid));
    uint16_t seq_ctrl = bedcode_read_u16_le(f + 22);
    uint16_t seq = (uint16_t)(seq_ctrl >> 4);
    uint8_t frag = (uint8_t)(seq_ctrl & 0x0Fu);

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), ta);
    bedcode_add_field(out, "802.11", "Receiver/DA", "%s", ra);
    bedcode_add_field(out, "802.11", "Sender/SA", "%s", ta);
    bedcode_add_field(out, "802.11", "BSSID", "%s", bssid);
    bedcode_add_field(out, "802.11", "Seq / Frag", "%u / %u%s",
                      seq, frag, retry ? " [Retry]" : "");

    if (ftype == 0) {
        /* Management Frame */
        const char *mname = mgmt_subtype_name(subtype);
        bedcode_set_proto(out, (subtype == 8) ? "BEACON" : "802.11");
        bedcode_add_field(out, "802.11", "Frame Type", "Mgmt — %s", mname);

        size_t body_off = offset + 24;
        char ssid[64] = "";
        char sec[64] = "";
        int chan = rt_chan;

        if ((subtype == 8 || subtype == 5) && end >= body_off + 12) {
            uint16_t interval = bedcode_read_u16_le(data + body_off + 8);
            uint16_t caps = bedcode_read_u16_le(data + body_off + 10);
            bedcode_add_field(out, "802.11", "Beacon Int", "%u TU (%.1f ms)",
                              interval, interval * 1.024);
            bedcode_add_field(out, "802.11", "Capabilities", "0x%04x (%s%s)",
                              caps,
                              (caps & 0x0001) ? "ESS" : "IBSS",
                              (caps & 0x0010) ? ", Privacy" : ", Open");
            decode_wifi_ies(data + body_off + 12, end - (body_off + 12),
                            out, ssid, sizeof(ssid), sec, sizeof(sec), &chan);
            if (chan > 0) {
                char sig_part[32] = "";
                if (rt_dbm != 0) snprintf(sig_part, sizeof(sig_part), ", %d dBm", rt_dbm);
                snprintf(out->summary, sizeof(out->summary),
                         "%s: %s (ch %d%s%s%s)",
                         mname,
                         (ssid[0] != '\0') ? ssid : "<hidden>",
                         chan, sig_part,
                         (sec[0] != '\0') ? ", " : "",
                         sec);
            } else {
                snprintf(out->summary, sizeof(out->summary),
                         "%s: %s%s%s",
                         mname,
                         (ssid[0] != '\0') ? ssid : "<hidden>",
                         (sec[0] != '\0') ? " (" : "",
                         (sec[0] != '\0') ? sec : "");
                if (sec[0] != '\0') {
                    size_t sl = strlen(out->summary);
                    if (sl + 2 < sizeof(out->summary)) {
                        out->summary[sl] = ')';
                        out->summary[sl + 1] = '\0';
                    }
                }
            }
        } else if (subtype == 4 && end > body_off) {
            decode_wifi_ies(data + body_off, end - body_off,
                            out, ssid, sizeof(ssid), sec, sizeof(sec), &chan);
            snprintf(out->summary, sizeof(out->summary),
                     "Probe Request: %s",
                     (ssid[0] != '\0' && strcmp(ssid, "<hidden>") != 0) ? ssid : "<broadcast>");
        } else if ((subtype == 10 || subtype == 12) && end >= body_off + 2) {
            uint16_t reason = bedcode_read_u16_le(data + body_off);
            bedcode_add_field(out, "802.11", "Reason Code", "%u — %s",
                              reason, deauth_reason_name(reason));
            snprintf(out->summary, sizeof(out->summary),
                     "%s (%s -> %s): %s",
                     mname, ta, ra, deauth_reason_name(reason));
        } else if (subtype == 11 && end >= body_off + 6) {
            uint16_t alg = bedcode_read_u16_le(data + body_off);
            uint16_t auth_seq = bedcode_read_u16_le(data + body_off + 2);
            uint16_t status = bedcode_read_u16_le(data + body_off + 4);
            bedcode_add_field(out, "802.11", "Auth Algo", "%u (%s)",
                              alg, (alg == 0) ? "Open" : (alg == 3) ? "SAE (WPA3)" : "Other");
            bedcode_add_field(out, "802.11", "Auth Seq / Status", "%u / %u", auth_seq, status);
            snprintf(out->summary, sizeof(out->summary),
                     "Auth seq=%u status=%u (%s -> %s)", auth_seq, status, ta, ra);
        } else {
            snprintf(out->summary, sizeof(out->summary),
                     "802.11 %s (%s -> %s)", mname, ta, ra);
        }
        return;
    }

    if (ftype == 2) {
        /* Data Frame */
        size_t hdr_len = 24;
        if (to_ds && from_ds) hdr_len += 6;
        if (subtype & 0x08) hdr_len += 2; /* QoS Control */

        bedcode_set_proto(out, "802.11");
        bedcode_add_field(out, "802.11", "Frame Type", "Data (subtype %u)%s",
                          subtype, (subtype & 0x08) ? " [QoS]" : "");
        bedcode_add_field(out, "802.11", "Direction", "%s",
                          (to_ds && !from_ds) ? "STA -> AP" :
                          (!to_ds && from_ds) ? "AP -> STA" :
                          (to_ds && from_ds)  ? "WDS / Mesh" : "Direct / IBSS");

        if (subtype == 4 || subtype == 12) {
            snprintf(out->summary, sizeof(out->summary), "802.11 Null Data (%s -> %s)", ta, ra);
            return;
        }
        if (prot) {
            bedcode_add_field(out, "802.11", "Protection", "Encrypted (CCMP / TKIP / GCMP)");
            snprintf(out->summary, sizeof(out->summary),
                     "802.11 Encrypted Data (%s -> %s, %zu B)",
                     ta, ra, (end > offset + hdr_len) ? (end - (offset + hdr_len)) : 0);
            return;
        }

        size_t llc_off = offset + hdr_len;
        if (end >= llc_off + 8 &&
            data[llc_off] == 0xAA && data[llc_off + 1] == 0xAA && data[llc_off + 2] == 0x03 &&
            data[llc_off + 3] == 0x00 && data[llc_off + 4] == 0x00 && data[llc_off + 5] == 0x00) {
            uint16_t ethertype = bedcode_read_u16(data + llc_off + 6);
            bedcode_dispatch_ethertype(ethertype, data, end, llc_off + 8, out);
        } else {
            snprintf(out->summary, sizeof(out->summary),
                     "802.11 Data (%s -> %s)", ta, ra);
        }
    }
}

void bedcode_decode_radiotap(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "802.11");
    if (len < 8) {
        out->truncated = 1;
        bedcode_add_field(out, "RADIOTAP", "Status", "Truncated Radiotap header");
        return;
    }

    uint16_t rt_len = bedcode_read_u16_le(data + 2);
    if (rt_len < 8 || rt_len > len) {
        out->truncated = 1;
        bedcode_add_field(out, "RADIOTAP", "Status", "Invalid Radiotap length (%u)", rt_len);
        return;
    }

    uint32_t present0 = bedcode_read_u32_le(data + 4);
    size_t pos = 8;
    uint32_t cur = present0;
    while ((cur & 0x80000000u) != 0 && pos + 4 <= rt_len) {
        cur = bedcode_read_u32_le(data + pos);
        pos += 4;
    }

    int has_fcs = 0;
    int chan_num = 0;
    int signal_dbm = 0;

    /* Bit 0: TSFT (8 bytes, align 8) */
    if (present0 & (1u << 0)) {
        pos = align_up(pos, 8);
        if (pos + 8 <= rt_len) pos += 8;
    }
    /* Bit 1: Flags (1 byte) */
    if (present0 & (1u << 1)) {
        if (pos + 1 <= rt_len) {
            uint8_t flags = data[pos++];
            has_fcs = (flags & 0x10u) != 0;
            if (has_fcs) {
                bedcode_add_field(out, "RADIOTAP", "Flags", "FCS included");
            }
        }
    }
    /* Bit 2: Rate (1 byte, 500 kbps units) */
    if (present0 & (1u << 2)) {
        if (pos + 1 <= rt_len) {
            uint8_t rate = data[pos++];
            bedcode_add_field(out, "RADIOTAP", "Rate", "%u%s Mbps",
                              rate / 2, (rate & 1) ? ".5" : "");
        }
    }
    /* Bit 3: Channel (2-byte freq + 2-byte flags, align 2) */
    if (present0 & (1u << 3)) {
        pos = align_up(pos, 2);
        if (pos + 4 <= rt_len) {
            uint16_t freq = bedcode_read_u16_le(data + pos);
            uint16_t cflags = bedcode_read_u16_le(data + pos + 2);
            chan_num = freq_to_channel(freq);
            const char *band = (cflags & 0x0100) ? "5 GHz" : (cflags & 0x0080) ? "2.4 GHz" : "";
            bedcode_add_field(out, "RADIOTAP", "Channel", "Ch %d (%u MHz%s%s)",
                              chan_num, freq,
                              band[0] ? ", " : "", band);
            pos += 4;
        }
    }
    /* Bit 4: FHSS (2 bytes) */
    if (present0 & (1u << 4)) {
        pos = align_up(pos, 2);
        if (pos + 2 <= rt_len) pos += 2;
    }
    /* Bit 5: Antenna Signal (signed int8 dBm) */
    if (present0 & (1u << 5)) {
        if (pos + 1 <= rt_len) {
            signal_dbm = (int)(int8_t)data[pos++];
            bedcode_add_field(out, "RADIOTAP", "Signal", "%d dBm", signal_dbm);
        }
    }
    /* Bit 6: Antenna Noise (signed int8 dBm) */
    if (present0 & (1u << 6)) {
        if (pos + 1 <= rt_len) {
            int noise = (int)(int8_t)data[pos++];
            bedcode_add_field(out, "RADIOTAP", "Noise", "%d dBm", noise);
        }
    }

    decode_80211_frame(data, len, rt_len, has_fcs, chan_num, signal_dbm, out);
}
