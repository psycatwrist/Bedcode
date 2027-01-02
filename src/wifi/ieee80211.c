#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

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

static const char *mgmt_proto_name(uint8_t st) {
    switch (st) {
        case 0:  return "ASSOC REQ";
        case 1:  return "ASSOC RESP";
        case 2:  return "REASSOC REQ";
        case 3:  return "REASSOC RESP";
        case 4:  return "PROBE REQ";
        case 5:  return "PROBE RESP";
        case 8:  return "BEACON";
        case 9:  return "ATIM";
        case 10: return "DISASSOC";
        case 11: return "AUTH";
        case 12: return "DEAUTH";
        case 13: return "ACTION";
        case 14: return "ACTION NOACK";
        default: return "802.11 MGMT";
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

static const char *ctrl_proto_name(uint8_t st) {
    switch (st) {
        case 4:  return "BEAMFORM RPT";
        case 5:  return "VHT NDP";
        case 6:  return "CTRL EXT";
        case 7:  return "CTRL WRAPPER";
        case 8:  return "BLOCK ACK REQ";
        case 9:  return "BLOCK ACK";
        case 10: return "PS-POLL";
        case 11: return "RTS";
        case 12: return "CTS";
        case 13: return "ACK";
        case 14: return "CF-END";
        case 15: return "CF-END+ACK";
        default: return "802.11 CTRL";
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

void bedcode_decode_80211_frame(const uint8_t *data, size_t len, size_t offset,
                                int rt_has_fcs, int rt_chan, int rt_dbm,
                                bedcode_packet_t *out) {
    size_t end = (rt_has_fcs && len > offset + 4) ? (len - 4) : len;
    if (end < offset + 10) {
        out->truncated = 1;
        bedcode_set_proto(out, "802.11");
        bedcode_add_field_at(out, "802.11", "Status", offset, (end > offset) ? (end - offset) : 0,
                             "Truncated 802.11 frame");
        return;
    }

    const uint8_t *f = data + offset;
    uint8_t fc0 = f[0];
    uint8_t fc1 = f[1];
    uint16_t fc = bedcode_read_u16_le(f);
    uint16_t dur = bedcode_read_u16_le(f + 2);
    uint8_t ftype = (uint8_t)((fc0 >> 2) & 0x03u);
    uint8_t subtype = (uint8_t)((fc0 >> 4) & 0x0Fu);
    int to_ds = (fc1 & 0x01u) != 0;
    int from_ds = (fc1 & 0x02u) != 0;
    int retry = (fc1 & 0x08u) != 0;
    int prot = (fc1 & 0x40u) != 0;

    char ra[18];
    bedcode_format_mac(f + 4, ra, sizeof(ra));
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), ra);

    bedcode_add_field_at(out, "802.11", "Frame Control", offset + 0, 2, "0x%04x", fc);
    bedcode_add_field_at(out, "802.11", "Duration", offset + 2, 2, "%u us", dur);

    if (ftype == 1) {
        const char *name = ctrl_subtype_name(subtype);
        bedcode_set_proto(out, ctrl_proto_name(subtype));
        bedcode_add_field_at(out, "802.11", "Frame Type", offset + 0, 1, "Control — %s", name);
        bedcode_add_field_at(out, "802.11", "Receiver", offset + 4, 6, "%s", ra);
        if (end >= offset + 16 && (subtype == 11 || subtype == 8 || subtype == 9)) {
            char ta[18];
            bedcode_format_mac(f + 10, ta, sizeof(ta));
            bedcode_copy_str(out->src_addr, sizeof(out->src_addr), ta);
            bedcode_add_field_at(out, "802.11", "Transmitter", offset + 10, 6, "%s", ta);
        }
        snprintf(out->summary, sizeof(out->summary), "802.11 %s -> %s", name, ra);
        return;
    }

    if (end < offset + 24) {
        out->truncated = 1;
        bedcode_set_proto(out, "802.11");
        bedcode_add_field_at(out, "802.11", "Status", offset, end - offset, "Truncated 802.11 header");
        return;
    }

    char ta[18], bssid[18];
    bedcode_format_mac(f + 10, ta, sizeof(ta));
    bedcode_format_mac(f + 16, bssid, sizeof(bssid));
    uint16_t seq_ctrl = bedcode_read_u16_le(f + 22);
    uint16_t seq = (uint16_t)(seq_ctrl >> 4);
    uint8_t frag = (uint8_t)(seq_ctrl & 0x0Fu);

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), ta);
    bedcode_add_field_at(out, "802.11", "Receiver/DA", offset + 4, 6, "%s", ra);
    bedcode_add_field_at(out, "802.11", "Sender/SA", offset + 10, 6, "%s", ta);
    bedcode_add_field_at(out, "802.11", "BSSID", offset + 16, 6, "%s", bssid);
    bedcode_add_field_at(out, "802.11", "Seq / Frag", offset + 22, 2, "%u / %u%s",
                         seq, frag, retry ? " [Retry]" : "");

    if (ftype == 0) {
        const char *mname = mgmt_subtype_name(subtype);
        bedcode_set_proto(out, mgmt_proto_name(subtype));
        bedcode_add_field_at(out, "802.11", "Frame Type", offset + 0, 1, "Mgmt — %s", mname);

        size_t body_off = offset + 24;
        char ssid[64] = "";
        char sec[64] = "";
        int chan = rt_chan;

        if ((subtype == 8 || subtype == 5) && end >= body_off + 12) {
            uint16_t interval = bedcode_read_u16_le(data + body_off + 8);
            uint16_t caps = bedcode_read_u16_le(data + body_off + 10);
            bedcode_add_field_at(out, "802.11", "Beacon Int", body_off + 8, 2, "%u TU (%.1f ms)",
                                 interval, interval * 1.024);
            bedcode_add_field_at(out, "802.11", "Capabilities", body_off + 10, 2, "0x%04x (%s%s)",
                                 caps,
                                 (caps & 0x0001) ? "ESS" : "IBSS",
                                 (caps & 0x0010) ? ", Privacy" : ", Open");
            bedcode_decode_wifi_ies(data + body_off + 12, body_off + 12, end - (body_off + 12),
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
                         "%s: %s%s%s%s",
                         mname,
                         (ssid[0] != '\0') ? ssid : "<hidden>",
                         (sec[0] != '\0') ? " (" : "",
                         (sec[0] != '\0') ? sec : "",
                         (sec[0] != '\0') ? ")" : "");
            }
        } else if (subtype == 4 && end > body_off) {
            bedcode_decode_wifi_ies(data + body_off, body_off, end - body_off,
                                    out, ssid, sizeof(ssid), sec, sizeof(sec), &chan);
            snprintf(out->summary, sizeof(out->summary),
                     "Probe Request: %s",
                     (ssid[0] != '\0' && strcmp(ssid, "<hidden>") != 0) ? ssid : "<broadcast>");
        } else if ((subtype == 10 || subtype == 12) && end >= body_off + 2) {
            uint16_t reason = bedcode_read_u16_le(data + body_off);
            bedcode_add_field_at(out, "802.11", "Reason Code", body_off, 2, "%u — %s",
                                 reason, deauth_reason_name(reason));
            snprintf(out->summary, sizeof(out->summary),
                     "%s (%s -> %s): %s", mname, ta, ra, deauth_reason_name(reason));
        } else if (subtype == 11 && end >= body_off + 6) {
            uint16_t alg = bedcode_read_u16_le(data + body_off);
            uint16_t auth_seq = bedcode_read_u16_le(data + body_off + 2);
            uint16_t status = bedcode_read_u16_le(data + body_off + 4);
            bedcode_add_field_at(out, "802.11", "Auth Algo", body_off, 2, "%u (%s)",
                                 alg, (alg == 0) ? "Open" : (alg == 3) ? "SAE (WPA3)" : "Other");
            bedcode_add_field_at(out, "802.11", "Auth Seq / Status", body_off + 2, 4,
                                 "%u / %u", auth_seq, status);
            snprintf(out->summary, sizeof(out->summary),
                     "Auth seq=%u status=%u (%s -> %s)", auth_seq, status, ta, ra);
        } else {
            snprintf(out->summary, sizeof(out->summary),
                     "802.11 %s (%s -> %s)", mname, ta, ra);
        }
        return;
    }

    if (ftype == 2) {
        size_t hdr_len = 24;
        if (to_ds && from_ds) hdr_len += 6;
        if (subtype & 0x08) hdr_len += 2;

        if (subtype == 4) bedcode_set_proto(out, "NULL DATA");
        else if (subtype == 12) bedcode_set_proto(out, "QOS NULL");
        else if (prot) bedcode_set_proto(out, (subtype & 0x08) ? "QOS DATA (ENC)" : "DATA (ENC)");
        else bedcode_set_proto(out, (subtype & 0x08) ? "QOS DATA" : "802.11 DATA");
        bedcode_add_field_at(out, "802.11", "Frame Type", offset + 0, 1, "Data (subtype %u)%s",
                             subtype, (subtype & 0x08) ? " [QoS]" : "");
        bedcode_add_field_at(out, "802.11", "Direction", offset + 1, 1, "%s",
                             (to_ds && !from_ds) ? "STA -> AP" :
                             (!to_ds && from_ds) ? "AP -> STA" :
                             (to_ds && from_ds)  ? "WDS / Mesh" : "Direct / IBSS");

        if (subtype == 4 || subtype == 12) {
            snprintf(out->summary, sizeof(out->summary), "802.11 Null Data (%s -> %s)", ta, ra);
            return;
        }
        if (prot) {
            size_t enc_len = (end > offset + hdr_len) ? (end - (offset + hdr_len)) : 0;
            bedcode_add_field_at(out, "802.11", "Protection", offset + hdr_len, enc_len,
                                 "Encrypted (CCMP / TKIP / GCMP)");
            snprintf(out->summary, sizeof(out->summary),
                     "802.11 Encrypted Data (%s -> %s, %zu B)", ta, ra, enc_len);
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
