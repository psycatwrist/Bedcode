#include "decode_internal.h"

#include <stdio.h>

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

void bedcode_decode_radiotap(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "802.11");
    if (len < 8) {
        out->truncated = 1;
        bedcode_add_field_at(out, "RADIOTAP", "Status", 0, len, "Truncated Radiotap header");
        return;
    }

    uint16_t rt_len = bedcode_read_u16_le(data + 2);
    if (rt_len < 8 || rt_len > len) {
        out->truncated = 1;
        bedcode_add_field_at(out, "RADIOTAP", "Status", 2, 2, "Invalid Radiotap length (%u)", rt_len);
        return;
    }

    bedcode_add_field_at(out, "RADIOTAP", "Header Len", 2, 2, "%u bytes", rt_len);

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

    if (present0 & (1u << 0)) {
        pos = align_up(pos, 8);
        if (pos + 8 <= rt_len) {
            uint64_t tsft = bedcode_read_u64_le(data + pos);
            bedcode_add_field_at(out, "RADIOTAP", "TSFT", pos, 8, "%llu us", (unsigned long long)tsft);
            pos += 8;
        }
    }
    if (present0 & (1u << 1)) {
        if (pos + 1 <= rt_len) {
            uint8_t flags = data[pos];
            has_fcs = (flags & 0x10u) != 0;
            if (has_fcs) {
                bedcode_add_field_at(out, "RADIOTAP", "Flags", pos, 1, "0x%02x (FCS included)", flags);
            }
            pos += 1;
        }
    }
    if (present0 & (1u << 2)) {
        if (pos + 1 <= rt_len) {
            uint8_t rate = data[pos];
            bedcode_add_field_at(out, "RADIOTAP", "Rate", pos, 1, "%u%s Mbps",
                                 rate / 2, (rate & 1) ? ".5" : "");
            pos += 1;
        }
    }
    if (present0 & (1u << 3)) {
        pos = align_up(pos, 2);
        if (pos + 4 <= rt_len) {
            uint16_t freq = bedcode_read_u16_le(data + pos);
            uint16_t cflags = bedcode_read_u16_le(data + pos + 2);
            chan_num = freq_to_channel(freq);
            const char *band = (cflags & 0x0100) ? "5 GHz" : (cflags & 0x0080) ? "2.4 GHz" : "";
            bedcode_add_field_at(out, "RADIOTAP", "Channel", pos, 4, "Ch %d (%u MHz%s%s)",
                                 chan_num, freq, band[0] ? ", " : "", band);
            pos += 4;
        }
    }
    if (present0 & (1u << 4)) {
        pos = align_up(pos, 2);
        if (pos + 2 <= rt_len) pos += 2;
    }
    if (present0 & (1u << 5)) {
        if (pos + 1 <= rt_len) {
            signal_dbm = (int)(int8_t)data[pos];
            bedcode_add_field_at(out, "RADIOTAP", "Signal", pos, 1, "%d dBm", signal_dbm);
            pos += 1;
        }
    }
    if (present0 & (1u << 6)) {
        if (pos + 1 <= rt_len) {
            int noise = (int)(int8_t)data[pos];
            bedcode_add_field_at(out, "RADIOTAP", "Noise", pos, 1, "%d dBm", noise);
            pos += 1;
        }
    }

    bedcode_decode_80211_frame(data, len, rt_len, has_fcs, chan_num, signal_dbm, out);
}
