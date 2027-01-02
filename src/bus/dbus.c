#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

static uint32_t read_u32_e(const uint8_t *p, int be) {
    return be ? bedcode_read_u32(p) : bedcode_read_u32_le(p);
}

static size_t align8(size_t off) {
    return (off + 7u) & ~((size_t)7u);
}

static const char *dbus_msg_type_name(uint8_t t) {
    switch (t) {
        case 1:  return "METHOD_CALL";
        case 2:  return "METHOD_RETURN";
        case 3:  return "ERROR";
        case 4:  return "SIGNAL";
        default: return "INVALID";
    }
}

static const char *dbus_hdr_field_name(uint8_t code) {
    switch (code) {
        case 1:  return "Path";
        case 2:  return "Interface";
        case 3:  return "Member";
        case 4:  return "Error Name";
        case 5:  return "Reply Serial";
        case 6:  return "Destination";
        case 7:  return "Sender";
        case 8:  return "Signature";
        case 9:  return "Unix FDs";
        default: return "Unknown Field";
    }
}

/* Decodes a D-Bus wire-format message (DLT_DBUS = 231). */
void bedcode_decode_dbus(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "DBUS");

    if (len < 16) {
        out->truncated = 1;
        bedcode_add_field(out, "DBUS", "Status", "Truncated D-Bus header (%zu bytes)", len);
        return;
    }

    uint8_t endian_ch = data[0];
    int be = (endian_ch == 'B');
    if (endian_ch != 'l' && endian_ch != 'B') {
        bedcode_add_field_at(out, "DBUS", "Endianness", 0, 1, "Invalid (0x%02x)", endian_ch);
        return;
    }

    uint8_t msg_type = data[1];
    uint8_t flags = data[2];
    uint8_t version = data[3];
    uint32_t body_len = read_u32_e(data + 4, be);
    uint32_t serial = read_u32_e(data + 8, be);
    uint32_t fields_len = read_u32_e(data + 12, be);

    bedcode_add_field_at(out, "DBUS", "Endianness", 0, 1, "%s ('%c')", be ? "Big-endian" : "Little-endian", endian_ch);
    bedcode_add_field_at(out, "DBUS", "Message Type", 1, 1, "%s (%u)", dbus_msg_type_name(msg_type), msg_type);
    bedcode_add_field_at(out, "DBUS", "Flags", 2, 1, "0x%02x%s%s%s", flags,
                         (flags & 0x01) ? " [NO_REPLY]" : "",
                         (flags & 0x02) ? " [NO_AUTO_START]" : "",
                         (flags & 0x04) ? " [ALLOW_AUTH]" : "");
    bedcode_add_field_at(out, "DBUS", "Version", 3, 1, "%u", version);
    bedcode_add_field_at(out, "DBUS", "Body Length", 4, 4, "%u bytes", body_len);
    bedcode_add_field_at(out, "DBUS", "Serial", 8, 4, "%u", serial);
    bedcode_add_field_at(out, "DBUS", "Header Fields Len", 12, 4, "%u bytes", fields_len);

    char path[96] = "";
    char iface[96] = "";
    char member[64] = "";
    char err_name[96] = "";
    char sender[64] = "";
    char dest[64] = "";
    char sig[32] = "";
    uint32_t reply_serial = 0;

    size_t pos = 16;
    size_t fields_end = 16 + (size_t)fields_len;
    if (fields_end > len) {
        fields_end = len;
        out->truncated = 1;
    }

    /* Walk array of STRUCT(BYTE code, VARIANT value), each 8-byte aligned. */
    while (pos < fields_end) {
        pos = align8(pos);
        if (pos + 2 > fields_end) break;

        uint8_t code = data[pos];
        uint8_t sig_len = data[pos + 1];
        size_t sig_off = pos + 2;
        if (sig_off + sig_len + 1 > fields_end) break;

        char vsig[16];
        size_t cpy = (sig_len < sizeof(vsig) - 1) ? sig_len : (sizeof(vsig) - 1);
        memcpy(vsig, data + sig_off, cpy);
        vsig[cpy] = '\0';

        size_t val_off = sig_off + sig_len + 1; /* +1 for NUL terminator of signature */

        if (strcmp(vsig, "s") == 0 || strcmp(vsig, "o") == 0) {
            val_off = (val_off + 3u) & ~((size_t)3u); /* 4-byte align for u32 length */
            if (val_off + 4 > fields_end) break;
            uint32_t slen = read_u32_e(data + val_off, be);
            size_t str_start = val_off + 4;
            if (str_start + slen > fields_end) break;

            char val[96];
            size_t vlen = (slen < sizeof(val) - 1) ? slen : (sizeof(val) - 1);
            memcpy(val, data + str_start, vlen);
            val[vlen] = '\0';

            bedcode_add_field_at(out, "DBUS", dbus_hdr_field_name(code),
                                 (uint16_t)str_start, (uint16_t)slen, "%s", val);

            if (code == 1) bedcode_copy_str(path, sizeof(path), val);
            else if (code == 2) bedcode_copy_str(iface, sizeof(iface), val);
            else if (code == 3) bedcode_copy_str(member, sizeof(member), val);
            else if (code == 4) bedcode_copy_str(err_name, sizeof(err_name), val);
            else if (code == 6) bedcode_copy_str(dest, sizeof(dest), val);
            else if (code == 7) bedcode_copy_str(sender, sizeof(sender), val);

            pos = str_start + slen + 1;
        } else if (strcmp(vsig, "g") == 0) {
            if (val_off + 1 > fields_end) break;
            uint8_t slen = data[val_off];
            size_t str_start = val_off + 1;
            if (str_start + slen > fields_end) break;

            char val[64];
            size_t vlen = (slen < sizeof(val) - 1) ? slen : (sizeof(val) - 1);
            memcpy(val, data + str_start, vlen);
            val[vlen] = '\0';
            bedcode_copy_str(sig, sizeof(sig), val);
            bedcode_add_field_at(out, "DBUS", dbus_hdr_field_name(code),
                                 (uint16_t)str_start, (uint16_t)slen, "%s", val);
            pos = str_start + slen + 1;
        } else if (strcmp(vsig, "u") == 0) {
            val_off = (val_off + 3u) & ~((size_t)3u);
            if (val_off + 4 > fields_end) break;
            uint32_t uval = read_u32_e(data + val_off, be);
            if (code == 5) reply_serial = uval;
            bedcode_add_field_at(out, "DBUS", dbus_hdr_field_name(code),
                                 (uint16_t)val_off, 4, "%u", uval);
            pos = val_off + 4;
        } else {
            break; /* Unknown/complex variant signature in header; stop cleanly */
        }
    }

    size_t body_off = align8(16 + (size_t)fields_len);
    if (body_off < len) {
        out->payload_offset = body_off;
        out->payload_len = len - body_off;
        char preview[96];
        bedcode_format_ascii_safe(data + body_off, out->payload_len, preview, sizeof(preview));
        if (preview[0] != '\0') {
            bedcode_add_field_at(out, "DBUS", "Body Preview",
                                 (uint16_t)body_off, (uint16_t)out->payload_len, "%s", preview);
        }
    } else {
        out->payload_offset = len;
        out->payload_len = 0;
    }

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), sender[0] ? sender : ":dbus");
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), dest[0] ? dest : (msg_type == 4 ? "broadcast" : ":dbus"));

    if (msg_type == 1 || msg_type == 4) {
        snprintf(out->summary, sizeof(out->summary), "%s %s%s%s (%s)%s%s",
                 dbus_msg_type_name(msg_type),
                 iface[0] ? iface : "",
                 (iface[0] && member[0]) ? "." : "",
                 member[0] ? member : "-",
                 path[0] ? path : "/",
                 sig[0] ? " sig=" : "",
                 sig[0] ? sig : "");
    } else if (msg_type == 2) {
        snprintf(out->summary, sizeof(out->summary), "METHOD_RETURN serial=%u reply_to=%u (%zuB body)",
                 serial, reply_serial, out->payload_len);
    } else if (msg_type == 3) {
        snprintf(out->summary, sizeof(out->summary), "ERROR %s reply_to=%u",
                 err_name[0] ? err_name : "-", reply_serial);
    } else {
        snprintf(out->summary, sizeof(out->summary), "DBUS %s serial=%u",
                 dbus_msg_type_name(msg_type), serial);
    }
}
