#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

static const char *hci_pkt_type_name(uint8_t t) {
    switch (t) {
        case 1:  return "HCI Command";
        case 2:  return "ACL Data";
        case 3:  return "SCO Data";
        case 4:  return "HCI Event";
        case 5:  return "ISO Data";
        default: return "Unknown";
    }
}

static const char *hci_ogf_name(uint8_t ogf) {
    switch (ogf) {
        case 0x01: return "Link Control";
        case 0x02: return "Link Policy";
        case 0x03: return "Controller & Baseband";
        case 0x04: return "Informational";
        case 0x05: return "Status";
        case 0x06: return "Testing";
        case 0x08: return "LE Controller";
        case 0x3f: return "Vendor Specific";
        default:   return "Other";
    }
}

static const char *hci_cmd_name(uint16_t op) {
    switch (op) {
        case 0x0401: return "Inquiry";
        case 0x0402: return "Inquiry Cancel";
        case 0x0405: return "Create Connection";
        case 0x0406: return "Disconnect";
        case 0x0c03: return "Reset";
        case 0x0c13: return "Write Local Name";
        case 0x0c14: return "Read Local Name";
        case 0x0c1a: return "Write Scan Enable";
        case 0x0c6d: return "Write LE Host Support";
        case 0x1001: return "Read Local Version";
        case 0x1009: return "Read BD_ADDR";
        case 0x2005: return "LE Set Random Address";
        case 0x2006: return "LE Set Adv Parameters";
        case 0x2008: return "LE Set Adv Data";
        case 0x200a: return "LE Set Adv Enable";
        case 0x200b: return "LE Set Scan Parameters";
        case 0x200c: return "LE Set Scan Enable";
        case 0x200d: return "LE Create Connection";
        case 0x2041: return "LE Set Ext Scan Parameters";
        case 0x2042: return "LE Set Ext Scan Enable";
        default:     return NULL;
    }
}

static const char *hci_evt_name(uint8_t ev) {
    switch (ev) {
        case 0x01: return "Inquiry Complete";
        case 0x02: return "Inquiry Result";
        case 0x03: return "Connection Complete";
        case 0x04: return "Connection Request";
        case 0x05: return "Disconnection Complete";
        case 0x08: return "Encryption Change";
        case 0x0c: return "Read Remote Version Complete";
        case 0x0e: return "Command Complete";
        case 0x0f: return "Command Status";
        case 0x10: return "Hardware Error";
        case 0x13: return "Number Of Completed Packets";
        case 0x3e: return "LE Meta Event";
        default:   return "HCI Event";
    }
}

static const char *l2cap_cid_name(uint16_t cid) {
    switch (cid) {
        case 0x0001: return "L2CAP Signaling";
        case 0x0002: return "Connectionless";
        case 0x0004: return "ATT (GATT)";
        case 0x0005: return "LE Signaling";
        case 0x0006: return "SMP (Security Mgr)";
        default:     return "Dynamic CID";
    }
}

static const char *att_opcode_name(uint8_t op) {
    switch (op) {
        case 0x01: return "Error Response";
        case 0x02: return "Exchange MTU Request";
        case 0x03: return "Exchange MTU Response";
        case 0x04: return "Find Information Request";
        case 0x05: return "Find Information Response";
        case 0x08: return "Read By Type Request";
        case 0x09: return "Read By Type Response";
        case 0x0a: return "Read Request";
        case 0x0b: return "Read Response";
        case 0x10: return "Read By Group Type Request";
        case 0x11: return "Read By Group Type Response";
        case 0x12: return "Write Request";
        case 0x13: return "Write Response";
        case 0x1b: return "Handle Value Notification";
        case 0x1d: return "Handle Value Indication";
        case 0x52: return "Write Command";
        default:   return "ATT PDU";
    }
}

static void decode_hci_payload(uint8_t pkt_type,
                               const uint8_t *data,
                               size_t len,
                               size_t off,
                               bedcode_packet_t *out) {
    if (pkt_type == 1) { /* HCI Command */
        bedcode_set_proto(out, "BT-CMD");
        if (off + 3 > len) { out->truncated = 1; return; }
        uint16_t opcode = bedcode_read_u16_le(data + off);
        uint8_t ogf = (uint8_t)(opcode >> 10);
        uint16_t ocf = (uint16_t)(opcode & 0x03ffu);
        uint8_t plen = data[off + 2];
        const char *cname = hci_cmd_name(opcode);

        bedcode_add_field_at(out, "BT-CMD", "Opcode", (uint16_t)off, 2,
                             "0x%04x (%s / OGF=0x%02x OCF=0x%03x)",
                             opcode, hci_ogf_name(ogf), ogf, ocf);
        if (cname != NULL) {
            bedcode_add_field(out, "BT-CMD", "Command", "%s", cname);
        }
        bedcode_add_field_at(out, "BT-CMD", "Param Length", (uint16_t)(off + 2), 1, "%u bytes", plen);
        out->payload_offset = off + 3;
        out->payload_len = (len > off + 3) ? (len - (off + 3)) : 0;
        snprintf(out->summary, sizeof(out->summary), "HCI Cmd: %s (0x%04x, %uB)",
                 cname ? cname : hci_ogf_name(ogf), opcode, plen);
        return;
    }

    if (pkt_type == 4) { /* HCI Event */
        bedcode_set_proto(out, "BT-EVT");
        if (off + 2 > len) { out->truncated = 1; return; }
        uint8_t ev = data[off];
        uint8_t plen = data[off + 1];
        const char *ename = hci_evt_name(ev);

        bedcode_add_field_at(out, "BT-EVT", "Event Code", (uint16_t)off, 1, "0x%02x (%s)", ev, ename);
        bedcode_add_field_at(out, "BT-EVT", "Param Length", (uint16_t)(off + 1), 1, "%u bytes", plen);

        size_t p_off = off + 2;
        if (ev == 0x0e && p_off + 4 <= len) { /* Command Complete */
            uint8_t ncmd = data[p_off];
            uint16_t cop = bedcode_read_u16_le(data + p_off + 1);
            uint8_t status = data[p_off + 3];
            const char *cname = hci_cmd_name(cop);
            bedcode_add_field_at(out, "BT-EVT", "Num HCI Cmds", (uint16_t)p_off, 1, "%u", ncmd);
            bedcode_add_field_at(out, "BT-EVT", "Cmd Opcode", (uint16_t)(p_off + 1), 2,
                                 "0x%04x%s%s", cop, cname ? " — " : "", cname ? cname : "");
            bedcode_add_field_at(out, "BT-EVT", "Status", (uint16_t)(p_off + 3), 1,
                                 "0x%02x (%s)", status, status == 0 ? "Success" : "Error");
            snprintf(out->summary, sizeof(out->summary), "HCI Evt: Command Complete (%s, status=0x%02x)",
                     cname ? cname : "cmd", status);
        } else if (ev == 0x3e && p_off + 1 <= len) { /* LE Meta Event */
            uint8_t sub = data[p_off];
            const char *sname = (sub == 0x02) ? "LE Advertising Report"
                              : (sub == 0x01) ? "LE Connection Complete"
                              : (sub == 0x0d) ? "LE Extended Advertising Report"
                              : "LE Subevent";
            bedcode_add_field_at(out, "BT-EVT", "LE Subevent", (uint16_t)p_off, 1, "0x%02x (%s)", sub, sname);
            snprintf(out->summary, sizeof(out->summary), "HCI Evt: %s (0x%02x)", sname, sub);
        } else {
            snprintf(out->summary, sizeof(out->summary), "HCI Evt: %s (0x%02x, %uB)", ename, ev, plen);
        }
        out->payload_offset = p_off;
        out->payload_len = (len > p_off) ? (len - p_off) : 0;
        return;
    }

    if (pkt_type == 2) { /* HCI ACL Data */
        bedcode_set_proto(out, "BT-ACL");
        if (off + 4 > len) { out->truncated = 1; return; }
        uint16_t hraw = bedcode_read_u16_le(data + off);
        uint16_t handle = (uint16_t)(hraw & 0x0fffu);
        uint8_t pb = (uint8_t)((hraw >> 12) & 0x03u);
        uint8_t bc = (uint8_t)((hraw >> 14) & 0x03u);
        uint16_t dlen = bedcode_read_u16_le(data + off + 2);

        bedcode_add_field_at(out, "BT-ACL", "Conn Handle", (uint16_t)off, 2,
                             "0x%03x (PB=%u, BC=%u)", handle, pb, bc);
        bedcode_add_field_at(out, "BT-ACL", "Data Length", (uint16_t)(off + 2), 2, "%u bytes", dlen);

        size_t l2_off = off + 4;
        if ((pb == 0 || pb == 2) && l2_off + 4 <= len) {
            uint16_t l2len = bedcode_read_u16_le(data + l2_off);
            uint16_t cid = bedcode_read_u16_le(data + l2_off + 2);
            bedcode_set_proto(out, "L2CAP");
            bedcode_add_field_at(out, "L2CAP", "Length", (uint16_t)l2_off, 2, "%u bytes", l2len);
            bedcode_add_field_at(out, "L2CAP", "CID", (uint16_t)(l2_off + 2), 2,
                                 "0x%04x (%s)", cid, l2cap_cid_name(cid));

            size_t upper_off = l2_off + 4;
            if (cid == 0x0004 && upper_off < len) {
                uint8_t att_op = data[upper_off];
                bedcode_set_proto(out, "ATT");
                bedcode_add_field_at(out, "ATT", "Opcode", (uint16_t)upper_off, 1,
                                     "0x%02x (%s)", att_op, att_opcode_name(att_op));
                snprintf(out->summary, sizeof(out->summary), "ATT %s (handle=0x%03x, %uB)",
                         att_opcode_name(att_op), handle, l2len);
            } else if (cid == 0x0006 && upper_off < len) {
                bedcode_set_proto(out, "SMP");
                bedcode_add_field_at(out, "SMP", "Code", (uint16_t)upper_off, 1, "0x%02x", data[upper_off]);
                snprintf(out->summary, sizeof(out->summary), "SMP Pairing PDU (handle=0x%03x)", handle);
            } else {
                snprintf(out->summary, sizeof(out->summary), "L2CAP %s (handle=0x%03x, %uB)",
                         l2cap_cid_name(cid), handle, l2len);
            }
            out->payload_offset = upper_off;
            out->payload_len = (len > upper_off) ? (len - upper_off) : 0;
        } else {
            out->payload_offset = l2_off;
            out->payload_len = (len > l2_off) ? (len - l2_off) : 0;
            snprintf(out->summary, sizeof(out->summary), "HCI ACL handle=0x%03x (%uB)", handle, dlen);
        }
        return;
    }

    bedcode_set_proto(out, "BT-HCI");
    out->payload_offset = off;
    out->payload_len = (len > off) ? (len - off) : 0;
    snprintf(out->summary, sizeof(out->summary), "%s (%zu bytes)", hci_pkt_type_name(pkt_type), out->payload_len);
}

/* Decodes BLUETOOTH_HCI_H4_WITH_PHDR (DLT 201). */
void bedcode_decode_bt_hci(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "BT-HCI");
    if (len < 5) {
        out->truncated = 1;
        bedcode_add_field(out, "BT-HCI", "Status", "Truncated HCI H4 header (%zu bytes)", len);
        return;
    }

    uint32_t dir = bedcode_read_u32(data);
    uint8_t pkt_type = data[4];
    int sent = (dir == 0);

    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), sent ? "Host" : "Controller");
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), sent ? "Controller" : "Host");
    bedcode_add_field_at(out, "BT-HCI", "Direction", 0, 4, "%s (%u)", sent ? "Sent" : "Received", dir);
    bedcode_add_field_at(out, "BT-HCI", "Packet Type", 4, 1, "%s (0x%02x)", hci_pkt_type_name(pkt_type), pkt_type);

    decode_hci_payload(pkt_type, data, len, 5, out);
}

/* Decodes BLUETOOTH_LINUX_MONITOR (DLT 254). */
void bedcode_decode_bt_mon(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    bedcode_set_proto(out, "BT-MON");
    if (len < 4) {
        out->truncated = 1;
        bedcode_add_field(out, "BT-MON", "Status", "Truncated btmon header (%zu bytes)", len);
        return;
    }

    uint16_t adapter = bedcode_read_u16_le(data);
    uint16_t opcode = bedcode_read_u16_le(data + 2);
    char hci_name[16];
    snprintf(hci_name, sizeof(hci_name), "hci%u", adapter);

    bedcode_add_field_at(out, "BT-MON", "Adapter", 0, 2, "%s", hci_name);
    bedcode_add_field_at(out, "BT-MON", "Monitor Opcode", 2, 2, "%u", opcode);

    int is_tx = (opcode == 2 || opcode == 4 || opcode == 6);
    bedcode_copy_str(out->src_addr, sizeof(out->src_addr), is_tx ? "Host" : hci_name);
    bedcode_copy_str(out->dst_addr, sizeof(out->dst_addr), is_tx ? hci_name : "Host");

    if (opcode == 2) decode_hci_payload(1, data, len, 4, out);
    else if (opcode == 3) decode_hci_payload(4, data, len, 4, out);
    else if (opcode == 4 || opcode == 5) decode_hci_payload(2, data, len, 4, out);
    else {
        out->payload_offset = 4;
        out->payload_len = len - 4;
        snprintf(out->summary, sizeof(out->summary), "btmon %s opcode=%u (%zuB)", hci_name, opcode, out->payload_len);
    }
}
