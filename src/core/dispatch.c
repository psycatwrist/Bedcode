#include "decode_internal.h"

#include <stdio.h>
#include <string.h>

static void build_summary(bedcode_packet_t *out) {
    /* Sub-decoders like ARP/ICMP may already provide a tailored summary. */
    if (out->summary[0] != '\0') {
        return;
    }

    if (out->has_ports) {
        const bedcode_field_t *flags = bedcode_find_field(out, "TCP", "Flags");
        if (flags != NULL) {
            snprintf(out->summary, sizeof(out->summary),
                     "%s:%u -> %s:%u [%s] len=%zu",
                     out->src_addr, out->src_port,
                     out->dst_addr, out->dst_port,
                     flags->value, out->payload_len);
        } else {
            snprintf(out->summary, sizeof(out->summary),
                     "%s:%u -> %s:%u len=%zu",
                     out->src_addr, out->src_port,
                     out->dst_addr, out->dst_port,
                     out->payload_len);
        }
        return;
    }

    if (out->src_addr[0] != '\0' && out->dst_addr[0] != '\0') {
        snprintf(out->summary, sizeof(out->summary),
                 "%s %s -> %s (%zu bytes)",
                 out->protocol, out->src_addr, out->dst_addr, out->wire_or_cap_len);
        return;
    }

    snprintf(out->summary, sizeof(out->summary),
             "%s (%zu bytes)%s",
             out->protocol, out->wire_or_cap_len,
             out->truncated ? " [truncated]" : "");
}

int bedcode_decode(const uint8_t *data,
                   size_t len,
                   bedcode_link_t link_type,
                   bedcode_packet_t *out) {
    if (data == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->wire_or_cap_len = len;
    out->payload_len = len;
    bedcode_set_proto(out, "UNKNOWN");

    switch (link_type) {
        case BEDCODE_LINK_ETHERNET:
            bedcode_decode_ethernet(data, len, out);
            break;
        case BEDCODE_LINK_LINUX_SLL:
            bedcode_decode_linux_sll(data, len, out);
            break;
        case BEDCODE_LINK_RADIOTAP:
            bedcode_decode_radiotap(data, len, out);
            break;
        case BEDCODE_LINK_DBUS:
            bedcode_decode_dbus(data, len, out);
            break;
        case BEDCODE_LINK_BT_HCI:
            bedcode_decode_bt_hci(data, len, out);
            break;
        case BEDCODE_LINK_BT_MON:
            bedcode_decode_bt_mon(data, len, out);
            break;
        case BEDCODE_LINK_RAW:
            if (len >= 1) {
                uint8_t version = (uint8_t)(data[0] >> 4);
                if (version == 4) {
                    bedcode_decode_ipv4(data, len, 0, out);
                } else if (version == 6) {
                    bedcode_decode_ipv6(data, len, 0, out);
                }
            } else {
                out->truncated = 1;
            }
            break;
        case BEDCODE_LINK_UNKNOWN:
        default:
            bedcode_add_field(out, "LINK", "Status", "Unsupported link type");
            break;
    }

    build_summary(out);
    return 0;
}
