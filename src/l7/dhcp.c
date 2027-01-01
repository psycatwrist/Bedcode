#include "decode_internal.h"

#include <stdio.h>

static const char *dhcp_msg_name(uint8_t t) {
    switch (t) {
        case 1: return "DISCOVER";
        case 2: return "OFFER";
        case 3: return "REQUEST";
        case 4: return "DECLINE";
        case 5: return "ACK";
        case 6: return "NAK";
        case 7: return "RELEASE";
        case 8: return "INFORM";
        default: return "UNKNOWN";
    }
}

int bedcode_decode_dhcp(const uint8_t *p, size_t base_off, size_t len, bedcode_packet_t *out) {
    if (len < 240) return 0;
    if (p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99) return 0;

    bedcode_set_proto(out, "DHCP");
    uint32_t xid = bedcode_read_u32(p + 4);
    char yiaddr[16], chaddr[18];
    bedcode_format_ipv4(p + 16, yiaddr, sizeof(yiaddr));
    bedcode_format_mac(p + 28, chaddr, sizeof(chaddr));

    bedcode_add_field_at(out, "DHCP", "Transaction ID", base_off + 4, 4, "0x%08x", xid);
    bedcode_add_field_at(out, "DHCP", "Client MAC", base_off + 28, 6, "%s", chaddr);
    if (p[16] || p[17] || p[18] || p[19]) {
        bedcode_add_field_at(out, "DHCP", "Your IP", base_off + 16, 4, "%s", yiaddr);
    }

    const char *msg_type = "BOOTP";
    size_t pos = 240;
    while (pos < len) {
        uint8_t opt = p[pos++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (pos >= len) break;
        uint8_t olen = p[pos++];
        if (pos + olen > len) break;
        const uint8_t *val = p + pos;

        if (opt == 53 && olen == 1) {
            msg_type = dhcp_msg_name(val[0]);
            bedcode_add_field_at(out, "DHCP", "Message Type", base_off + pos, 1, "%s (%u)", msg_type, val[0]);
        } else if (opt == 12 && olen > 0) {
            char host[64];
            bedcode_format_ascii_safe(val, olen, host, sizeof(host));
            bedcode_add_field_at(out, "DHCP", "Hostname", base_off + pos, olen, "%s", host);
        } else if (opt == 50 && olen == 4) {
            char rip[16];
            bedcode_format_ipv4(val, rip, sizeof(rip));
            bedcode_add_field_at(out, "DHCP", "Requested IP", base_off + pos, 4, "%s", rip);
        } else if (opt == 54 && olen == 4) {
            char sip[16];
            bedcode_format_ipv4(val, sip, sizeof(sip));
            bedcode_add_field_at(out, "DHCP", "Server ID", base_off + pos, 4, "%s", sip);
        } else if (opt == 51 && olen == 4) {
            bedcode_add_field_at(out, "DHCP", "Lease Time", base_off + pos, 4, "%u s", bedcode_read_u32(val));
        }
        pos += olen;
    }

    snprintf(out->summary, sizeof(out->summary), "DHCP %s (client %s)", msg_type, chaddr);
    return 1;
}
