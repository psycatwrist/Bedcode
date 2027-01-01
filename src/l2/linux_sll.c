#include "decode_internal.h"

#define SLL_HDR_LEN 16

void bedcode_decode_linux_sll(const uint8_t *data, size_t len, bedcode_packet_t *out) {
    if (len < SLL_HDR_LEN) {
        out->truncated = 1;
        bedcode_set_proto(out, "SLL");
        bedcode_add_field_at(out, "SLL", "Status", 0, len, "Truncated Linux SLL header (%zu bytes)", len);
        return;
    }

    uint16_t pkt_type = bedcode_read_u16(data);
    uint16_t arphrd = bedcode_read_u16(data + 2);
    uint16_t addr_len = bedcode_read_u16(data + 4);
    uint16_t proto = bedcode_read_u16(data + 14);

    bedcode_set_proto(out, "SLL");
    bedcode_add_field_at(out, "SLL", "Packet Type", 0, 2, "%u", pkt_type);
    bedcode_add_field_at(out, "SLL", "ARPHRD Type", 2, 2, "%u", arphrd);
    if (addr_len == 6) {
        char mac[18];
        bedcode_format_mac(data + 6, mac, sizeof(mac));
        bedcode_copy_str(out->src_addr, sizeof(out->src_addr), mac);
        bedcode_add_field_at(out, "SLL", "Src MAC", 6, 6, "%s", mac);
    }
    bedcode_add_field_at(out, "SLL", "Protocol", 14, 2, "%s (0x%04x)", bedcode_ethertype_name(proto), proto);

    bedcode_dispatch_ethertype(proto, data, len, SLL_HDR_LEN, out);
}
