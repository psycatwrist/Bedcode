/* Minimal standalone example: decode raw Ethernet + IPv4 + TCP bytes
   using Bedcode's zero-libpcap C decoder and custom annotation API. */

#include "bedcode.h"

#include <stdio.h>

int main(void) {
    /* Synthetic Ethernet II (14B) + IPv4 (20B) + TCP SYN/ACK (20B) + "hello" (5B) */
    uint8_t frame[59] = {
        /* Ethernet */
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,
        /* IPv4 */
        0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        192, 168, 1, 10,
        93, 184, 216, 34,
        /* TCP */
        0xd4, 0x31, 0x01, 0xbb,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x12, 0x10, 0x00,
        0x00, 0x00, 0x00, 0x00,
        /* Payload */
        'h', 'e', 'l', 'l', 'o'
    };

    bedcode_packet_t pkt;
    if (bedcode_decode(frame, sizeof(frame), BEDCODE_LINK_ETHERNET, &pkt) != 0) {
        fprintf(stderr, "decode failed\n");
        return 1;
    }

    /* Attach your own custom metadata field */
    bedcode_add_field(&pkt, "CUSTOM", "App Hint", "HTTPS (demo)");

    printf("Protocol : %s\n", pkt.protocol);
    printf("Summary  : %s\n", pkt.summary);
    printf("Payload  : %zu bytes @ offset %zu\n", pkt.payload_len, pkt.payload_offset);
    printf("Fields   : %zu\n\n", pkt.field_count);

    for (size_t i = 0; i < pkt.field_count; i++) {
        const bedcode_field_t *f = &pkt.fields[i];
        printf("  [%-8s] %-16s = %-28s (@%u:%u)\n",
               f->layer, f->key, f->value, (unsigned)f->offset, (unsigned)f->length);
    }

    return 0;
}
