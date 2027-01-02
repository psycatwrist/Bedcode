#ifndef BEDCODE_H
#define BEDCODE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BEDCODE_MAX_FIELDS  80
#define BEDCODE_LAYER_LEN   16
#define BEDCODE_KEY_LEN     32
#define BEDCODE_VALUE_LEN   128
#define BEDCODE_ADDR_LEN    46
#define BEDCODE_PROTO_LEN   16
#define BEDCODE_SUMMARY_LEN 192

/**
 * Link-layer framing types understood by bedcode.
 * Completely independent of libpcap constants.
 */
typedef enum bedcode_link {
    BEDCODE_LINK_UNKNOWN   = 0,
    BEDCODE_LINK_ETHERNET  = 1,
    BEDCODE_LINK_RAW       = 2,
    BEDCODE_LINK_LINUX_SLL = 3,
    BEDCODE_LINK_RADIOTAP  = 4,
    BEDCODE_LINK_DBUS      = 5,
    BEDCODE_LINK_BT_HCI    = 6,
    BEDCODE_LINK_BT_MON    = 7
} bedcode_link_t;

/**
 * A single personalized key-value field decoded for a packet
 * (or appended by the caller as a custom annotation).
 */
typedef struct bedcode_field {
    char layer[BEDCODE_LAYER_LEN];  /* e.g. "ETH", "ARP", "IPv4", "TCP", "CUSTOM" */
    char key[BEDCODE_KEY_LEN];      /* e.g. "Flags", "TTL", "Operation" */
    char value[BEDCODE_VALUE_LEN];  /* e.g. "SYN, ACK", "64", "Request (1)" */
    uint16_t offset;                /* Byte offset from start of raw packet */
    uint16_t length;                /* Span length in bytes (0 if derived/synthetic) */
} bedcode_field_t;

/**
 * Self-contained decoded representation of a single packet.
 * Stack-friendly (zero heap allocations).
 */
typedef struct bedcode_packet {
    char protocol[BEDCODE_PROTO_LEN];  /* Highest decoded protocol, e.g. "TCP" */
    char src_addr[BEDCODE_ADDR_LEN];   /* Source IP (or MAC for non-IP frames) */
    char dst_addr[BEDCODE_ADDR_LEN];   /* Destination IP (or MAC for non-IP frames) */
    uint16_t src_port;                 /* Valid when `has_ports` is non-zero */
    uint16_t dst_port;                 /* Valid when `has_ports` is non-zero */
    int has_ports;                     /* Non-zero for TCP/UDP */

    size_t wire_or_cap_len;            /* Input byte length passed to bedcode_decode */
    size_t payload_offset;             /* Byte offset where upper-layer payload begins */
    size_t payload_len;                /* Bytes remaining after decoded headers */
    int truncated;                     /* Non-zero if a header was cut short */

    char summary[BEDCODE_SUMMARY_LEN]; /* Beginner-friendly one-line summary */

    bedcode_field_t fields[BEDCODE_MAX_FIELDS];
    size_t field_count;
} bedcode_packet_t;

/**
 * Converts a libpcap-style datalink name (e.g. "EN10MB", "LINUX_SLL", "RAW")
 * into a bedcode_link_t value without requiring <pcap.h>.
 */
bedcode_link_t bedcode_link_from_name(const char *datalink_name);

/**
 * Decodes raw packet bytes into `out`, populating common metadata, a readable
 * summary line, and personalized per-protocol fields.
 *
 * Returns 0 on success, or -1 if `data` or `out` is NULL.
 */
int bedcode_decode(const uint8_t *data,
                   size_t len,
                   bedcode_link_t link_type,
                   bedcode_packet_t *out);

/**
 * Appends a formatted custom field to `pkt`.
 * Useful both for protocol sub-decoders and for callers adding custom tags.
 *
 * Returns 0 on success, or -1 if `pkt` is NULL, `key` is NULL, or the field
 * table is already full (BEDCODE_MAX_FIELDS).
 */
int bedcode_add_field(bedcode_packet_t *pkt,
                      const char *layer,
                      const char *key,
                      const char *fmt,
                      ...);

/**
 * Appends a decoded field along with its exact byte range [offset, offset+length)
 * in the original raw packet buffer (used for Wireshark-style highlighting).
 */
int bedcode_add_field_at(bedcode_packet_t *pkt,
                         const char *layer,
                         const char *key,
                         size_t offset,
                         size_t length,
                         const char *fmt,
                         ...);

/**
 * Finds the first decoded field matching `key` (and optionally `layer`; pass
 * NULL for `layer` to search across all layers). Returns NULL if not found.
 */
const bedcode_field_t *bedcode_find_field(const bedcode_packet_t *pkt,
                                          const char *layer,
                                          const char *key);

#ifdef __cplusplus
}
#endif

#endif /* BEDCODE_H */
