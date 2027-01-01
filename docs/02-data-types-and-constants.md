# 02 — Data Types, Structs & Constants

Every macro, enum, opaque handle, and struct attribute across both [`include/bedcode.h`](../include/bedcode.h) and [`include/bedins.h`](../include/bedins.h).

---

## Part A: Compiled C Decoder (`bedcode.h`)

### Macros
| Macro | Value | Purpose |
|---|---|---|
| `BEDCODE_MAX_FIELDS` | `80` | Max fields stored in `bedcode_packet_t.fields[]` |
| `BEDCODE_LAYER_LEN` | `16` | Max layer name length (incl. `'\0'`), e.g. `"EAPOL-Key"` |
| `BEDCODE_KEY_LEN` | `32` | Max field key length (incl. `'\0'`) |
| `BEDCODE_VALUE_LEN` | `128` | Max formatted value length (incl. `'\0'`) |
| `BEDCODE_ADDR_LEN` | `46` | Max IPv4/IPv6/MAC address string length (`INET6_ADDRSTRLEN`) |
| `BEDCODE_PROTO_LEN` | `16` | Max top protocol short name (e.g. `"TCP"`, `"BEACON"`) |
| `BEDCODE_SUMMARY_LEN` | `192` | Max one-line human summary length |

### `bedcode_link_t` (Enum)
Independent of `<pcap.h>` `DLT_*` numbers:
```c
typedef enum bedcode_link {
    BEDCODE_LINK_UNKNOWN   = 0, /* Unrecognized / raw bytes */
    BEDCODE_LINK_ETHERNET  = 1, /* Ethernet II ("EN10MB") */
    BEDCODE_LINK_RAW       = 2, /* Raw IPv4/IPv6 ("RAW") */
    BEDCODE_LINK_LINUX_SLL = 3, /* Linux cooked capture ("LINUX_SLL") */
    BEDCODE_LINK_RADIOTAP  = 4  /* Wi-Fi Radiotap + 802.11 ("IEEE802_11_RADIO") */
} bedcode_link_t;
```

### `bedcode_field_t` (Struct)
```c
typedef struct bedcode_field {
    char layer[BEDCODE_LAYER_LEN];
    char key[BEDCODE_KEY_LEN];
    char value[BEDCODE_VALUE_LEN];
    uint16_t offset;
    uint16_t length;
} bedcode_field_t;
```

| Attribute | Type | Meaning |
|---|---|---|
| `layer` | `char[16]` | Protocol layer label (`"ETH"`, `"VLAN"`, `"IPv4"`, `"TCP"`, `"EAPOL-Key"`, `"RSN"`, `"CUSTOM"`, etc.) |
| `key` | `char[32]` | Human-readable field name (`"Src Port"`, `"SNonce"`, `"SSID"`) |
| `value` | `char[128]` | Formatted value string (`"443"`, `"SYN, ACK"`, `"Airtel_deep_6999"`) |
| `offset` | `uint16_t` | Starting byte offset from byte `0` of the input buffer |
| `length` | `uint16_t` | Number of bytes spanned (`0` for synthetic/computed fields) |

### `bedcode_packet_t` (Struct)
Stack-friendly struct — **zero heap allocations**:
```c
typedef struct bedcode_packet {
    char protocol[BEDCODE_PROTO_LEN];
    char src_addr[BEDCODE_ADDR_LEN];
    char dst_addr[BEDCODE_ADDR_LEN];
    uint16_t src_port;
    uint16_t dst_port;
    int has_ports;
    size_t wire_or_cap_len;
    size_t payload_offset;
    size_t payload_len;
    int truncated;
    char summary[BEDCODE_SUMMARY_LEN];
    bedcode_field_t fields[BEDCODE_MAX_FIELDS];
    size_t field_count;
} bedcode_packet_t;
```

| Attribute | Type | Meaning |
|---|---|---|
| `protocol` | `char[16]` | Highest-layer decoded protocol (e.g. `"HTTP"`, `"DNS"`, `"EAPOL"`, `"BEACON"`, `"TCP"`) |
| `src_addr` | `char[46]` | Source IP (for IP frames) or source MAC (for ARP/EAPOL/802.11) |
| `dst_addr` | `char[46]` | Destination IP or MAC |
| `src_port` / `dst_port` | `uint16_t` | L4 ports (valid **only** when `has_ports != 0`) |
| `has_ports` | `int` | `1` for TCP/UDP packets, else `0` |
| `wire_or_cap_len` | `size_t` | Byte length passed to `bedcode_decode()` |
| `payload_offset` | `size_t` | Byte offset where upper-layer payload starts |
| `payload_len` | `size_t` | Remaining bytes after decoded headers (`wire_or_cap_len - payload_offset`) |
| `truncated` | `int` | `1` if the buffer ended before a header finished |
| `summary` | `char[192]` | Friendly one-line description (e.g. `"Beacon: Airtel_deep_6999 (ch 1, -94 dBm, ...)"`) |
| `fields` | `bedcode_field_t[80]` | Ordered list of decoded + custom fields |
| `field_count` | `size_t` | Number of valid entries in `fields[]` (`0..80`) |

---

## Part B: Declarative `.bedins` Engine (`bedins.h`)

### Opaque Handle
```c
typedef struct bedins_engine bedins_engine_t;
```
Holds loaded `.bedins` ASTs, the compiled dispatch index, `base_dir`, `fetch_enabled`, recursion depth guard, and `fetched_count`.
- Create with `bedins_create()`
- Release with `bedins_destroy()`

### Macros
| Macro | Value | Purpose |
|---|---|---|
| `BEDINS_MAX_STACK_IDS` | `12` | Max nested protocol `bedcode-id`s recorded per packet |
| `BEDINS_MAX_FIELDS` | `80` | Max flattened fields in `bedins_parsed_t.fields[]` |

### `bedins_flat_field_t` (Struct)
```c
typedef struct bedins_flat_field {
    char layer[48];
    char key[48];
    char value[160];
    size_t offset;
    size_t length;
} bedins_flat_field_t;
```

### `bedins_parsed_t` (Struct)
Stack-friendly parsed result from `bedins_parse_packet()` — great for C apps or scripting bridges without parsing JSON:
```c
typedef struct bedins_parsed {
    uint32_t bedcode_id;
    uint32_t bedcode_ids[BEDINS_MAX_STACK_IDS];
    size_t bedcode_id_count;
    char protocol[48];
    char summary[256];
    int truncated;
    bedins_flat_field_t fields[BEDINS_MAX_FIELDS];
    size_t field_count;
} bedins_parsed_t;
```

| Attribute | Type | Meaning |
|---|---|---|
| `bedcode_id` | `uint32_t` | Highest (innermost) matched numeric ID (e.g. `5010` for Beacon, `4000` for EAPOL, `0` if unmatched) |
| `bedcode_ids` | `uint32_t[12]` | Full encapsulation stack, e.g. `[1000, 2000, 3000, 7010]` or `[5000, 5010]` |
| `bedcode_id_count` | `size_t` | Number of valid IDs in `bedcode_ids[]` |
| `protocol` | `char[48]` | Innermost matched protocol `layer` name (`"UNKNOWN"` if none matched) |
| `summary` | `char[256]` | Rendered `summary` template from the deepest matched protocol |
| `truncated` | `int` | `1` if any field ran past `len` |
| `fields` | `bedins_flat_field_t[80]` | Flattened depth-first field list (capped at `80`; use `bedins_parse_to_json()` for uncapped trees) |
| `field_count` | `size_t` | Number of entries in `fields[]` |

### Nested JSON Schema (`bedins_parse_to_json()`)
```json
{
  "bedcode_id": 5010,
  "bedcode_ids": [5000, 5010],
  "protocol": "BEACON",
  "length": 120,
  "truncated": false,
  "summary": "Beacon: Airtel_deep_6999 (ch 1, BSSID 6e:22:f7:fb:1c:7c)",
  "nodes": [
    {
      "bedcode_id": 5000,
      "name": "Radiotap",
      "layer": "RADIOTAP",
      "source": "bedins_lib/WiFi/Radiotap/radiotap.bedins",
      "offset": 0,
      "length": 120,
      "fields": [
        { "key": "rt_len", "label": "Header Length", "value": "38", "offset": 2, "length": 2 }
      ],
      "children": [ /* nested groups & next-chained protocols */ ]
    }
  ]
}
```
> **Ownership:** Caller must `free()` the heap-allocated JSON string returned by `bedins_parse_to_json()`.
