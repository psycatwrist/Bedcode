# 01 — Architecture & Internals

Bedcode is a **pure C11 packet decoding library** with **zero dependency on `libpcap` or Bedrock**. It takes raw packet bytes (`const uint8_t *data, size_t len`) plus a link-layer type and produces structured protocol fields and nested JSON trees.

---

## Two Engines Inside One Library

| Engine | Header | Strengths |
|---|---|---|
| **Compiled C Decoder** | `include/bedcode.h` | Zero heap allocations (stack-friendly), ultra-rich parsing for complex binary specs (Radiotap variable presence bitmaps, 802.11 RSN/HT/VHT/HE IEs, full EAPOL-Key 4-way handshake, DNS label compression, DHCP options, TLS SNI). |
| **Declarative `.bedins` Engine** | `include/bedins.h` | User-extensible rule files loaded at runtime with **no recompilation**, numeric **`bedcode-id`s**, recursive nested JSON output, `bytes[]`/`ascii[]` magic matching, and HTTP/HTTPS `download`/`fetch`/`save`/`sync` manifests. |

---

## Folder & File Map

```text
bedcode/
├── include/
│   ├── bedcode.h              # Public C decoder API (zero heap allocs)
│   └── bedins.h               # Public .bedins dissector engine API
├── src/
│   ├── core/
│   │   ├── decode_internal.h  # Endian readers, _DEFAULT_SOURCE, shared internal protos
│   │   ├── format.c           # String copy, proto setter, MAC/IPv4/IPv6/hex/ASCII formatters
│   │   ├── link.c             # bedcode_link_from_name()
│   │   ├── fields.c           # bedcode_add_field(), bedcode_add_field_at(), bedcode_find_field()
│   │   └── dispatch.c         # build_summary(), bedcode_decode()
│   ├── l2/
│   │   ├── ethernet.c         # Ethernet II, 802.1Q/802.1ad VLAN, EtherType dispatch
│   │   ├── linux_sll.c        # Linux cooked capture (SLL)
│   │   └── arp.c              # ARP request/reply
│   ├── wifi/
│   │   ├── radiotap.c         # Radiotap presence bitmap, freq/channel, signal dBm
│   │   ├── ieee80211_ies.c    # Beacon/Probe IEs (SSID, RSN/WPA2, Country, BSS Load, HT/VHT/HE)
│   │   └── ieee80211.c        # 802.11 Mgmt/Ctrl/Data frame decoder + LLC/SNAP
│   ├── eapol/
│   │   ├── eapol.c            # IEEE 802.1X / EAPOL header & dispatch
│   │   ├── eap.c              # EAP packet decoder
│   │   └── eapol_key.c        # EAPOL-Key M1–M4 detection, ANonce/SNonce, MIC, RSN IE
│   ├── l3/
│   │   ├── ipv4.c             # IPv4 header + IP protocol dispatch
│   │   └── ipv6.c             # IPv6 header + next-header dispatch
│   ├── l4/
│   │   ├── tcp.c              # TCP header & flag formatter
│   │   ├── udp.c              # UDP header
│   │   ├── icmp.c             # ICMPv4
│   │   ├── icmpv6.c           # ICMPv6
│   │   └── igmp.c             # IGMP
│   ├── l7/
│   │   ├── dns.c              # DNS queries/answers & label decoding
│   │   ├── dhcp.c             # DHCP fields & options
│   │   ├── ntp.c              # NTP header
│   │   ├── http.c             # HTTP request/response line & headers
│   │   ├── tls.c              # TLS record + ClientHello SNI
│   │   ├── text_protos.c      # SSH banner & text services (FTP/SMTP/POP3/IMAP)
│   │   └── dispatch_l7.c      # L7 TCP/UDP port & heuristic dispatch
│   └── bedins/
│       ├── bedins_ast.h       # AST, lexer/parser, runtime & engine structs, protos
│       ├── lexer.c            # Tokenizer & error reporting
│       ├── parse_expr.c       # Expressions, hex patterns, condition parser
│       ├── parse_stmt.c       # Statements, field/enum/flags, blocks
│       ├── parse_file.c       # File loader for protocol & download/fetch blocks
│       ├── jbuf.c             # Dynamic JSON string builder
│       ├── rt_vars.c          # Runtime variables, expression & condition evaluator
│       ├── rt_tree.c          # Parse-tree node builder, JSON emitter, flattener
│       ├── exec.c             # Block/protocol executor & dispatch fallback
│       ├── fetch.c            # URL/path guards & atomic curl downloader
│       ├── index.c            # Engine lifecycle, dir loader, dispatch index lookup
│       └── api.c              # bedins_parse_packet() & bedins_parse_to_json()
├── bedins_lib/                # Standard library: 22 .bedins files -> 39 dispatch rules
├── examples/
│   ├── bedcode_cli.c          # CLI: index / validate / sync / parse
│   ├── bedins_cli.c           # Minimal bedins.h embedding example
│   └── decode_raw.c           # Minimal bedcode.h embedding example
└── tests/
    ├── test_bedcode.c         # Unit tests for C decoders (incl. real Wi-Fi Beacon & EAPOL)
    └── test_bedins.c          # Unit tests for .bedins engine, byte/ASCII magic & fetch guards
```

---

## Modular Independence (Bridge Pattern)

Bedcode **never** includes `bedrock.h` or `<pcap/pcap.h>`, and Bedrock **never** includes `bedcode.h`. When you want to combine capture + decoding in an application, write a tiny **third bridge module**:

```mermaid
flowchart LR
    Bedrock["Bedrock\n(capture only)"] --> Bridge["Your Bridge Module\n(e.g. app/bridge.c)"]
    Bridge --> Bedcode["Bedcode\n(C decoder + .bedins engine)"]
    Bedcode --> Out["UI / Logger / Analytics / Script Engine"]
```

This keeps both libraries reusable independently:
- You can use **Bedrock** alone for a fast `.pcap` recorder.
- You can use **Bedcode** alone for offline hex analysis, fuzzing, unit tests, or embedded packet parsing.

---

## How the `.bedins` Dispatch Index Works

Instead of scanning every `.bedins` file on every packet:
1. `bedins_add_file()` / `bedins_add_dir()` parses each file into an in-memory AST (`bi_file_t`).
2. Every `when` condition from every `protocol` block is pushed into a flat dispatch index (`engine->index[]`) pointing to `(file_idx, proto_idx)`.
3. One `.bedins` file containing 5 protocols creates **5 index entries** pointing back to that same file.
4. During `bedins_parse_packet()` / `bedins_parse_to_json()`:
   - First matches `link == "<datalink>"` (e.g. `EN10MB` or `IEEE802_11_RADIO`).
   - If no `link` rule matches, falls back to `index_lookup_bytes()` at packet offset `0`.
   - Inside a protocol, `next <key> = <expr>` jumps straight to the next indexed rule (for `next port = dst_port`, if `dst_port` misses, it tries `src_port`, then falls back to `index_lookup_bytes()` at the payload offset).

### Exact Byte-Span Highlighting
Both engines record `(offset, length)` on every field:
- C decoder: `bedcode_add_field_at(out, layer, key, offset, length, fmt, ...)`
- `.bedins` engine: every `rt_field_t` records the exact cursor offset and byte length consumed.
- Derived/computed fields (like `bits()`, `expr()`, or custom annotations) store `length = 0`.
