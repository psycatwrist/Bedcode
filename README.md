# Bedcode

A standalone, **zero-`libpcap`**, pure C11 packet decoding library and declarative **`.bedins` dissector engine** — completely independent of any capture library (pair it with [Bedrock](https://github.com/psycatwrist/Bedrock) via a thin bridge module in your own application).

## Features

- **Two complementary engines in one tiny library (`libbedcode.a` / `libbedcode.so`):**
  1. **Compiled C decoder (`bedcode.h`):** Fast, zero-heap-allocation L2–L7 decoding (Ethernet, 802.1Q VLAN, ARP, Radiotap + 802.11 + Beacon IEs/RSN/BSS Load, full EAPOL-Key 4-way handshake, IPv4, IPv6, ICMP/ICMPv6/IGMP, TCP, UDP, DNS, DHCP, HTTP, TLS/SNI, NTP, SSH, FTP, SMTP, POP3, IMAP) with **exact byte-span tracking** (`offset`, `length`).
  2. **Declarative `.bedins` engine (`bedins.h`):** Loads nested protocol rule files into a dispatch index table, assigns numeric **`bedcode-id`s**, supports `bytes[]`/`ascii[]` magic matching, bitfields, expressions, `while` TLV loops, `next` chaining, nested JSON tree output, and **zero-hex packet synthesis** (`bedins_build_packet()`) with strict integer-range and TLV-length guardrails.
- **Ships with `bedins_lib/`:** 35 structured `.bedins` dissectors (59 dispatch rules, 46 unique `bedcode-id`s) across Ethernet, Wi-Fi (Beacons, Probe, Auth, Deauth, Assoc, Control, Data, EAPOL chaining), IPv4/IPv6, TCP/UDP, ICMP/IGMP/ICMPv6, DNS, HTTP, SSH, TLS, FTP, SMTP, DHCP, NTP, MQTT, SNMP, and more.
- **Zero capture dependency:** Works identically on live bytes, `.pcap` replays, sockets, unit tests, or embedded buffers.
- **CLI tool (`bin/bedcode`):** `index`, `validate`, `sync`, and `parse` raw hex directly into nested JSON.

## Requirements

- C11 compiler (`gcc` or `clang`)
- `make`
- Standard C library only! *(Optional: `curl` at runtime only if a `.bedins` file uses `download`/`fetch` directives.)*

## Build, Test & Install

```bash
make                # Builds libbedcode.a, bin/bedcode, examples, and runs tests
make shared         # Builds libbedcode.so
make test           # Runs test_bedcode and test_bedins
sudo make install   # Installs headers, static/shared libs, bedcode CLI, bedins_lib, and bedcode.pc
```

## Quick Example (CLI)

```bash
./bin/bedcode index bedins_lib
./bin/bedcode validate bedins_lib --no-fetch
./bin/bedcode parse 00000000000011111111111108060001080006040001deadbeef00010a0000050000000000000a000001 --rules bedins_lib --link EN10MB
```

## Pairing With Bedrock (Independent Bridge Pattern)

Bedcode and Bedrock **never depend on each other**. To connect them in your own application, write a small third module (e.g. `bridge.c`) that receives raw bytes from Bedrock and passes them straight into Bedcode:

```c
#include "bedrock.h"
#include "bedcode.h"

static void on_packet(const bedrock_packet_t *raw, void *user) {
    (void)user;
    bedcode_packet_t decoded;
    bedcode_link_t link = bedcode_link_from_name("EN10MB");
    bedcode_decode(raw->data, raw->captured_len, link, &decoded);
    printf("[%s] %s\n", decoded.protocol, decoded.summary);
}
```

## Documentation

Complete beginner-to-advanced documentation lives in [`docs/`](docs/README.md):
- [01 — Architecture & Internals](docs/01-architecture.md)
- [02 — Data Types, Structs & Constants](docs/02-data-types-and-constants.md)
- [03 — Complete API Reference](docs/03-api-reference.md)
- [04 — `.bedins` Language Guide](docs/04-bedins-language-guide.md)
- [05 — `.bedins` Standard Library](docs/05-bedins-standard-library.md)
- [06 — Building, CLI & Integrating](docs/06-building-cli-and-integrating.md)
