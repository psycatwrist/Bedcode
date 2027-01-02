# `trs_lib/` — Standard `.trs` Instruction Library

Structured, distributable library of declarative `.trs` packet dissectors organized as a nested protocol hierarchy (**22 files · 39 dispatch index rules**).
`bedins_add_dir()` scans this directory recursively.

```text
trs_lib/
├── Ethernet/
│   ├── ethernet.trs              # id 1000 — Ethernet II + 802.1Q VLAN
│   ├── ARP/arp.trs               # id 1010 — ARP
│   └── EAPOL/eapol.trs           # id 4000 — 802.1X / EAPOL & WPA 4-Way Handshake
├── WiFi/
│   ├── Radiotap/radiotap.trs     # id 5000 — Radiotap + 802.11 header + chaining
│   ├── Beacon/beacon.trs         # id 5010 — 802.11 Beacon + IE TLV loop
│   └── Management/
│       ├── probe.trs             # id 5020 Probe Req, 5021 Probe Resp
│       └── auth_assoc.trs        # id 5030–5034 Auth, Deauth, Disassoc, Assoc Req/Resp
└── IP/
    ├── ipv4.trs                  # id 2000 — IPv4
    ├── IPv6/ipv6.trs             # id 2010 — IPv6
    ├── ICMP/icmp.trs             # id 3020 — ICMP
    ├── IGMP/igmp.trs             # id 3030 — IGMP
    ├── ICMPv6/icmpv6.trs         # id 3040 — ICMPv6
    ├── TCP/
    │   ├── tcp.trs               # id 3000 — TCP
    │   ├── HTTP/http.trs         # id 7010 — HTTP (ASCII magic)
    │   ├── SSH/ssh.trs           # id 7020 — SSH banner (ASCII magic)
    │   ├── TLS/tls.trs           # id 7030 — TLS records (byte magic)
    │   ├── FTP/ftp.trs           # id 7040 — FTP control (ASCII magic)
    │   └── SMTP/smtp.trs         # id 7050 — SMTP control (ASCII magic)
    └── UDP/
        ├── udp.trs               # id 3010 — UDP
        ├── DNS/dns.trs           # id 7000 — DNS header (port 53)
        ├── DHCP/dhcp.trs         # id 7060 — DHCP / BOOTP (ports 67 & 68)
        └── NTP/ntp.trs           # id 7070 — NTP v3/v4 (port 123)
```

For the full grammar, complete `bedcode-id` table, and `download`/`fetch`/`save`/`sync` guide, see:
- [docs/05-bedins-language-guide.md](../docs/05-bedins-language-guide.md)
- [docs/06-bedins-standard-library.md](../docs/06-bedins-standard-library.md)

## CLI Usage
```bash
./bin/bedcode index trs_lib
./bin/bedcode validate trs_lib --no-fetch
./bin/bedcode sync manifest.trs --dir trs_lib
./bin/bedcode parse <hex_bytes> --rules trs_lib --link EN10MB
```
