# `bedins_lib/` — Standard `.bedins` Instruction Library

Structured, distributable library of declarative `.bedins` packet dissectors organized as a nested protocol hierarchy (**22 files · 39 dispatch index rules**).
`bedins_add_dir()` scans this directory recursively.

```text
bedins_lib/
├── Ethernet/
│   ├── ethernet.bedins              # id 1000 — Ethernet II + 802.1Q VLAN
│   ├── ARP/arp.bedins               # id 1010 — ARP
│   └── EAPOL/eapol.bedins           # id 4000 — 802.1X / EAPOL & WPA 4-Way Handshake
├── WiFi/
│   ├── Radiotap/radiotap.bedins     # id 5000 — Radiotap + 802.11 header + chaining
│   ├── Beacon/beacon.bedins         # id 5010 — 802.11 Beacon + IE TLV loop
│   └── Management/
│       ├── probe.bedins             # id 5020 Probe Req, 5021 Probe Resp
│       └── auth_assoc.bedins        # id 5030–5034 Auth, Deauth, Disassoc, Assoc Req/Resp
└── IP/
    ├── ipv4.bedins                  # id 2000 — IPv4
    ├── IPv6/ipv6.bedins             # id 2010 — IPv6
    ├── ICMP/icmp.bedins             # id 3020 — ICMP
    ├── IGMP/igmp.bedins             # id 3030 — IGMP
    ├── ICMPv6/icmpv6.bedins         # id 3040 — ICMPv6
    ├── TCP/
    │   ├── tcp.bedins               # id 3000 — TCP
    │   ├── HTTP/http.bedins         # id 7010 — HTTP (ASCII magic)
    │   ├── SSH/ssh.bedins           # id 7020 — SSH banner (ASCII magic)
    │   ├── TLS/tls.bedins           # id 7030 — TLS records (byte magic)
    │   ├── FTP/ftp.bedins           # id 7040 — FTP control (ASCII magic)
    │   └── SMTP/smtp.bedins         # id 7050 — SMTP control (ASCII magic)
    └── UDP/
        ├── udp.bedins               # id 3010 — UDP
        ├── DNS/dns.bedins           # id 7000 — DNS header (port 53)
        ├── DHCP/dhcp.bedins         # id 7060 — DHCP / BOOTP (ports 67 & 68)
        └── NTP/ntp.bedins           # id 7070 — NTP v3/v4 (port 123)
```

For the full grammar, complete `bedcode-id` table, and `download`/`fetch`/`save`/`sync` guide, see:
- [docs/05-bedins-language-guide.md](../docs/05-bedins-language-guide.md)
- [docs/06-bedins-standard-library.md](../docs/06-bedins-standard-library.md)

## CLI Usage
```bash
./bin/bedcode index bedins_lib
./bin/bedcode validate bedins_lib --no-fetch
./bin/bedcode sync manifest.bedins --dir bedins_lib
./bin/bedcode parse <hex_bytes> --rules bedins_lib --link EN10MB
```
