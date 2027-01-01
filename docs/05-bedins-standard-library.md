# 05 — `.bedins` Standard Library (`bedins_lib/`)

Bedcode ships with **22 structured `.bedins` files** compiling into **39 dispatch index rules**, organized as a nested protocol hierarchy matching encapsulation.

---

## Nested Directory Layout

```text
bedins_lib/
├── Ethernet/
│   ├── ethernet.bedins              # 1000 — Ethernet II + 802.1Q VLAN
│   ├── ARP/arp.bedins               # 1010 — ARP
│   └── EAPOL/eapol.bedins           # 4000 — 802.1X / EAPOL & WPA 4-Way Handshake
├── WiFi/
│   ├── Radiotap/radiotap.bedins     # 5000 — Radiotap + 802.11 header + chaining
│   ├── Beacon/beacon.bedins         # 5010 — 802.11 Beacon + IE TLV loop
│   └── Management/
│       ├── probe.bedins             # 5020 Probe Req, 5021 Probe Resp
│       └── auth_assoc.bedins        # 5030–5034 Auth, Deauth, Disassoc, Assoc Req/Resp
└── IP/
    ├── ipv4.bedins                  # 2000 — IPv4
    ├── IPv6/ipv6.bedins             # 2010 — IPv6
    ├── ICMP/icmp.bedins             # 3020 — ICMP
    ├── IGMP/igmp.bedins             # 3030 — IGMP
    ├── ICMPv6/icmpv6.bedins         # 3040 — ICMPv6
    ├── TCP/
    │   ├── tcp.bedins               # 3000 — TCP
    │   ├── HTTP/http.bedins         # 7010 — HTTP
    │   ├── SSH/ssh.bedins           # 7020 — SSH
    │   ├── TLS/tls.bedins           # 7030 — TLS records
    │   ├── FTP/ftp.bedins           # 7040 — FTP control
    │   └── SMTP/smtp.bedins         # 7050 — SMTP control
    └── UDP/
        ├── udp.bedins               # 3010 — UDP
        ├── DNS/dns.bedins           # 7000 — DNS (port 53, query + reply)
        ├── DHCP/dhcp.bedins         # 7060 — DHCP / BOOTP (ports 67 & 68)
        └── NTP/ntp.bedins           # 7070 — NTP v3/v4 (port 123, req + reply)
```

---

## Complete `bedcode-id` Table

| Category | ID | Protocol | Condition |
|---|---:|---|---|
| **L2** | `1000` | Ethernet | `link == "EN10MB"` |
| | `1010` | ARP | `ethertype == 0x0806` |
| **L3** | `2000` | IPv4 | `ethertype == 0x0800` |
| | `2010` | IPv6 | `ethertype == 0x86dd` |
| **L4 / Control** | `3000` | TCP | `ip_proto == 6` |
| | `3010` | UDP | `ip_proto == 17` |
| | `3020` | ICMP | `ip_proto == 1` |
| | `3030` | IGMP | `ip_proto == 2` |
| | `3040` | ICMPv6 | `ip_proto == 58` |
| **Auth** | `4000` | EAPOL | `ethertype == 0x888e` (wired & Wi-Fi LLC/SNAP) |
| **Wi-Fi (802.11)** | `5000` | Radiotap | `link == "IEEE802_11_RADIO"` |
| | `5010` | WiFiBeacon | `wifi_fc == 0x0080` |
| | `5020` | WiFiProbeReq | `wifi_fc == 0x0040` |
| | `5021` | WiFiProbeResp | `wifi_fc == 0x0050` |
| | `5030` | WiFiAuth | `wifi_fc == 0x00b0` |
| | `5031` | WiFiDeauth | `wifi_fc == 0x00c0` |
| | `5032` | WiFiDisassoc | `wifi_fc == 0x00a0` |
| | `5033` | WiFiAssocReq | `wifi_fc == 0x0000` |
| | `5034` | WiFiAssocResp | `wifi_fc == 0x0010` |
| **L7 / App** | `7000` | DNS | `port == 53` |
| | `7010` | HTTP | `ascii[0,4] == "GET "` / `"POST "` / `"HTTP/"` |
| | `7020` | SSH | `ascii[0,4] == "SSH-"` |
| | `7030` | TLS | `bytes[0,2] == 0x1603` / `0x1703` |
| | `7040` | FTP | `ascii[0,5] == "USER "` / `"PASS "` / `"220 "` / ... |
| | `7050` | SMTP | `ascii[0,5] == "EHLO "` / `"HELO "` / `"MAIL "` / `"RCPT "` |
| | `7060` | DHCP | `port == 67` / `port == 68` |
| | `7070` | NTP | `port == 123` |

*(Ranges `6000–6999` and `8000+` are free for custom protocols.)*

---

## Wi-Fi Chaining Diagram

```mermaid
flowchart LR
    RT["Radiotap (5000)"] -->|"fc_type == 0"| WFC["wifi_fc = fc & 0x00fc"]
    WFC -->|"0x0080"| B["Beacon (5010)"]
    WFC -->|"0x0040 / 0x0050"| P["Probe Req/Resp (5020/5021)"]
    WFC -->|"0x00b0 / 0x00c0 / 0x00a0"| M["Auth / Deauth / Disassoc (5030–5032)"]
    WFC -->|"0x0000 / 0x0010"| A["Assoc Req/Resp (5033/5034)"]
    RT -->|"fc_type == 2 + LLC 888e"| E["EAPOL (4000)"]
```
