# 04 — `.bedins` Language Guide

`.bedins` is Bedcode's human-readable language for describing packet layouts, dispatch conditions, numeric `bedcode-id`s, and remote library manifests — with zero C recompilation.

---

## Complete Example

```text
# Comments start with # or //

protocol MyProto {
    id 9001
    when port == 9001
    when ascii[0, 4] == "MYPR"
    layer "MYPROTO"
    endian big

    field magic   bytes[4] label "Magic Bytes"
    field version u8       label "Version"
    field flags   u8       label "Flags" flags {
        0x01: "Encrypted",
        0x02: "Compressed"
    }
    field kind    u8       label "Message Kind" enum {
        1: "Hello",
        2: "Data"
    }
    field body_len u16     label "Body Length"

    if body_len > 0 {
        group "Body" {
            field data bytes[body_len] label "Payload"
        }
    }

    summary "MyProto v{version} {kind} ({body_len} B)"
}
```

---

## Header Directives (Inside `protocol { ... }`)

| Directive | Example | Purpose |
|---|---|---|
| `id <num>` | `id 5010` | Numeric `bedcode-id` attached to every matched packet |
| `when <cond>` | `when ethertype == 0x888e` | Adds an entry in the dispatch index (multiple `when` lines allowed per protocol) |
| `layer "<name>"` | `layer "BEACON"` | Short layer label in output & `protocol` field |
| `endian big\|little` | `endian little` | Byte order for integer reads (default `big`) |
| `summary "<tmpl>"` | `summary "ARP {src_ip} -> {dst_ip}"` | Interpolates `{var}` values from parsed fields |

---

## Conditions (`when`, `if`, `while`)

| Form | Example | Where Allowed |
|---|---|---|
| Numeric / string compare | `ethertype == 0x0800`, `link == "EN10MB"` | `when`, `if`, `while` (`==`, `!=`, `<`, `<=`, `>`, `>=`) |
| Bitmask test | `if (flags & 0x10) != 0` | `if`, `while` |
| Raw hex bytes | `bytes[0, 2] == 0x1603` | `when` (`==` only), `if`/`while` (`==` and `!=`) |
| Spaced hex string | `bytes[0, 4] == "aa aa 03 00"` | `when` (`==` only), `if`/`while` (`==` and `!=`) |
| ASCII prefix | `ascii[0, 4] == "GET "` | `when` (`==` only), `if`/`while` (`==` and `!=`) |

> **Offset semantics:** `bytes[off, len]` and `ascii[off, len]` are always **relative to the current parse offset** (`ctx->offset`).
> - If no `link` rule matches, scanning runs at byte `0` of the raw frame.
> - Inside `tcp.bedins`, `next bytes = 0` scans from the start of the TCP payload.
> - Inside `udp.bedins`, if `dst_port` and `src_port` miss, it scans from the start of the UDP payload.
> - If a `link` rule matches first (e.g. `EN10MB`), byte rules run only once a parent hits `next bytes = 0` (or the `next port` fallback).

---

## Field Types & Modifiers

| Type | Size | Notes |
|---|---|---|
| `u8`, `u16`, `u32`, `u64` | 1, 2, 4, 8 B | Unsigned integers |
| `i8`, `i16`, `i32` | 1, 2, 4 B | Signed integers |
| `mac` | 6 B | `aa:bb:cc:dd:ee:ff` |
| `ipv4` | 4 B | `192.168.1.1` |
| `ipv6` | 16 B | Compressed IPv6 |
| `bytes[len]` | dynamic | Hex string (first 32 bytes inline; full span recorded) |
| `ascii[len]` | dynamic | Printable ASCII safe string |
| `rest` | `avail` B | All remaining bytes |
| `bits(var, shift, width)` | 0 B | Extracts bitfield from an integer variable already read |
| `expr(a OP b)` | 0 B | Computes `+`, `-`, `*`, `/`, or `&` |

Built-in variables: **`avail`** (bytes left), **`offset`** (current byte offset), **`len`** (total packet length).

Optional modifiers: `label "..."`, `format hex|dec|bin|ascii`, `enum { k: "v", ... }`, `flags { mask: "v", ... }`.

---

## Control Flow

- `skip <expr>` — advance offset by N bytes
- `seek <expr>` — jump offset to absolute byte index
- `group "Name" { ... }` — emit a nested child node in the JSON tree
- `if <cond> { ... } else { ... }` — conditional branch
- `while <cond> { ... }` — TLV loop (safety capped at 64 iterations; stops if offset stops advancing)
- `next <key> = <expr>` — chain directly to another indexed protocol (e.g. `next ethertype = etype`, `next wifi_fc = fc & 0x00fc`, `next bytes = 0`)

---

## Remote Download, Save & Sync Directives

```text
download "https://example.com/lib/ftp.bedins" save "IP/TCP/FTP/ftp.bedins" sync
fetch    "https://example.com/lib/ssh.bedins" to   "IP/TCP/SSH/ssh.bedins"
download "https://example.com/opt.bedins"     save "Custom/opt.bedins"     nosync
```

- `download`/`fetch` and `save`/`to` are synonyms. `sync` is default; `nosync` saves only.
- **Security guards:** only `http://` / `https://` URLs (`curl --proto =http,https`), relative `*.bedins` paths only (no `/`, `\`, or `..`), `fork()` + `execvp()` (no shell), 30s timeout, 4 MB cap, atomic temp-file rename, max nested depth `4`.
