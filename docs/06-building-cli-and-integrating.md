# 06 — Building, CLI & Integrating Bedcode

---

## Standalone Build Targets

Run inside `bedcode/`:

| Command | Output |
|---|---|
| `make` | Builds `libbedcode.a`, `bin/bedcode`, examples, and runs both test suites |
| `make static` | Builds `build/libbedcode.a` and `build/bedcode.pc` |
| `make shared` | Builds `build/libbedcode.so.0.1.0` + `.so.0` and `.so` symlinks |
| `make cli` | Builds `bin/bedcode` |
| `make examples` | Builds `bin/bedins_cli` and `bin/decode_raw` |
| `make test` | Runs `bin/test_bedcode` and `bin/test_bedins` |
| `sudo make install` | Installs headers, static/shared libs, `bedcode` CLI, `bedins_lib/`, and `bedcode.pc` |
| `sudo make uninstall` | Removes all installed files |
| `make clean` | Deletes `build/` and `bin/` |

---

## `bin/bedcode` CLI Reference

```bash
# Display compiled dispatch index table & bedcode-ids
./bin/bedcode index bedins_lib

# Syntax-check .bedins files and download URL/path guards without downloading
./bin/bedcode validate bedins_lib --no-fetch

# Execute download/fetch/save/sync directives from a bootstrap manifest
./bin/bedcode sync manifest.bedins --dir bedins_lib

# Decode raw hex packet into nested JSON
./bin/bedcode parse <hex_bytes> --rules bedins_lib --link EN10MB
./bin/bedcode parse <hex_bytes> --rules bedins_lib --link IEEE802_11_RADIO
```

*(Flags `--dir DIR` and `--no-fetch` work before or after positional paths.)*

---

## Integrating With Bedrock (Independent 3rd Bridge Module)

Neither Bedrock nor Bedcode depends on the other. In your app, link **both** and connect them in one small bridge file:

```c
#include "bedrock.h"
#include "bedcode.h"
#include "bedins.h"

#include <stdio.h>
#include <stdlib.h>

typedef struct bridge_ctx {
    bedins_engine_t *rules;
    const char *link_name;
} bridge_ctx_t;

static void on_packet(const bedrock_packet_t *raw, void *user) {
    bridge_ctx_t *ctx = (bridge_ctx_t *)user;

    /* 1. Fast C decode */
    bedcode_packet_t c_pkt;
    bedcode_decode(raw->data, raw->captured_len,
                   bedcode_link_from_name(ctx->link_name), &c_pkt);

    /* 2. Declarative .bedins nested JSON + bedcode-id */
    char *json = NULL;
    if (bedins_parse_to_json(ctx->rules, raw->data, raw->captured_len,
                             ctx->link_name, &json, NULL, 0) == 0) {
        printf("[%s] %s\n%s\n\n", c_pkt.protocol, c_pkt.summary, json);
        free(json);
    }
}

int main(void) {
    char err[BEDROCK_ERRBUF_SIZE];
    bedins_engine_t *rules = bedins_create();
    bedins_add_dir(rules, "bedins_lib", err, sizeof(err));

    bedrock_session_t *s = NULL;
    if (bedrock_open_file("sample.pcap", &s, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "%s\n", err);
        bedins_destroy(rules);
        return 1;
    }

    bridge_ctx_t ctx = { rules, bedrock_session_datalink_name(s) };
    bedrock_capture(s, 0, on_packet, &ctx, err, sizeof(err));

    bedrock_close(s);
    bedins_destroy(rules);
    return 0;
}
```

Compile with both installed via `pkg-config`:
```bash
gcc -std=c11 bridge.c $(pkg-config --cflags --libs bedrock bedcode) -o bridge
```
*(Or use `CMake` with `pkg_check_modules(BEDCODE REQUIRED bedcode)`.)*
