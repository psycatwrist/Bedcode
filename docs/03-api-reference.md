# 03 — Complete API Reference

Every public function across [`include/bedcode.h`](../include/bedcode.h) and [`include/bedins.h`](../include/bedins.h) with runnable examples.

---

## Part A: Compiled C Decoder (`bedcode.h`)

### 1. `bedcode_link_from_name()`
```c
bedcode_link_t bedcode_link_from_name(const char *datalink_name);
```
Maps a string name (like `"EN10MB"`, `"IEEE802_11_RADIO"`, `"LINUX_SLL"`, `"RAW"`) to `bedcode_link_t` without needing `<pcap.h>`. Returns `BEDCODE_LINK_UNKNOWN` on `NULL` or unknown strings.
```c
bedcode_link_t link = bedcode_link_from_name("IEEE802_11_RADIO");
```

### 2. `bedcode_decode()`
```c
int bedcode_decode(const uint8_t *data, size_t len, bedcode_link_t link_type, bedcode_packet_t *out);
```
Zeroes `out`, dispatches L2 → L3 → L4 → L7 (or Radiotap → 802.11 → LLC/SNAP → EAPOL/IP), populates `protocol`, `src_addr`, `dst_addr`, ports, `payload_offset`/`len`, `summary`, and `fields[]` with byte spans.
- **Returns:** `0` on success, `-1` if `data` or `out` is `NULL`.
```c
bedcode_packet_t pkt;
if (bedcode_decode(raw, raw_len, BEDCODE_LINK_ETHERNET, &pkt) == 0) {
    printf("[%s] %s\n", pkt.protocol, pkt.summary);
}
```

### 3. `bedcode_add_field()`
```c
int bedcode_add_field(bedcode_packet_t *pkt, const char *layer, const char *key, const char *fmt, ...);
```
Appends a `printf`-formatted synthetic field (`offset = 0, length = 0`). Returns `-1` if full (`BEDCODE_MAX_FIELDS = 80`) or `pkt`/`key` is `NULL`.
```c
bedcode_add_field(&pkt, "CUSTOM", "Env", "prod-%d", 1);
```

### 4. `bedcode_add_field_at()`
```c
int bedcode_add_field_at(bedcode_packet_t *pkt, const char *layer, const char *key,
                         size_t offset, size_t length, const char *fmt, ...);
```
Same as `bedcode_add_field()`, plus records exact byte range `[offset, offset + length)` for byte highlighting.
```c
bedcode_add_field_at(&pkt, "CUSTOM", "Magic", 0, 2, "0x%02x%02x", raw[0], raw[1]);
```

### 5. `bedcode_find_field()`
```c
const bedcode_field_t *bedcode_find_field(const bedcode_packet_t *pkt,
                                          const char *layer,
                                          const char *key);
```
Finds the first field matching `key` (and `layer`, or pass `NULL` to search all layers). Returns `NULL` if absent.
```c
const bedcode_field_t *ttl = bedcode_find_field(&pkt, "IPv4", "TTL");
if (ttl != NULL) printf("TTL = %s\n", ttl->value);
```

---

## Part B: Declarative `.bedins` Engine (`bedins.h`)

### 6. `bedins_create()`
```c
bedins_engine_t *bedins_create(void);
```
Allocates an empty engine with `fetch_enabled = 1`. Returns `NULL` on OOM.

### 7. `bedins_destroy()`
```c
void bedins_destroy(bedins_engine_t *engine);
```
Frees all loaded ASTs, dispatch index entries, and engine state. Safe on `NULL`.

### 8. `bedins_set_base_dir()`
```c
int bedins_set_base_dir(bedins_engine_t *engine, const char *dir_path);
```
Sets the root folder where `download`/`fetch` directives save `.bedins` files. Passing `NULL` or `""` resets to default (the directory containing the loaded manifest file). Trailing `/` is stripped automatically.
```c
bedins_set_base_dir(eng, "bedins_lib");
```

### 9. `bedins_set_fetch_enabled()`
```c
void bedins_set_fetch_enabled(bedins_engine_t *engine, int enabled);
```
Pass `1` (default) to execute `download`/`fetch` directives on load, or `0` to validate URLs/paths and syntax without performing any network download.
```c
bedins_set_fetch_enabled(eng, 0); /* Dry-run / validate mode */
```

### 10. `bedins_fetched_count()`
```c
size_t bedins_fetched_count(const bedins_engine_t *engine);
```
Returns the count of remote `.bedins` files downloaded during this engine's lifetime.

### 11. `bedins_add_file()`
```c
int bedins_add_file(bedins_engine_t *engine, const char *file_path, char *errbuf, size_t errbuf_size);
```
Parses one `.bedins` file, indexes all `when` conditions from every `protocol` block inside it, and (if enabled) executes any top-level `download`/`fetch` directives (creating parent folders, saving atomically, and syncing into `engine` up to depth `4`).
- **Returns:** `0` on success, `-1` on syntax/I/O/fetch error (`errbuf` includes `file:line:` on parse errors).
```c
char err[256];
if (bedins_add_file(eng, "custom.bedins", err, sizeof(err)) != 0) {
    fprintf(stderr, "Load error: %s\n", err);
}
```

### 12. `bedins_add_dir()`
```c
int bedins_add_dir(bedins_engine_t *engine, const char *dir_path, char *errbuf, size_t errbuf_size);
```
Recursively scans `dir_path` (up to depth `8`) for every `*.bedins` file and calls `bedins_add_file()`. Automatically sets `base_dir` to `dir_path` if unset.
- **Returns:** Number of files loaded (`>= 0`), or `-1` on error.
```c
char err[256];
int n = bedins_add_dir(eng, "bedins_lib", err, sizeof(err));
printf("Loaded %d .bedins files\n", n);
```

### 13. `bedins_index_count()` & 14. `bedins_file_count()`
```c
size_t bedins_index_count(const bedins_engine_t *engine);
size_t bedins_file_count(const bedins_engine_t *engine);
```
Return the total dispatch index entry count (e.g. `39`) and distinct loaded file count (e.g. `22`). Both return `0` on `NULL`.

### 15. `bedins_index_entry_info()` & 16. `bedins_index_entry_id()`
```c
int bedins_index_entry_info(const bedins_engine_t *engine, size_t idx,
                            char *out_cond, size_t cond_sz,
                            char *out_proto, size_t proto_sz,
                            char *out_file, size_t file_sz);
uint32_t bedins_index_entry_id(const bedins_engine_t *engine, size_t idx);
```
Inspect entry `idx` (`0 .. bedins_index_count(eng) - 1`). Any output buffer may be `NULL`.
```c
for (size_t i = 0; i < bedins_index_count(eng); i++) {
    char cond[96], proto[48], file[256];
    bedins_index_entry_info(eng, i, cond, sizeof(cond), proto, sizeof(proto), file, sizeof(file));
    printf("[%2zu] id=%-4u %-26s -> %-10s (%s)\n",
           i, (unsigned)bedins_index_entry_id(eng, i), cond, proto, file);
}
```

### 17. `bedins_parse_packet()`
```c
int bedins_parse_packet(const bedins_engine_t *engine, const uint8_t *data, size_t len,
                        const char *link_name, bedins_parsed_t *out);
```
Parses raw bytes into a stack-friendly `bedins_parsed_t` with `bedcode_id`, `bedcode_ids[]`, `protocol`, `summary`, `truncated`, and up to `80` flattened fields.
- **Returns:** `0` on success, `-1` if `engine`, `data`, or `out` is `NULL`.
```c
bedins_parsed_t parsed;
if (bedins_parse_packet(eng, raw, raw_len, "EN10MB", &parsed) == 0) {
    printf("bedcode-id=%u proto=%s summary=%s\n",
           (unsigned)parsed.bedcode_id, parsed.protocol, parsed.summary);
}
```

### 18. `bedins_parse_to_json()`
```c
int bedins_parse_to_json(const bedins_engine_t *engine, const uint8_t *data, size_t len,
                         const char *link_name, char **out_json,
                         char *errbuf, size_t errbuf_size);
```
Parses raw bytes and returns a **heap-allocated, uncapped nested JSON tree**. Caller must `free(*out_json)`.
```c
char *json = NULL;
char err[256];
if (bedins_parse_to_json(eng, raw, raw_len, "EN10MB", &json, err, sizeof(err)) == 0) {
    puts(json);
    free(json);
}
```
