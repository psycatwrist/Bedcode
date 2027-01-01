# Bedcode Documentation

Complete, beginner-to-advanced documentation for **Bedcode** — a standalone, zero-`libpcap`, pure C11 packet decoder and declarative `.bedins` dissector engine.

## Guides

| Guide | What It Covers |
|---|---|
| [01 — Architecture & Internals](01-architecture.md) | Why Bedcode has two engines (C + `.bedins`), every file in `src/`, byte-span tracking, dispatch index design, limits, and how to connect Bedcode to Bedrock via a 3rd bridge module. |
| [02 — Data Types, Structs & Constants](02-data-types-and-constants.md) | Every macro, enum, opaque handle, and struct attribute across **both** `bedcode.h` and `bedins.h` (with types, sizes, ownership, and C examples). |
| [03 — Complete API Reference](03-api-reference.md) | Deep reference for **every public function** in `bedcode.h` (5 functions) and `bedins.h` (12 functions) — signatures, internals, return values, edge cases, and runnable examples. |
| [04 — `.bedins` Language Guide](04-bedins-language-guide.md) | Complete declarative grammar: `protocol`, `id`, `when`, `bytes[]`/`ascii[]`, field types, `bits()`, `expr()`, `enum`, `flags`, `if`/`else`/`while`/`group`/`skip`/`seek`/`next`, `summary`, and `download`/`fetch`/`save`/`sync`. |
| [05 — `.bedins` Standard Library](05-bedins-standard-library.md) | Nested folder tree of `bedins_lib/` (22 files, 39 rules), complete `bedcode-id` table, Wi-Fi management & EAPOL chaining diagram, and adding custom dissectors. |
| [06 — Building, CLI & Integrating](06-building-cli-and-integrating.md) | Static/shared builds, `make install`, `pkg-config`, CMake, C++, full `bin/bedcode` CLI reference, and complete Bedrock + Bedcode bridge app example. |

## Quick Function Lookup

| Task | Function |
|---|---|
| Map datalink name (`"EN10MB"`, `"IEEE802_11_RADIO"`) | [`bedcode_link_from_name()`](03-api-reference.md#1-bedcode_link_from_name) |
| Decode raw bytes with C decoders | [`bedcode_decode()`](03-api-reference.md#2-bedcode_decode) |
| Add custom annotation / field | [`bedcode_add_field()`](03-api-reference.md#3-bedcode_add_field), [`bedcode_add_field_at()`](03-api-reference.md#4-bedcode_add_field_at) |
| Look up decoded field | [`bedcode_find_field()`](03-api-reference.md#5-bedcode_find_field) |
| Create / destroy `.bedins` engine | [`bedins_create()`](03-api-reference.md#6-bedins_create), [`bedins_destroy()`](03-api-reference.md#7-bedins_destroy) |
| Configure remote fetch base dir / toggle | [`bedins_set_base_dir()`](03-api-reference.md#8-bedins_set_base_dir), [`bedins_set_fetch_enabled()`](03-api-reference.md#9-bedins_set_fetch_enabled), [`bedins_fetched_count()`](03-api-reference.md#10-bedins_fetched_count) |
| Load `.bedins` file or folder recursively | [`bedins_add_file()`](03-api-reference.md#11-bedins_add_file), [`bedins_add_dir()`](03-api-reference.md#12-bedins_add_dir) |
| Inspect dispatch index table | [`bedins_index_count()`](03-api-reference.md#13-bedins_index_count), [`bedins_file_count()`](03-api-reference.md#14-bedins_file_count), [`bedins_index_entry_info()`](03-api-reference.md#15-bedins_index_entry_info), [`bedins_index_entry_id()`](03-api-reference.md#16-bedins_index_entry_id) |
| Parse packet via `.bedins` rules | [`bedins_parse_packet()`](03-api-reference.md#17-bedins_parse_packet), [`bedins_parse_to_json()`](03-api-reference.md#18-bedins_parse_to_json) |
