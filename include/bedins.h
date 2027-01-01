#ifndef BEDINS_H
#define BEDINS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque handle for the declarative .bedins packet dissector engine.
 *
 * Load one or more .bedins files or directories (each file may define
 * multiple `protocol` schemes). The engine builds an internal dispatch index
 * from each protocol's `when` conditions so packets only evaluate matching
 * schemes instead of scanning every file.
 */
typedef struct bedins_engine bedins_engine_t;

/**
 * Creates an empty .bedins engine. Release with bedins_destroy().
 */
bedins_engine_t *bedins_create(void);

/**
 * Frees all loaded schemas, index entries, and engine state. Safe on NULL.
 */
void bedins_destroy(bedins_engine_t *engine);

/**
 * Sets the base directory where `.bedins` `download`/`fetch` directives save
 * downloaded files. Defaults to the directory containing the loaded manifest
 * file (or `bedins_lib` if loading a directory).
 */
int bedins_set_base_dir(bedins_engine_t *engine, const char *dir_path);

/**
 * Enables (1, default) or disables (0) execution of `download`/`fetch`
 * directives during bedins_add_file() / bedins_add_dir().
 */
void bedins_set_fetch_enabled(bedins_engine_t *engine, int enabled);

/**
 * Returns the number of remote `.bedins` files downloaded during this session.
 */
size_t bedins_fetched_count(const bedins_engine_t *engine);

/**
 * Loads and indexes a single .bedins instruction file.
 * Executes any top-level `download`/`fetch` directives (if enabled), saving
 * files under the base directory and syncing them into the engine.
 * Returns 0 on success, or -1 on error (details in `errbuf`).
 */
int bedins_add_file(bedins_engine_t *engine,
                    const char *file_path,
                    char *errbuf,
                    size_t errbuf_size);

/**
 * Scans `dir_path` for all `*.bedins` files and loads/indexes each one.
 * Returns the number of files loaded (>= 0), or -1 on error.
 */
int bedins_add_dir(bedins_engine_t *engine,
                   const char *dir_path,
                   char *errbuf,
                   size_t errbuf_size);

/**
 * Returns the number of entries in the internal dispatch index table.
 * If one file declares three protocol schemes, it produces three entries
 * pointing back to that same file.
 */
size_t bedins_index_count(const bedins_engine_t *engine);

/**
 * Returns the number of distinct .bedins files currently registered.
 */
size_t bedins_file_count(const bedins_engine_t *engine);

/**
 * Copies human-readable details for index entry `idx` into caller buffers.
 * Returns 0 on success, or -1 if `idx` is out of bounds.
 */
int bedins_index_entry_info(const bedins_engine_t *engine,
                            size_t idx,
                            char *out_cond, size_t cond_sz,
                            char *out_proto, size_t proto_sz,
                            char *out_file, size_t file_sz);

/**
 * Returns the numeric bedcode-id associated with index entry `idx` (0 if unset).
 */
uint32_t bedins_index_entry_id(const bedins_engine_t *engine, size_t idx);

/**
 * Lightweight parsed packet representation returned by bedins_parse_packet()
 * for direct consumption by C or embedded scripting runtimes without
 * re-parsing JSON.
 */
#define BEDINS_MAX_STACK_IDS 12
#define BEDINS_MAX_FIELDS    80

typedef struct bedins_flat_field {
    char layer[48];
    char key[48];
    char value[160];
    size_t offset;
    size_t length;
} bedins_flat_field_t;

typedef struct bedins_parsed {
    uint32_t bedcode_id;                        /* Highest matched numeric ID */
    uint32_t bedcode_ids[BEDINS_MAX_STACK_IDS]; /* Full matched stack of IDs */
    size_t bedcode_id_count;
    char protocol[48];
    char summary[256];
    int truncated;
    bedins_flat_field_t fields[BEDINS_MAX_FIELDS];
    size_t field_count;
} bedins_parsed_t;

/**
 * Parses raw packet bytes into a stack-friendly `bedins_parsed_t` struct.
 * Always populates `bedcode_id` and `bedcode_ids[]` when rules match.
 * Returns 0 on success, or -1 on invalid arguments.
 */
int bedins_parse_packet(const bedins_engine_t *engine,
                        const uint8_t *data,
                        size_t len,
                        const char *link_name,
                        bedins_parsed_t *out);

/**
 * Parses raw packet bytes using the indexed .bedins rules and returns a
 * heap-allocated nested JSON document describing the full protocol hierarchy.
 *
 * Caller must free `*out_json` with free().
 * Returns 0 on success, or -1 on invalid arguments / fatal error.
 */
int bedins_parse_to_json(const bedins_engine_t *engine,
                         const uint8_t *data,
                         size_t len,
                         const char *link_name,
                         char **out_json,
                         char *errbuf,
                         size_t errbuf_size);

/**
 * Key/value field input used by bedins_build_packet() to synthesize raw bytes
 * from any loaded .bedins protocol definition.
 */
typedef struct bedins_kv {
    const char *key;
    const char *value;
} bedins_kv_t;

/**
 * Returns a heap-allocated JSON list of all loaded .bedins protocols that have
 * a non-zero numeric `bedcode_id`, suitable for packet-builder pickers.
 * Caller must free `*out_json`.
 */
int bedins_list_schemas_json(const bedins_engine_t *engine,
                             char **out_json,
                             char *errbuf,
                             size_t errbuf_size);

/**
 * Returns a heap-allocated JSON schema describing all fields, types, endianness,
 * enum/flag mappings, and `hint` clues for the given numeric `bedcode_id`.
 * Caller must free `*out_json`.
 */
int bedins_schema_json(const bedins_engine_t *engine,
                       uint32_t bedcode_id,
                       char **out_json,
                       char *errbuf,
                       size_t errbuf_size);

/**
 * Synthesizes a ready-to-send raw packet byte buffer from the .bedins schema
 * identified by `bedcode_id` and caller-supplied `kvs[]` field values.
 *
 * Honors the protocol's declared `endian big|little` order and encodes
 * u8/u16/u32/u64, i8/i16/i32, mac, ipv4, ipv6, bytes (hex), ascii, and rest.
 * Pass optional key "_payload_hex" to append raw encapsulated bytes (e.g. an
 * inner layer synthesized by a prior bedins_build_packet() call).
 *
 * Caller must free `*out_bytes` with free().
 * Returns 0 on success, or -1 on error (details in `errbuf`).
 */
int bedins_build_packet(const bedins_engine_t *engine,
                        uint32_t bedcode_id,
                        const bedins_kv_t *kvs,
                        size_t kv_count,
                        uint8_t **out_bytes,
                        size_t *out_len,
                        char *errbuf,
                        size_t errbuf_size);

#ifdef __cplusplus
}
#endif

#endif /* BEDINS_H */
