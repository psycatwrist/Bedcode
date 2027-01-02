#ifndef BEDINS_AST_H
#define BEDINS_AST_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bedins.h"

#define BI_IDENT_LEN       48
#define BI_LABEL_LEN       64
#define BI_PATH_LEN        256
#define BI_URL_LEN         512
#define BI_TMPL_LEN        192
#define BI_PAT_MAX         16
#define BI_MAX_VARS        64
#define BI_MAX_DEPTH       8
#define BI_MAX_FETCH_DEPTH 4

typedef enum bi_cmp_op {
    BI_OP_EQ = 0,
    BI_OP_NE,
    BI_OP_LT,
    BI_OP_LE,
    BI_OP_GT,
    BI_OP_GE,
    BI_OP_BIT_NZ,     /* (var & mask) != 0 */
    BI_OP_BIT_Z,      /* (var & mask) == 0 */
    BI_OP_BYTES_EQ,   /* bytes[off, len] == hex pattern */
    BI_OP_BYTES_NE,   /* bytes[off, len] != hex pattern */
    BI_OP_ASCII_EQ,   /* ascii[off, len] == "text" */
    BI_OP_ASCII_NE    /* ascii[off, len] != "text" */
} bi_cmp_op_t;

typedef enum bi_field_kind {
    BI_FT_U8 = 0,
    BI_FT_U16,
    BI_FT_U32,
    BI_FT_U64,
    BI_FT_I8,
    BI_FT_I16,
    BI_FT_I32,
    BI_FT_MAC,
    BI_FT_IPV4,
    BI_FT_IPV6,
    BI_FT_BYTES,
    BI_FT_ASCII,
    BI_FT_REST,
    BI_FT_BITS,     /* bits(src_var, shift, width) */
    BI_FT_EXPR      /* simple arithmetic: src_var (+|-|*|/|&) rhs */
} bi_field_kind_t;

typedef enum bi_fmt {
    BI_FMT_DEFAULT = 0,
    BI_FMT_HEX,
    BI_FMT_DEC,
    BI_FMT_BIN,
    BI_FMT_ASCII
} bi_fmt_t;

typedef struct bi_map_entry {
    uint64_t key;
    char label[BI_LABEL_LEN];
    char desc[192];       /* Optional layman explanation shown in UI */
} bi_map_entry_t;

typedef struct bi_cond {
    char key[BI_IDENT_LEN];
    bi_cmp_op_t op;
    uint64_t mask;        /* Used for BIT_NZ / BIT_Z */
    int is_string;
    uint64_t num_val;
    char str_val[BI_LABEL_LEN];
    size_t byte_off;      /* Used for BYTES_* / ASCII_* */
    size_t byte_len;
    uint8_t pattern[BI_PAT_MAX];
    size_t pattern_len;
} bi_cond_t;

typedef struct bi_expr {
    char var[BI_IDENT_LEN];
    int has_op;
    char op;              /* '+', '-', '*', '/', '&', or 0 */
    int64_t rhs;          /* Literal RHS (or used if rhs_var empty) */
    char rhs_var[BI_IDENT_LEN];
    int has_literal;
    uint64_t literal;
} bi_expr_t;

typedef enum bi_stmt_kind {
    BI_STMT_FIELD = 0,
    BI_STMT_SKIP,
    BI_STMT_SEEK,
    BI_STMT_NEXT,
    BI_STMT_IF,
    BI_STMT_GROUP,
    BI_STMT_WHILE
} bi_stmt_kind_t;

typedef struct bi_stmt bi_stmt_t;

typedef struct bi_block {
    bi_stmt_t *items;
    size_t count;
    size_t cap;
} bi_block_t;

struct bi_stmt {
    bi_stmt_kind_t kind;

    /* For FIELD / TLV */
    char name[BI_IDENT_LEN];
    char label[BI_LABEL_LEN];
    char hint[128];
    char default_val[160];
    char section[48];
    int is_tlv;
    uint8_t tlv_tag;
    bi_field_kind_t ftype;
    bi_fmt_t fmt;
    int has_len_expr;
    bi_expr_t len_expr;
    bi_expr_t val_expr;
    int bit_shift;
    int bit_width;
    bi_map_entry_t *enums;
    size_t enum_count;
    bi_map_entry_t *flags;
    size_t flag_count;

    /* For SKIP / SEEK */
    bi_expr_t move_expr;

    /* For NEXT */
    char next_key[BI_IDENT_LEN];
    bi_expr_t next_expr;

    /* For IF / WHILE */
    bi_cond_t cond;
    bi_block_t then_body;
    bi_block_t else_body;

    /* For GROUP */
    char group_name[BI_LABEL_LEN];
    bi_block_t group_body;
};

typedef struct bi_action {
    char label[BI_LABEL_LEN];
    uint32_t target_id;
    int swap_addrs;
    char clear_fields[160];
    char preset_fields[160];
    char desc[160];
} bi_action_t;

typedef struct bi_protocol {
    uint32_t id;                  /* Numeric bedcode-id (0 if unset) */
    char name[BI_IDENT_LEN];
    char layer[BI_IDENT_LEN];
    char category[96];            /* Optional hierarchy override (e.g. "WiFi/Control") */
    char short_desc[160];         /* One-line layman summary */
    char long_desc[480];          /* Detailed layman explanation of why this frame exists */
    int big_endian;               /* 1 = big (default), 0 = little */
    char summary_tmpl[BI_TMPL_LEN];
    bi_cond_t *whens;
    size_t when_count;
    bi_block_t body;
    int has_builder;              /* 1 if explicit `builder { ... }` block was declared */
    bi_block_t build_body;
    bi_action_t *actions;
    size_t action_count;
} bi_protocol_t;

typedef struct bi_fetch {
    char url[BI_URL_LEN];
    char dest[BI_PATH_LEN];
    int do_sync;                  /* 1 = save and immediately index into engine */
} bi_fetch_t;

typedef struct bi_file {
    char path[BI_PATH_LEN];
    bi_fetch_t *fetches;
    size_t fetch_count;
    size_t fetch_cap;
    bi_protocol_t *protos;
    size_t proto_count;
    size_t proto_cap;
} bi_file_t;

typedef struct bi_index_entry {
    uint32_t bedcode_id;
    char cond_key[BI_IDENT_LEN];
    bi_cmp_op_t op;
    int is_string;
    uint64_t num_val;
    char str_val[BI_LABEL_LEN];
    size_t byte_off;
    size_t byte_len;
    uint8_t pattern[BI_PAT_MAX];
    size_t pattern_len;
    size_t file_idx;
    size_t proto_idx;
} bi_index_entry_t;

struct bedins_engine {
    bi_file_t *files;
    size_t file_count;
    size_t file_cap;

    bi_index_entry_t *index;
    size_t index_count;
    size_t index_cap;

    char base_dir[BI_PATH_LEN];
    int fetch_enabled;
    int fetch_depth;
    size_t fetched_count;
};

/* ---------------- Lexer & Parser Types ---------------- */

typedef struct bi_lexer {
    const char *src;
    size_t pos;
    int line;
    const char *path;
    char *errbuf;
    size_t errbuf_size;
} bi_lexer_t;

typedef enum bi_tok_kind {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_STRING,
    TOK_NUM,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_LBRACK,
    TOK_RBRACK,
    TOK_COLON,
    TOK_COMMA,
    TOK_EQ,
    TOK_EQEQ,
    TOK_NE,
    TOK_LT,
    TOK_LE,
    TOK_GT,
    TOK_GE,
    TOK_AMP,
    TOK_PLUS,
    TOK_MINUS,
    TOK_STAR,
    TOK_SLASH,
    TOK_ERR
} bi_tok_kind_t;

typedef struct bi_token {
    bi_tok_kind_t kind;
    char text[512];
    uint64_t num;
    int line;
} bi_token_t;

typedef struct bi_parser {
    bi_lexer_t lx;
    bi_token_t cur;
} bi_parser_t;

/* ---------------- Dynamic JSON Buffer ---------------- */

typedef struct bi_jbuf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} bi_jbuf_t;

/* ---------------- Runtime Variables & Node Tree ---------------- */

typedef struct bi_rt_var {
    char name[BI_IDENT_LEN];
    int is_str;
    uint64_t num;
    char str[128];
} bi_rt_var_t;

typedef struct bi_rt_field {
    char key[BI_IDENT_LEN];
    char label[BI_LABEL_LEN];
    char value[160];
    size_t offset;
    size_t length;
} bi_rt_field_t;

typedef struct bi_rt_node bi_rt_node_t;
struct bi_rt_node {
    uint32_t bedcode_id;
    char name[BI_LABEL_LEN];
    char layer[BI_IDENT_LEN];
    char source[BI_PATH_LEN];
    size_t offset;
    size_t length;

    bi_rt_field_t *fields;
    size_t field_count;
    size_t field_cap;

    bi_rt_node_t **children;
    size_t child_count;
    size_t child_cap;
};

typedef struct bi_rt_ctx {
    const bedins_engine_t *engine;
    const uint8_t *data;
    size_t len;
    size_t offset;
    int big_endian;
    int truncated;
    int depth;

    bi_rt_var_t vars[BI_MAX_VARS];
    size_t var_count;

    uint32_t highest_id;
    uint32_t stack_ids[BEDINS_MAX_STACK_IDS];
    size_t stack_id_count;

    char highest_proto[BI_IDENT_LEN];
    char summary[256];
} bi_rt_ctx_t;

/* ---------------- Internal Module Prototypes ---------------- */

/* lexer.c */
void bi_lex_err(bi_lexer_t *lx, int line, const char *fmt, ...);
bi_token_t bi_next_token(bi_lexer_t *lx);
void bi_copy_str(char *dst, size_t dst_size, const char *src);
void bi_advance(bi_parser_t *ps);
int bi_expect(bi_parser_t *ps, bi_tok_kind_t k, const char *what);

/* parse_expr.c */
int bi_parse_expr(bi_parser_t *ps, bi_expr_t *out);
int bi_parse_cond(bi_parser_t *ps, bi_cond_t *out);

/* parse_stmt.c */
int bi_parse_block(bi_parser_t *ps, bi_block_t *blk, bi_protocol_t *proto_opt);
void bi_free_block(bi_block_t *blk);

/* parse_file.c */
int bi_parse_file(const char *path, bi_file_t *out_file, char *errbuf, size_t errbuf_size);
void bi_free_file(bi_file_t *file);

/* jbuf.c */
void bi_jb_init(bi_jbuf_t *jb);
int bi_jb_reserve(bi_jbuf_t *jb, size_t extra);
void bi_jb_mem(bi_jbuf_t *jb, const char *s, size_t n);
void bi_jb_str(bi_jbuf_t *jb, const char *s);
void bi_jb_ch(bi_jbuf_t *jb, char c);
void bi_jb_fmt(bi_jbuf_t *jb, const char *fmt, ...);
void bi_jb_json_str(bi_jbuf_t *jb, const char *s);

/* rt_vars.c */
void bi_var_set_num(bi_rt_ctx_t *ctx, const char *name, uint64_t val, const char *str_val);
void bi_var_set_str(bi_rt_ctx_t *ctx, const char *name, const char *val);
const bi_rt_var_t *bi_var_find(const bi_rt_ctx_t *ctx, const char *name);
uint64_t bi_get_num_var(const bi_rt_ctx_t *ctx, const char *name);
uint64_t bi_eval_expr(const bi_rt_ctx_t *ctx, const bi_expr_t *ex);
int bi_match_bytes_cond(const uint8_t *data, size_t len, size_t base_off,
                        size_t byte_off, size_t byte_len,
                        const uint8_t *pat, size_t pat_len);
int bi_eval_cond(const bi_rt_ctx_t *ctx, const bi_cond_t *c);
void bi_render_summary(const bi_rt_ctx_t *ctx, const char *tmpl, char *out, size_t out_size);

/* rt_tree.c */
void bi_rt_node_free(bi_rt_node_t *n);
bi_rt_node_t *bi_rt_node_new(const char *name, const char *layer, const char *source, size_t offset);
void bi_rt_node_add_field(bi_rt_node_t *n, const char *key, const char *label,
                          const char *val, size_t off, size_t len);
void bi_rt_node_add_child(bi_rt_node_t *parent, bi_rt_node_t *child);
void bi_emit_node_json(const bi_rt_node_t *n, bi_jbuf_t *jb);
void bi_flatten_node(const bi_rt_node_t *n, bedins_parsed_t *out);

/* exec.c */
void bi_exec_protocol(bi_rt_ctx_t *ctx, size_t file_idx, size_t proto_idx, bi_rt_node_t *parent);

/* fetch.c */
int bi_execute_fetches(bedins_engine_t *engine,
                       const char *manifest_path,
                       const bi_fetch_t *fetches,
                       size_t fetch_count,
                       char *errbuf,
                       size_t errbuf_size);

/* index.c */
int bi_index_lookup_bytes(const bedins_engine_t *eng,
                          const uint8_t *data,
                          size_t len,
                          size_t base_off,
                          size_t *out_file_idx,
                          size_t *out_proto_idx);
int bi_index_lookup(const bedins_engine_t *eng,
                    const char *key,
                    int is_string,
                    uint64_t num_val,
                    const char *str_val,
                    size_t *out_file_idx,
                    size_t *out_proto_idx);

/* encode.c */
int bi_find_proto_by_id(const bedins_engine_t *eng,
                        uint32_t bedcode_id,
                        size_t *out_file_idx,
                        size_t *out_proto_idx);

#endif /* BEDINS_AST_H */
