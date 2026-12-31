#ifndef BEDINS_AST_H
#define BEDINS_AST_H

#include "bedins.h"

#define BI_IDENT_LEN  48
#define BI_LABEL_LEN  64
#define BI_PATH_LEN   256
#define BI_URL_LEN    512
#define BI_TMPL_LEN   192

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

#define BI_PAT_MAX 16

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

    /* For FIELD */
    char name[BI_IDENT_LEN];
    char label[BI_LABEL_LEN];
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

typedef struct bi_protocol {
    uint32_t id;                  /* Numeric bedcode-id (0 if unset) */
    char name[BI_IDENT_LEN];
    char layer[BI_IDENT_LEN];
    int big_endian;               /* 1 = big (default), 0 = little */
    char summary_tmpl[BI_TMPL_LEN];
    bi_cond_t *whens;
    size_t when_count;
    bi_block_t body;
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

/* Parser (bedins_parse.c) */
int bi_parse_file(const char *path, bi_file_t *out_file, char *errbuf, size_t errbuf_size);
void bi_free_file(bi_file_t *file);
void bi_free_block(bi_block_t *blk);

#endif /* BEDINS_AST_H */
