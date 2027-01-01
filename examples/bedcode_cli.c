#include "bedins.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_input(const char *s, uint8_t **out, size_t *out_len) {
    size_t cap = strlen(s) / 2 + 1;
    uint8_t *buf = malloc(cap);
    if (buf == NULL) return -1;

    size_t n = 0;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    while (*p != '\0') {
        if (*p == ' ' || *p == ':' || *p == '-' || *p == '\t' || *p == '\n') {
            p++;
            continue;
        }
        int hi = hex_val(*p++);
        if (hi < 0 || *p == '\0') {
            free(buf);
            return -1;
        }
        int lo = hex_val(*p++);
        if (lo < 0) {
            free(buf);
            return -1;
        }
        buf[n++] = (uint8_t)((hi << 4) | lo);
    }

    *out = buf;
    *out_len = n;
    return (n > 0) ? 0 : -1;
}

static int load_path(bedins_engine_t *eng, const char *path, char *errbuf, size_t errbuf_size) {
    struct stat st;
    if (stat(path, &st) != 0) {
        snprintf(errbuf, errbuf_size, "path not found: '%s'", path);
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        return bedins_add_dir(eng, path, errbuf, errbuf_size);
    }
    return (bedins_add_file(eng, path, errbuf, errbuf_size) == 0) ? 1 : -1;
}

static void print_usage(const char *prog) {
    printf("bedcode — Declarative .bedins Packet Dissector CLI\n\n"
           "Usage:\n"
           "  %s index <path...> [--dir DIR] [--no-fetch]     Load & display dispatch index table\n"
           "  %s validate <path...> [--no-fetch]              Validate .bedins files/directories\n"
           "  %s sync <manifest.bedins...> [--dir DIR]        Execute download/save/sync directives\n"
           "  %s parse <hex> --rules <path...> [--link NAME]  Decode hex packet to nested JSON\n"
           "\n"
           "Examples:\n"
           "  %s index bedins_lib\n"
           "  %s validate bedins_lib custom.bedins\n"
           "  %s sync manifest.bedins --dir bedins_lib\n"
           "  %s parse 0000000000001111111111110806... --rules bedins_lib --link EN10MB\n",
           prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "help") == 0) {
        print_usage(argv[0]);
        return (argc < 2) ? 1 : 0;
    }

    const char *cmd = argv[1];
    char errbuf[256];
    bedins_engine_t *eng = bedins_create();
    if (eng == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return 1;
    }

    if (strcmp(cmd, "index") == 0 || strcmp(cmd, "validate") == 0 || strcmp(cmd, "sync") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Error: specify at least one .bedins file or directory.\n");
            bedins_destroy(eng);
            return 1;
        }
        if (strcmp(cmd, "sync") == 0) {
            bedins_set_base_dir(eng, "bedins_lib");
        }
        /* First pass: apply option flags regardless of argument order. */
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
                bedins_set_base_dir(eng, argv[++i]);
            } else if (strcmp(argv[i], "--no-fetch") == 0) {
                bedins_set_fetch_enabled(eng, 0);
            }
        }
        /* Second pass: load all positional file/directory arguments. */
        int total_files = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
                i++;
                continue;
            }
            if (strcmp(argv[i], "--no-fetch") == 0) {
                continue;
            }
            int n = load_path(eng, argv[i], errbuf, sizeof(errbuf));
            if (n < 0) {
                fprintf(stderr, "Error: %s\n", errbuf);
                bedins_destroy(eng);
                return 1;
            }
            total_files += n;
        }

        printf("Loaded %d file(s), %zu index rule(s), %zu downloaded.\n",
               total_files, bedins_index_count(eng), bedins_fetched_count(eng));
        if (strcmp(cmd, "index") == 0 || strcmp(cmd, "sync") == 0) {
            for (size_t i = 0; i < bedins_index_count(eng); i++) {
                char cond[96], proto[48], file[256];
                bedins_index_entry_info(eng, i, cond, sizeof(cond),
                                        proto, sizeof(proto), file, sizeof(file));
                uint32_t bid = bedins_index_entry_id(eng, i);
                printf("  [%2zu] id=%-4u %-26s -> %-10s (%s)\n", i, (unsigned)bid, cond, proto, file);
            }
        } else {
            printf("All .bedins files are valid.\n");
        }
        bedins_destroy(eng);
        return 0;
    }

    if (strcmp(cmd, "parse") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Error: missing hex packet string.\n");
            bedins_destroy(eng);
            return 1;
        }
        const char *hex_str = argv[2];
        const char *link_name = "EN10MB";
        int rules_loaded = 0;

        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--link") == 0 && i + 1 < argc) {
                link_name = argv[++i];
            } else if (strcmp(argv[i], "--rules") == 0 || strcmp(argv[i], "-r") == 0) {
                while (i + 1 < argc && argv[i + 1][0] != '-') {
                    int n = load_path(eng, argv[++i], errbuf, sizeof(errbuf));
                    if (n < 0) {
                        fprintf(stderr, "Error: %s\n", errbuf);
                        bedins_destroy(eng);
                        return 1;
                    }
                    rules_loaded += n;
                }
            } else {
                int n = load_path(eng, argv[i], errbuf, sizeof(errbuf));
                if (n < 0) {
                    fprintf(stderr, "Error: %s\n", errbuf);
                    bedins_destroy(eng);
                    return 1;
                }
                rules_loaded += n;
            }
        }

        if (rules_loaded == 0) {
            int n = load_path(eng, "bedins_lib", errbuf, sizeof(errbuf));
            if (n < 0) {
                fprintf(stderr, "Error: no --rules given and default 'bedins_lib' failed: %s\n", errbuf);
                bedins_destroy(eng);
                return 1;
            }
        }

        uint8_t *raw = NULL;
        size_t raw_len = 0;
        if (parse_hex_input(hex_str, &raw, &raw_len) != 0) {
            fprintf(stderr, "Error: invalid hex packet data.\n");
            bedins_destroy(eng);
            return 1;
        }

        char *json = NULL;
        if (bedins_parse_to_json(eng, raw, raw_len, link_name, &json, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "Error parsing packet: %s\n", errbuf);
            free(raw);
            bedins_destroy(eng);
            return 1;
        }

        printf("%s\n", json);
        free(json);
        free(raw);
        bedins_destroy(eng);
        return 0;
    }

    fprintf(stderr, "Error: unknown command '%s'.\n", cmd);
    print_usage(argv[0]);
    bedins_destroy(eng);
    return 1;
}
