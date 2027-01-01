#include "bedins_ast.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int is_valid_fetch_url(const char *url) {
    if (url == NULL) return 0;
    size_t len = strlen(url);
    if (len < 10 || len >= BI_URL_LEN) return 0;
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        return 0;
    }
    const char *host = (url[4] == 's') ? (url + 8) : (url + 7);
    if (*host == '\0' || *host == '/' || *host == '?') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int is_valid_fetch_dest(const char *dest) {
    if (dest == NULL) return 0;
    size_t len = strlen(dest);
    if (len <= 7 || len >= BI_PATH_LEN) return 0;
    if (dest[0] == '/' || dest[0] == '-' || dest[0] == '\\') return 0;
    if (strcmp(dest + len - 7, ".bedins") != 0) return 0;

    const char *seg_start = dest;
    for (size_t i = 0; i <= len; i++) {
        char c = dest[i];
        if (c == '/' || c == '\0') {
            size_t slen = (size_t)((dest + i) - seg_start);
            if (slen == 0) return 0; /* empty segment or trailing slash */
            if (slen == 1 && seg_start[0] == '.') return 0;
            if (slen == 2 && seg_start[0] == '.' && seg_start[1] == '.') return 0;
            seg_start = dest + i + 1;
            continue;
        }
        unsigned char uc = (unsigned char)c;
        if (!((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
              (uc >= '0' && uc <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int mkdir_p(const char *dir_path) {
    if (dir_path == NULL || dir_path[0] == '\0') return 0;
    char tmp[BI_PATH_LEN * 2];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir_path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;

    size_t start = (tmp[0] == '/') ? 1 : 0;
    for (char *p = tmp + start; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int mkdir_p_parent(const char *file_path) {
    char parent[BI_PATH_LEN * 2];
    int n = snprintf(parent, sizeof(parent), "%s", file_path);
    if (n < 0 || (size_t)n >= sizeof(parent)) return -1;
    char *slash = strrchr(parent, '/');
    if (slash == NULL) return 0;
    if (slash == parent) return 0;
    *slash = '\0';
    return mkdir_p(parent);
}

static void dirname_into(const char *path, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) return;
    if (path == NULL || path[0] == '\0') {
        snprintf(out, out_size, ".");
        return;
    }
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        snprintf(out, out_size, ".");
        return;
    }
    size_t len = (size_t)(slash - path);
    if (len == 0) {
        snprintf(out, out_size, "/");
        return;
    }
    if (len >= out_size) len = out_size - 1;
    memcpy(out, path, len);
    out[len] = '\0';
}

static int file_already_loaded(const bedins_engine_t *engine, const char *path) {
    for (size_t i = 0; i < engine->file_count; i++) {
        if (strcmp(engine->files[i].path, path) == 0) {
            return 1;
        }
    }
    return 0;
}

static int download_file_atomic(const char *url,
                                const char *dest_path,
                                char *errbuf,
                                size_t errbuf_size) {
    if (mkdir_p_parent(dest_path) != 0) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to create parent directory for '%s': %s",
                     dest_path, strerror(errno));
        }
        return -1;
    }

    char tmp_path[BI_PATH_LEN * 2 + 32];
    int tw = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", dest_path, (long)getpid());
    if (tw < 0 || (size_t)tw >= sizeof(tmp_path)) {
        if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "destination path too long");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "fork failed for download: %s", strerror(errno));
        }
        return -1;
    }
    if (pid == 0) {
        /* Execute curl directly without a shell; restrict protocols to http/https only. */
        char *args[] = {
            "curl",
            "-fsSL",
            "--max-time", "30",
            "--max-filesize", "4194304",
            "--proto", "=http,https",
            "--output", tmp_path,
            "--",
            (char *)url,
            NULL
        };
        execvp("curl", args);
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            unlink(tmp_path);
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "waitpid failed");
            return -1;
        }
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            if (code == 127) {
                snprintf(errbuf, errbuf_size, "'curl' is not installed (required for .bedins download)");
            } else {
                snprintf(errbuf, errbuf_size, "failed to download '%s' (curl exit %d)", url, code);
            }
        }
        return -1;
    }

    struct stat st;
    if (stat(tmp_path, &st) != 0 || st.st_size <= 0) {
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "downloaded file from '%s' is empty", url);
        }
        return -1;
    }

    if (rename(tmp_path, dest_path) != 0) {
        unlink(tmp_path);
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "failed to save '%s': %s", dest_path, strerror(errno));
        }
        return -1;
    }

    return 0;
}

int bi_execute_fetches(bedins_engine_t *engine,
                       const char *manifest_path,
                       const bi_fetch_t *fetches,
                       size_t fetch_count,
                       char *errbuf,
                       size_t errbuf_size) {
    if (fetch_count == 0) return 0;

    /* Always validate all fetch directives up front (even if fetch execution is disabled). */
    for (size_t i = 0; i < fetch_count; i++) {
        if (!is_valid_fetch_url(fetches[i].url)) {
            if (errbuf && errbuf_size > 0) {
                snprintf(errbuf, errbuf_size, "%s: invalid download URL '%s' (http:// or https:// only)",
                         manifest_path, fetches[i].url);
            }
            return -1;
        }
        if (!is_valid_fetch_dest(fetches[i].dest)) {
            if (errbuf && errbuf_size > 0) {
                snprintf(errbuf, errbuf_size,
                         "%s: invalid save path '%s' (must be safe relative *.bedins path)",
                         manifest_path, fetches[i].dest);
            }
            return -1;
        }
    }

    if (!engine->fetch_enabled) return 0;
    if (engine->fetch_depth >= BI_MAX_FETCH_DEPTH) {
        if (errbuf && errbuf_size > 0) {
            snprintf(errbuf, errbuf_size, "%s: max nested download depth (%d) exceeded",
                     manifest_path, BI_MAX_FETCH_DEPTH);
        }
        return -1;
    }

    char base[BI_PATH_LEN];
    if (engine->base_dir[0] != '\0') {
        snprintf(base, sizeof(base), "%s", engine->base_dir);
    } else {
        dirname_into(manifest_path, base, sizeof(base));
    }

    for (size_t i = 0; i < fetch_count; i++) {
        char full_dest[BI_PATH_LEN * 2];
        int w = snprintf(full_dest, sizeof(full_dest), "%s/%s", base, fetches[i].dest);
        if (w < 0 || (size_t)w >= sizeof(full_dest)) {
            if (errbuf && errbuf_size > 0) snprintf(errbuf, errbuf_size, "destination path too long");
            return -1;
        }

        if (download_file_atomic(fetches[i].url, full_dest, errbuf, errbuf_size) != 0) {
            return -1;
        }
        engine->fetched_count++;

        if (fetches[i].do_sync && !file_already_loaded(engine, full_dest)) {
            engine->fetch_depth++;
            int rc = bedins_add_file(engine, full_dest, errbuf, errbuf_size);
            engine->fetch_depth--;
            if (rc != 0) {
                return -1;
            }
        }
    }
    return 0;
}
