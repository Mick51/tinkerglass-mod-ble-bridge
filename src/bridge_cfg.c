// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bridge_common.h"

#define SCHEMA_MAX_BYTES (512u * 1024u)
#define CMD_OUT_MAX      (32u * 1024u)
#define RELOAD_HINT      "a changed setting takes effect after a UI reload"

#define sb_lit(sb, lit)  sb_append((sb), (lit), sizeof(lit) - 1)

/* ---- Buffer dynamique --------------------------------------------------- */

void sb_init(ble_strbuf_t *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = 0;
}

void sb_free(ble_strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = 0;
}

static int sb_reserve(ble_strbuf_t *sb, size_t extra) {
    if (sb->oom) return -1;
    if (extra > SIZE_MAX - sb->len - 1) { sb->oom = 1; return -1; }
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return 0;
    size_t ncap = sb->cap ? sb->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) { ncap = need; break; }
        ncap *= 2;
    }
    char *p = realloc(sb->data, ncap);
    if (!p) { sb->oom = 1; return -1; }
    sb->data = p;
    sb->cap = ncap;
    return 0;
}

int sb_append(ble_strbuf_t *sb, const char *s, size_t n) {
    if (sb_reserve(sb, n) < 0) return -1;
    if (n) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

int sb_ch(ble_strbuf_t *sb, char c) {
    return sb_append(sb, &c, 1);
}

int sb_printf(ble_strbuf_t *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0 || sb_reserve(sb, (size_t)need) < 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(sb->data + sb->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
    return 0;
}

int sb_json_str(ble_strbuf_t *sb, const char *s) {
    if (!s) s = "";
    if (sb_ch(sb, '"') < 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"':  if (sb_lit(sb, "\\\"") < 0) return -1; break;
        case '\\': if (sb_lit(sb, "\\\\") < 0) return -1; break;
        case '\b': if (sb_lit(sb, "\\b")  < 0) return -1; break;
        case '\f': if (sb_lit(sb, "\\f")  < 0) return -1; break;
        case '\n': if (sb_lit(sb, "\\n")  < 0) return -1; break;
        case '\r': if (sb_lit(sb, "\\r")  < 0) return -1; break;
        case '\t': if (sb_lit(sb, "\\t")  < 0) return -1; break;
        default:
            if (*p < 0x20) {
                if (sb_printf(sb, "\\u%04x", *p) < 0) return -1;
            } else {
                if (sb_ch(sb, (char)*p) < 0) return -1;
            }
            break;
        }
    }
    return sb_ch(sb, '"');
}

/* ---- Helpers ------------------------------------------------------------ */

static void copy_str(char *dst, size_t n, const char *src) {
    size_t l = strlen(src);
    if (l >= n) l = n - 1;
    memcpy(dst, src, l);
    dst[l] = '\0';
}

/* Autorise [a-z0-9_.] avec '.' uniquement à l'intérieur (pas en début/fin ni '..') */
static int valid_ident(const char *s, size_t max_len) {
    size_t l = strlen(s);
    if (!l || l > max_len || !islower((unsigned char)s[0])) return 0;
    if (s[l - 1] == '.') return 0;
    for (size_t i = 0; i < l; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '.') {
            if (i == 0 || s[i - 1] == '.') return 0;
            continue;
        }
        if (!islower(c) && !isdigit(c) && c != '_') return 0;
    }
    return 1;
}

static int is_self_protected(const char *mod, const char *key) {
    return strcmp(mod, BLE_MOD_ID) == 0 &&
           (strcmp(key, "pin") == 0 || strcmp(key, "read_only") == 0);
}

static ble_cfg_field_t *schema_find_mut(ble_cfg_schema_t *s,
                                        const char *mod, const char *key) {
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->items[i].mod, mod) == 0 &&
            strcmp(s->items[i].key, key) == 0) {
            return &s->items[i];
        }
    }
    return NULL;
}

const ble_cfg_field_t *cfg_field_find(const ble_cfg_schema_t *s,
                                      const char *mod, const char *key) {
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->items[i].mod, mod) == 0 &&
            strcmp(s->items[i].key, key) == 0) {
            return &s->items[i];
        }
    }
    return NULL;
}

static int mod_exists(const ble_cfg_schema_t *s, const char *mod) {
    for (size_t i = 0; i < s->count; i++) {
        if (strcmp(s->items[i].mod, mod) == 0) return 1;
    }
    return 0;
}

/* ---- Lecture du schéma TSV (/vendor/tinkerglass/current/settings) ------- */

static char *read_entire_file(const char *path, size_t max_bytes, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    size_t cap = (size_t)st.st_size;
    char *buf = malloc(cap + 1);
    if (!buf) { close(fd); return NULL; }
    size_t used = 0;
    while (used < cap) {
        ssize_t r = read(fd, buf + used, cap - used);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        used += (size_t)r;
    }
    close(fd);
    buf[used] = '\0';
    if (out_len) *out_len = used;
    return buf;
}

void cfg_schema_free(ble_cfg_schema_t *s) {
    free(s->items);
    s->items = NULL;
    s->count = 0;
    s->cap = 0;
}

int cfg_schema_load(ble_cfg_schema_t *s) {
    memset(s, 0, sizeof *s);
    size_t len = 0;
    char *buf = read_entire_file(BLE_SETTINGS_FILE, SCHEMA_MAX_BYTES, &len);
    if (!buf) return -1;

    /* Passe 1 : déclarations des champs (restaure '\t', '\r' et '\n' pour la passe 2) */
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        size_t ll = strlen(line);
        char *cr = NULL;
        if (ll && line[ll - 1] == '\r') {
            cr = &line[ll - 1];
            *cr = '\0';
        }

        char *t[6] = { 0 };
        char *tabs[5] = { 0 };
        int nf = 0, nt = 0;
        for (char *p = line; p && nf < 6; ) {
            t[nf++] = p;
            if (nf >= 6) break;
            char *tab = strchr(p, '\t');
            if (tab) {
                *tab = '\0';
                tabs[nt++] = tab;
            }
            p = tab ? tab + 1 : NULL;
        }
        if (nf >= 5 && (!strcmp(t[0], "bool") || !strcmp(t[0], "int") ||
                        !strcmp(t[0], "enum") || !strcmp(t[0], "string"))) {
            if (s->count == s->cap) {
                size_t ncap = s->cap ? s->cap * 2 : 64;
                ble_cfg_field_t *ni = realloc(s->items, ncap * sizeof *ni);
                if (!ni) { free(buf); cfg_schema_free(s); return -1; }
                s->items = ni;
                s->cap = ncap;
            }
            ble_cfg_field_t *f = &s->items[s->count++];
            memset(f, 0, sizeof *f);
            copy_str(f->type,  sizeof f->type,  t[0]);
            copy_str(f->mod,   sizeof f->mod,   t[1]);
            copy_str(f->key,   sizeof f->key,   t[2]);
            copy_str(f->def,   sizeof f->def,   t[3]);
            copy_str(f->label, sizeof f->label, t[4]);
            if (nf >= 6) copy_str(f->opts, sizeof f->opts, t[5]);
        }
        for (int i = 0; i < nt; i++) *tabs[i] = '\t';
        if (cr) *cr = '\r';
        if (nl) *nl = '\n';
        line = nl ? nl + 1 : NULL;
    }

    /* Passe 2 : attributs live / secret (quel que soit l'ordre des lignes) */
    line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        size_t ll = strlen(line);
        if (ll && line[ll - 1] == '\r') line[ll - 1] = '\0';

        char *t[3] = { 0 };
        int nf = 0;
        for (char *p = line; p && nf < 3; ) {
            t[nf++] = p;
            if (nf >= 3) break;
            char *tab = strchr(p, '\t');
            if (tab) *tab = '\0';
            p = tab ? tab + 1 : NULL;
        }
        if (nf >= 3 && (!strcmp(t[0], "live") || !strcmp(t[0], "secret"))) {
            ble_cfg_field_t *f = schema_find_mut(s, t[1], t[2]);
            if (f) {
                if (!strcmp(t[0], "live"))   f->live = 1;
                if (!strcmp(t[0], "secret")) f->secret = 1;
            }
        }
        line = nl ? nl + 1 : NULL;
    }

    free(buf);
    return 0;
}

/* ---- Exécution sûre de /vendor/tinkerglass/current/bin/tgd config ------- */

static int read_fd_into(int fd, ble_strbuf_t *sb, size_t max_bytes) {
    char tmp[1024];
    ssize_t r = read(fd, tmp, sizeof tmp);
    if (r < 0) return (errno == EINTR || errno == EAGAIN) ? 1 : 0;
    if (r == 0) return 0;
    if (sb->len + (size_t)r <= max_bytes) sb_append(sb, tmp, (size_t)r);
    return 1;
}

static int run_tgd(char *const argv[], ble_strbuf_t *out, ble_strbuf_t *err) {
    int op[2], ep[2];
    if (pipe(op) < 0) return -1;
    if (pipe(ep) < 0) { close(op[0]); close(op[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(op[0]); close(op[1]);
        close(ep[0]); close(ep[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(op[1], STDOUT_FILENO);
        dup2(ep[1], STDERR_FILENO);
        close(op[0]); close(op[1]);
        close(ep[0]); close(ep[1]);
        execv(BLE_TGD_BIN, argv);
        _exit(127);
    }
    close(op[1]);
    close(ep[1]);

    struct pollfd pfds[2] = {
        { .fd = op[0], .events = POLLIN },
        { .fd = ep[0], .events = POLLIN }
    };
    int open_n = 2;
    while (open_n > 0) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].fd >= 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            if (!read_fd_into(pfds[0].fd, out, CMD_OUT_MAX)) {
                close(pfds[0].fd);
                pfds[0].fd = -1;
                open_n--;
            }
        }
        if (pfds[1].fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            if (!read_fd_into(pfds[1].fd, err, 4096)) {
                close(pfds[1].fd);
                pfds[1].fd = -1;
                open_n--;
            }
        }
    }
    if (pfds[0].fd >= 0) close(pfds[0].fd);
    if (pfds[1].fd >= 0) close(pfds[1].fd);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Extrait la valeur de `key=` dans la sortie stdout de `tgd config` */
static int find_kv_line(const char *text, const char *key, char *out, size_t n) {
    if (!text) return 0;
    size_t kl = strlen(key);
    for (const char *l = text; *l; ) {
        const char *nl = strchr(l, '\n');
        size_t len = nl ? (size_t)(nl - l) : strlen(l);
        if (len && l[len - 1] == '\r') len--;
        if (len > kl && strncmp(l, key, kl) == 0 && l[kl] == '=') {
            size_t vl = len - kl - 1;
            if (vl >= n) vl = n - 1;
            memcpy(out, l + kl + 1, vl);
            out[vl] = '\0';
            return 1;
        }
        l = nl ? nl + 1 : l + len;
    }
    return 0;
}

/* ---- Sérialisation JSON pour le protocole BLE --------------------------- */

int cfg_list_mods_json(const ble_cfg_schema_t *s, ble_strbuf_t *out) {
    sb_lit(out, "\"mods\":[");
    int first = 1;
    for (size_t i = 0; i < s->count; i++) {
        int seen = 0;
        for (size_t j = 0; j < i; j++) {
            if (!strcmp(s->items[j].mod, s->items[i].mod)) { seen = 1; break; }
        }
        if (seen) continue;
        size_t fields = 0;
        int has_secrets = 0;
        for (size_t j = 0; j < s->count; j++) {
            if (!strcmp(s->items[j].mod, s->items[i].mod)) {
                fields++;
                if (s->items[j].secret) has_secrets = 1;
            }
        }
        if (!first) sb_ch(out, ',');
        first = 0;
        sb_lit(out, "{\"id\":");
        sb_json_str(out, s->items[i].mod);
        sb_printf(out, ",\"fields\":%zu,\"has_secrets\":%s}",
                  fields, has_secrets ? "true" : "false");
    }
    sb_ch(out, ']');
    return out->oom ? -1 : 0;
}

int cfg_schema_json(const ble_cfg_schema_t *s, const char *mod, ble_strbuf_t *out) {
    if (!valid_ident(mod, 63) || !mod_exists(s, mod)) return -1;
    sb_lit(out, "\"mod\":");
    sb_json_str(out, mod);
    sb_lit(out, ",\"fields\":[");
    int first = 1;
    for (size_t i = 0; i < s->count; i++) {
        const ble_cfg_field_t *f = &s->items[i];
        if (strcmp(f->mod, mod) != 0) continue;
        if (!first) sb_ch(out, ',');
        first = 0;
        sb_lit(out, "{\"key\":");
        sb_json_str(out, f->key);
        sb_lit(out, ",\"type\":");
        sb_json_str(out, f->type);
        sb_lit(out, ",\"label\":");
        sb_json_str(out, f->label);
        if (!f->secret) {
            sb_lit(out, ",\"def\":");
            sb_json_str(out, f->def);
        }
        if (!strcmp(f->type, "enum") && f->opts[0]) {
            sb_lit(out, ",\"opts\":[");
            const char *p = f->opts;
            int ofirst = 1;
            while (*p) {
                const char *bar = strchr(p, '|');
                size_t l = bar ? (size_t)(bar - p) : strlen(p);
                char item[BLE_CFG_VALUE];
                if (l >= sizeof item) l = sizeof item - 1;
                memcpy(item, p, l);
                item[l] = '\0';
                if (!ofirst) sb_ch(out, ',');
                ofirst = 0;
                sb_json_str(out, item);
                p = bar ? bar + 1 : p + l;
            }
            sb_ch(out, ']');
        } else if (!strcmp(f->type, "int") && f->opts[0]) {
            /* Format tgc.h : "min|max|step[|unit]" */
            char copy[BLE_CFG_OPTS];
            copy_str(copy, sizeof copy, f->opts);
            char *parts[4] = { 0 };
            int np = 0;
            for (char *p = copy; p && np < 4; ) {
                parts[np++] = p;
                char *bar = strchr(p, '|');
                if (bar) *bar = '\0';
                p = bar ? bar + 1 : NULL;
            }
            int mn = (np >= 1) ? atoi(parts[0]) : 0;
            int mx = (np >= 2) ? atoi(parts[1]) : 100;
            int st = (np >= 3) ? atoi(parts[2]) : 1;
            if (st <= 0) st = 1;
            const char *unit = (np >= 4) ? parts[3] : "";
            sb_printf(out, ",\"opts\":{\"min\":%d,\"max\":%d,\"step\":%d,\"unit\":",
                      mn, mx, st);
            sb_json_str(out, unit);
            sb_ch(out, '}');
        }
        sb_printf(out, ",\"live\":%s,\"secret\":%s}",
                  f->live ? "true" : "false", f->secret ? "true" : "false");
    }
    sb_ch(out, ']');
    return out->oom ? -1 : 0;
}

int cfg_get_json(const ble_cfg_schema_t *s, const char *mod,
                 ble_strbuf_t *out, const char **err_code) {
    if (!valid_ident(mod, 63) || !mod_exists(s, mod)) {
        *err_code = "unknown_mod";
        return -1;
    }
    ble_strbuf_t so, se;
    sb_init(&so);
    sb_init(&se);
    char *argv[] = { "tgd", "config", "get", (char *)mod, NULL };
    int rc = run_tgd(argv, &so, &se);
    if (rc != 0) {
        sb_free(&so);
        sb_free(&se);
        *err_code = "writer_failed";
        return -1;
    }

    sb_lit(out, "\"mod\":");
    sb_json_str(out, mod);
    sb_lit(out, ",\"values\":{");
    int vfirst = 1;
    for (size_t i = 0; i < s->count; i++) {
        const ble_cfg_field_t *f = &s->items[i];
        if (strcmp(f->mod, mod) != 0 || f->secret) continue;
        char val[BLE_CFG_VALUE];
        if (!find_kv_line(so.data, f->key, val, sizeof val))
            copy_str(val, sizeof val, f->def);
        if (!vfirst) sb_ch(out, ',');
        vfirst = 0;
        sb_json_str(out, f->key);
        sb_ch(out, ':');
        sb_json_str(out, val);
    }
    sb_lit(out, "},\"redacted\":[");
    int rfirst = 1;
    for (size_t i = 0; i < s->count; i++) {
        const ble_cfg_field_t *f = &s->items[i];
        if (strcmp(f->mod, mod) != 0 || !f->secret) continue;
        if (!rfirst) sb_ch(out, ',');
        rfirst = 0;
        sb_json_str(out, f->key);
    }
    sb_ch(out, ']');
    sb_free(&so);
    sb_free(&se);
    return out->oom ? -1 : 0;
}

int cfg_set_json(const ble_cfg_schema_t *s, const char *mod,
                 const ble_cfg_kv_t *kvs, size_t n, int read_only,
                 ble_strbuf_t *out, const char **err_code) {
    if (read_only) { *err_code = "read_only"; return -1; }
    if (!valid_ident(mod, 63) || !mod_exists(s, mod)) {
        *err_code = "unknown_mod";
        return -1;
    }
    if (n == 0 || n > BLE_CFG_MAX_FIELDS) {
        *err_code = "bad_value";
        return -1;
    }

    char kvbuf[BLE_CFG_MAX_FIELDS][BLE_CFG_KEY + BLE_CFG_VALUE + 2];
    char *argv[BLE_CFG_MAX_FIELDS + 5];
    argv[0] = "tgd";
    argv[1] = "config";
    argv[2] = "set";
    argv[3] = (char *)mod;

    for (size_t i = 0; i < n; i++) {
        const ble_cfg_field_t *f = cfg_field_find(s, mod, kvs[i].key);
        if (!f) { *err_code = "unknown_key"; return -1; }
        if (f->secret) { *err_code = "secret_forbidden"; return -1; }
        if (is_self_protected(mod, kvs[i].key)) {
            *err_code = "self_protected";
            return -1;
        }
        if (strpbrk(kvs[i].val, "\r\n") != NULL) {
            *err_code = "bad_value";
            return -1;
        }
        snprintf(kvbuf[i], sizeof kvbuf[i], "%s=%s", kvs[i].key, kvs[i].val);
        argv[4 + i] = kvbuf[i];
    }
    argv[4 + n] = NULL;

    ble_strbuf_t so, se;
    sb_init(&so);
    sb_init(&se);
    int rc = run_tgd(argv, &so, &se);
    if (rc != 0) {
        sb_free(&so);
        sb_free(&se);
        *err_code = "writer_failed";
        return -1;
    }

    int reload = (so.data && strstr(so.data, RELOAD_HINT) != NULL);
    sb_lit(out, "\"mod\":");
    sb_json_str(out, mod);
    sb_printf(out, ",\"reload\":%s,\"applied\":{", reload ? "true" : "false");
    for (size_t i = 0; i < n; i++) {
        char val[BLE_CFG_VALUE];
        if (!find_kv_line(so.data, kvs[i].key, val, sizeof val))
            copy_str(val, sizeof val, kvs[i].val);
        if (i > 0) sb_ch(out, ',');
        sb_json_str(out, kvs[i].key);
        sb_ch(out, ':');
        sb_json_str(out, val);
    }
    sb_ch(out, '}');
    sb_free(&so);
    sb_free(&se);
    return out->oom ? -1 : 0;
}
