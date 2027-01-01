// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bridge_common.h"
#include "bridge_proto.h"

/* Constantes ATT */
#define ATT_OP_ERROR_RSP        0x01
#define ATT_OP_MTU_REQ          0x02
#define ATT_OP_MTU_RSP          0x03
#define ATT_OP_FIND_INFO_REQ    0x04
#define ATT_OP_FIND_INFO_RSP    0x05
#define ATT_OP_READ_BY_TYPE_REQ 0x08
#define ATT_OP_READ_BY_TYPE_RSP 0x09
#define ATT_OP_READ_REQ         0x0A
#define ATT_OP_READ_RSP         0x0B
#define ATT_OP_READ_BLOB_REQ    0x0C
#define ATT_OP_READ_BLOB_RSP    0x0D
#define ATT_OP_READ_BY_GRP_REQ  0x10
#define ATT_OP_READ_BY_GRP_RSP  0x11
#define ATT_OP_WRITE_REQ        0x12
#define ATT_OP_WRITE_RSP        0x13
#define ATT_OP_HANDLE_NTF       0x1B
#define ATT_OP_WRITE_CMD        0x52

#define ATT_ERR_INVALID_HANDLE  0x01
#define ATT_ERR_READ_NOT_PERM   0x02
#define ATT_ERR_WRITE_NOT_PERM  0x03
#define ATT_ERR_REQ_NOT_SUPP    0x06
#define ATT_ERR_ATTR_NOT_FOUND  0x0A
#define ATT_ERR_INVALID_OFFSET  0x07

#define MAX_ATT_MTU             247
#define SESSION_IDLE_MS         (120 * 1000)

/* Handles GATT */
#define H_GAP_SVC      0x0001
#define H_GAP_NAME_D   0x0002
#define H_GAP_NAME_V   0x0003
#define H_GAP_APP_D    0x0004
#define H_GAP_APP_V    0x0005

#define H_TG_SVC       0x0010
#define H_TG_RX_D      0x0011
#define H_TG_RX_V      0x0012
#define H_TG_TX_D      0x0013
#define H_TG_TX_V      0x0014
#define H_TG_TX_CCCD   0x0015
#define H_TG_ST_D      0x0016
#define H_TG_ST_V      0x0017
#define H_TG_ST_CCCD   0x0018

static const uint8_t UUID_RX_LE[16] = {
    0x00, 0x5c, 0x6a, 0x1e, 0x2d, 0x8f, 0x3c, 0x9b,
    0x7a, 0x4e, 0x51, 0x4d, 0x02, 0x00, 0x9a, 0x7b
};
static const uint8_t UUID_TX_LE[16] = {
    0x00, 0x5c, 0x6a, 0x1e, 0x2d, 0x8f, 0x3c, 0x9b,
    0x7a, 0x4e, 0x51, 0x4d, 0x03, 0x00, 0x9a, 0x7b
};
static const uint8_t UUID_ST_LE[16] = {
    0x00, 0x5c, 0x6a, 0x1e, 0x2d, 0x8f, 0x3c, 0x9b,
    0x7a, 0x4e, 0x51, 0x4d, 0x04, 0x00, 0x9a, 0x7b
};

struct tg_sockaddr_l2 {
    sa_family_t l2_family;
    unsigned short l2_psm;
    uint8_t l2_bdaddr[6];
    unsigned short l2_cid;
    uint8_t l2_bdaddr_type;
};

#define TG_SOL_BLUETOOTH    274
#define TG_BT_SECURITY      4
#define TG_BT_SECURITY_LOW  1
struct tg_bt_security { uint8_t level; uint8_t key_size; };

/* État de session et sécurité globale (anti-bruteforce persistant) */
static uint16_t g_mtu = 23;
static uint16_t g_tx_cccd;
static uint16_t g_st_cccd;
static int g_authed;
static int64_t g_last_activity_ms;
static char g_nonce[16] = "00000000";
static char g_dev_name[24] = "TG-G3-BLE";
static char g_last_status_json[224] = "";

static int g_fail_count;
static int64_t g_lockout_until_ms;

static char g_rx_buf[BLE_MAX_FRAME + 1];
static size_t g_rx_len;
static int g_rx_overflow;

static uint16_t get_le16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)((v >> 8) & 0xff); }

static void gen_nonce(void) {
    uint32_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)read(fd, &v, sizeof v);
        close(fd);
    } else {
        v = (uint32_t)ble_mono_ms();
    }
    snprintf(g_nonce, sizeof g_nonce, "%08x", v);
}

static int const_time_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int send_att(int fd, const uint8_t *buf, size_t len) {
    if (fd < 0) return -1;
    for (int tries = 0; tries < 20; tries++) {
        ssize_t w = send(fd, buf, len, MSG_NOSIGNAL);
        if (w == (ssize_t)len) return 0;
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            if (poll(&p, 1, 50) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return -1;
}

static void send_err(int fd, uint8_t req_op, uint16_t handle, uint8_t err) {
    uint8_t rsp[5] = { ATT_OP_ERROR_RSP, req_op, 0, 0, err };
    put_le16(rsp + 2, handle);
    (void)send_att(fd, rsp, sizeof rsp);
}

static void send_ntf_chunked(int fd, uint16_t handle, const char *data, size_t len) {
    size_t max_chunk = (g_mtu > 3) ? (size_t)(g_mtu - 3) : 20;
    size_t off = 0;
    uint8_t pkt[3 + MAX_ATT_MTU];
    pkt[0] = ATT_OP_HANDLE_NTF;
    put_le16(pkt + 1, handle);
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > max_chunk) chunk = max_chunk;
        memcpy(pkt + 3, data + off, chunk);
        if (send_att(fd, pkt, 3 + chunk) < 0) break;
        off += chunk;
    }
}

static void send_tx_json(int fd, const char *json, size_t len) {
    if (fd < 0 || !(g_tx_cccd & 0x0001)) return;
    char stack_buf[512];
    if (len < sizeof stack_buf) {
        if (len) memcpy(stack_buf, json, len);
        stack_buf[len] = '\n';
        send_ntf_chunked(fd, H_TG_TX_V, stack_buf, len + 1);
        return;
    }
    char *dyn = (len < SIZE_MAX) ? malloc(len + 1) : NULL;
    if (!dyn) {
        send_ntf_chunked(fd, H_TG_TX_V, json, len);
        send_ntf_chunked(fd, H_TG_TX_V, "\n", 1);
        return;
    }
    memcpy(dyn, json, len);
    dyn[len] = '\n';
    send_ntf_chunked(fd, H_TG_TX_V, dyn, len + 1);
    free(dyn);
}

static const char *auth_state_str(int64_t now_ms) {
    if (g_lockout_until_ms > now_ms) return "locked_out";
    return g_authed ? "ok" : "none";
}

static int append_telemetry_json(char *out, size_t cap, int pos, const ble_ctx_t *ctx) {
    if (pos < 0 || (size_t)pos >= cap) return -1;
    if (ctx->bat_pct >= 0 && ctx->bat_pct <= 100) {
        int n = snprintf(out + pos, cap - (size_t)pos,
                         ",\"bat\":%d,\"bat_chg\":%d",
                         ctx->bat_pct, ctx->bat_chg ? 1 : 0);
        if (n < 0 || (size_t)n >= cap - (size_t)pos) return -1;
        pos += n;
    }
    if (ctx->store_free_mb >= 0) {
        int n = snprintf(out + pos, cap - (size_t)pos,
                         ",\"store_free_mb\":%d", ctx->store_free_mb);
        if (n < 0 || (size_t)n >= cap - (size_t)pos) return -1;
        pos += n;
        if (ctx->store_tot_mb > 0) {
            n = snprintf(out + pos, cap - (size_t)pos,
                         ",\"store_tot_mb\":%d", ctx->store_tot_mb);
            if (n < 0 || (size_t)n >= cap - (size_t)pos) return -1;
            pos += n;
        }
    }
    if (ctx->ram_free_mb >= 0) {
        int n = snprintf(out + pos, cap - (size_t)pos,
                         ",\"ram_free_mb\":%d", ctx->ram_free_mb);
        if (n < 0 || (size_t)n >= cap - (size_t)pos) return -1;
        pos += n;
    }
    return pos;
}

static size_t build_status_json(char *out, size_t cap, const ble_ctx_t *ctx) {
    int n = snprintf(out, cap,
                     "{\"proto\":%d,\"state\":\"%s\",\"auth\":\"%s\",\"ro\":%s",
                     BLE_PROTO_VERSION,
                     ctx->state ? ctx->state : "ready",
                     auth_state_str(ctx->now_ms),
                     ctx->read_only ? "true" : "false");
    if (n < 0 || (size_t)n >= cap) return 0;
    n = append_telemetry_json(out, cap, n, ctx);
    if (n < 0 || (size_t)n + 1 >= cap) return 0;
    out[n++] = '}';
    out[n] = '\0';
    return (size_t)n;
}

void ble_gatt_update_status(int client_fd, const ble_ctx_t *ctx) {
    char buf[224];
    size_t len = build_status_json(buf, sizeof buf, ctx);
    if (!len) return;
    if (strcmp(buf, g_last_status_json) == 0) return;
    snprintf(g_last_status_json, sizeof g_last_status_json, "%s", buf);
    if (client_fd >= 0 && (g_st_cccd & 0x0001)) {
        send_ntf_chunked(client_fd, H_TG_ST_V, buf, len);
    }
}

void ble_gatt_notify_event(int client_fd, const char *event_json) {
    send_tx_json(client_fd, event_json, strlen(event_json));
}

int ble_gatt_listen(void) {
    int fd = socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, TG_BTPROTO_L2CAP);
    if (fd < 0) {
        ble_logf("E", "L2CAP socket failed: %s", strerror(errno));
        return -1;
    }
    struct tg_bt_security sec = { .level = TG_BT_SECURITY_LOW, .key_size = 0 };
    (void)setsockopt(fd, TG_SOL_BLUETOOTH, TG_BT_SECURITY, &sec, sizeof sec);

    struct tg_sockaddr_l2 addr;
    memset(&addr, 0, sizeof addr);
    addr.l2_family      = AF_BLUETOOTH;
    addr.l2_cid         = TG_ATT_CID;
    addr.l2_bdaddr_type = TG_BDADDR_LE_PUB;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        ble_logf("E", "L2CAP bind ATT_CID failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) < 0) {
        ble_logf("E", "L2CAP listen failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

void ble_gatt_set_dev_name(const char *dev_name) {
    if (dev_name && *dev_name) {
        snprintf(g_dev_name, sizeof g_dev_name, "%s", dev_name);
    }
}

void ble_gatt_session_reset(int client_fd, const char *dev_name) {
    (void)client_fd;
    g_mtu = 23;
    g_tx_cccd = 0;
    g_st_cccd = 0;
    g_authed = 0;
    g_last_activity_ms = ble_mono_ms();
    g_rx_len = 0;
    g_rx_overflow = 0;
    g_last_status_json[0] = '\0';
    ble_gatt_set_dev_name(dev_name);
    gen_nonce();
}

/* ---- Parseur JSON minimal (commandes plates + objet "values") ----------- */

static void js_skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') (*p)++;
}

static int js_parse_str(const char **p, char *out, size_t cap) {
    js_skip_ws(p);
    if (**p != '"') return -1;
    (*p)++;
    size_t n = 0;
    while (**p && **p != '"') {
        char c = *(*p)++;
        if (c == '\\') {
            char e = *(*p)++;
            switch (e) {
            case '"':  c = '"';  break;
            case '\\': c = '\\'; break;
            case '/':  c = '/';  break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            default:   return -1;
            }
        }
        if (n + 1 < cap) out[n++] = c;
    }
    if (**p != '"') return -1;
    (*p)++;
    out[n] = '\0';
    return 0;
}

static int js_parse_scalar(const char **p, char *out, size_t cap) {
    js_skip_ws(p);
    if (**p == '"') return js_parse_str(p, out, cap);
    if (strncmp(*p, "true", 4) == 0)  { *p += 4; snprintf(out, cap, "1"); return 0; }
    if (strncmp(*p, "false", 5) == 0) { *p += 5; snprintf(out, cap, "0"); return 0; }
    if (**p == '-' || isdigit((unsigned char)**p)) {
        size_t n = 0;
        if (**p == '-') { if (n + 1 < cap) out[n++] = *(*p)++; }
        while (isdigit((unsigned char)**p)) {
            if (n + 1 < cap) out[n++] = *(*p)++;
            else (*p)++;
        }
        out[n] = '\0';
        return n > 0 ? 0 : -1;
    }
    return -1;
}

static int js_skip_val(const char **p) {
    js_skip_ws(p);
    if (**p == '"') {
        char tmp[16];
        return js_parse_str(p, tmp, sizeof tmp);
    }
    if (**p == '{' || **p == '[') {
        char close_c = (**p == '{') ? '}' : ']';
        int depth = 1;
        (*p)++;
        while (**p && depth > 0) {
            if (**p == '"') { char tmp[16]; if (js_parse_str(p, tmp, sizeof tmp) < 0) return -1; continue; }
            if (**p == '{' || **p == '[') depth++;
            else if (**p == close_c || **p == '}' || **p == ']') depth--;
            (*p)++;
        }
        return depth == 0 ? 0 : -1;
    }
    while (**p && **p != ',' && **p != '}' && !isspace((unsigned char)**p)) (*p)++;
    return 0;
}

typedef struct {
    int has_id;
    long id;
    char cmd[24];
    char pin[16];
    char mod[64];
    ble_cfg_kv_t kvs[BLE_CFG_MAX_FIELDS];
    size_t n_kvs;
} ble_req_t;

static int parse_req(const char *line, ble_req_t *req) {
    memset(req, 0, sizeof *req);
    const char *p = line;
    js_skip_ws(&p);
    if (*p != '{') return -1;
    p++;
    js_skip_ws(&p);
    if (*p == '}') return -1;

    while (*p) {
        char key[BLE_CFG_KEY];
        if (js_parse_str(&p, key, sizeof key) < 0) return -1;
        js_skip_ws(&p);
        if (*p != ':') return -1;
        p++;
        js_skip_ws(&p);

        if (strcmp(key, "id") == 0) {
            char num[24];
            if (js_parse_scalar(&p, num, sizeof num) < 0) return -1;
            req->id = strtol(num, NULL, 10);
            req->has_id = 1;
        } else if (strcmp(key, "cmd") == 0) {
            if (js_parse_str(&p, req->cmd, sizeof req->cmd) < 0) return -1;
        } else if (strcmp(key, "pin") == 0) {
            if (js_parse_str(&p, req->pin, sizeof req->pin) < 0) return -1;
        } else if (strcmp(key, "mod") == 0) {
            if (js_parse_str(&p, req->mod, sizeof req->mod) < 0) return -1;
        } else if (strcmp(key, "values") == 0) {
            if (*p != '{') return -1;
            p++;
            js_skip_ws(&p);
            while (*p && *p != '}') {
                if (req->n_kvs >= BLE_CFG_MAX_FIELDS) return -1;
                ble_cfg_kv_t *kv = &req->kvs[req->n_kvs++];
                if (js_parse_str(&p, kv->key, sizeof kv->key) < 0) return -1;
                js_skip_ws(&p);
                if (*p != ':') return -1;
                p++;
                if (js_parse_scalar(&p, kv->val, sizeof kv->val) < 0) return -1;
                js_skip_ws(&p);
                if (*p == ',') { p++; js_skip_ws(&p); }
                else if (*p != '}') return -1;
            }
            if (*p != '}') return -1;
            p++;
        } else {
            if (js_skip_val(&p) < 0) return -1;
        }

        js_skip_ws(&p);
        if (*p == ',') { p++; js_skip_ws(&p); continue; }
        if (*p == '}') { p++; js_skip_ws(&p); return *p == '\0' ? 0 : -1; }
        return -1;
    }
    return -1;
}

static void reply_err(int fd, int has_id, long id, const char *err, const char *extra) {
    char buf[192];
    int n;
    if (has_id) {
        n = snprintf(buf, sizeof buf, "{\"id\":%ld,\"ok\":false,\"err\":\"%s\"%s%s}",
                     id, err, extra ? "," : "", extra ? extra : "");
    } else {
        n = snprintf(buf, sizeof buf, "{\"ok\":false,\"err\":\"%s\"%s%s}",
                     err, extra ? "," : "", extra ? extra : "");
    }
    if (n > 0 && (size_t)n < sizeof buf) send_tx_json(fd, buf, (size_t)n);
}

static void dispatch_frame(int fd, const char *line, ble_ctx_t *ctx) {
    ble_req_t req;
    if (parse_req(line, &req) < 0 || !req.cmd[0]) {
        reply_err(fd, 0, 0, "bad_json", NULL);
        return;
    }

    if (strcmp(req.cmd, "hello") == 0) {
        ble_strbuf_t out;
        sb_init(&out);
        sb_printf(&out, "{\"id\":%ld,\"ok\":true,\"proto\":%d,\"name\":",
                  req.id, BLE_PROTO_VERSION);
        sb_json_str(&out, ctx->name ? ctx->name : g_dev_name);
        sb_printf(&out, ",\"state\":\"%s\",\"ro\":%s,\"max_frame\":%d,\"nonce\":\"%s\"}",
                  ctx->state, ctx->read_only ? "true" : "false",
                  BLE_MAX_FRAME, g_nonce);
        if (!out.oom) send_tx_json(fd, out.data, out.len);
        sb_free(&out);
        return;
    }

    if (strcmp(req.cmd, "auth") == 0) {
        if (g_lockout_until_ms > ctx->now_ms) {
            long retry = (long)((g_lockout_until_ms - ctx->now_ms + 999) / 1000);
            char ex[40];
            snprintf(ex, sizeof ex, "\"retry_s\":%ld", retry);
            reply_err(fd, req.has_id, req.id, "locked_out", ex);
            return;
        }
        if (strlen(req.pin) == 4 && const_time_eq(req.pin, ctx->pin)) {
            g_authed = 1;
            g_fail_count = 0;
            g_lockout_until_ms = 0;
            g_last_activity_ms = ctx->now_ms;
            ble_gatt_update_status(fd, ctx);
            char buf[96];
            int n = snprintf(buf, sizeof buf,
                             "{\"id\":%ld,\"ok\":true,\"auth\":\"ok\",\"timeout_s\":%d}",
                             req.id, SESSION_IDLE_MS / 1000);
            if (n > 0) send_tx_json(fd, buf, (size_t)n);
            ble_logf("I", "BLE client authenticated");
            return;
        }
        g_fail_count++;
        if (g_fail_count >= 3) {
            int shift = g_fail_count - 3;
            if (shift > 4) shift = 4;
            int lock_s = 30 << shift;
            if (lock_s > 300) lock_s = 300;
            g_lockout_until_ms = ctx->now_ms + (int64_t)lock_s * 1000;
            ble_gatt_update_status(fd, ctx);
            char ex[40];
            snprintf(ex, sizeof ex, "\"retry_s\":%d", lock_s);
            ble_logf("W", "BLE PIN lockout %ds (%d fails)", lock_s, g_fail_count);
            reply_err(fd, req.has_id, req.id, "locked_out", ex);
            return;
        }
        char ex[40];
        snprintf(ex, sizeof ex, "\"remaining\":%d", 3 - g_fail_count);
        reply_err(fd, req.has_id, req.id, "bad_pin", ex);
        return;
    }

    if (!g_authed) {
        reply_err(fd, req.has_id, req.id, "unauth", NULL);
        return;
    }
    g_last_activity_ms = ctx->now_ms;

    if (strcmp(req.cmd, "ping") == 0) {
        char buf[224];
        int n = snprintf(buf, sizeof buf,
                         "{\"id\":%ld,\"ok\":true,\"state\":\"%s\",\"timeout_s\":%d",
                         req.id, ctx->state ? ctx->state : "ready", SESSION_IDLE_MS / 1000);
        if (n > 0 && (size_t)n < sizeof buf) {
            n = append_telemetry_json(buf, sizeof buf, n, ctx);
            if (n > 0 && (size_t)n + 1 < sizeof buf) {
                buf[n++] = '}';
                buf[n] = '\0';
                send_tx_json(fd, buf, (size_t)n);
            }
        }
        return;
    }

    ble_cfg_schema_t schema;
    if (cfg_schema_load(&schema) < 0) {
        reply_err(fd, req.has_id, req.id, "writer_failed", NULL);
        return;
    }

    ble_strbuf_t out;
    sb_init(&out);
    sb_printf(&out, "{\"id\":%ld,\"ok\":true,", req.id);
    const char *err = "unknown_cmd";
    int rc = -1;

    if (strcmp(req.cmd, "list_mods") == 0) {
        rc = cfg_list_mods_json(&schema, &out);
    } else if (strcmp(req.cmd, "get_schema") == 0) {
        rc = cfg_schema_json(&schema, req.mod, &out);
        if (rc < 0) err = "unknown_mod";
    } else if (strcmp(req.cmd, "get_config") == 0) {
        rc = cfg_get_json(&schema, req.mod, &out, &err);
    } else if (strcmp(req.cmd, "set_config") == 0) {
        rc = cfg_set_json(&schema, req.mod, req.kvs, req.n_kvs,
                          ctx->read_only, &out, &err);
        if (rc == 0) ble_logf("I", "set_config %s (%zu keys)", req.mod, req.n_kvs);
    }

    if (rc == 0 && !out.oom) {
        sb_ch(&out, '}');
        send_tx_json(fd, out.data, out.len);
    } else {
        reply_err(fd, req.has_id, req.id, err, NULL);
    }
    sb_free(&out);
    cfg_schema_free(&schema);
}

static void on_rx_bytes(int fd, const uint8_t *data, size_t len, ble_ctx_t *ctx) {
    for (size_t i = 0; i < len; i++) {
        char c = (char)data[i];
        if (c == '\n') {
            if (g_rx_overflow) {
                reply_err(fd, 0, 0, "frame_too_large", NULL);
                g_rx_overflow = 0;
                g_rx_len = 0;
            } else if (g_rx_len > 0) {
                g_rx_buf[g_rx_len] = '\0';
                dispatch_frame(fd, g_rx_buf, ctx);
                g_rx_len = 0;
            }
            continue;
        }
        if (g_rx_overflow) continue;
        if (g_rx_len >= BLE_MAX_FRAME) {
            g_rx_overflow = 1;
            continue;
        }
        g_rx_buf[g_rx_len++] = c;
    }
}

/* ---- Réponses ATT discovery --------------------------------------------- */

static int attr_uuid(uint16_t h, const uint8_t **u, uint8_t *ulen) {
    static const uint8_t u_prim[2] = { 0x00, 0x28 };
    static const uint8_t u_ch[2]   = { 0x03, 0x28 };
    static const uint8_t u_cccd[2] = { 0x02, 0x29 };
    static const uint8_t u_name[2] = { 0x00, 0x2A };
    static const uint8_t u_app[2]  = { 0x01, 0x2A };
    switch (h) {
    case H_GAP_SVC:    *u = u_prim; *ulen = 2; return 1;
    case H_GAP_NAME_D: *u = u_ch;   *ulen = 2; return 1;
    case H_GAP_NAME_V: *u = u_name; *ulen = 2; return 1;
    case H_GAP_APP_D:  *u = u_ch;   *ulen = 2; return 1;
    case H_GAP_APP_V:  *u = u_app;  *ulen = 2; return 1;
    case H_TG_SVC:     *u = u_prim; *ulen = 2; return 1;
    case H_TG_RX_D:    *u = u_ch;   *ulen = 2; return 1;
    case H_TG_RX_V:    *u = UUID_RX_LE; *ulen = 16; return 1;
    case H_TG_TX_D:    *u = u_ch;   *ulen = 2; return 1;
    case H_TG_TX_V:    *u = UUID_TX_LE; *ulen = 16; return 1;
    case H_TG_TX_CCCD: *u = u_cccd; *ulen = 2; return 1;
    case H_TG_ST_D:    *u = u_ch;   *ulen = 2; return 1;
    case H_TG_ST_V:    *u = UUID_ST_LE; *ulen = 16; return 1;
    case H_TG_ST_CCCD: *u = u_cccd; *ulen = 2; return 1;
    default: return 0;
    }
}

static void handle_find_info(int fd, uint16_t start, uint16_t end) {
    uint8_t rsp[MAX_ATT_MTU];
    size_t pos = 2;
    uint8_t fmt = 0;
    rsp[0] = ATT_OP_FIND_INFO_RSP;

    for (uint16_t h = start; h <= end && h <= H_TG_ST_CCCD; h++) {
        const uint8_t *u = NULL;
        uint8_t ulen = 0;
        if (!attr_uuid(h, &u, &ulen)) continue;
        uint8_t this_fmt = (ulen == 2) ? 0x01 : 0x02;
        if (fmt == 0) fmt = this_fmt;
        else if (fmt != this_fmt) break;
        if (pos + 2 + ulen > g_mtu) break;
        put_le16(rsp + pos, h);
        memcpy(rsp + pos + 2, u, ulen);
        pos += 2 + ulen;
    }
    if (pos == 2) { send_err(fd, ATT_OP_FIND_INFO_REQ, start, ATT_ERR_ATTR_NOT_FOUND); return; }
    rsp[1] = fmt;
    (void)send_att(fd, rsp, pos);
}

static void handle_read_by_grp(int fd, uint16_t start, uint16_t end, const uint8_t *u, size_t ulen) {
    if (ulen != 2 || get_le16(u) != 0x2800) {
        send_err(fd, ATT_OP_READ_BY_GRP_REQ, start, ATT_ERR_ATTR_NOT_FOUND);
        return;
    }
    if (start <= H_GAP_SVC && end >= H_GAP_SVC) {
        uint8_t rsp[8] = { ATT_OP_READ_BY_GRP_RSP, 6, 0,0, 0,0, 0x00, 0x18 };
        put_le16(rsp + 2, H_GAP_SVC);
        put_le16(rsp + 4, H_GAP_APP_V);
        (void)send_att(fd, rsp, sizeof rsp);
        return;
    }
    if (start <= H_TG_SVC && end >= H_TG_SVC) {
        uint8_t rsp[22];
        rsp[0] = ATT_OP_READ_BY_GRP_RSP;
        rsp[1] = 20;
        put_le16(rsp + 2, H_TG_SVC);
        put_le16(rsp + 4, H_TG_ST_CCCD);
        memcpy(rsp + 6, BLE_SVC_UUID_LE, 16);
        (void)send_att(fd, rsp, sizeof rsp);
        return;
    }
    send_err(fd, ATT_OP_READ_BY_GRP_REQ, start, ATT_ERR_ATTR_NOT_FOUND);
}

static void handle_read_by_type(int fd, uint16_t start, uint16_t end, const uint8_t *u, size_t ulen) {
    if (ulen != 2) {
        send_err(fd, ATT_OP_READ_BY_TYPE_REQ, start, ATT_ERR_ATTR_NOT_FOUND);
        return;
    }
    uint16_t want = get_le16(u);
    uint8_t rsp[MAX_ATT_MTU];
    rsp[0] = ATT_OP_READ_BY_TYPE_RSP;

    if (want == 0x2803) {
        struct { uint16_t dh, vh; uint8_t props; const uint8_t *uuid; uint8_t ulen; } defs[] = {
            { H_GAP_NAME_D, H_GAP_NAME_V, 0x02, (const uint8_t *)"\x00\x2a", 2 },
            { H_GAP_APP_D,  H_GAP_APP_V,  0x02, (const uint8_t *)"\x01\x2a", 2 },
            { H_TG_RX_D,    H_TG_RX_V,    0x0C, UUID_RX_LE, 16 },
            { H_TG_TX_D,    H_TG_TX_V,    0x10, UUID_TX_LE, 16 },
            { H_TG_ST_D,    H_TG_ST_V,    0x12, UUID_ST_LE, 16 },
        };
        uint8_t entry_len = 0;
        size_t pos = 2;
        for (size_t i = 0; i < sizeof defs / sizeof defs[0]; i++) {
            if (defs[i].dh < start || defs[i].dh > end) continue;
            uint8_t this_len = (uint8_t)(2 + 1 + 2 + defs[i].ulen);
            if (entry_len == 0) entry_len = this_len;
            else if (entry_len != this_len) break;
            if (pos + this_len > g_mtu) break;
            put_le16(rsp + pos, defs[i].dh);
            rsp[pos + 2] = defs[i].props;
            put_le16(rsp + pos + 3, defs[i].vh);
            memcpy(rsp + pos + 5, defs[i].uuid, defs[i].ulen);
            pos += this_len;
        }
        if (pos == 2) { send_err(fd, ATT_OP_READ_BY_TYPE_REQ, start, ATT_ERR_ATTR_NOT_FOUND); return; }
        rsp[1] = entry_len;
        (void)send_att(fd, rsp, pos);
        return;
    }
    if (want == 0x2A00 && start <= H_GAP_NAME_V && end >= H_GAP_NAME_V) {
        size_t nlen = strlen(g_dev_name);
        if (nlen > (size_t)(g_mtu - 4)) nlen = (size_t)(g_mtu - 4);
        rsp[1] = (uint8_t)(2 + nlen);
        put_le16(rsp + 2, H_GAP_NAME_V);
        memcpy(rsp + 4, g_dev_name, nlen);
        (void)send_att(fd, rsp, 4 + nlen);
        return;
    }
    if (want == 0x2A01 && start <= H_GAP_APP_V && end >= H_GAP_APP_V) {
        rsp[1] = 4;
        put_le16(rsp + 2, H_GAP_APP_V);
        rsp[4] = 0; rsp[5] = 0;
        (void)send_att(fd, rsp, 6);
        return;
    }
    send_err(fd, ATT_OP_READ_BY_TYPE_REQ, start, ATT_ERR_ATTR_NOT_FOUND);
}

static void handle_read_val(int fd, uint8_t op, uint16_t h, uint16_t off, const ble_ctx_t *ctx) {
    char st_json[224];
    uint8_t cccd[2];
    const uint8_t *val = NULL;
    size_t vlen = 0;

    switch (h) {
    case H_GAP_SVC:    val = (const uint8_t *)"\x00\x18"; vlen = 2; break;
    case H_GAP_NAME_V: val = (const uint8_t *)g_dev_name; vlen = strlen(g_dev_name); break;
    case H_GAP_APP_V:  val = (const uint8_t *)"\x00\x00"; vlen = 2; break;
    case H_TG_SVC:     val = BLE_SVC_UUID_LE; vlen = 16; break;
    case H_TG_TX_CCCD: put_le16(cccd, g_tx_cccd); val = cccd; vlen = 2; break;
    case H_TG_ST_CCCD: put_le16(cccd, g_st_cccd); val = cccd; vlen = 2; break;
    case H_TG_ST_V:
        vlen = build_status_json(st_json, sizeof st_json, ctx);
        val = (const uint8_t *)st_json;
        break;
    case H_TG_RX_V:
    case H_TG_TX_V:
        send_err(fd, op, h, ATT_ERR_READ_NOT_PERM);
        return;
    default:
        send_err(fd, op, h, ATT_ERR_INVALID_HANDLE);
        return;
    }
    if (off > vlen) { send_err(fd, op, h, ATT_ERR_INVALID_OFFSET); return; }
    size_t send_len = vlen - off;
    if (send_len > (size_t)(g_mtu - 1)) send_len = (size_t)(g_mtu - 1);
    uint8_t rsp[MAX_ATT_MTU];
    rsp[0] = (op == ATT_OP_READ_BLOB_REQ) ? ATT_OP_READ_BLOB_RSP : ATT_OP_READ_RSP;
    if (send_len) memcpy(rsp + 1, val + off, send_len);
    (void)send_att(fd, rsp, 1 + send_len);
}

int ble_gatt_handle_client(int client_fd, ble_ctx_t *ctx, int *want_disconnect) {
    *want_disconnect = 0;
    uint8_t buf[MAX_ATT_MTU + 16];
    ssize_t n = recv(client_fd, buf, sizeof buf, 0);
    if (n == 0) return -1;
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;

    uint8_t op = buf[0];
    switch (op) {
    case ATT_OP_MTU_REQ:
        if (n >= 3) {
            uint16_t cli = get_le16(buf + 1);
            if (cli < 23) cli = 23;
            if (cli > MAX_ATT_MTU) cli = MAX_ATT_MTU;
            g_mtu = cli;
            uint8_t rsp[3] = { ATT_OP_MTU_RSP, 0, 0 };
            put_le16(rsp + 1, g_mtu);
            (void)send_att(client_fd, rsp, sizeof rsp);
        }
        break;
    case ATT_OP_FIND_INFO_REQ:
        if (n >= 5) handle_find_info(client_fd, get_le16(buf + 1), get_le16(buf + 3));
        break;
    case ATT_OP_READ_BY_GRP_REQ:
        if (n >= 7) handle_read_by_grp(client_fd, get_le16(buf + 1), get_le16(buf + 3), buf + 5, (size_t)(n - 5));
        break;
    case ATT_OP_READ_BY_TYPE_REQ:
        if (n >= 7) handle_read_by_type(client_fd, get_le16(buf + 1), get_le16(buf + 3), buf + 5, (size_t)(n - 5));
        break;
    case ATT_OP_READ_REQ:
        if (n >= 3) handle_read_val(client_fd, op, get_le16(buf + 1), 0, ctx);
        break;
    case ATT_OP_READ_BLOB_REQ:
        if (n >= 5) handle_read_val(client_fd, op, get_le16(buf + 1), get_le16(buf + 3), ctx);
        break;
    case ATT_OP_WRITE_REQ:
    case ATT_OP_WRITE_CMD:
        if (n >= 3) {
            uint16_t h = get_le16(buf + 1);
            const uint8_t *v = buf + 3;
            size_t vl = (size_t)(n - 3);
            if (h == H_TG_TX_CCCD && vl >= 2) {
                g_tx_cccd = get_le16(v);
                if (op == ATT_OP_WRITE_REQ) { uint8_t r = ATT_OP_WRITE_RSP; (void)send_att(client_fd, &r, 1); }
            } else if (h == H_TG_ST_CCCD && vl >= 2) {
                g_st_cccd = get_le16(v);
                if (op == ATT_OP_WRITE_REQ) { uint8_t r = ATT_OP_WRITE_RSP; (void)send_att(client_fd, &r, 1); }
            } else if (h == H_TG_RX_V) {
                if (op == ATT_OP_WRITE_REQ) { uint8_t r = ATT_OP_WRITE_RSP; (void)send_att(client_fd, &r, 1); }
                on_rx_bytes(client_fd, v, vl, ctx);
            } else if (op == ATT_OP_WRITE_REQ) {
                send_err(client_fd, op, h, ATT_ERR_WRITE_NOT_PERM);
            }
        }
        break;
    default:
        send_err(client_fd, op, 0x0000, ATT_ERR_REQ_NOT_SUPP);
        break;
    }
    return 0;
}

void ble_gatt_tick(int client_fd, ble_ctx_t *ctx, int *want_disconnect) {
    *want_disconnect = 0;
    if (client_fd < 0) return;
    if (g_authed && ctx->now_ms - g_last_activity_ms >= SESSION_IDLE_MS) {
        g_authed = 0;
        ble_gatt_notify_event(client_fd, "{\"ev\":\"timeout\"}");
        ble_gatt_update_status(client_fd, ctx);
        ble_logf("I", "BLE session idle timeout");
    }
}
