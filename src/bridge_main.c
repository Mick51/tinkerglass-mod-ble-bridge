// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bridge_common.h"
#include "bridge_proto.h"

#define BLE_PID_FILE     BLE_RUN_DIR "/ble.pid"
#define BLE_LOCK_FILE          BLE_RUN_DIR "/ble.lock"
#define BLE_CTL_LOCK_FILE      BLE_RUN_DIR "/ble.ctl.lock"
#define BLE_STATUS_FILE        BLE_RUN_DIR "/status"
#define BLE_HCIATTACH_PID_FILE BLE_RUN_DIR "/hciattach.pid"
#define BLE_RFKILL_FLAG_FILE   BLE_RUN_DIR "/rfkill.flag"
#define BLE_CONF_FILE          TG_PATH_CONFIG "/" BLE_MOD_ID ".conf"
#define BLE_ANALOG_STATUS_FILE TG_PATH_RUN "/analog/status"
#define BLE_ANALOG_HOLD_MS     10000
#define BLE_ANALOG_POLL_MS     500
#define BLE_TELEM_POLL_MS      15000
#define BLE_SYS_LOG_FILE       "/blackbox/system/system.log"
#define BLE_SYS_LOG_CHUNK      65536
#define BLE_SYS_LOG_OVERLAP    384
#define BLE_SYS_LOG_MAX_SCAN   (2 * 1024 * 1024)
#define BLE_BIN_DEFAULT        "/vendor/tinkerglass/current/mods/mick51_ble_bridge/bin/ble_bridge"

typedef enum {
    ST_READY = 0,
    ST_ARMED,
    ST_COOLDOWN
} radio_state_t;

typedef enum {
    LOCK_NONE = 0,
    LOCK_O4,
    LOCK_ANALOG
} lock_reason_t;

static volatile sig_atomic_t g_stop;
static char g_pin[8] = "0000";
static int g_rearm_delay_s = 5;
static int g_read_only;
static int g_conf_exists;
static ino_t g_conf_ino;
static off_t g_conf_size;
static struct timespec g_conf_mtim;
static int g_analog_exists;
static ino_t g_analog_ino;
static off_t g_analog_size;
static struct timespec g_analog_mtim;
static pid_t g_analog_pid = -1;
static int g_analog_is_on;
static int g_analog_raw_video;
static int g_adv_dirty;
static int64_t g_adv_retry_ms;
static char g_dev_name[24] = "TG-G3-BLE";
static int g_syslog_exists;
static ino_t g_syslog_ino;
static off_t g_syslog_size;
static struct timespec g_syslog_mtim;
static int g_bat_pct = -1;
static int g_bat_chg;
static int g_bat_src;       /* 0=none, 1=duss7f(real_soc), 2=duss70(IBM) */
static int g_bat_ibm_cs = -1;
static int g_bat_logged;
static int g_store_free_mb = -1;
static int g_store_tot_mb = -1;
static int g_ram_free_mb = -1;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

int64_t ble_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void mkdirs(const char *path, mode_t mode) {
    char tmp[256];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, mode); *p = '/'; }
    }
    mkdir(tmp, mode);
}

static void write_atomic(const char *path, mode_t mode, const char *text) {
    char tmp[280];
    snprintf(tmp, sizeof tmp, "%s.%d.tmp", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return;
    size_t len = strlen(text);
    ssize_t w = write(fd, text, len);
    (void)fchmod(fd, mode);
    (void)fsync(fd);
    close(fd);
    if (w == (ssize_t)len) (void)rename(tmp, path);
    else unlink(tmp);
}

static void set_persistent_enabled(int enabled) {
    mkdirs(BLE_DATA_DIR, 0771);
    write_atomic(BLE_ENABLED_FILE, 0644, enabled ? "1\n" : "0\n");
}

static int get_persistent_enabled(void) {
    FILE *f = fopen(BLE_ENABLED_FILE, "r");
    if (!f) return 0;
    char buf[16] = "";
    size_t r = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    if (r == 0) return 0;
    return (buf[0] == '1') ? 1 : 0;
}
static void write_state_pid(pid_t pid) {
    if (pid <= 1) return;
    char buf[32];
    snprintf(buf, sizeof buf, "pid=%d\n", (int)pid);
    write_atomic(BLE_STATE_FILE, 0644, buf);
}

static int state_has_pid(pid_t pid) {
    if (pid <= 1) return 0;
    FILE *f = fopen(BLE_STATE_FILE, "r");
    if (!f) return 0;
    char buf[64] = "";
    size_t r = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    if (r == 0) return 0;
    char expected[32];
    snprintf(expected, sizeof expected, "pid=%d\n", (int)pid);
    return strcmp(buf, expected) == 0 ? 1 : 0;
}

void ble_logf(const char *lvl, const char *fmt, ...) {
    mkdirs(BLE_RUN_DIR, 0771);
    struct stat st;
    if (stat(BLE_LOG_FILE, &st) == 0 && st.st_size > 128 * 1024) {
        char old[256];
        snprintf(old, sizeof old, "%s.1", BLE_LOG_FILE);
        rename(BLE_LOG_FILE, old);
    }
    int fd = open(BLE_LOG_FILE, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char line[512];
    int n = snprintf(line, sizeof line, "%02d:%02d:%02d [%s] ",
                     tm.tm_hour, tm.tm_min, tm.tm_sec, lvl);
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(line + n, sizeof line - (size_t)n - 2, fmt, ap);
    va_end(ap);
    if (m > 0) n += m;
    if ((size_t)n >= sizeof line - 1) n = (int)sizeof line - 2;
    line[n++] = '\n';
    (void)write(fd, line, (size_t)n);
    close(fd);
}

static int is_4digit_pin(const char *s) {
    if (!s || strlen(s) != 4) return 0;
    for (int i = 0; i < 4; i++) if (!isdigit((unsigned char)s[i])) return 0;
    return 1;
}

static void load_or_gen_pin(const char *cfg_pin) {
    if (is_4digit_pin(cfg_pin)) {
        snprintf(g_pin, sizeof g_pin, "%s", cfg_pin);
        return;
    }
    mkdirs(BLE_DATA_DIR, 0771);
    char buf[16] = "";
    int fd = open(BLE_PIN_FILE, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (r > 0) {
            while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r')) buf[--r] = '\0';
            if (is_4digit_pin(buf)) {
                memcpy(g_pin, buf, 5);
                return;
            }
        }
    }
    uint32_t rnd = 0;
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { (void)read(fd, &rnd, sizeof rnd); close(fd); }
    else rnd = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    snprintf(g_pin, sizeof g_pin, "%04u", (unsigned)(rnd % 10000u));
    write_atomic(BLE_PIN_FILE, 0600, g_pin);
}

static int load_own_config(int force) {
    struct stat st;
    int have_stat = (stat(BLE_CONF_FILE, &st) == 0);
    ino_t ino = have_stat ? st.st_ino : 0;
    off_t sz = have_stat ? st.st_size : 0;
    struct timespec mt = have_stat ? st.st_mtim : (struct timespec){ 0, 0 };

    if (!force && have_stat == g_conf_exists &&
        ino == g_conf_ino &&
        sz == g_conf_size &&
        mt.tv_sec == g_conf_mtim.tv_sec &&
        mt.tv_nsec == g_conf_mtim.tv_nsec) {
        return 0;
    }
    g_conf_exists = have_stat;
    g_conf_ino = ino;
    g_conf_size = sz;
    g_conf_mtim = mt;

    char pin_cfg[32] = "";
    char name_cfg[BLE_CFG_VALUE] = "";
    int delay = 5;
    int ro = 0;

    FILE *f = have_stat ? fopen(BLE_CONF_FILE, "r") : NULL;
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
            if (strncmp(line, "pin=", 4) == 0) {
                snprintf(pin_cfg, sizeof pin_cfg, "%s", line + 4);
            } else if (strncmp(line, "rearm_delay=", 12) == 0) {
                int v = atoi(line + 12);
                if (v < 2) v = 2;
                if (v > 30) v = 30;
                delay = v;
            } else if (strncmp(line, "read_only=", 10) == 0) {
                ro = (line[10] == '1');
            } else if (strncmp(line, "device_name=", 12) == 0) {
                snprintf(name_cfg, sizeof name_cfg, "%s", line + 12);
            }
        }
        fclose(f);
    }
    g_rearm_delay_s = delay;
    g_read_only = ro;
    load_or_gen_pin(pin_cfg);

    if (ble_hci_set_custom_name(name_cfg, g_dev_name, sizeof g_dev_name)) {
        ble_gatt_set_dev_name(g_dev_name);
        g_adv_dirty = 1;
        g_adv_retry_ms = 0;
        if (!force) {
            ble_logf("I", "device name updated: %s", g_dev_name);
        }
        return 1;
    }
    return 0;
}

static int is_analog_video_standard(const char *detail) {
    if (strncmp(detail, "NTSC", 4) == 0 &&
        (detail[4] == '\0' || !isalnum((unsigned char)detail[4]))) {
        return 1;
    }
    if (strncmp(detail, "PAL", 3) == 0 &&
        (detail[3] == '\0' || !isalnum((unsigned char)detail[3]))) {
        return 1;
    }
    return 0;
}

static int read_analog_status(int *analog_on_out) {
    if (analog_on_out) *analog_on_out = 0;

    struct stat st;
    if (stat(BLE_ANALOG_STATUS_FILE, &st) != 0) {
        g_analog_exists = 0;
        g_analog_ino = 0;
        g_analog_size = 0;
        g_analog_mtim = (struct timespec){ 0, 0 };
        g_analog_pid = -1;
        g_analog_is_on = 0;
        g_analog_raw_video = 0;
        return 0;
    }

    if (!g_analog_exists ||
        st.st_ino != g_analog_ino ||
        st.st_size != g_analog_size ||
        st.st_mtim.tv_sec != g_analog_mtim.tv_sec ||
        st.st_mtim.tv_nsec != g_analog_mtim.tv_nsec) {
        FILE *f = fopen(BLE_ANALOG_STATUS_FILE, "r");
        if (!f) return 0;

        g_analog_exists = 1;
        g_analog_ino = st.st_ino;
        g_analog_size = st.st_size;
        g_analog_mtim = st.st_mtim;

        char tone[32] = "";
        char value[64] = "";
        char detail[64] = "";
        char pill[64] = "";
        pid_t pid = -1;

        char line[160];
        while (fgets(line, sizeof line, f)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\r' || line[l - 1] == '\n' ||
                         line[l - 1] == ' '  || line[l - 1] == '\t')) {
                line[--l] = '\0';
            }
            if (strncmp(line, "pid=", 4) == 0) {
                char *end = NULL;
                long v = strtol(line + 4, &end, 10);
                if (end != line + 4 && *end == '\0' && v > 0) pid = (pid_t)v;
            } else if (strncmp(line, "tone=", 5) == 0) {
                snprintf(tone, sizeof tone, "%s", line + 5);
            } else if (strncmp(line, "value=", 6) == 0) {
                snprintf(value, sizeof value, "%s", line + 6);
            } else if (strncmp(line, "detail=", 7) == 0) {
                snprintf(detail, sizeof detail, "%s", line + 7);
            } else if (strncmp(line, "pill=", 5) == 0) {
                snprintf(pill, sizeof pill, "%s", line + 5);
            }
        }
        fclose(f);

        int active = (value[0] != '\0' && strcasecmp(value, "Off") != 0 &&
                      tone[0] != '\0' && strcasecmp(tone, "grey") != 0 &&
                      strcasecmp(tone, "gray") != 0);
        int has_video = 0;
        if (active && strncasecmp(detail, "No video", 8) != 0) {
            if (strcasecmp(tone, "green") == 0 ||
                strncasecmp(pill, "picture green", 13) == 0 ||
                is_analog_video_standard(detail)) {
                has_video = 1;
            }
        }
        g_analog_pid = pid;
        g_analog_is_on = active;
        g_analog_raw_video = has_video;
    }

    if (g_analog_pid <= 0 || (kill(g_analog_pid, 0) != 0 && errno != EPERM)) {
        return 0;
    }
    if (analog_on_out) *analog_on_out = g_analog_is_on;
    return g_analog_raw_video;
}

static void read_mods_storage_mb(int *free_mb, int *tot_mb) {
    *free_mb = -1;
    *tot_mb = -1;
    struct statvfs vfs;
    if (statvfs(TG_PATH_CURRENT, &vfs) != 0) return;
    uint64_t fsize = (vfs.f_frsize > 0) ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
    if (fsize == 0) return;
    uint64_t avail_mb = ((uint64_t)vfs.f_bavail * fsize) / (1024ULL * 1024ULL);
    uint64_t total_mb = ((uint64_t)vfs.f_blocks * fsize) / (1024ULL * 1024ULL);
    if (avail_mb > 2147483647ULL) avail_mb = 2147483647ULL;
    if (total_mb > 2147483647ULL) total_mb = 2147483647ULL;
    *free_mb = (int)avail_mb;
    *tot_mb = (total_mb > 0) ? (int)total_mb : -1;
}

static int read_mem_available_mb(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[128];
    unsigned long avail_kb = 0, free_kb = 0;
    int got_avail = 0, got_free = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "MemAvailable:", 13) == 0) {
            char *p = line + 13;
            while (*p == ' ' || *p == '\t') p++;
            char *end = NULL;
            unsigned long v = strtoul(p, &end, 10);
            if (end != p) { avail_kb = v; got_avail = 1; break; }
        } else if (strncmp(line, "MemFree:", 8) == 0) {
            char *p = line + 8;
            while (*p == ' ' || *p == '\t') p++;
            char *end = NULL;
            unsigned long v = strtoul(p, &end, 10);
            if (end != p) { free_kb = v; got_free = 1; }
        }
    }
    fclose(f);
    if (!got_avail && !got_free) return -1;
    unsigned long kb = got_avail ? avail_kb : free_kb;
    unsigned long mb = kb / 1024UL;
    return (mb > 2147483647UL) ? 2147483647 : (int)mb;
}

static int parse_bounded_uint(const char *buf, size_t len, size_t pos,
                              unsigned long max_val, unsigned long *val_out,
                              size_t *end_out) {
    if (pos >= len || !isdigit((unsigned char)buf[pos])) return 0;
    unsigned long val = 0;
    while (pos < len && isdigit((unsigned char)buf[pos])) {
        if (val <= max_val) val = val * 10UL + (unsigned long)(buf[pos] - '0');
        pos++;
    }
    if (val > max_val) return 0;
    *val_out = val;
    *end_out = pos;
    return 1;
}

static void scan_key_uint_last(const char *buf, size_t len, off_t chunk_start,
                               const char *key, unsigned long max_val,
                               int *found, off_t *best_off, int *out) {
    size_t klen = strlen(key);
    if (len <= klen) return;
    for (size_t i = 0; i + klen < len; i++) {
        if (buf[i] != key[0]) continue;
        if (memcmp(buf + i, key, klen) != 0) continue;
        if (i > 0 && (isalnum((unsigned char)buf[i - 1]) || buf[i - 1] == '_')) continue;

        size_t pos = i + klen;
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
        unsigned long val = 0;
        size_t end_pos = pos;
        if (!parse_bounded_uint(buf, len, pos, max_val, &val, &end_pos)) continue;
        /* Ignore une ligne potentiellement tronquée en fin de tampon */
        if (end_pos >= len) continue;
        if (isalnum((unsigned char)buf[end_pos]) || buf[end_pos] == '_') continue;

        off_t abs_off = chunk_start + (off_t)i;
        if (!*found || abs_off > *best_off) {
            *found = 1;
            *best_off = abs_off;
            *out = (int)val;
        }
    }
}

static void scan_ibm_battery_last(const char *buf, size_t len, off_t chunk_start,
                                  int *found_soc, off_t *best_soc_off, int *soc_out, int *src_out,
                                  int *found_cs, off_t *best_cs_off, int *cs_out) {
    static const char k_ibm[] = "IntegratedBatteryManager:";
    static const char k_pct[] = "percent[";
    static const char k_push[] = "pushBatteryInfo()";
    static const char k_cs[] = "charge_state[";
    const size_t ibm_len = sizeof k_ibm - 1;
    const size_t pct_len = sizeof k_pct - 1;
    const size_t push_len = sizeof k_push - 1;
    const size_t cs_len = sizeof k_cs - 1;

    size_t line_start = 0;
    while (line_start < len) {
        const char *nl = memchr(buf + line_start, '\n', len - line_start);
        /* Ignore une ligne incomplète en fin de tampon */
        if (!nl) break;
        size_t line_end = (size_t)(nl - buf);
        size_t line_len = line_end - line_start;
        const char *line = buf + line_start;

        const char *ibm = memmem(line, line_len, k_ibm, ibm_len);
        if (ibm) {
            size_t after_ibm = (size_t)(ibm - line) + ibm_len;
            const char *pct = memmem(line + after_ibm, line_len - after_ibm, k_pct, pct_len);
            if (pct) {
                size_t p_rel = (size_t)(pct - buf) + pct_len;
                unsigned long val = 0;
                size_t end_pos = p_rel;
                if (parse_bounded_uint(buf, line_end, p_rel, 100UL, &val, &end_pos) &&
                    end_pos < line_end && buf[end_pos] == ']') {
                    off_t abs_off = chunk_start + (off_t)(pct - buf);
                    if (!*found_soc || abs_off > *best_soc_off) {
                        *found_soc = 1;
                        *best_soc_off = abs_off;
                        *soc_out = (int)val;
                        *src_out = 2;
                    }
                }
            }
            /* Relevé brut de charge_state dans pushBatteryInfo() pour diagnostic uniquement */
            if (memmem(line, line_len, k_push, push_len)) {
                const char *cs = memmem(line + after_ibm, line_len - after_ibm, k_cs, cs_len);
                if (cs) {
                    size_t c_rel = (size_t)(cs - buf) + cs_len;
                    unsigned long cval = 0;
                    size_t end_pos = c_rel;
                    if (parse_bounded_uint(buf, line_end, c_rel, 20UL, &cval, &end_pos) &&
                        end_pos < line_end && buf[end_pos] == ']') {
                        off_t abs_off = chunk_start + (off_t)(cs - buf);
                        if (!*found_cs || abs_off > *best_cs_off) {
                            *found_cs = 1;
                            *best_cs_off = abs_off;
                            *cs_out = (int)cval;
                        }
                    }
                }
            }
        }
        line_start = line_end + 1;
    }
}

static ssize_t pread_full(int fd, char *buf, size_t count, off_t offset) {
    size_t done = 0;
    while (done < count) {
        ssize_t r = pread(fd, buf + done, count - done, offset + (off_t)done);
        if (r > 0) { done += (size_t)r; continue; }
        if (r == 0) break;
        if (errno == EINTR) continue;
        return -1;
    }
    return (ssize_t)done;
}

static void read_goggles_battery(const char *path) {
    static char buf[BLE_SYS_LOG_CHUNK + BLE_SYS_LOG_OVERLAP];

    struct stat st;
    if (stat(path, &st) != 0) {
        if (errno == ENOENT) {
            g_syslog_exists = 0;
            g_syslog_ino = 0;
            g_syslog_size = 0;
            g_syslog_mtim = (struct timespec){ 0, 0 };
            g_bat_pct = -1;
            g_bat_chg = 0;
            g_bat_src = 0;
            g_bat_ibm_cs = -1;
            g_bat_logged = 0;
        }
        return;
    }

    if (g_syslog_exists &&
        st.st_ino == g_syslog_ino &&
        st.st_size == g_syslog_size &&
        st.st_mtim.tv_sec == g_syslog_mtim.tv_sec &&
        st.st_mtim.tv_nsec == g_syslog_mtim.tv_nsec) {
        return;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        close(fd);
        return;
    }

    int full_scan = (!g_syslog_exists ||
                     fst.st_ino != g_syslog_ino ||
                     fst.st_size <= g_syslog_size ||
                     (fst.st_size - g_syslog_size) > BLE_SYS_LOG_MAX_SCAN);

    off_t min_off = 0;
    if (full_scan) {
        min_off = (fst.st_size > BLE_SYS_LOG_MAX_SCAN)
                  ? (fst.st_size - BLE_SYS_LOG_MAX_SCAN) : 0;
    } else {
        min_off = (g_syslog_size > BLE_SYS_LOG_OVERLAP)
                  ? (g_syslog_size - BLE_SYS_LOG_OVERLAP) : 0;
    }

    int got_soc = 0, new_soc = -1, new_src = 0;
    off_t best_soc_off = -1;
    int got_chg = 0, new_chg = 0;
    off_t best_chg_off = -1;
    int got_cs = 0, new_cs = -1;
    off_t best_cs_off = -1;

    off_t end = fst.st_size;
    while (end > min_off && !(got_soc && (got_chg || (new_src == 2 && got_cs)))) {
        off_t chunk_start = (end - min_off > BLE_SYS_LOG_CHUNK)
                            ? (end - BLE_SYS_LOG_CHUNK) : min_off;
        off_t read_end = end;
        if (end < fst.st_size) {
            off_t extra = fst.st_size - end;
            read_end = end + (extra > BLE_SYS_LOG_OVERLAP ? BLE_SYS_LOG_OVERLAP : extra);
        }
        size_t to_read = (size_t)(read_end - chunk_start);
        ssize_t r = pread_full(fd, buf, to_read, chunk_start);
        if (r < 0) {
            close(fd);
            return;
        }
        if (r > 0) {
            /* 1) DUSS7F : real_soc:XX (prioritaire si plus récent) */
            int rs_found = 0, rs_val = -1;
            off_t rs_off = -1;
            scan_key_uint_last(buf, (size_t)r, chunk_start, "real_soc:", 100UL,
                               &rs_found, &rs_off, &rs_val);
            if (rs_found && (!got_soc || rs_off > best_soc_off)) {
                got_soc = 1;
                best_soc_off = rs_off;
                new_soc = rs_val;
                new_src = 1;
            }
            /* 2) DUSS70 : IntegratedBatteryManager: ... percent[XX] + pushBatteryInfo() charge_state[X] */
            scan_ibm_battery_last(buf, (size_t)r, chunk_start,
                                  &got_soc, &best_soc_off, &new_soc, &new_src,
                                  &got_cs, &best_cs_off, &new_cs);

            /* 3) DUSS7F : bat_on_charge:X (sans écraser une occurrence plus récente) */
            int chg_found = 0, raw_chg = 0;
            off_t chg_off = -1;
            scan_key_uint_last(buf, (size_t)r, chunk_start, "bat_on_charge:", 10UL,
                               &chg_found, &chg_off, &raw_chg);
            if (chg_found && (!got_chg || chg_off > best_chg_off)) {
                got_chg = 1;
                best_chg_off = chg_off;
                new_chg = (raw_chg != 0) ? 1 : 0;
            }
        }
        end = chunk_start;
    }
    close(fd);

    g_syslog_exists = 1;
    g_syslog_ino = fst.st_ino;
    g_syslog_size = fst.st_size;
    g_syslog_mtim = fst.st_mtim;

    int prev_src = g_bat_src;
    int prev_cs = g_bat_ibm_cs;
    int use_duss7f_chg = (got_chg && (!got_cs || best_chg_off > best_cs_off));
    if (full_scan) {
        g_bat_pct = got_soc ? new_soc : -1;
        g_bat_src = got_soc ? new_src : 0;
        g_bat_ibm_cs = got_cs ? new_cs : -1;
        if (use_duss7f_chg) {
            g_bat_chg = new_chg;
        } else if (got_cs) {
            /* DUSS70 pushBatteryInfo() : 2 = USB/charge (~8.36-8.42V), 1 = batterie (~7.91-7.96V) */
            g_bat_chg = (new_cs == 2) ? 1 : 0;
        } else {
            g_bat_chg = 0;
        }
    } else {
        if (got_soc) { g_bat_pct = new_soc; g_bat_src = new_src; }
        if (got_cs) g_bat_ibm_cs = new_cs;
        if (use_duss7f_chg) {
            g_bat_chg = new_chg;
        } else if (got_cs) {
            g_bat_chg = (new_cs == 2) ? 1 : 0;
        }
    }

    if (g_bat_pct >= 0 && (!g_bat_logged || g_bat_src != prev_src)) {
        g_bat_logged = 1;
        ble_logf("I", "goggles battery detected: %d%% (src=%s, charging=%d, ibm_charge_state=%d)",
                 g_bat_pct, g_bat_src == 1 ? "duss7f" : "duss70", g_bat_chg, g_bat_ibm_cs);
    } else if (g_bat_pct >= 0 && g_bat_ibm_cs != prev_cs && g_bat_ibm_cs >= 0) {
        ble_logf("I", "goggles IBM charge_state changed: %d -> %d (pct=%d%%, charging=%d)",
                 prev_cs, g_bat_ibm_cs, g_bat_pct, g_bat_chg);
    } else if (g_bat_pct < 0) {
        g_bat_logged = 0;
    }
}

static void refresh_telemetry(void) {
    read_goggles_battery(BLE_SYS_LOG_FILE);
    read_mods_storage_mb(&g_store_free_mb, &g_store_tot_mb);
    g_ram_free_mb = read_mem_available_mb("/proc/meminfo");
}

static void write_home_status(radio_state_t st, lock_reason_t reason,
                              int has_client, int seen_flight) {
    const char *tone = "blue";
    const char *val = "Ready";
    if (st == ST_ARMED) {
        tone = "red";
        val = (reason == LOCK_ANALOG) ? "Locked (analog)" : "Locked (armed)";
    } else if (st == ST_COOLDOWN) {
        tone = "amber";
        val = "Cooldown";
    } else if (has_client) {
        tone = "green";
        val = "Connected";
    }
    char text[256];
    snprintf(text, sizeof text,
             "pid=%d\ntone=%s\nvalue=%s\ndetail=%s | PIN %s%s\n",
             (int)getpid(), tone, val, g_dev_name, g_pin,
             seen_flight ? "" : " | No flight sensor");
    write_atomic(BLE_STATUS_FILE, 0644, text);
}

static int proc_is_ble_daemon(pid_t pid) {
    if (pid <= 0 || pid == getpid()) return 0;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[512];
    ssize_t r = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = '\0';

    const char *base = strrchr(buf, '/');
    base = base ? base + 1 : buf;
    if (strcmp(base, "ble_bridge") != 0) return 0;

    size_t off = strlen(buf) + 1;
    if (off >= (size_t)r) return 0;
    return strcmp(buf + off, "daemon") == 0 ? 1 : 0;
}

static void add_unique_pid(pid_t *out, size_t cap, size_t *count, pid_t pid) {
    for (size_t i = 0; i < *count; i++) {
        if (out[i] == pid) return;
    }
    if (*count < cap) out[(*count)++] = pid;
}

static pid_t read_running_pid(void) {
    FILE *f = fopen(BLE_PID_FILE, "r");
    if (!f) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1 || v <= 0) { fclose(f); return -1; }
    fclose(f);
    pid_t pid = (pid_t)v;
    if (proc_is_ble_daemon(pid) &&
        (kill(pid, 0) == 0 || errno == EPERM)) {
        return pid;
    }
    return -1;
}

static size_t collect_daemon_pids(pid_t *out, size_t cap) {
    size_t count = 0;
    pid_t from_file = read_running_pid();
    if (from_file > 0) add_unique_pid(out, cap, &count, from_file);

    DIR *d = opendir("/proc");
    if (!d) return count;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        char *end = NULL;
        long v = strtol(e->d_name, &end, 10);
        if (end == e->d_name || *end != '\0' || v <= 0) continue;
        pid_t pid = (pid_t)v;
        if (proc_is_ble_daemon(pid)) {
            add_unique_pid(out, cap, &count, pid);
        }
    }
    closedir(d);
    return count;
}

static int is_daemon_lock_held(void) {
    int fd = open(BLE_LOCK_FILE, O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open(BLE_LOCK_FILE, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int rc = flock(fd, LOCK_EX | LOCK_NB);
    int held = (rc < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) ? 1 : 0;
    if (rc == 0) (void)flock(fd, LOCK_UN);
    close(fd);
    return held;
}

static int is_daemon_running(pid_t *first_pid) {
    pid_t pids[16];
    size_t n = collect_daemon_pids(pids, 16);
    if (first_pid) *first_pid = (n > 0) ? pids[0] : -1;
    return (n > 0 || is_daemon_lock_held()) ? 1 : 0;
}

static int acquire_ctl_lock(void) {
    mkdirs(BLE_RUN_DIR, 0771);
    int fd = open(BLE_CTL_LOCK_FILE, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void release_ctl_lock(int fd) {
    if (fd >= 0) {
        (void)flock(fd, LOCK_UN);
        close(fd);
    }
}

static int has_owned_ble_resources(void) {
    return (access(BLE_STATE_FILE, F_OK) == 0 ||
            access(BLE_PID_FILE, F_OK) == 0 ||
            access(BLE_STATUS_FILE, F_OK) == 0 ||
            access(BLE_FLIGHT_SOCK, F_OK) == 0 ||
            access(BLE_HCIATTACH_PID_FILE, F_OK) == 0 ||
            access(BLE_RFKILL_FLAG_FILE, F_OK) == 0);
}

static int bind_flight_sock(void) {
    unlink(BLE_FLIGHT_SOCK);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(BLE_FLIGHT_SOCK) >= sizeof addr.sun_path) { close(fd); return -1; }
    strcpy(addr.sun_path, BLE_FLIGHT_SOCK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) { close(fd); return -1; }
    (void)chmod(BLE_FLIGHT_SOCK, 0666);
    return fd;
}

static int run_daemon(void) {
    mkdirs(BLE_RUN_DIR, 0771);
    int lfd = open(BLE_LOCK_FILE, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) < 0) {
        if (lfd >= 0) close(lfd);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    char pidbuf[24];
    snprintf(pidbuf, sizeof pidbuf, "%d\n", (int)getpid());
    write_atomic(BLE_PID_FILE, 0644, pidbuf);
    write_state_pid(getpid());

    (void)load_own_config(1);
    ble_logf("I", "starting BLE bridge (rearm=%ds, ro=%d)", g_rearm_delay_s, g_read_only);

    if (ble_hci_start(g_dev_name, sizeof g_dev_name) < 0) {
        ble_logf("E", "HCI init failed");
        ble_hci_stop_all();
        unlink(BLE_STATE_FILE);
        unlink(BLE_PID_FILE);
        unlink(BLE_STATUS_FILE);
        close(lfd);
        return 1;
    }

    int flight_fd = bind_flight_sock();
    int listen_fd = -1;
    int client_fd = -1;
    radio_state_t st = ST_READY;
    lock_reason_t lock_reason = LOCK_NONE;
    int flying = 0;
    int seen_flight = 0;
    int analog_on = 0;
    int analog_raw = 0;
    int64_t analog_until_ms = 0;
    int64_t disarm_ms = 0;
    int64_t init_now = ble_mono_ms();
    int64_t next_cfg_ms = init_now + 1000;
    int64_t next_analog_ms = init_now + BLE_ANALOG_POLL_MS;
    int64_t next_telem_ms = init_now + BLE_TELEM_POLL_MS;
    refresh_telemetry();

    if (!g_stop) {
        analog_raw = read_analog_status(&analog_on);
        if (analog_raw) {
            analog_until_ms = init_now + BLE_ANALOG_HOLD_MS;
            st = ST_ARMED;
            lock_reason = LOCK_ANALOG;
            ble_logf("I", "analog video active at start: keeping BLE locked");
        } else if (ble_hci_radio_up() == 0) {
            ble_hci_get_name(g_dev_name, sizeof g_dev_name);
            ble_gatt_set_dev_name(g_dev_name);
            g_adv_dirty = 0;
            listen_fd = ble_gatt_listen();
        } else {
            ble_logf("E", "initial radio_up failed");
        }
        write_home_status(st, lock_reason, 0, seen_flight);
    }

    while (!g_stop) {
        int64_t now = ble_mono_ms();
        if (now >= next_cfg_ms) {
            if (load_own_config(0)) {
                write_home_status(st, lock_reason, client_fd >= 0, seen_flight);
            }
            next_cfg_ms = now + 1000;
        }
        if (now >= next_telem_ms) {
            refresh_telemetry();
            next_telem_ms = now + BLE_TELEM_POLL_MS;
        }
        if (now >= next_analog_ms) {
            int prev_raw = analog_raw;
            analog_raw = read_analog_status(&analog_on);
            if (analog_raw) {
                analog_until_ms = now + BLE_ANALOG_HOLD_MS;
            } else {
                if (prev_raw && analog_on) {
                    ble_logf("I", "analog video lost: holding lock for %ds",
                             BLE_ANALOG_HOLD_MS / 1000);
                }
                if (!analog_on) {
                    analog_until_ms = 0;
                }
            }
            next_analog_ms = now + BLE_ANALOG_POLL_MS;
        }
        if (g_adv_dirty && st == ST_READY && client_fd < 0 && now >= g_adv_retry_ms) {
            if (ble_hci_refresh_adv_name() == 0) {
                g_adv_dirty = 0;
            } else {
                g_adv_retry_ms = now + 5000;
            }
        }

        struct pollfd pfds[3];
        int nfds = 0;
        int idx_flight = -1, idx_listen = -1, idx_client = -1;
        if (flight_fd >= 0) { idx_flight = nfds; pfds[nfds++] = (struct pollfd){ flight_fd, POLLIN, 0 }; }
        if (listen_fd >= 0 && client_fd < 0) { idx_listen = nfds; pfds[nfds++] = (struct pollfd){ listen_fd, POLLIN, 0 }; }
        if (client_fd >= 0) { idx_client = nfds; pfds[nfds++] = (struct pollfd){ client_fd, POLLIN, 0 }; }

        int pr = poll(pfds, (nfds_t)nfds, 200);
        if (pr < 0 && errno != EINTR) break;
        now = ble_mono_ms();

        /* 1) Réception état de vol depuis flight_watch.c */
        if (idx_flight >= 0 && (pfds[idx_flight].revents & POLLIN)) {
            ble_flight_pkt_t pkt;
            while (recv(flight_fd, &pkt, sizeof pkt, MSG_DONTWAIT) == (ssize_t)sizeof pkt) {
                if (pkt.version == 1) {
                    int was_seen = seen_flight;
                    seen_flight = 1;
                    flying = pkt.flying ? 1 : 0;
                    if (!was_seen) write_home_status(st, lock_reason, client_fd >= 0, seen_flight);
                }
            }
        }

        /* 2) Machine à états de verrouillage en vol (O4 armé ou vidéo analogique) */
        int analog_locked = (now < analog_until_ms) ? 1 : 0;
        int want_lock = (flying || analog_locked) ? 1 : 0;
        lock_reason_t new_reason = flying ? LOCK_O4 : (analog_locked ? LOCK_ANALOG : LOCK_NONE);

        if (want_lock && st != ST_ARMED) {
            if (new_reason == LOCK_O4) {
                ble_logf("I", "aircraft armed: locking and shutting down BLE");
            } else {
                ble_logf("I", "analog video detected: locking and shutting down BLE");
            }
            if (client_fd >= 0) {
                ble_gatt_notify_event(client_fd,
                    new_reason == LOCK_O4
                        ? "{\"ev\":\"lock\",\"reason\":\"armed\"}"
                        : "{\"ev\":\"lock\",\"reason\":\"analog\"}");
                usleep(40000);
                close(client_fd);
                client_fd = -1;
            }
            if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
            ble_hci_radio_down();
            st = ST_ARMED;
            lock_reason = new_reason;
            disarm_ms = 0;
            write_home_status(st, lock_reason, 0, seen_flight);
        } else if (want_lock && st == ST_ARMED && new_reason != lock_reason) {
            lock_reason = new_reason;
            write_home_status(st, lock_reason, 0, seen_flight);
        } else if (!want_lock && st == ST_ARMED) {
            st = ST_COOLDOWN;
            disarm_ms = now;
            if (lock_reason == LOCK_O4) {
                ble_logf("I", "aircraft disarmed: cooldown %ds", g_rearm_delay_s);
            } else {
                ble_logf("I", "analog video cleared: cooldown %ds", g_rearm_delay_s);
            }
            write_home_status(st, lock_reason, 0, seen_flight);
        } else if (st == ST_COOLDOWN && (now - disarm_ms) >= (int64_t)g_rearm_delay_s * 1000) {
            if (ble_hci_radio_up() == 0) {
                ble_hci_get_name(g_dev_name, sizeof g_dev_name);
                ble_gatt_set_dev_name(g_dev_name);
                g_adv_dirty = 0;
                listen_fd = ble_gatt_listen();
                st = ST_READY;
                lock_reason = LOCK_NONE;
                ble_logf("I", "BLE re-enabled after cooldown");
                write_home_status(st, lock_reason, 0, seen_flight);
            } else {
                disarm_ms = now; /* nouvelle tentative plus tard */
            }
        }

        ble_ctx_t ctx = {
            .state         = (st == ST_ARMED) ? "armed" : (st == ST_COOLDOWN ? "cooldown" : "ready"),
            .read_only     = g_read_only,
            .name          = g_dev_name,
            .pin           = g_pin,
            .now_ms        = now,
            .bat_pct       = g_bat_pct,
            .bat_chg       = g_bat_chg,
            .store_free_mb = g_store_free_mb,
            .store_tot_mb  = g_store_tot_mb,
            .ram_free_mb   = g_ram_free_mb
        };

        /* 3) Nouvelle connexion BLE */
        if (idx_listen >= 0 && (pfds[idx_listen].revents & POLLIN) && st == ST_READY) {
            int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) {
                client_fd = cfd;
                refresh_telemetry();
                ctx.bat_pct = g_bat_pct;
                ctx.bat_chg = g_bat_chg;
                ctx.store_free_mb = g_store_free_mb;
                ctx.store_tot_mb = g_store_tot_mb;
                ctx.ram_free_mb = g_ram_free_mb;
                next_telem_ms = now + BLE_TELEM_POLL_MS;
                ble_gatt_session_reset(client_fd, g_dev_name);
                ble_logf("I", "BLE client connected");
                write_home_status(st, lock_reason, 1, seen_flight);
            }
        }

        /* 4) Requêtes ATT */
        if (idx_client >= 0 && client_fd >= 0 && (pfds[idx_client].revents & (POLLIN | POLLHUP | POLLERR))) {
            int disc = 0;
            if ((pfds[idx_client].revents & (POLLHUP | POLLERR)) ||
                ble_gatt_handle_client(client_fd, &ctx, &disc) < 0 || disc) {
                ble_logf("I", "BLE client disconnected");
                close(client_fd);
                client_fd = -1;
                (void)load_own_config(0);
                if (st == ST_READY) {
                    if (g_adv_dirty) {
                        if (ble_hci_refresh_adv_name() == 0) g_adv_dirty = 0;
                        else g_adv_retry_ms = now + 5000;
                    } else {
                        (void)ble_hci_set_adv(1);
                    }
                }
                write_home_status(st, lock_reason, 0, seen_flight);
            } else if (load_own_config(0)) {
                write_home_status(st, lock_reason, 1, seen_flight);
            }
        }

        if (client_fd >= 0) {
            int disc = 0;
            ble_gatt_tick(client_fd, &ctx, &disc);
            ble_gatt_update_status(client_fd, &ctx);
        }
    }

    ble_logf("I", "stopping BLE bridge");
    if (client_fd >= 0) {
        ble_gatt_notify_event(client_fd, "{\"ev\":\"stopping\"}");
        usleep(40000);
        close(client_fd);
    }
    if (listen_fd >= 0) close(listen_fd);
    if (flight_fd >= 0) { close(flight_fd); unlink(BLE_FLIGHT_SOCK); }
    ble_hci_stop_all();
    unlink(BLE_STATE_FILE);
    unlink(BLE_PID_FILE);
    unlink(BLE_STATUS_FILE);
    close(lfd);
    return 0;
}

static int pid_is_alive_daemon(pid_t pid) {
    if (kill(pid, 0) < 0 && errno == ESRCH) return 0;
    return proc_is_ble_daemon(pid);
}

static int stop_running(void) {
    pid_t pids[16];
    size_t n = collect_daemon_pids(pids, 16);
    int lock_held = is_daemon_lock_held();
    int had_resources = has_owned_ble_resources();

    if (n == 0 && !lock_held) {
        if (had_resources) {
            ble_logf("I", "stop: no daemon running, cleaning leftover state");
            ble_hci_stop_all();
        }
        unlink(BLE_STATE_FILE);
        unlink(BLE_PID_FILE);
        unlink(BLE_STATUS_FILE);
        unlink(BLE_FLIGHT_SOCK);
        return 0;
    }

    int term_err = 0;
    for (size_t i = 0; i < n; i++) {
        if (kill(pids[i], SIGTERM) < 0 && errno != ESRCH) {
            term_err = errno;
            ble_logf("W", "SIGTERM failed for pid=%d: %s",
                     (int)pids[i], strerror(errno));
        }
    }

    int alive = 0;
    for (int i = 0; i < 50; i++) {
        alive = 0;
        for (size_t j = 0; j < n; j++) {
            if (pid_is_alive_daemon(pids[j])) alive++;
        }
        if (alive == 0 && !is_daemon_lock_held()) break;
        usleep(100000);
    }

    int sent_kill = 0;
    if (alive > 0 || is_daemon_lock_held()) {
        size_t n2 = collect_daemon_pids(pids, 16);
        if (n2 > n) n = n2;
        for (size_t i = 0; i < n; i++) {
            if (pid_is_alive_daemon(pids[i])) {
                ble_logf("W", "daemon pid=%d did not exit after SIGTERM, sending SIGKILL",
                         (int)pids[i]);
                if (kill(pids[i], SIGKILL) == 0 || errno == ESRCH) {
                    sent_kill = 1;
                } else {
                    term_err = errno;
                    ble_logf("E", "SIGKILL failed for pid=%d: %s",
                             (int)pids[i], strerror(errno));
                }
            }
        }
        for (int i = 0; i < 15; i++) {
            alive = 0;
            for (size_t j = 0; j < n; j++) {
                if (pid_is_alive_daemon(pids[j])) alive++;
            }
            if (alive == 0 && !is_daemon_lock_held()) break;
            usleep(100000);
        }
    }

    if (alive > 0 || is_daemon_lock_held()) {
        ble_logf("E", "stop failed: daemon still running (alive=%d, err=%d)",
                 alive, term_err);
        return 1;
    }

    if (sent_kill || has_owned_ble_resources()) {
        ble_hci_stop_all();
    }
    unlink(BLE_STATE_FILE);
    unlink(BLE_PID_FILE);
    unlink(BLE_STATUS_FILE);
    unlink(BLE_FLIGHT_SOCK);
    return 0;
}

static int spawn_daemon(const char *self) {
    mkdirs(BLE_RUN_DIR, 0771);
    signal(SIGCHLD, SIG_DFL);

    const char *bin = (self && access(self, X_OK) == 0) ? self : BLE_BIN_DEFAULT;

    pid_t pid = fork();
    if (pid < 0) {
        ble_logf("E", "spawn_daemon: fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        (void)setsid();
        pid_t p2 = fork();
        if (p2 < 0) {
            ble_logf("E", "spawn_daemon: second fork failed: %s", strerror(errno));
            _exit(1);
        }
        if (p2 > 0) _exit(0);
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        char *argv[] = { (char *)bin, "daemon", NULL };
        execv(bin, argv);
        ble_logf("E", "spawn_daemon: execv(%s) failed: %s", bin, strerror(errno));
        _exit(127);
    }
    int st = 0;
    pid_t wr;
    while ((wr = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    if (wr < 0) {
        ble_logf("W", "spawn_daemon: waitpid(%d) failed: %s (continuing)", (int)pid, strerror(errno));
    } else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        ble_logf("E", "spawn_daemon: child failed (status=%d)", st);
        return -1;
    }

    /* Attend que le daemon prenne ble.lock et écrive ble.pid / ble.state (format pid=<PID>) */
    int64_t deadline = ble_mono_ms() + 5000;
    int seen_running = 0;
    while (ble_mono_ms() < deadline) {
        pid_t dpid = -1;
        int running = is_daemon_running(&dpid);
        if (running) seen_running = 1;
        if (running && dpid > 1 && state_has_pid(dpid) &&
            access(BLE_PID_FILE, F_OK) == 0) {
            return 0;
        }
        if (seen_running && !running) {
            ble_logf("E", "spawn_daemon: daemon exited early");
            break;
        }
        usleep(25000);
    }
    pid_t dpid = -1;
    if (is_daemon_running(&dpid)) {
        if (dpid > 1 && !state_has_pid(dpid)) {
            write_state_pid(dpid);
        }
        return 0;
    }
    ble_logf("E", "spawn_daemon: timeout waiting for daemon (bin=%s)", bin);
    unlink(BLE_STATE_FILE);
    unlink(BLE_PID_FILE);
    return -1;
}

static void heal_state_if_missing(pid_t pid) {
    if (pid > 1 && !state_has_pid(pid)) {
        write_state_pid(pid);
    }
    if (pid > 0 && access(BLE_PID_FILE, F_OK) != 0) {
        char pidbuf[24];
        snprintf(pidbuf, sizeof pidbuf, "%d\n", (int)pid);
        write_atomic(BLE_PID_FILE, 0644, pidbuf);
    }
}

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "toggle";

    if (strcmp(cmd, "daemon") == 0) return run_daemon();
    if (strcmp(cmd, "stop") == 0) {
        int ctl = acquire_ctl_lock();
        set_persistent_enabled(0);
        int rc = stop_running();
        release_ctl_lock(ctl);
        return rc;
    }
    if (strcmp(cmd, "start") == 0) {
        int ctl = acquire_ctl_lock();
        set_persistent_enabled(1);
        pid_t pid = -1;
        int rc;
        if (is_daemon_running(&pid)) {
            heal_state_if_missing(pid);
            rc = 0;
        } else {
            set_persistent_enabled(1);
            rc = spawn_daemon(argv[0]);
        }
        release_ctl_lock(ctl);
        return rc;
    }
    if (strcmp(cmd, "toggle") == 0) {
        int ctl = acquire_ctl_lock();
        int rc;
        if (is_daemon_running(NULL)) {
            set_persistent_enabled(0);
            rc = stop_running();
        } else {
            set_persistent_enabled(1);
            rc = spawn_daemon(argv[0]);
        }
        release_ctl_lock(ctl);
        return rc;
    }
    if (strcmp(cmd, "autostart") == 0 || strcmp(cmd, "boot") == 0) {
        signal(SIGCHLD, SIG_DFL);
        if (!get_persistent_enabled()) return 0;
        int ctl = acquire_ctl_lock();
        pid_t pid = -1;
        int rc = 0;
        if (is_daemon_running(&pid)) {
            heal_state_if_missing(pid);
        } else {
            ble_logf("I", "autostart: restoring persistent BLE bridge state");
            rc = spawn_daemon(argv[0]);
        }
        release_ctl_lock(ctl);
        return rc;
    }
    if (strcmp(cmd, "status") == 0) {
        int running = is_daemon_running(NULL);
        printf("%s\n", running ? "on" : "off");
        return running ? 0 : 1;
    }
    if (strcmp(cmd, "pin") == 0) {
        (void)load_own_config(1);
        printf("%s\n", g_pin);
        return 0;
    }
    fprintf(stderr, "usage: ble_bridge [toggle|start|stop|status|pin|daemon]\n");
    return 1;
}
