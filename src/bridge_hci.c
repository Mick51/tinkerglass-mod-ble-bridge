// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bridge_common.h"
#include "bridge_proto.h"

/* 7b9a0001-4d51-4e7a-9b3c-8f2d1e6a5c00 en little-endian */
const uint8_t BLE_SVC_UUID_LE[16] = {
    0x00, 0x5c, 0x6a, 0x1e, 0x2d, 0x8f, 0x3c, 0x9b,
    0x7a, 0x4e, 0x51, 0x4d, 0x01, 0x00, 0x9a, 0x7b
};

#define TG_SOL_HCI          0
#define TG_HCI_FILTER       2
#define TG_HCI_CHANNEL_RAW  0
#define TG_HCIDEVUP         _IOW('H', 201, int)
#define TG_HCIDEVDOWN       _IOW('H', 202, int)

#define HCI_CMD_PKT         0x01
#define HCI_EVT_PKT         0x04
#define EVT_CMD_COMPLETE    0x0E
#define EVT_CMD_STATUS      0x0F

#define BLE_DEV_NAME_MAX       20
#define BLE_HCIATTACH_PID_FILE BLE_RUN_DIR "/hciattach.pid"
#define BLE_RFKILL_FLAG_FILE   BLE_RUN_DIR "/rfkill.flag"

struct tg_sockaddr_hci {
    sa_family_t hci_family;
    unsigned short hci_dev;
    unsigned short hci_channel;
};

struct tg_hci_filter {
    uint32_t type_mask;
    uint32_t event_mask[2];
    uint16_t opcode;
};

static int g_hci_fd = -1;
static pid_t g_hciattach_pid = -1;
static int g_we_enabled_rfkill;
static char g_rfkill_path[300] = "/sys/class/rfkill/rfkill0/state";
static char g_default_name[24] = "TG-G3-BLE";
static char g_custom_name[24] = "";
static char g_dev_name[24] = "TG-G3-BLE";

void ble_hci_sanitize_name(const char *in, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!in) return;

    size_t max_len = BLE_DEV_NAME_MAX;
    if (max_len >= out_cap) max_len = out_cap - 1;

    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        if (*p < 0x20 || *p > 0x7E) continue;
        if (*p == ' ' && n == 0) continue;
        if (n >= max_len) break;
        out[n++] = (char)*p;
    }
    while (n > 0 && out[n - 1] == ' ') n--;
    out[n] = '\0';
}

static void rebuild_dev_name(void) {
    if (g_custom_name[0] != '\0') {
        snprintf(g_dev_name, sizeof g_dev_name, "%s", g_custom_name);
    } else {
        snprintf(g_dev_name, sizeof g_dev_name, "%s", g_default_name);
    }
}

int ble_hci_set_custom_name(const char *custom, char *active_out, size_t active_cap) {
    char prev[sizeof g_dev_name];
    char clean[sizeof g_custom_name];
    snprintf(prev, sizeof prev, "%s", g_dev_name);
    ble_hci_sanitize_name(custom, clean, sizeof clean);
    snprintf(g_custom_name, sizeof g_custom_name, "%s", clean);
    rebuild_dev_name();
    if (active_out && active_cap) {
        snprintf(active_out, active_cap, "%s", g_dev_name);
    }
    return strcmp(prev, g_dev_name) != 0 ? 1 : 0;
}

void ble_hci_get_name(char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    snprintf(out, out_cap, "%s", g_dev_name);
}

static int module_loaded(const char *name) {
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return 0;
    char line[256];
    size_t nl = strlen(name);
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, name, nl) == 0 && (line[nl] == ' ' || line[nl] == '\t')) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int run_insmod(const char *ko_path) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        char *argv[] = { "insmod", (char *)ko_path, NULL };
        execv("/system/bin/insmod", argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static void find_bt_rfkill(void) {
    DIR *d = opendir("/sys/class/rfkill");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "rfkill", 6) != 0) continue;
        char p[300], buf[64] = "";
        snprintf(p, sizeof p, "/sys/class/rfkill/%s/type", e->d_name);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t r = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (r > 0 && strncmp(buf, "bluetooth", 9) == 0) {
            snprintf(g_rfkill_path, sizeof g_rfkill_path,
                     "/sys/class/rfkill/%s/state", e->d_name);
            break;
        }
    }
    closedir(d);
}

static void save_state_file(const char *path, mode_t mode, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return;
    size_t len = strlen(text);
    (void)write(fd, text, len);
    close(fd);
}

static int proc_is_hciattach_ttybt0(pid_t pid) {
    if (pid <= 0) return 0;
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
    if (strcmp(base, "hciattach") != 0) return 0;

    size_t pos = strlen(buf) + 1;
    while (pos < (size_t)r) {
        const char *arg = buf + pos;
        if (strcmp(arg, "/dev/ttyBT0") == 0) return 1;
        pos += strlen(arg) + 1;
    }
    return 0;
}

static pid_t read_saved_hciattach_pid(void) {
    FILE *f = fopen(BLE_HCIATTACH_PID_FILE, "r");
    if (!f) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1 || v <= 0) {
        fclose(f);
        return -1;
    }
    fclose(f);
    pid_t pid = (pid_t)v;
    return proc_is_hciattach_ttybt0(pid) ? pid : -1;
}

static void kill_hciattach_pid(pid_t pid, int is_child) {
    if (pid <= 0) return;
    if (kill(pid, SIGTERM) < 0 && errno == ESRCH) return;
    for (int i = 0; i < 15; i++) {
        if (is_child) {
            int st = 0;
            if (waitpid(pid, &st, WNOHANG) == pid) return;
        } else {
            if ((kill(pid, 0) < 0 && errno == ESRCH) ||
                !proc_is_hciattach_ttybt0(pid)) {
                return;
            }
        }
        usleep(100000);
    }
    (void)kill(pid, SIGKILL);
    if (is_child) {
        int st = 0;
        for (int i = 0; i < 5; i++) {
            if (waitpid(pid, &st, WNOHANG) == pid) return;
            usleep(50000);
        }
    } else {
        for (int i = 0; i < 5; i++) {
            if ((kill(pid, 0) < 0 && errno == ESRCH) ||
                !proc_is_hciattach_ttybt0(pid)) {
                return;
            }
            usleep(50000);
        }
    }
}

static int write_rfkill(char val) {
    int fd = open(g_rfkill_path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[2] = { val, '\n' };
    ssize_t w = write(fd, buf, 2);
    close(fd);
    return w > 0 ? 0 : -1;
}

static int read_suffix_from_btgatt(char out[5]) {
    FILE *f = fopen("/data/misc/bluetooth/btgatt.conf", "r");
    if (!f) return -1;
    char line[128];
    int ok = -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "Name=", 5) != 0) continue;
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\r' || line[l - 1] == '\n' || line[l - 1] == ' '))
            line[--l] = '\0';
        if (l >= 9) {
            int valid = 1;
            for (size_t i = l - 4; i < l; i++) {
                if (!isxdigit((unsigned char)line[i])) valid = 0;
            }
            if (valid) {
                for (int i = 0; i < 4; i++)
                    out[i] = (char)toupper((unsigned char)line[l - 4 + (size_t)i]);
                out[4] = '\0';
                ok = 0;
                break;
            }
        }
    }
    fclose(f);
    return ok;
}

static int hci_open_raw(void) {
    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, TG_BTPROTO_HCI);
    if (fd < 0) return -1;
    struct tg_sockaddr_hci addr;
    memset(&addr, 0, sizeof addr);
    addr.hci_family  = AF_BLUETOOTH;
    addr.hci_dev     = 0;
    addr.hci_channel = TG_HCI_CHANNEL_RAW;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int hci_cmd(int fd, uint16_t ogf, uint16_t ocf,
                   const uint8_t *params, uint8_t plen,
                   uint8_t *rsp, size_t rsp_cap, size_t *rsp_len) {
    uint16_t opcode = (uint16_t)((ogf << 10) | ocf);

    struct tg_hci_filter flt;
    memset(&flt, 0, sizeof flt);
    flt.type_mask     = (1u << HCI_EVT_PKT);
    flt.event_mask[0] = (1u << EVT_CMD_COMPLETE) | (1u << EVT_CMD_STATUS);
    flt.opcode        = opcode;
    if (setsockopt(fd, TG_SOL_HCI, TG_HCI_FILTER, &flt, sizeof flt) < 0)
        return -1;

    uint8_t pkt[4 + 255];
    pkt[0] = HCI_CMD_PKT;
    pkt[1] = (uint8_t)(opcode & 0xff);
    pkt[2] = (uint8_t)((opcode >> 8) & 0xff);
    pkt[3] = plen;
    if (plen && params) memcpy(pkt + 4, params, plen);

    ssize_t wr = write(fd, pkt, (size_t)4 + plen);
    if (wr != (ssize_t)(4 + plen)) return -1;

    int64_t deadline = ble_mono_ms() + 1500;
    while (1) {
        int64_t rem = deadline - ble_mono_ms();
        if (rem <= 0) return -1;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int pr = poll(&p, 1, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) return -1;

        uint8_t buf[300];
        ssize_t rd = read(fd, buf, sizeof buf);
        if (rd < 4 || buf[0] != HCI_EVT_PKT) continue;

        if (buf[1] == EVT_CMD_COMPLETE && rd >= 7) {
            uint16_t rop = (uint16_t)(buf[4] | ((uint16_t)buf[5] << 8));
            if (rop != opcode) continue;
            if (rsp && rsp_cap) {
                size_t avail = (size_t)(rd - 6);
                if (avail > rsp_cap) avail = rsp_cap;
                memcpy(rsp, buf + 6, avail);
                if (rsp_len) *rsp_len = avail;
            }
            return (buf[6] == 0x00) ? 0 : -(int)buf[6];
        }
        if (buf[1] == EVT_CMD_STATUS && rd >= 7) {
            uint16_t rop = (uint16_t)(buf[5] | ((uint16_t)buf[6] << 8));
            if (rop != opcode) continue;
            return (buf[3] == 0x00) ? 0 : -(int)buf[3];
        }
    }
}

static int spawn_hciattach(void) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        char *argv[] = { "hciattach", "-n", "/dev/ttyBT0", "sprd", NULL };
        execv("/system/bin/hciattach", argv);
        _exit(127);
    }
    g_hciattach_pid = pid;
    return 0;
}

static int push_hci_adv_payloads(void) {
    if (g_hci_fd < 0) return -1;

    /* Local Name BR/EDR/LE */
    uint8_t local_name[248];
    memset(local_name, 0, sizeof local_name);
    snprintf((char *)local_name, sizeof local_name, "%s", g_dev_name);
    (void)hci_cmd(g_hci_fd, 0x03, 0x0013, local_name, sizeof local_name, NULL, 0, NULL);

    /* ADV_IND (21 octets <= 31) : Flags (0x06) + UUID service 128 bits complet (0x07) */
    uint8_t adv_data[32];
    memset(adv_data, 0, sizeof adv_data);
    adv_data[0] = 21;
    adv_data[1] = 0x02; adv_data[2] = 0x01; adv_data[3] = 0x06;
    adv_data[4] = 17;   adv_data[5] = 0x07;
    memcpy(adv_data + 6, BLE_SVC_UUID_LE, 16);
    if (hci_cmd(g_hci_fd, 0x08, 0x0008, adv_data, sizeof adv_data, NULL, 0, NULL) < 0) {
        ble_logf("W", "LE Set Advertising Data failed");
        return -1;
    }

    /* SCAN_RSP (<= 22 octets <= 31) : Complete Local Name (0x09, 20 caracteres max) */
    uint8_t scan_rsp[32];
    memset(scan_rsp, 0, sizeof scan_rsp);
    size_t nlen = strlen(g_dev_name);
    if (nlen > BLE_DEV_NAME_MAX) nlen = BLE_DEV_NAME_MAX;
    if (nlen > 0) {
        scan_rsp[0] = (uint8_t)(2 + nlen);
        scan_rsp[1] = (uint8_t)(1 + nlen);
        scan_rsp[2] = 0x09;
        memcpy(scan_rsp + 3, g_dev_name, nlen);
    }
    if (hci_cmd(g_hci_fd, 0x08, 0x0009, scan_rsp, sizeof scan_rsp, NULL, 0, NULL) < 0) {
        ble_logf("W", "LE Set Scan Response Data failed");
        return -1;
    }
    return 0;
}

int ble_hci_load_driver(void) {
    if (!module_loaded("uwe5622_bsp_sdio")) {
        ble_logf("I", "loading uwe5622_bsp_sdio.ko");
        if (run_insmod("/system/lib/modules/uwe5622_bsp_sdio.ko") < 0) {
            ble_logf("E", "failed to load uwe5622_bsp_sdio.ko");
            return -1;
        }
    }
    if (!module_loaded("sprdbt_tty")) {
        ble_logf("I", "loading sprdbt_tty.ko");
        if (run_insmod("/system/lib/modules/sprdbt_tty.ko") < 0) {
            ble_logf("E", "failed to load sprdbt_tty.ko");
            return -1;
        }
    }
    for (int i = 0; i < 20; i++) {
        if (access("/dev/ttyBT0", R_OK | W_OK) == 0) break;
        usleep(100000);
    }
    find_bt_rfkill();
    return 0;
}

int ble_hci_start(char *name_out, size_t name_cap) {
    if (ble_hci_load_driver() < 0) return -1;

    /* Réutilise hci0 s'il est déjà attaché, sinon débloque rfkill et lance hciattach */
    int fd = hci_open_raw();
    if (fd < 0) {
        if (write_rfkill('1') == 0) {
            g_we_enabled_rfkill = 1;
            save_state_file(BLE_RFKILL_FLAG_FILE, 0644, "1\n");
        }
        usleep(150000);
        if (spawn_hciattach() < 0) {
            ble_logf("E", "cannot spawn hciattach");
            ble_hci_stop_all();
            return -1;
        }
        char pbuf[24];
        snprintf(pbuf, sizeof pbuf, "%d\n", (int)g_hciattach_pid);
        save_state_file(BLE_HCIATTACH_PID_FILE, 0644, pbuf);
        int64_t deadline = ble_mono_ms() + 6000;
        while (ble_mono_ms() < deadline) {
            int st = 0;
            if (waitpid(g_hciattach_pid, &st, WNOHANG) == g_hciattach_pid) {
                g_hciattach_pid = -1;
                unlink(BLE_HCIATTACH_PID_FILE);
                ble_logf("E", "hciattach exited early");
                ble_hci_stop_all();
                return -1;
            }
            fd = hci_open_raw();
            if (fd >= 0) break;
            usleep(150000);
        }
        if (fd < 0) {
            ble_logf("E", "hci0 did not appear");
            ble_hci_stop_all();
            return -1;
        }
    }
    close(fd);

    char suffix[5];
    if (read_suffix_from_btgatt(suffix) == 0) {
        snprintf(g_default_name, sizeof g_default_name, "TG-G3-%s", suffix);
    } else {
        snprintf(g_default_name, sizeof g_default_name, "TG-G3-BLE");
    }
    rebuild_dev_name();
    if (name_out && name_cap) {
        snprintf(name_out, name_cap, "%s", g_dev_name);
    }
    ble_logf("I", "hci0 ready, name=%s", g_dev_name);
    return 0;
}

static int hci_set_adv_fd(int fd, int enable) {
    if (fd < 0) return -1;
    uint8_t val = enable ? 0x01 : 0x00;
    return hci_cmd(fd, 0x08, 0x000A, &val, 1, NULL, 0, NULL);
}

int ble_hci_set_adv(int enable) {
    return hci_set_adv_fd(g_hci_fd, enable);
}

int ble_hci_refresh_adv_name(void) {
    if (g_hci_fd < 0) return -1;
    (void)ble_hci_set_adv(0);
    int rc = push_hci_adv_payloads();
    if (ble_hci_set_adv(1) < 0) {
        ble_logf("W", "LE Set Advertising Enable failed after rename");
        return -1;
    }
    if (rc == 0) {
        ble_logf("I", "advertising updated, name=%s", g_dev_name);
    }
    return rc;
}

int ble_hci_radio_up(void) {
    if (g_hci_fd < 0) {
        g_hci_fd = hci_open_raw();
        if (g_hci_fd < 0) {
            ble_logf("E", "hci_open_raw failed: %s", strerror(errno));
            return -1;
        }
    }
    if (ioctl(g_hci_fd, TG_HCIDEVUP, (unsigned long)0) < 0 && errno != EALREADY) {
        ble_logf("E", "HCIDEVUP failed: %s", strerror(errno));
        return -1;
    }

    /* Activer le support LE côté hôte */
    uint8_t le_host[2] = { 0x01, 0x00 };
    (void)hci_cmd(g_hci_fd, 0x03, 0x006D, le_host, 2, NULL, 0, NULL);

    /* Fallback MAC si btgatt.conf était absent */
    if (strcmp(g_default_name, "TG-G3-BLE") == 0) {
        uint8_t rsp[16];
        size_t rlen = 0;
        if (hci_cmd(g_hci_fd, 0x04, 0x0009, NULL, 0, rsp, sizeof rsp, &rlen) == 0 && rlen >= 7) {
            snprintf(g_default_name, sizeof g_default_name, "TG-G3-%02X%02X", rsp[2], rsp[1]);
            rebuild_dev_name();
        }
    }

    /* Stopper toute diffusion existante avant reconfiguration */
    (void)ble_hci_set_adv(0);

    /* Paramètres ADV_IND : intervalle 100 ms (0x00A0), canaux 37/38/39 */
    uint8_t adv_params[15] = {
        0xA0, 0x00, 0xA0, 0x00,
        0x00,                   /* ADV_IND connectable & scannable */
        0x00,                   /* public own addr */
        0x00,                   /* peer addr type */
        0,0,0,0,0,0,
        0x07,                   /* all 3 advertising channels */
        0x00                    /* allow scan/connect from any */
    };
    if (hci_cmd(g_hci_fd, 0x08, 0x0006, adv_params, sizeof adv_params, NULL, 0, NULL) < 0) {
        ble_logf("W", "LE Set Advertising Parameters failed");
        return -1;
    }

    if (push_hci_adv_payloads() < 0) {
        return -1;
    }

    if (ble_hci_set_adv(1) < 0) {
        ble_logf("W", "LE Set Advertising Enable failed");
        return -1;
    }
    return 0;
}

void ble_hci_radio_down(void) {
    int fd = g_hci_fd;
    int own_fd = 0;
    if (fd < 0) {
        fd = hci_open_raw();
        own_fd = 1;
    }
    if (fd >= 0) {
        errno = 0;
        int adv_rc = hci_set_adv_fd(fd, 0);
        if (adv_rc < 0 && adv_rc != -0x0C && errno != ENETDOWN && errno != ENODEV) {
            ble_logf("W", "LE Set Advertising Disable failed: %d", adv_rc);
        }
        if (ioctl(fd, TG_HCIDEVDOWN, (unsigned long)0) < 0 &&
            errno != ENODEV && errno != EALREADY && errno != ENETDOWN) {
            ble_logf("W", "HCIDEVDOWN failed: %s", strerror(errno));
        }
        close(fd);
        if (!own_fd) g_hci_fd = -1;
    } else {
        g_hci_fd = -1;
    }
}

void ble_hci_stop_all(void) {
    ble_hci_radio_down();

    pid_t child_pid = g_hciattach_pid;
    if (child_pid > 0) {
        kill_hciattach_pid(child_pid, 1);
        g_hciattach_pid = -1;
    }
    pid_t saved_pid = read_saved_hciattach_pid();
    if (saved_pid > 0 && saved_pid != child_pid) {
        ble_logf("I", "stopping saved hciattach pid=%d", (int)saved_pid);
        kill_hciattach_pid(saved_pid, 0);
    }
    unlink(BLE_HCIATTACH_PID_FILE);

    if (g_we_enabled_rfkill || access(BLE_RFKILL_FLAG_FILE, F_OK) == 0) {
        find_bt_rfkill();
        if (write_rfkill('0') < 0) {
            ble_logf("W", "failed to disable rfkill (%s): %s",
                     g_rfkill_path, strerror(errno));
        }
        g_we_enabled_rfkill = 0;
        unlink(BLE_RFKILL_FLAG_FILE);
    }
}
