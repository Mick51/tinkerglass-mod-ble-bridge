// SPDX-License-Identifier: AGPL-3.0-or-later
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tg.h"
#include "bridge_common.h"

TG_MOD(BLE_MOD_ID);

static const tg_host *g_host;
static int g_sock = -1;
static struct sockaddr_un g_dst;
static socklen_t g_dst_len;

static int (*g_real_update)(void *);
static int g_sym_state; /* 0 = pas encore résolu, 1 = OK, -1 = indisponible */

static int (*g_count)(void *);
static void *(*g_at)(void *, int);
static void *(*g_auto_object)(void *, void *);
static void *g_vmt_osd;
static void *g_status;
static void *g_status_class;
static int (*g_connected)(void *);
static int (*g_motors)(void *);

static int64_t g_next_poll_ms;
static int64_t g_next_send_ms;
static int64_t g_until_ms;
static ble_flight_pkt_t g_last;
static int g_have_last;

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void resolve_symbols(void) {
    if (g_sym_state != 0) return;

    *(void **)&g_count       = dlsym(RTLD_DEFAULT, "CoreGroup_CountViews");
    *(void **)&g_at          = dlsym(RTLD_DEFAULT, "CoreGroup_GetViewAtIndex");
    *(void **)&g_auto_object = dlsym(RTLD_DEFAULT, "EwGetAutoObject");
    g_vmt_osd                = dlsym(RTLD_DEFAULT, "__vmt_DuOSDView");
    g_status                 = dlsym(RTLD_DEFAULT, "DuOSDgCommonStatus");
    g_status_class           = dlsym(RTLD_DEFAULT, "__vmt_DuOSDCommonStatus");
    *(void **)&g_connected   = dlsym(RTLD_DEFAULT, "DuOSDCommonStatus_OnGetIsUavConnectedProp");
    *(void **)&g_motors      = dlsym(RTLD_DEFAULT, "DuOSDCommonStatus_OnGetIsMotorUpProp");

    if (g_count && g_at && g_auto_object && g_vmt_osd &&
        g_status && g_status_class && g_connected && g_motors) {
        g_sym_state = 1;
        TG_LOG(g_host, TG_INFO, "flight watch attached to DuOSDCommonStatus");
    } else {
        g_sym_state = -1;
        TG_LOG(g_host, TG_WARN, "DuOSDCommonStatus symbols missing: flight lockout unavailable");
    }
}

/* Vérifie la présence d'une vue DuOSDView dans le groupe racine */
static int has_osd_view(void *root) {
    int n = g_count(root);
    if (n <= 0 || n > 256) return 0;
    for (int i = 0; i < n; i++) {
        void *v = g_at(root, i);
        if (v && *(void **)v == g_vmt_osd) return 1;
    }
    return 0;
}

static void send_pkt(const ble_flight_pkt_t *pkt, int64_t now) {
    if (g_sock < 0) return;
    int changed = !g_have_last || memcmp(&g_last, pkt, sizeof *pkt) != 0;
    if (!changed && now < g_next_send_ms) return;

    (void)sendto(g_sock, pkt, sizeof *pkt, MSG_DONTWAIT | MSG_NOSIGNAL,
                 (const struct sockaddr *)&g_dst, g_dst_len);
    g_last = *pkt;
    g_have_last = 1;
    g_next_send_ms = now + 500;
}

static void watch_tick(void *root) {
    int64_t now = mono_ms();
    if (now < g_next_poll_ms) return;
    g_next_poll_ms = now + 250;

    if (g_sym_state == 0) resolve_symbols();
    if (g_sym_state != 1 || !root || !has_osd_view(root)) return;

    void *s = g_auto_object(g_status, g_status_class);
    int conn = s ? (g_connected(s) & 0xff) : 0;
    int mot  = s ? (g_motors(s) & 0xff) : 0;

    /* Même logique que mods/analog : maintien 10 s si le lien se coupe moteurs actifs */
    if (conn) g_until_ms = mot ? (now + 10000) : 0;
    int flying = (now < g_until_ms) ? 1 : 0;

    ble_flight_pkt_t pkt = {
        .version   = 1,
        .connected = (uint8_t)conn,
        .motors    = (uint8_t)mot,
        .flying    = (uint8_t)flying
    };
    send_pkt(&pkt, now);
}

__attribute__((visibility("default"))) int CoreRoot__DoesNeedUpdate(void *root) {
    int (*real)(void *) = __atomic_load_n(&g_real_update, __ATOMIC_ACQUIRE);
    if (!real) {
        *(void **)&real = dlsym(RTLD_NEXT, "CoreRoot__DoesNeedUpdate");
        __atomic_store_n(&g_real_update, real, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&g_host, __ATOMIC_ACQUIRE)) {
        watch_tick(root);
    }
    return real ? real(root) : 0;
}

__attribute__((visibility("default"))) int tg_mod_init(const tg_host *host) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        memset(&g_dst, 0, sizeof g_dst);
        g_dst.sun_family = AF_UNIX;
        if (strlen(BLE_FLIGHT_SOCK) < sizeof g_dst.sun_path) {
            strcpy(g_dst.sun_path, BLE_FLIGHT_SOCK);
            g_dst_len = (socklen_t)sizeof g_dst;
            g_sock = fd;
        } else {
            close(fd);
        }
    }
    __atomic_store_n(&g_host, host, __ATOMIC_RELEASE);
    TG_LOG(host, TG_INFO, "flight watch ready (sock=%d)", g_sock);

    /* Déclenchement asynchrone et détaché de autostart au boot sans bloquer dji_glasses ni créer de zombie */
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() == 0) {
            setsid();
            freopen("/dev/null", "r", stdin);
            freopen("/dev/null", "w", stdout);
            freopen("/dev/null", "w", stderr);
            sleep(3);
            execl("/vendor/tinkerglass/current/mods/mick51_ble_bridge/bin/ble_bridge",
                  "ble_bridge", "autostart", (char *)NULL);
            _exit(127);
        }
        _exit(0);
    } else if (pid > 0) {
        waitpid(pid, NULL, 0);
    }

    return 0;
}
