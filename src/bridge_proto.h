// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BLE_BRIDGE_PROTO_H
#define BLE_BRIDGE_PROTO_H

#include <stddef.h>
#include <stdint.h>

/* Utilitaires (bridge_main.c) */
int64_t ble_mono_ms(void);
void ble_logf(const char *lvl, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* Constantes ABI Linux Bluetooth (pas de headers BlueZ dans le NDK) */
#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH    31
#endif
#define TG_BTPROTO_L2CAP 0
#define TG_BTPROTO_HCI   1
#define TG_BDADDR_LE_PUB 0x01
#define TG_ATT_CID       4

/* bridge_hci.c */
extern const uint8_t BLE_SVC_UUID_LE[16];
int  ble_hci_load_driver(void);
int  ble_hci_start(char *name_out, size_t name_cap);
void ble_hci_sanitize_name(const char *in, char *out, size_t out_cap);
int  ble_hci_set_custom_name(const char *custom, char *active_out, size_t active_cap);
void ble_hci_get_name(char *out, size_t out_cap);
int  ble_hci_refresh_adv_name(void);
int  ble_hci_radio_up(void);
int  ble_hci_set_adv(int enable);
void ble_hci_radio_down(void);
void ble_hci_stop_all(void);

/* bridge_gatt.c */
typedef struct {
    const char *state;   /* "ready", "armed", "cooldown" */
    int read_only;
    const char *name;
    const char *pin;     /* exactement 4 chiffres */
    int64_t now_ms;
    int bat_pct;         /* 0..100, ou -1 si indisponible */
    int bat_chg;         /* 0 ou 1 */
    int store_free_mb;   /* Mo libres sur /vendor (mods), ou -1 */
    int store_tot_mb;    /* Mo totaux sur /vendor (mods), ou -1 */
    int ram_free_mb;     /* MemAvailable en Mo, ou -1 */
} ble_ctx_t;

int  ble_gatt_listen(void);
void ble_gatt_session_reset(int client_fd, const char *dev_name);
void ble_gatt_set_dev_name(const char *dev_name);
int  ble_gatt_handle_client(int client_fd, ble_ctx_t *ctx, int *want_disconnect);
void ble_gatt_tick(int client_fd, ble_ctx_t *ctx, int *want_disconnect);
void ble_gatt_notify_event(int client_fd, const char *event_json);
void ble_gatt_update_status(int client_fd, const ble_ctx_t *ctx);

#endif
