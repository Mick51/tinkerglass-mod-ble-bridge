// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BLE_BRIDGE_COMMON_H
#define BLE_BRIDGE_COMMON_H

#include <stddef.h>
#include <stdint.h>

#include "tg_contract.h"

#define BLE_MOD_ID          "mick51_ble_bridge"
#define BLE_PROTO_VERSION   1
#define BLE_MAX_FRAME       8192

/* Chemins dérivés du contrat tinkerglass (aucun chemin en dur ailleurs) */
#define BLE_SETTINGS_FILE   TG_PATH_CURRENT "/" TG_FILE_SETTINGS
#define BLE_TGD_BIN         TG_PATH_CURRENT "/" TG_FILE_TGD
#define BLE_RUN_DIR         TG_PATH_RUN "/" BLE_MOD_ID
#define BLE_DATA_DIR        TG_PATH_DATA "/" BLE_MOD_ID
#define BLE_STATE_FILE      BLE_RUN_DIR "/ble.state"
#define BLE_FLIGHT_SOCK     BLE_RUN_DIR "/flight.sock"
#define BLE_PIN_FILE        BLE_DATA_DIR "/generated_pin"
#define BLE_ENABLED_FILE    BLE_DATA_DIR "/enabled"
#define BLE_LOG_FILE        BLE_RUN_DIR "/ble_bridge.log"

/* Tailles alignées sur device/runtime/common/tgc.h */
#define BLE_CFG_KEY         40
#define BLE_CFG_VALUE       96
#define BLE_CFG_LABEL       64
#define BLE_CFG_OPTS        1024
#define BLE_CFG_MAX_FIELDS  32

/* UUIDs GATT 128 bits (stockés little-endian dans bridge_gatt.c) */
#define BLE_UUID_SERVICE    "7b9a0001-4d51-4e7a-9b3c-8f2d1e6a5c00"
#define BLE_UUID_RX         "7b9a0002-4d51-4e7a-9b3c-8f2d1e6a5c00"
#define BLE_UUID_TX         "7b9a0003-4d51-4e7a-9b3c-8f2d1e6a5c00"
#define BLE_UUID_STATUS     "7b9a0004-4d51-4e7a-9b3c-8f2d1e6a5c00"

/* Paquet datagramme envoyé par src/flight_watch.c au changement d'état */
typedef struct {
    uint8_t version;    /* 1 */
    uint8_t connected;  /* 0 ou 1 */
    uint8_t motors;     /* 0 ou 1 */
    uint8_t flying;     /* 0 ou 1 (maintien 10 s après perte de lien) */
} ble_flight_pkt_t;

typedef struct {
    char mod[64];
    char type[8];       /* bool, int, enum, string */
    char key[BLE_CFG_KEY];
    char def[BLE_CFG_VALUE];
    char label[BLE_CFG_LABEL];
    char opts[BLE_CFG_OPTS];
    int live;
    int secret;
} ble_cfg_field_t;

typedef struct {
    ble_cfg_field_t *items;
    size_t count;
    size_t cap;
} ble_cfg_schema_t;

typedef struct {
    char key[BLE_CFG_KEY];
    char val[BLE_CFG_VALUE];
} ble_cfg_kv_t;

/* Buffer dynamique simple pour construire le JSON sans troncature */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} ble_strbuf_t;

void sb_init(ble_strbuf_t *sb);
void sb_free(ble_strbuf_t *sb);
int  sb_append(ble_strbuf_t *sb, const char *s, size_t n);
int  sb_ch(ble_strbuf_t *sb, char c);
int  sb_printf(ble_strbuf_t *sb, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
int  sb_json_str(ble_strbuf_t *sb, const char *s);

/* bridge_cfg.c */
int  cfg_schema_load(ble_cfg_schema_t *s);
void cfg_schema_free(ble_cfg_schema_t *s);
const ble_cfg_field_t *cfg_field_find(const ble_cfg_schema_t *s,
                                      const char *mod, const char *key);
int  cfg_list_mods_json(const ble_cfg_schema_t *s, ble_strbuf_t *out);
int  cfg_schema_json(const ble_cfg_schema_t *s, const char *mod, ble_strbuf_t *out);
int  cfg_get_json(const ble_cfg_schema_t *s, const char *mod,
                  ble_strbuf_t *out, const char **err_code);
int  cfg_set_json(const ble_cfg_schema_t *s, const char *mod,
                  const ble_cfg_kv_t *kvs, size_t n, int read_only,
                  ble_strbuf_t *out, const char **err_code);

#endif
