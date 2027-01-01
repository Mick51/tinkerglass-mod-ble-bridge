# Tinkerglass BLE Bridge (`mick51_ble_bridge`)

Mod [Tinkerglass](https://tinkerglass.org/) pour **DJI Goggles 3** (`zv902`) exposant un serveur GATT Bluetooth LE léger (sans D-Bus, sans toucher à la configuration Wi-Fi) pour piloter et inspecter la configuration des mods depuis l'application Android compagnon.

![Aperçu de l'application Android TG BLE Bridge](docs/screenshot-android.png)

## Fonctionnalités

* **Contrôle BLE / HCI :** chargement de `sprdbt_tty.ko`, gestion de `rfkill0` et `hciattach` sur `/dev/ttyBT0`, verrouillage automatique de sécurité pendant l'armement (`DuOSDCommonStatus` via `CoreRoot__DoesNeedUpdate`).
* **Télémétrie Goggles 3 :**
  * Batterie et état de charge (parsing des logs `DUSS70` / `DUSS7F` avec arbitrage `charge_state[2]` → `bat_chg = 1`).
  * Espace libre/total des mods sur `/vendor`.
  * Mémoire vive disponible (`MemAvailable` via `/proc/meminfo`).
* **Configuration des mods :** lecture des schémas installés (avec masquage des champs secrets) et application des changements via `tgd config set`.
* **Intégration UI Goggles :** interrupteur **BLE Bridge** dans le menu et carte d'état en direct sur l'accueil (`ble.state` au format `pid=<PID>`).

## Architecture

* `mod.json` — manifeste et déclaration des capacités / options du mod.
* `PROTOCOL.md` — spécification du protocole BLE / GATT.
* `src/bridge_main.c` — boucle principale, télémétrie (batterie, stockage, RAM), gestion des logs et cycle de vie.
* `src/bridge_gatt.c` — serveur GATT BLE, authentification PIN et échanges de trames.
* `src/bridge_hci.c` — initialisation et pilotage de l'interface HCI / UART.
* `src/bridge_cfg.c` — lecture des schémas et écriture de configuration.
* `src/bridge_common.h` & `src/bridge_proto.h` — structures partagées et constantes protocole.
* `src/flight_watch.c` — surveillance de l'état de vol / armement.

## Déploiement (développement)

```powershell
$env:PATH += ";D:\adb"
$env:ANDROID_SERIAL = "<SERIAL_GOGGLES>"
cd C:\Users\naudc\tinkerglass

pnpm tg dev check --dir=mods-external/mick51_ble_bridge --target=g3
pnpm tg dev build
pnpm tg dev push network mick51_ble_bridge
