# Tinkerglass BLE Bridge (`mick51_ble_bridge`)

[Tinkerglass](https://tinkerglass.org/) mod for **DJI Goggles 3** (`zv902`) exposing a lightweight Bluetooth LE GATT server (no D-Bus, without touching the Wi-Fi configuration) to control and inspect mod configurations from the companion Android app.

![TG BLE Bridge Android App Preview](docs/screenshot-android.jpg)

## Compatibility

> **Note:** This mod has **only been tested on the DJI Goggles 3 (`zv902`)**. It has not been tested on the DJI Goggles 2 or Goggles N3, and it is unknown whether it works in the same way (or whether Bluetooth hardware/support is available on those models).

## Features

* **BLE / HCI Control:** loads `sprdbt_tty.ko`, manages `rfkill0` and `hciattach` on `/dev/ttyBT0`, and provides an automatic safety lock while armed (`DuOSDCommonStatus` via `CoreRoot__DoesNeedUpdate`).
* **Goggles 3 Telemetry:**
  * Battery level and charging state (parses `DUSS70` / `DUSS7F` logs with `charge_state[2]` → `bat_chg = 1` arbitration).
  * Free/total mod storage space on `/vendor`.
  * Available RAM (`MemAvailable` via `/proc/meminfo`).
* **Mod Configuration:** reads installed schemas (with secret fields masked) and applies changes via `tgd config set`.
* **Goggles UI Integration:** **BLE Bridge** toggle switch in the menu and live status card on the home screen (`ble.state` in `pid=<PID>` format).

## Architecture

* `mod.json` — manifest and declaration of mod capabilities / options.
* `PROTOCOL.md` — BLE / GATT protocol specification.
* `src/bridge_main.c` — main loop, telemetry (battery, storage, RAM), logging, and lifecycle management.
* `src/bridge_gatt.c` — BLE GATT server, PIN authentication, and frame exchange.
* `src/bridge_hci.c` — HCI / UART interface initialization and control.
* `src/bridge_cfg.c` — schema reading and configuration writing.
* `src/bridge_common.h` & `src/bridge_proto.h` — shared structures and protocol constants.
* `src/flight_watch.c` — flight / arming state monitoring.

## Deployment (Development)

```powershell
$env:PATH += ";D:\adb"
$env:ANDROID_SERIAL = "<SERIAL_GOGGLES>"

<img width="946" height="2048" alt="957156371_1855575169026818_6756394125812355155_n" src="https://github.com/user-attachments/assets/08b1cb53-d930-45ed-830b-cfde61ec71ca" />

cd C:\Users\naudc\tinkerglass

pnpm tg dev check --dir=mods-external/mick51_ble_bridge --target=g3
pnpm tg dev build
pnpm tg dev push network mick51_ble_bridge
