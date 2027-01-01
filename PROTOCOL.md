# BLE Bridge Protocol (v1)

Lightweight GATT protocol for `mick51_ble_bridge` on DJI Goggles 3 (`zv902`).
Runs directly over Linux L2CAP/ATT sockets (no D-Bus or `bluetoothd` dependency)
and does not touch Wi-Fi interfaces or configuration.

## 1. Advertising & Identity

- **Local Name**: `TG-G3-XXXX` — derived from the last 4 hex characters of the
  goggles' unit suffix (e.g. `Name=DJI-GOGGLES3-4CD2` in
  `/data/misc/bluetooth/btgatt.conf`, falling back to the last 4 hex digits of
  the `hci0` BD address).
- **Flags**: `0x06` (LE General Discoverable, BR/EDR Not Supported).
- **Advertising**: stopped immediately while an aircraft is connected with
  motors running, during the post-disarm cooldown, or when the mod is toggled
  off.
- **Connection limit**: 1 active central at a time.

## 2. GATT Service & Characteristics

Base 128-bit UUID (custom for `mick51_ble_bridge`):

| Role | UUID | Properties | Auth required |
|---|---|---|---|
| Service | `7b9a0001-4d51-4e7a-9b3c-8f2d1e6a5c00` | Primary Service | — |
| RX (Client → Goggles) | `7b9a0002-4d51-4e7a-9b3c-8f2d1e6a5c00` | Write, Write Without Response | Yes (except `hello`, `auth`) |
| TX (Goggles → Client) | `7b9a0003-4d51-4e7a-9b3c-8f2d1e6a5c00` | Notify | Yes (events sent anytime) |
| Status | `7b9a0004-4d51-4e7a-9b3c-8f2d1e6a5c00` | Read, Notify | No (minimal state only) |

The **Status** characteristic exposes a compact UTF-8 JSON object with no
sensitive data and no mod list:

```json
{"proto":1,"state":"ready","auth":"none","ro":false}
