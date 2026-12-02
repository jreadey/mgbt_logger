# mgbt_logger

BLE reverse-engineering toolkit for the MG Energy Systems BMS (Master LV)
and the MG Connect / MG Energy Connect app, used to monitor the LiFePO4
batteries on the boat. MG doesn't publish the BLE protocol, so this
started as a generic sniffing toolkit and turned into a working decoder
once the framing was cracked (see Findings below).

## Setup

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### macOS Bluetooth permission

The first time you run a scan, macOS needs to grant your terminal app
Bluetooth access. If `mgbt.py scan` just hangs with no output, it's almost
always this — go to **System Settings → Privacy & Security → Bluetooth**
and make sure Terminal (or iTerm2, whatever you're running from) is
enabled. If it's not listed yet, run a scan once to trigger the permission
prompt, approve it, then re-run.

### Pairing

The device requires BLE bonding. When prompted for a passcode, use
`000000` (six zeros) — MG's documented default
([source](https://docs.mgenergysystems.eu/en/user-guides/mg-connect-app)).
Bluetooth must also be enabled on the physical unit itself (disabled by
default) — on a Master LV, press the start/stop button fast 3x while in
Normal/Failsafe operation; 3 beeps + LED blinks confirm it.

## Usage

```sh
# 1. Find the device
python mgbt.py scan --duration 10

# 2. Dump its services/characteristics once you have the address
python mgbt.py explore <address>

# 3. Log live notification traffic
python mgbt.py monitor <address>

# 4. Decode a captured log against known registers
python decode.py logs/monitor_<timestamp>.csv

# 5. Auto-find the BMS and print a live decoded summary
python mgbt.py status --verbose
```

`status` auto-discovers the BMS by name (no address needed), then prints
Voltage/Current/Power/SOC — all pack-level; the app has no per-battery
SOC to find. `--verbose` also prints per-module cell voltages (computing
highest/lowest itself from the 8-cell array, since the app only sends
those explicitly from a single battery's own detail page) and
temperature extremes, but only picks those up while MG Connect's
module-list or per-battery detail screen is open on another device (see
"Getting the notify stream to actually produce data" below) — pack-level
and per-module data stream on different app screens, so you may need
separate runs to capture both.

On macOS, bleak addresses are CoreBluetooth UUIDs (not MAC addresses) —
`scan` will print the right value to pass to the other commands.

### Getting the notify stream to actually produce data

The BMS does **not** stream telemetry just because something is
connected/subscribed — it only pushes data while the MG Connect app's
live detail screen is open and actively polling. To capture:

1. Open MG Energy Connect on the same Mac, navigate to the live battery
   detail screen (or the per-battery module list, for cell voltages), and
   leave it open.
2. Run `mgbt.py monitor <address>` in another terminal. macOS's
   CoreBluetooth stack appears to multiplex both the app's and the
   script's connections onto the same underlying link, so both can read
   the stream at once — no need to disconnect the app.

## Findings

The device is an **MG Master LV** (confirmed via the Device Information
service, which reads back `MG Energy Systems`). Its public CAN-bus
protocol is documented in MG's own [Master LV Communication Guide](https://downloads.mgenergysystems.eu/masterlv/documents/communication-guide-en)
(saved locally as `docs_masterlv_comm_guide.txt` after PDF-to-text
extraction) — a register-ID based scheme:

- **VREG** (Victron-compatible): CAN payload `0x66 0x99 <regId.L> <regId.H> <data...>`
- **MGREG** (MG's own): CAN payload `0x88 0x9C <regId.L> <regId.H> <data...>`

The BLE notify channel (`4d470001`, service `4d470000-806f-46f1-...`,
"4d47" = ASCII "MG") turns out to reuse the **same register-ID address
space**, just without the CAN magic bytes, plus at least one BLE-only
message type for cell-level arrays:

| Frame type | Format |
|---|---|
| `0x80` | `[0x80][regId.L][regId.H][data, little-endian]` — single register value, matches VREG/MGREG IDs where public |
| `0x82` | `[0x82][regId.L][regId.H][module idx][3 reserved][...]` — per-module data (BLE-only, not in the public CAN docs); two known shapes: an 8x`uint16` cell-voltage array, and a `[value: uint16][2 reserved][cell index][4 trailing bytes, constant]` shape used for per-module min/max extremes |

### Confirmed/decoded registers (see `decode.py`)

| regId | Name | Type | Source |
|---|---|---|---|
| `0x48EE` | System Voltage | `sn32`, 0.001V | Public MGREG, confirmed by exact match to app's Pack Voltage |
| `0x931A` | System Current | `sn32`, 0.001A | Not public — inferred, confirmed by correlation to app's Current reading |
| `0xDCDD` | State of Charge | `uint8`, 1% | Not public — confirmed by watching SOC tick 7%→8%→9%→10% in the app while charging, matching the capture |
| `0xE3A7` | Number of battery modules | `uint8` | Not public — constant `4`, matches the 4 module indices seen in cell-voltage frames |
| `0x1932` (type `0x82`) | Per-module cell voltages | 8x `uint16`, 1mV | BLE-only, decoded directly — values land in the expected 3.28–3.30V LiFePO4 range |
| `0x984C` (type `0x82`) | Highest cell voltage (+ cell index) | `uint16` mV + `uint8` index | BLE-only — confirmed exact match against the app's Battery 1 detail screen |
| `0x6D45` (type `0x82`) | Lowest cell voltage (+ cell index) | `uint16` mV + `uint8` index | BLE-only — confirmed exact match, and cross-checked against the live cell-voltage array (index pointed at the array's actual minimum) |
| `0x682D` (type `0x82`) | Highest cell temperature (+ sensor index) | `uint16` deg C (no scaling) + `uint8` index | BLE-only — confirmed exact match, 18°C |
| `0x988B` (type `0x82`) | Lowest cell temperature (+ sensor index) | `uint16` deg C (no scaling) + `uint8` index | BLE-only — confirmed exact match, 16°C (per-module; the pack-wide low of 14°C seen earlier lives in a different module) |

Plus the full public VREG/MGREG table from the communication guide is
wired into `decode.py` (SOC via `0x0FFF`, status flags via `0x2100`,
alarms, BMS state, etc.) — those haven't been individually confirmed over
BLE yet, but are there to try.

### Still unknown

A handful of regularly-seen register IDs remain unexplained — notably a
9-byte message type (regIds `0x1484`, `0x1862`, `0x31B9`, `0x7630`, one
per module, trailing bytes `00 36 22` constant across all of them), and
an all-zero message (`0x82 0x2C 0xBF` + module index + 7 zero bytes) seen
alongside the cell-voltage frames. Both might be per-module status/
balancing flags that just happen to be zero/constant right now.

## Files

- `mgbt.py` — the CLI (scan / explore / monitor / write / status)
- `mgreg.py` — shared register-ID decoder (used by `mgbt.py status` and `decode.py`)
- `decode.py` — decodes a `monitor` CSV log against the known register table
- `docs_masterlv_comm_guide.txt` — text-extracted MG Master LV Communication
  Guide (CAN/VREG/MGREG reference)
- `logs/` — CSV captures from `monitor`, timestamped
