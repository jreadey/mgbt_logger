#!/usr/bin/env python3
"""
mgbt.py — BLE reverse-engineering toolkit for the MG Connect / MG LiFePO4 BMS.

MG doesn't publish the BLE protocol, so this gives you the primitives to
poke at it yourself:

    scan      find nearby BLE devices (look for your BMS by name/RSSI)
    explore   connect once, dump every service/characteristic, read what's readable
    monitor   subscribe to notifications and log raw bytes with timestamps
    write     send a raw hex payload to a characteristic (for probing commands)
    status    auto-find the BMS and print decoded voltage/current/power/SOC

Typical workflow:
  1. `scan` to find the device address.
  2. `explore <address>` to see what services/characteristics exist and
     which ones are notify/read/write.
  3. `monitor <address>` while you operate the MG Connect app (or the BMS
     itself) — watch what values the app shows, correlate against the
     logged raw frames by timestamp. This is the core of the reverse
     engineering: you need a known "ground truth" value (e.g. app says
     13.2V) to match against bytes in the log.
  4. Once you spot framing (headers, lengths, checksums), `write` lets you
     try replaying/mutating request frames if the BMS expects a poll
     command rather than streaming unsolicited.

Requires: pip install -r requirements.txt  (bleak)
"""
import argparse
import asyncio
import csv
import sys
import time
from datetime import datetime
from pathlib import Path

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic

import mgreg

LOG_DIR = Path(__file__).parent / "logs"
NOTIFY_CHAR_UUID = "4d470001-806f-46f1-b79b-a356337d4e32"
DEVICE_NAME_PREFIX = "MG BLE Device"


def hexdump(data: bytes) -> str:
    return " ".join(f"{b:02x}" for b in data)


def printable_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


# ---------------------------------------------------------------- scan ----
async def cmd_scan(args: argparse.Namespace) -> None:
    print(f"Scanning for {args.duration}s ...\n")

    def callback(device, advertisement_data):
        if args.all or device.name:
            svc_uuids = ", ".join(advertisement_data.service_uuids) or "-"
            mfg = advertisement_data.manufacturer_data
            mfg_str = (
                ", ".join(f"{cid:#06x}:{hexdump(bytes(d))}" for cid, d in mfg.items())
                if mfg
                else "-"
            )
            print(
                f"{device.address}  rssi={advertisement_data.rssi:>4}  "
                f"name={device.name!r:<30} svc_uuids=[{svc_uuids}]  mfg=[{mfg_str}]"
            )

    scanner = BleakScanner(detection_callback=callback)
    await scanner.start()
    await asyncio.sleep(args.duration)
    await scanner.stop()


# -------------------------------------------------------------- explore ----
async def cmd_explore(args: argparse.Namespace) -> None:
    print(f"Connecting to {args.address} ...")
    async with BleakClient(args.address) as client:
        print(f"Connected: {client.is_connected}\n")
        for service in client.services:
            print(f"[Service] {service.uuid}  ({service.description})")
            for char in service.characteristics:
                props = ",".join(char.properties)
                print(f"    [Char] {char.uuid}  handle={char.handle}  props=({props})")
                for desc in char.descriptors:
                    print(f"        [Desc] {desc.uuid}  handle={desc.handle}")

                if "read" in char.properties and not args.no_read:
                    try:
                        value = await client.read_gatt_char(char)
                        print(
                            f"        -> read: {hexdump(value)}  "
                            f"(ascii: {printable_ascii(value)!r})"
                        )
                    except Exception as e:  # noqa: BLE001 - surfacing to user is the point
                        print(f"        -> read failed: {e}")
        print()


# -------------------------------------------------------------- monitor ----
async def cmd_monitor(args: argparse.Namespace) -> None:
    LOG_DIR.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = LOG_DIR / f"monitor_{ts}.csv"

    wanted = set(u.lower() for u in args.chars) if args.chars else None

    print(f"Connecting to {args.address} ...")
    async with BleakClient(args.address) as client:
        print(f"Connected: {client.is_connected}")

        notify_chars = [
            char
            for service in client.services
            for char in service.characteristics
            if ("notify" in char.properties or "indicate" in char.properties)
            and (wanted is None or char.uuid.lower() in wanted)
        ]
        if not notify_chars:
            print("No notify/indicate characteristics found (matching filter).")
            return

        with open(log_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "characteristic", "hex", "ascii", "len"])
            f.flush()

            def make_handler(char_uuid: str):
                def handler(_: BleakGATTCharacteristic, data: bytearray):
                    now = datetime.now().isoformat(timespec="milliseconds")
                    hx = hexdump(data)
                    asc = printable_ascii(data)
                    print(f"[{now}] {char_uuid}  len={len(data):<3} {hx}   |{asc}|")
                    writer.writerow([now, char_uuid, hx, asc, len(data)])
                    f.flush()

                return handler

            for char in notify_chars:
                print(f"Subscribing to {char.uuid} ({char.properties})")
                await client.start_notify(char, make_handler(char.uuid))

            print(f"\nLogging to {log_path}")
            print("Press Ctrl+C to stop.\n")

            try:
                if args.duration:
                    await asyncio.sleep(args.duration)
                else:
                    while True:
                        await asyncio.sleep(1)
            except asyncio.CancelledError:
                pass
            finally:
                for char in notify_chars:
                    try:
                        await client.stop_notify(char)
                    except Exception:
                        pass

    print(f"\nDone. Log saved to {log_path}")


# ---------------------------------------------------------------- write ----
async def cmd_write(args: argparse.Namespace) -> None:
    payload = bytes.fromhex(args.hex.replace(" ", ""))
    print(f"Connecting to {args.address} ...")
    async with BleakClient(args.address) as client:
        print(f"Writing {hexdump(payload)} to {args.char}")
        await client.write_gatt_char(args.char, payload, response=not args.no_response)
        print("Write complete.")
        if args.listen:
            print(f"Listening for {args.listen}s for a response via notify...")

            def handler(c, data):
                print(f"<- {c.uuid}: {hexdump(data)}  |{printable_ascii(data)}|")

            for service in client.services:
                for char in service.characteristics:
                    if "notify" in char.properties or "indicate" in char.properties:
                        await client.start_notify(char, handler)
            await asyncio.sleep(args.listen)


# --------------------------------------------------------------- status ----
async def find_bms(timeout: float = 5.0):
    devices = await BleakScanner.discover(timeout=timeout)
    for d in devices:
        if d.name and d.name.startswith(DEVICE_NAME_PREFIX):
            return d
    return None


async def cmd_status(args: argparse.Namespace) -> None:
    if args.address:
        address = args.address
        name = None
    else:
        print(f"Scanning for a '{DEVICE_NAME_PREFIX}*' device ({args.scan_duration:.0f}s) ...")
        device = await find_bms(args.scan_duration)
        if device is None:
            print(f"No device found starting with '{DEVICE_NAME_PREFIX}'. "
                  f"Pass an address explicitly, or check the BMS has Bluetooth enabled.")
            sys.exit(1)
        address = device.address
        name = device.name
        print(f"Found: {name}  ({address})")

    scalars = {}       # reg_id -> Frame
    modules = {}        # module idx -> {"cells": Frame, extremes...}

    def handler(_: BleakGATTCharacteristic, data: bytearray):
        frame = mgreg.decode(bytes(data))
        if frame is None or frame.name is None:
            return
        if frame.module is not None:
            mod = modules.setdefault(frame.module, {})
            if frame.cells is not None:
                mod["cells"] = frame
            else:
                mod[frame.name] = frame
        else:
            scalars[frame.reg_id] = frame

    async with BleakClient(address) as client:
        if name is None:
            dev_info = next(
                (c for s in client.services for c in s.characteristics
                 if c.uuid.startswith("00002a29")), None
            )
            if dev_info:
                try:
                    name = (await client.read_gatt_char(dev_info)).decode(errors="replace")
                except Exception:
                    name = "(unknown)"
        await client.start_notify(NOTIFY_CHAR_UUID, handler)
        await asyncio.sleep(args.duration)
        try:
            await client.stop_notify(NOTIFY_CHAR_UUID)
        except Exception:
            pass

    print(f"\nDevice: {name}  ({address})")

    if not scalars and not modules:
        print("No telemetry received. Open MG Connect's live battery screen on another "
              "device/app and leave it open, then retry -- see README 'Getting the "
              "notify stream to actually produce data'.")
        return

    voltage = scalars.get(0x48EE)
    current = scalars.get(0x931A)
    soc = scalars.get(0xDCDD)
    if voltage or current or soc:
        print(f"Voltage: {voltage.value:.3f} V" if voltage else "Voltage: N/A")
        print(f"Current: {current.value:.3f} A" if current else "Current: N/A")
        if voltage and current:
            print(f"Power:   {voltage.value * current.value:.1f} W")
        else:
            print("Power:   N/A")
        print(f"SOC:     {soc.value:.0f} %" if soc else "SOC:     N/A")
    else:
        print("Pack-level voltage/current/SOC not seen this run (the app wasn't polling "
              "them -- e.g. if it's on the per-module screen, those aren't sent).")

    if args.verbose:
        module_count = scalars.get(0xE3A7)
        print(f"\nModules reporting: {len(modules)}"
              + (f" (device reports {module_count.value:.0f} total)" if module_count else ""))
        for idx in sorted(modules):
            mod = modules[idx]
            print(f"\n  Module {idx}:")
            if "cells" in mod:
                cells = mod["cells"].cells
                print(f"    Cell voltages: {', '.join(f'{c}mV' for c in cells)}")
            for key in ("Highest cell voltage", "Lowest cell voltage"):
                if key in mod:
                    print(f"    {key}: {mod[key].text}")
                elif "cells" in mod:
                    # Not streamed on this screen (only the per-battery detail
                    # page sends it) -- but we already have all 8 cells, so
                    # just compute it ourselves instead of needing that page.
                    fn = max if key.startswith("Highest") else min
                    print(f"    {key} (computed): {fn(cells)} mV")
            saw_temp = False
            for key in ("Highest cell temperature", "Lowest cell temperature"):
                if key in mod:
                    print(f"    {key}: {mod[key].text}")
                    saw_temp = True
            if not saw_temp:
                print("    Cell temperature: not seen -- only streams from that "
                      "module's own detail page (not the list screen)")


# ------------------------------------------------------------------ main ----
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scan", help="scan for nearby BLE devices")
    sp.add_argument("--duration", type=float, default=8.0, help="scan time in seconds")
    sp.add_argument("--all", action="store_true", help="show unnamed devices too")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("explore", help="connect and dump services/characteristics")
    sp.add_argument("address", help="BLE device address (or UUID on macOS)")
    sp.add_argument("--no-read", action="store_true", help="skip attempting reads")
    sp.set_defaults(func=cmd_explore)

    sp = sub.add_parser("monitor", help="subscribe to notifications and log raw frames")
    sp.add_argument("address", help="BLE device address (or UUID on macOS)")
    sp.add_argument("--duration", type=float, default=None, help="seconds to run (default: forever, Ctrl+C to stop)")
    sp.add_argument("--chars", nargs="*", help="only subscribe to these characteristic UUIDs")
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser("write", help="write a raw hex payload to a characteristic")
    sp.add_argument("address", help="BLE device address (or UUID on macOS)")
    sp.add_argument("char", help="characteristic UUID to write to")
    sp.add_argument("hex", help="hex payload, e.g. 'DD A5 03 00 FF FD 77'")
    sp.add_argument("--no-response", action="store_true", help="write without response")
    sp.add_argument("--listen", type=float, default=0, help="seconds to listen for a notify response after writing")
    sp.set_defaults(func=cmd_write)

    sp = sub.add_parser("status", help="auto-find the BMS and print decoded voltage/current/power/SOC")
    sp.add_argument("address", nargs="?", default=None,
                     help="BLE device address (skips auto-discovery scan if given)")
    sp.add_argument("--scan-duration", type=float, default=5.0, help="seconds to scan for the BMS if no address given")
    sp.add_argument("--duration", type=float, default=8.0, help="seconds to listen for telemetry once connected")
    sp.add_argument("--verbose", action="store_true", help="also show per-module cell voltages/temperatures")
    sp.set_defaults(func=cmd_status)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        asyncio.run(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
