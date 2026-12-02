#!/usr/bin/env python3
"""
decode.py — decode a mgbt.py `monitor` CSV log against the known MG Master
LV register table (see mgreg.py and README.md "Findings").

Usage:
    python decode.py logs/monitor_20261202_100045.csv
"""
import csv
import sys

import mgreg


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <monitor_log.csv>")
        sys.exit(1)

    seen_unknown = {}
    with open(sys.argv[1], newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            frame = mgreg.decode_hex(row["hex"])
            if frame is None:
                continue
            if frame.name:
                print(f"[{row['timestamp']}] reg=0x{frame.reg_id:04x} {frame.name:<28} {frame.text}")
            else:
                seen_unknown[frame.reg_id] = seen_unknown.get(frame.reg_id, 0) + 1

    if seen_unknown:
        print("\nUnknown register IDs seen (not in known table):")
        for reg_id, count in sorted(seen_unknown.items()):
            print(f"  0x{reg_id:04x}  ({count}x)")


if __name__ == "__main__":
    main()
