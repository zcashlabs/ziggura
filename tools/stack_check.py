#!/usr/bin/env python3
"""Check large x86-64 frames in Zig Debug builds. This bounds individual frames only."""
import argparse
from pathlib import Path
import re
import subprocess


def frames(path):
    command = ["objdump", "-d", "-Mintel", "--no-show-raw-insn", path]
    label = re.compile(r"^[0-9a-f]+ <(.+)>:$")
    load = re.compile(r"\bmov\s+r10d?,0x([a-f0-9]+)$")
    subtract = re.compile(r"\bsub\s+rsp,(?:0x([a-f0-9]+)|r10)$")
    owner, value, remaining = None, None, 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            if line.endswith(">:\n"):
                match = label.search(line)
                owner = match[1] if match else None
                value = None
                remaining = 15
                continue
            if not remaining:
                continue
            remaining -= 1
            sub = subtract.search(line) if "rsp," in line else None
            if sub and owner:
                amount = int(sub[1], 16) if sub[1] else value
                if amount:
                    yield amount, owner
            match = load.search(line) if "r10" in line else None
            value = int(match[1], 16) if match else None
        if process.wait():
            raise SystemExit("objdump failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--limit", type=int, default=512 * 1024)
    args = parser.parse_args()
    with args.executable.open("rb") as binary:
        header = binary.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:] != b"\x3e\x00":
            parser.error("this check requires an ELF x86-64 Debug executable")
    entries = sorted(frames(args.executable), reverse=True)
    if not entries or not any(name.startswith("main.") for _, name in entries):
        parser.error("no application frames found, supply the unstripped Debug binary")
    for size, name in entries[:10]:
        print(f"{size:>9} bytes  {name}")
    if entries[0][0] > args.limit:
        raise SystemExit(f"frame larger than {args.limit} bytes")
    print(f"PASS {len(entries)} stack adjustments checked")


if __name__ == "__main__":
    main()
