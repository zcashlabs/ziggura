#!/usr/bin/env python3
"""Check x86-64 Debug prologues for large stack adjustments, one function at a time."""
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
    parser.add_argument("--tests", action="store_true", help="inspect the Debug test executable")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--project-limit", type=int)
    args = parser.parse_args()
    # The test runner includes large independent oracles. Keep the node's stricter limits.
    if args.limit is None:
        args.limit = (1024 if args.tests else 512) * 1024
    if args.project_limit is None:
        args.project_limit = (1024 if args.tests else 192) * 1024
    root = "tests.test" if args.tests else "cli.root."
    with args.executable.open("rb") as binary:
        header = binary.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:] != b"\x3e\x00":
            parser.error("this check requires an ELF x86-64 Debug executable")
    entries = sorted(frames(args.executable), reverse=True)
    if not entries or not any(name.startswith(root) for _, name in entries):
        parser.error(f"no {root} frames found, supply the matching unstripped Debug binary")
    # Zig qualifies unstripped symbols with the declaring file. Keep the general
    # limit for the standard library, including the unrolled SHA and BLAKE rounds.
    source = Path(__file__).resolve().parents[2] / "src"
    # Match the entire source path. Both Zig and this project define crypto.*.
    modules = tuple(".".join(p.relative_to(source).with_suffix("").parts) + "."
                    for p in source.rglob("*.zig"))
    project = [(size, name) for size, name in entries if name.startswith(modules)]
    if not project or not any(name.startswith(root) for _, name in project):
        parser.error("could not identify project symbols, run from a source checkout")
    for size, name in entries[:10]:
        print(f"{size:>9} bytes  {name}")
    if entries[0][0] > args.limit:
        raise SystemExit(f"frame larger than {args.limit} bytes")
    size, name = project[0]
    print(f"Project maximum {size} bytes in {name}, limit {args.project_limit}")
    if size > args.project_limit:
        raise SystemExit(f"project frame larger than {args.project_limit} bytes in {name}")
    print(f"PASS {len(entries)} stack adjustments checked, {len(project)} project adjustments")


if __name__ == "__main__":
    main()
