#!/usr/bin/env python3
"""Compare the CLI, fault traces and storage on native and emulated Linux CPUs.

Build a second binary with tools/zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSafe
-p .lab/arm, then pass --guest .lab/arm/bin/zakura-zig --emulator qemu-aarch64-static.
The script never installs an emulator, registers a kernel handler or uses a socket.
"""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
STREAM = ROOT / "src/testdata/regtest/regtest-nu8.bin"
MODERN_STATE = b"18243c9472229f469e21bc81df62582e90c46336cac13abb49502ba35f8305a5"


def run(prefix, *args):
    cmd = [*prefix, *map(str, args)]
    result = subprocess.run(cmd, cwd=ROOT, timeout=900, capture_output=True)
    if result.returncode:
        raise RuntimeError(cmd, result.returncode, result.stderr[-2048:])
    return result.stdout


def same(label, left, right):
    if left != right:
        at = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
                  min(len(left), len(right)))
        raise ValueError(f"{label} differs at byte {at}", left[at:at+96], right[at:at+96])


def traces(native, guest):
    data = (ROOT / "tools/fixtures/traces.txt").read_bytes()
    chunks = data.split(b"$ ")
    if chunks[0] or len(chunks) != 13:
        raise ValueError("expected 12 deterministic transcripts")
    for item in chunks[1:]:
        line, report = item.split(b"\n", 1)
        name = line.decode("ascii")
        for command in (native, guest):
            same((command, name), report, run(command, *name.split()))
        print("PASS", name, flush=True)
    print("PASS transcripts", sha256(data).hexdigest(), flush=True)


def exchange(native, guest, root):
    # Each architecture writes the same logical chain and reads the other's file.
    # A new journal receives a random identifier. Compare the selected blocks,
    # logical state and receipts. Check that reads leave the whole file untouched.
    journals = [root / "native", root / "guest"]
    commands = [native, guest]
    for i, db in enumerate(journals):
        writer, reader = commands[i], commands[1-i]
        run(writer, "init", "modern", db)
        run(writer, "load", "modern", db, STREAM, 1, 11)
        before = db.read_bytes()
        expected = run(writer, "verify", "modern", db)
        if b"state " + MODERN_STATE not in expected:
            raise ValueError("unexpected state before handoff", expected)
        same("reopen", expected, run(reader, "verify", "modern", db))
        raw = db.with_suffix(".raw")
        run(reader, "dump", "modern", db, raw, 1)
        same("read-only journal", before, db.read_bytes())
        same("original stream", STREAM.read_bytes(), raw.read_bytes())
        run(reader, "mine", "modern", db, 3, 719)
        result = run(writer, "verify", "modern", db)
        same("cross-write", result, run(reader, "verify", "modern", db))
        if b"modern height 36 " not in result:
            raise ValueError("unpublished extension", result)
    for command in commands:
        same("independent files", *(run(command, "verify", "modern", db) for db in journals))
    print("PASS modern journal across NU8, both write orders, height 36", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "zig-out/bin/zakura-zig")
    parser.add_argument("--guest", type=Path, required=True)
    parser.add_argument("--emulator", required=True)
    parser.add_argument("--full", action="store_true", help="also check the Mainnet NU7 recording")
    opt = parser.parse_args()
    emulator = shutil.which(opt.emulator)
    if not emulator:
        parser.error("emulator not found")
    native = [opt.bin.resolve(strict=True)]
    guest = [Path(emulator).resolve(strict=True), opt.guest.resolve(strict=True)]
    if native[0].samefile(guest[-1]):
        parser.error("supply a distinct cross-compiled executable")
    same("help", run(native, "--help"), run(guest, "--help"))
    traces(native, guest)
    with tempfile.TemporaryDirectory(prefix="zig-portable-") as work:
        exchange(native, guest, Path(work))
    if opt.full:
        for name in ("replay", "audit"):
            expected = run(native, name)
            same(name, expected, run(guest, name))
            print("PASS", name, sha256(expected).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
