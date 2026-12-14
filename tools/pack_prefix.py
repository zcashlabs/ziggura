#!/usr/bin/env python3
"""Build an early Zcash Mainnet recording from genesis to a pinned checkpoint.

Reads available local Zakura block vectors. With --fetch only, request
each remaining block once from Blockchair and cache its raw bytes. The entire
link chain is bound by the independently published checkpoints. See
zakura-chain/src/parameters/checkpoint/main-checkpoints.txt. The node checks
consensus independently before committing any block. No peer access or key.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".lab" / "historical"
VECTORS = ROOT.parent / "zakura/crates/zakura-test/src/vectors"
ANCHORS = {
    400: "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192",
    800: "00000003d45d644c0bb4c12cdda2f1c697ec21840ab806fb119ea93350d7b21c",
    1200: "00000009a3826143f06c460c2ef739934ca382be65210fab93d44160af5582cd",
}
SEGMENTS = {
    400: ROOT / "fixtures/main-400.bin",
    800: ROOT / "fixtures/main-401-800.bin",
    1200: ROOT / "fixtures/main-801-1200.bin",
}
URL = "https://api.blockchair.com/zcash/raw/block/"
HEADER_SIZE = 1487
MAX_SIZE = 2_000_000


def recording(through):
    if through not in ANCHORS:
        raise ValueError(f"No checkpoint at {through}")
    return b"".join(path.read_bytes() for height, path in SEGMENTS.items() if height <= through)


def decode(height, data):
    entry = json.loads(data)["data"][str(height)]
    decoded = entry["decoded_raw_block"]
    block = bytes.fromhex(entry["raw_block"])
    if decoded["height"] != height or decoded["size"] != len(block):
        raise ValueError(f"Bad response at {height}")
    if block_id(block)[::-1].hex() != decoded["hash"]:
        raise ValueError(f"Header hash mismatch at {height}")
    return block


def block_id(block):
    if not HEADER_SIZE < len(block) <= MAX_SIZE:
        raise ValueError("Block length outside permitted range")
    return hashlib.sha256(hashlib.sha256(block[:HEADER_SIZE]).digest()).digest()


def source(height, fetch):
    path = VECTORS / f"block-main-0-{height // 1000:03d}-{height % 1000:03d}.txt"
    if path.is_file():
        return bytes.fromhex(path.read_text())
    path = CACHE / f"{height}.bin"
    if path.exists():
        return path.read_bytes()
    if not fetch:
        raise FileNotFoundError(path)
    # One request at a time. Stop on any non-success status, including a rate limit.
    time.sleep(4)
    data = subprocess.check_output([
        "curl", "--max-time", "25", "--max-filesize", "12000000", "--proto", "=https",
        "-fsS", URL + str(height),
    ])
    block = decode(height, data)
    with path.open("xb") as file:
        file.write(block)
    return block


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--through", type=int, default=400)
    args = parser.parse_args()
    if not 1 <= args.through <= max(ANCHORS):
        parser.error(f"--through must be 1..{max(ANCHORS)}")
    CACHE.mkdir(exist_ok=True, parents=True)
    prev = block_id(source(0, args.fetch))
    result = bytearray()
    for height in range(1, args.through + 1):
        block = source(height, args.fetch)
        if block[4:36] != prev:
            raise ValueError(f"Wrong parent at {height}")
        result += struct.pack("<I", len(block)) + block
        prev = block_id(block)
        if height in ANCHORS and prev[::-1].hex() != ANCHORS[height]:
            raise ValueError(f"Mainnet checkpoint mismatch at {height}")
        if height % 20 == 0:
            print(height, prev[::-1].hex(), flush=True)
    out = CACHE / f"main-{args.through}.bin"
    if not out.exists():
        with out.open("xb") as file:
            file.write(result)
    if out.read_bytes() != result:
        raise ValueError("Previous recording differs")
    if args.through in ANCHORS and all(
            path.is_file() for h, path in SEGMENTS.items() if h <= args.through):
        if result != recording(args.through):
            raise ValueError("Recording in fixtures differs")
    print(out, len(result), hashlib.sha256(result).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
