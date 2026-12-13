#!/usr/bin/env python3
"""Verify archives from genesis, interrupted loads, historical QUIC and legacy TCP service."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile
from daemon_test import serve

CHECKPOINT = "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192"


def split(raw):
    offset = 0
    ends = [0]
    while offset < len(raw):
        length, = struct.unpack_from("<I", raw, offset)
        assert 0 < length <= 2_000_000
        offset += length + 4
        assert offset <= len(raw)
        ends.append(offset)
    assert offset == len(raw)
    return ends


def invoke(binary, profile, cmd, path, *args, error=None):
    child = subprocess.run([binary, cmd, profile, path, *map(str, args)],
                           capture_output=True, text=True, timeout=90)
    if error is not None:
        assert child.returncode == 1 and error in child.stderr, (cmd, error, child)
        return child.stderr
    if child.returncode:
        raise RuntimeError(cmd, child.returncode, child.stderr)
    return child.stdout


def exercise(binary, root, profile, source, sockets):
    chain = root / profile
    original = source.read_bytes()
    digest = sha256(original).hexdigest()
    ends = split(original)
    height = len(ends) - 1
    assert height == (400 if profile == "mainnet" else 33)
    call = lambda cmd, *args, **kw: invoke(binary, profile, cmd, chain, *args, **kw)
    scratch = root / f"{profile}-broken"
    call("init")
    for fragment, err in (
        (b"", "EmptyArchive"), (bytes(4), "ZeroLength"),
        (struct.pack("<I", 2_000_001), "BodyTooLarge"), (b"\x30\x02", "Truncated"),
    ):
        scratch.write_bytes(fragment)
        call("load", scratch, error=err)
    call("load", source, 2, error="ArchiveGap")
    mid = height // 2
    scratch.write_bytes(original[:ends[mid + 1] - 3])
    failure = call("load", scratch, error="Truncated")
    assert f"height {mid + 1}, record offset {ends[mid]}" in failure
    assert f"height {mid} " in call("status")
    committed = chain.read_bytes()
    wrong = bytearray(original)
    wrong[ends[mid] - 1] ^= 0x40
    scratch.write_bytes(wrong)
    call("load", scratch, error="ArchiveConflict")
    assert chain.read_bytes() == committed
    scratch.write_bytes(original[ends[mid + 1]:])
    call("load", scratch, mid + 1, error="WrongParent")
    assert chain.read_bytes() == committed
    info = call("load", source)
    assert digest in info and f"reused {mid} " in info
    if profile == "mainnet":
        assert CHECKPOINT in info
    expected = call("fingerprint")
    committed = chain.read_bytes()
    assert f"reused {height} " in call("load", source)
    assert chain.read_bytes() == committed
    out = root / f"{profile}-export"
    assert digest in call("dump", out)
    assert out.read_bytes() == original
    call("dump", out, error="PathAlreadyExists")
    suffix = root / f"{profile}-suffix"
    call("dump", suffix, mid + 1)
    assert suffix.read_bytes() == original[ends[mid]:]
    print("PASS", profile, height, "resume, conflicts, truncation, duplicate load and export",
          digest, flush=True)
    if sockets:
        sync_peers(binary, root, profile, chain, height, expected)


def sync_peers(binary, root, profile, chain, height, expected):
    def follow(proto, *args):
        path = root / f"{profile}-{proto}"
        invoke(binary, profile, "init", path)
        invoke(binary, profile, proto, path, *args)
        return invoke(binary, profile, "fingerprint", path)

    with serve(binary, chain, network=profile) as api:
        assert api.call("getblockcount") == height
        with ThreadPoolExecutor(max_workers=2) as pool:
            tcp = pool.submit(follow, "sync", api.peer, height)
            quic = pool.submit(follow, "quic", api.udp, api.node_id, height)
            assert tcp.result() == expected
            assert quic.result() == expected
        if profile == "mainnet":
            assert api.call("getbestblockhash") == CHECKPOINT
            assert api.post("generate", [1])["error"]
        print("PASS", profile, "TCP and QUIC matched", expected.splitlines()[0], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--mainnet", type=Path, default=Path("fixtures/main-400.bin"))
    parser.add_argument("--modern-only", action="store_true")
    parser.add_argument("--sockets", action="store_true")
    args = parser.parse_args()
    binary = args.bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-archive-") as directory:
        root = Path(directory)
        exercise(binary, root, "modern", Path("src/testdata/regtest-nu8.bin"), args.sockets)
        if not args.modern_only:
            exercise(binary, root, "mainnet", args.mainnet, args.sockets)


if __name__ == "__main__":
    main()
