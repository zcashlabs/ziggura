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
    if profile == "modern":
        exercise_groups(binary, root, source, expected)
    if sockets:
        sync_peers(binary, root, profile, chain, height, expected)


def exercise_groups(binary, root, source, expected):
    chain = root / "groups"
    scratch = root / "cut-stream"
    original = source.read_bytes()
    ends = split(original)
    call = lambda cmd, *args, **kw: invoke(binary, "modern", cmd, chain, *args, **kw)
    call("init")
    for size in (0, 161, 65536):
        call("load", source, 1, size, error="InvalidGroupSize")
        call("fill", 3, 5, size, error="InvalidGroupSize")
    # Two groups of 10 commit. Five valid records and an incomplete sixth must roll back.
    scratch.write_bytes(original[:ends[26] - 1])
    failure = call("load", scratch, 1, 10, error="Truncated")
    assert f"height 26, record offset {ends[25]}" in failure, failure
    assert "height 20 " in call("verify")
    committed = chain.read_bytes()
    # Corrupt the parent of the last block before a group decision across NU8.
    broken = bytearray(original)
    broken[ends[32] + 8] ^= 0x40
    scratch.write_bytes(broken)
    call("load", scratch, 1, 13, error="WrongParent")
    assert chain.read_bytes() == committed
    info = call("load", source, 1, 160)
    assert "reused 20 records 33 " in info and "height 33 " in info, info
    assert "records 37 " in info, info
    # Physical journal positions differ because each group adds an intent record.
    assert call("fingerprint").split(" records ")[0] == expected.split(" records ")[0]
    out = root / "groups-export"
    call("dump", out)
    assert out.read_bytes() == original
    committed = chain.read_bytes()
    assert "reused 33 " in call("load", source, 1, 128)
    assert chain.read_bytes() == committed
    print("PASS grouped imports, rollback of incomplete group, exact restart and export", flush=True)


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
        exercise(binary, root, "modern", Path("src/testdata/regtest/regtest-nu8.bin"), args.sockets)
        if not args.modern_only:
            exercise(binary, root, "mainnet", args.mainnet, args.sockets)


if __name__ == "__main__":
    main()
