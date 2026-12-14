#!/usr/bin/env python3
"""Replay 1,200 historical Mainnet blocks without a trusted opening state.

Runs from repository root with a ReleaseSafe executable. Both the serial and
the parallel path revalidate the input. Pass --sockets to serve the chain over
loopback and compare independent TCP and QUIC followers with the source.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from tools.audit.count_prefix import audit
from tools.support.node import serve
from tools.fixtures.pack_prefix import ANCHORS, SEGMENTS, recording
from tools.support.history import HEIGHT, TIMEOUT, STATE, INPUT_HASH, run, check_state


def validate_streams(binary, root, workers, raw, stats):
    """Check genesis-only history independently of durable journal recovery."""
    def history(count, height, tip, paths, error=None):
        options = [] if count is None else ["--workers", str(count)]
        args = [binary, *options, "history", str(height), tip, *paths]
        result = subprocess.run(args, text=True, capture_output=True, timeout=TIMEOUT)
        if error is not None:
            assert result.returncode == 1, (args, result.stderr)
            assert result.stderr.endswith(f"ziggura: {error}\n"), result.stderr
            assert not result.stdout, result.stdout
        else:
            assert result.returncode == 0, (args, result.stderr)
            assert f"Verified {height}/{height}," in result.stderr, result.stderr
            if count is not None:
                assert f"with {count} verification workers." in result.stderr
        return result.stdout

    tip = ANCHORS[HEIGHT]
    one = root / "stream"
    one.write_bytes(raw)
    serial = history(1, HEIGHT, tip, [one])
    assert serial == history(workers, HEIGHT, tip, list(SEGMENTS.values()))
    assert f"genesis through {HEIGHT} ({tip})" in serial
    assert f"{stats['txs']} post-genesis transactions, {stats['spends']} spent" in serial
    assert f"{stats['outputs']} created, {stats['fees']} zatoshis" in serial
    assert f"{len(raw)} framed bytes, SHA-256 {INPUT_HASH}" in serial
    assert f"{stats['utxos']} transparent coins worth {stats['transparent']}" in serial
    assert one.read_bytes() == raw

    first = raw[:4 + int.from_bytes(raw[:4], "little")]
    genesis_child = sha256(sha256(first[4:4 + 1487]).digest()).digest()[::-1].hex()
    one.write_bytes(first)
    assert history(None, 1, genesis_child, [one]) == history(1, 1, genesis_child, [one])
    history(workers, 1, "00" * 32, [one], "TipMismatch")
    history(workers, 2, tip, [one], "WrongHeight")
    history(workers, 1, genesis_child, [one, one], "ExtraData")
    history(workers, 2, tip, [one, one], "WrongParent")
    history(0, 1, genesis_child, [one], "InvalidWorkerCount")
    history(33, 1, genesis_child, [one], "InvalidWorkerCount")
    one.write_bytes(first[:-1])
    history(workers, 1, genesis_child, [one], "Truncated")
    one.write_bytes(first[:2])
    history(workers, 1, genesis_child, [one], "Truncated")
    one.write_bytes(b"")
    history(workers, 1, genesis_child, [one], "EmptyArchive")
    print("PASS", "archive verification, serial parity and rejection paths", INPUT_HASH, flush=True)


def offline(binary, root, workers, raw, stats, group):
    source = root / "source"
    run(binary, 1, "init", source)
    for n, (through, path) in enumerate(SEGMENTS.items()):
        receipts = run(binary, workers, "load", source, path, 1 + n * 400, group)
        assert f"height {through} hash {ANCHORS[through]} " in receipts
        assert f"reused 0 records 400 bytes {path.stat().st_size} " in receipts
        print("PASS", "Mainnet", through, ANCHORS[through], flush=True)
    original = source.read_bytes()
    serial = run(binary, 1, "verify", source)
    check_state(serial, stats)
    concurrent = run(binary, workers, "verify", source)
    assert serial == concurrent, (serial, concurrent)
    exported = root / "export"
    assert INPUT_HASH in run(binary, workers, "dump", source, exported)
    assert exported.read_bytes() == raw and source.read_bytes() == original
    print("PASS", "serial and parallel replay, invariant check and export", STATE, flush=True)
    return source, serial


def check_rpc(api, stats, per_block):
    assert api.call("getbestblockhash") == ANCHORS[HEIGHT]
    values = api.call("getblockchaininfo")["valuePools"]
    pools = {p["id"]: p["chainValueZat"] for p in values}
    for pool in ("transparent", "sprout"):
        assert pools[pool] == stats[pool], pools
    coins = api.call("gettxoutsetinfo")
    assert coins["txouts"] == stats["utxos"] and coins["pq_txouts"] == 0
    assert coins["total_amount_zat"] == stats["transparent"]
    assert coins["transactions"] == stats["origins"]
    assert coins["script_bytes"] == stats["script_bytes"]
    assert coins["bogosize"] == 50 * stats["utxos"] + stats["script_bytes"]
    assert coins["utxo_commitment"] == f"{stats['commitment']:064x}", coins
    print("PASS independent UTXO commitment", coins["utxo_commitment"], flush=True)
    counts = api.call("getchaintxstats", HEIGHT)
    assert counts["txcount"] == stats["txs"] + 1
    assert counts["window_tx_count"] == stats["txs"]
    for height, txs, fees in per_block:
        reported = api.call("getblockstats", height, ["txs", "totalfee"])
        assert reported == {"txs": txs, "totalfee": fees}, (height, txs, fees, reported)
    print("PASS", "RPC balances, counts and per-block fees", stats["fees"], flush=True)


def sockets(binary, root, workers, source, expected, stats, per_block):
    def follow(proto, *peer):
        log = root / proto
        run(binary, workers, "init", log)
        info = run(binary, workers, proto, log, *peer, HEIGHT)
        assert ANCHORS[HEIGHT] in info, info
        actual = run(binary, workers, "verify", log)
        # A grouped source has extra physical intent records, with the same logical state.
        check_state(actual, stats)
        assert actual.split(" records ")[0] == expected.split(" records ")[0], (proto, actual)
        print("PASS", proto, STATE, flush=True)

    with serve(binary, source, network="mainnet", workers=workers, startup_limit=TIMEOUT) as api:
        check_rpc(api, stats, per_block)
        with ThreadPoolExecutor(max_workers=2) as pool:
            tcp = pool.submit(follow, "sync", api.peer)
            quic = pool.submit(follow, "quic", api.udp, api.node_id)
            tcp.result()
            quic.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/ziggura"))
    parser.add_argument("--workers", type=int, default=4, choices=range(2, 33))
    parser.add_argument("--group", type=int, default=1, help="offline commit size in 1..160")
    parser.add_argument("--sockets", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.group <= 160:
        parser.error("--group must be 1..160")
    binary = args.bin.resolve(strict=True)
    raw = recording(HEIGHT)
    per_block = []
    stats = audit(raw, HEIGHT, per_block)
    assert sha256(raw).hexdigest() == INPUT_HASH
    assert stats["txs"] == 6257 and stats["joinsplits"] == 1873
    with tempfile.TemporaryDirectory(prefix="zig-history-") as directory:
        root = Path(directory)
        validate_streams(binary, root, args.workers, raw, stats)
        source, serial = offline(binary, root, args.workers, raw, stats, args.group)
        if args.sockets:
            sockets(binary, root, args.workers, source, serial, stats, per_block)


if __name__ == "__main__":
    main()
