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

from count_prefix import audit
from daemon_test import serve
from pack_prefix import ANCHORS, SEGMENTS, recording

HEIGHT = 1200
TIMEOUT = 240
STATE = "17d01ea123d6bf885a8bba881a318e47057d673c86551f149501ad303609da10"
INPUT_HASH = "0b17d624386922cbb58c8375e46229c70c4a89efbec37e07016243ec50dae210"


def run(binary, workers, cmd, path, *args):
    word = [binary, "--workers", str(workers), cmd, "mainnet", path, *map(str, args)]
    result = subprocess.run(word, capture_output=True, timeout=TIMEOUT, text=True)
    if result.returncode or result.stderr:
        raise RuntimeError(word, result.returncode, result.stderr[-2048:])
    return result.stdout


def check_state(output, stats):
    assert f"height {HEIGHT} hash {ANCHORS[HEIGHT]} " in output
    assert f"state {STATE}\n" in output
    assert f"Coins {stats['utxos']} PQ 0 total {stats['transparent']} zatoshis" in output
    assert f"Notes Sprout {2 * stats['joinsplits']} " in output
    assert f"Nullifiers 0 Sprout {2 * stats['joinsplits']} " in output
    assert f"Checked {HEIGHT + 1} blocks," in output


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
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--workers", type=int, default=4, choices=range(2, 9))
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
        source, serial = offline(binary, root, args.workers, raw, stats, args.group)
        if args.sockets:
            sockets(binary, root, args.workers, source, serial, stats, per_block)


if __name__ == "__main__":
    main()
