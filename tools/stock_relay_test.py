#!/usr/bin/env python3
"""Check signed transaction propagation with a stock node on disposable private Regtest."""
import argparse
import collections
import json
import shutil
import tempfile
import time
from pathlib import Path

from daemon_test import run, serve
from interop import LAB, NODE, Reference, terminate
from signed_discovery_test import discovery
from propagation_test import serve_node, wait_bpv1_active


def wait_for(api, name, expected, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        actual = api.call(name)
        if isinstance(expected, set):
            actual = set(actual)
        if actual == expected:
            return
        if time.monotonic() >= deadline:
            if isinstance(expected, set):
                raise TimeoutError(name, len(actual), len(expected), sorted(expected - actual)[:8])
            raise TimeoutError(name, actual, expected)
        time.sleep(0.1)


def recording(base, home, per_kind):
    source = base / "prefix-1800"
    hashes = json.loads((source / "chain.json").read_text())["hashes"]
    assert len(hashes) == 1800
    proofs = base / "payment-proof-set"
    assert json.loads((proofs / "generation.json").read_text())["source"] == hashes[-1]
    disk = source / "disk"
    if disk.is_symlink() or any(p.is_symlink() for p in disk.rglob("*")):
        raise ValueError("unexpected symlink in recording")
    if not (disk / "state/v35/regtest").is_dir():
        raise ValueError("expected private Regtest state")
    shutil.copytree(disk, home / "db")
    txs = collections.defaultdict(list)
    with (proofs / "proved.txt").open() as lines:
        for i, line in enumerate(lines):
            index, kind, txid, wire = line.split()
            assert int(index) == i and kind in ("T", "I") and len(txid) == 64
            assert wire.startswith("07000080")
            if len(txs[kind]) < 2 * per_kind:
                txs[kind].append((txid, wire))
            if len(txs["T"]) == len(txs["I"]) == 2 * per_kind:
                break
    assert len(txs["T"]) == len(txs["I"]) == 2 * per_kind
    return hashes[-1], [item for pair in zip(txs["T"], txs["I"]) for item in pair]


def relay(source, target, transactions, known, label):
    for txid, wire in transactions:
        assert source.call("sendrawtransaction", wire) == txid
        known.add(txid)
    wait_for(source, "getrawmempool", known)
    print(label, "submitted", len(known), flush=True)
    try:
        wait_for(target, "getrawmempool", known)
    except TimeoutError:
        for api in (source, target):
            print(type(api).__name__, "peers", str(api.call("getpeerinfo"))[:640], flush=True)
        raise
    for txid, wire in transactions:
        assert target.call("getrawtransaction", txid, 0) == wire
    print("PASS", label, len(transactions), "signed transactions, raw bytes matched", flush=True)


def exercise(ref, binary, root, tip, payments, quic, zig_mines, discover, propagate):
    chain = root / "zig.db"
    run(binary, "init", chain, network="modern")
    ref.wait(1800)
    assert ref.call("getbestblockhash") == tip
    peers = (f"{NODE}@{ref.udp}",) if quic else ()
    upstream = 0 if quic else ref.tcp
    instance = (serve_node(binary, chain, peers, propagate=True, discover=discover)
                if propagate else serve(binary, chain, upstream, "modern", peers, discover=discover))
    with instance as zig:
        wait_for(zig, "getbestblockhash", tip, 90)
        print("PASS initial sync", "QUIC" if quic else "TCP", "height 1800", flush=True)
        for api in (zig, ref):
            wait_for(api, "getrawmempool", set())
        if discover:
            discovery(zig, False, ref)
            print("PASS signed stock Hello, Peers and Services", flush=True)
        if propagate:
            before = wait_bpv1_active(zig, False, ref)
            print("PASS stock BPv1 negotiation", before, flush=True)
        known = set()
        half = len(payments) // 2
        relay(zig, ref, payments[:half], known, "Zig to stock")
        relay(ref, zig, payments[half:], known, "stock to Zig")
        if zig_mines:
            head = zig.call("generate", 1)[0]
            print("Zig mined", head, flush=True)
            wait_for(ref, "getbestblockhash", head)
        else:
            head = ref.generate(1)[0]
        block = ref.call("getblock", head, 1)
        assert len(block["tx"]) == len(known) + 1 and set(block["tx"][1:]) == known
        wait_for(zig, "getbestblockhash", head)
        assert zig.call("getblock", head, 1)["tx"] == block["tx"]
        if propagate:
            after = wait_bpv1_active(zig, False, ref)
            print("BPv1 after", after, flush=True)
            fields = ("headers_sent", "parts_sent") if zig_mines else (
                "headers_received", "parts_received", "accepted")
            assert all(after[name] > before[name] for name in fields), (before, after)
            assert after["fallbacks"] == before["fallbacks"]
            assert zig.call("getblock", head, 0) == ref.call("getblock", head, 0)
            if zig_mines:
                # Following the chain tip alone could also pass through ordinary block sync.
                # Require the stock BPv1 verifier to identify this exact block.
                tag = "block_id=" + head
                lines = [line for line in ref.log.read_text(errors="replace").splitlines()
                         if tag in line and "bpv1_measure" in line]
                for step in ("bpv1_body_assembled", "bpv1_verifier_intake", "bpv1_verifier_result"):
                    assert any(step in line for line in lines), (step, lines)
                assert any("bpv1_verifier_result" in line and "verdict=Valid" in line
                           for line in lines), lines
                print("PASS stock BPv1 assembly and verification", head, flush=True)
        for api in (zig, ref):
            wait_for(api, "getrawmempool", set())
        print("PASS confirmed payments at height 1801, pools cleared", flush=True)
    state = run(binary, "verify", chain, network="modern")
    assert f"modern height 1801 hash {head}" in state
    print(state, end="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--payments", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--quic", action="store_true")
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--propagate", action="store_true")
    parser.add_argument("--zig-mines", action="store_true")
    parser.add_argument("--count", type=int, default=1, choices=range(1, 17), metavar="N",
                        help="transactions per kind and direction")
    args = parser.parse_args()
    if (args.discover or args.propagate) and not args.quic:
        parser.error("--discover and --propagate require --quic")
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB, prefix="stock-relay-") as directory:
        root = Path(directory)
        tip, payments = recording(args.payments.resolve(strict=True), root, args.count)
        ref = Reference(args.zakurad.resolve(strict=True), root, modern=True,
                        force_mempool=True, quic=args.quic)
        try:
            exercise(ref, args.bin.resolve(strict=True), root, tip, payments, args.quic,
                     args.zig_mines, args.discover, args.propagate)
        except BaseException:
            print(ref.log.read_text(errors="replace")[-1400:])
            raise
        finally:
            terminate(ref.child)


if __name__ == "__main__":
    main()
