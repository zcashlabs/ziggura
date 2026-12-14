#!/usr/bin/env python3
"""Bridge two isolated stock Regtest nodes through one Zig TCP and QUIC peer."""
import argparse
import contextlib
from pathlib import Path
import tempfile

from tools.support.node import run, serve
from tools.support.paths import LAB
from tools.interop.stock import NODE, Reference, terminate
from tools.support.propagation import wait_bpv1_active
from tools.support.discovery import discovery
from tools.support.payments import recording, relay, wait_for


def start(stack, binary, root, source, count, quic):
    directory = root / ("quic" if quic else "tcp")
    directory.mkdir()
    tip, payments = recording(source, directory, count)
    node = Reference(binary, directory, modern=True, quic=quic, force_mempool=True)
    stack.callback(terminate, node.child)
    node.wait(1800)
    assert node.call("getbestblockhash") == tip
    return node, tip, payments


def confirm(miner, peers, height, txids, parent):
    head = miner.call("generate", 1)[0]
    raw = miner.call("getblock", head, 0)
    block = miner.call("getblock", head, 1)
    assert block["height"] == height and block["previousblockhash"] == parent
    assert len(block["tx"]) == len(txids) + 1 and set(block["tx"][1:]) == txids
    for name, peer in peers.items():
        try:
            wait_for(peer, "getbestblockhash", head, 45)
            wait_for(peer, "getrawmempool", set())
            assert peer.call("getblock", head, 0) == raw
            assert peer.call("getblock", head, 1)["tx"] == block["tx"]
        except Exception:
            print("Divergence at", name, height, head, flush=True)
            raise
    print("PASS identical block", height, head, len(txids), "payments", flush=True)
    return head


def compare_queries(zig, ref, tip, height, payments=()):
    for name, args in (
        ("getbestblockheightandhash", ()),
        ("z_getsubtreesbyindex", ("sapling", 0)),
        ("z_getsubtreesbyindex", ("orchard", 0, 10)),
        ("z_getsubtreesbyindex", ("ironwood", 0, 10)),
    ):
        expected = ref.call(name, *args)
        assert zig.call(name, *args) == expected, (name, args, expected)
    assert zig.call("getbestblockheightandhash") == {
        "height": height, "hash": list(bytes.fromhex(tip)[::-1]),
    }
    coinbase = ref.call("getblock", tip, 1)["tx"][0]
    present = 0
    for txid in [coinbase, *(p[0] for p in payments), "00" * 32]:
        expected = ref.call("gettxout", txid, 0, False)
        actual = zig.call("gettxout", txid, 0, False)
        assert actual == expected, (txid, actual, expected)
        present += actual is not None
    assert present > 0
    print("PASS stock tip, 3 subtree responses and", present, "unspent outputs at", height,
          flush=True)


def bridge(binary, root, left, right, tip, payments, workers):
    chain = root / "bridge.db"
    run(binary, "init", chain, network="modern")
    seeds = (f"{NODE}@{right.udp}", "--propagate")
    with serve(binary, chain, left.tcp, "modern", seeds, discover=True, workers=workers) as zig:
        peers = {"Zig": zig, "stock TCP": left, "stock QUIC": right}
        try:
            wait_for(zig, "getbestblockhash", tip, 90)
            discovery(zig, False, right)
            before = wait_bpv1_active(zig, False, right)
            for api in peers.values():
                wait_for(api, "getrawmempool", set())
            print("PASS simultaneous TCP and authenticated QUIC sync to", tip, flush=True)
            compare_queries(zig, right, tip, 1800)
            known = set()
            half = len(payments) // 2
            # The stock nodes have no configured peers and use disjoint transports.
            # Only the middle node can transfer these exact transactions between them.
            for src, dst, batch, label in (
                (left, right, payments[:half], "stock TCP through Zig to stock QUIC"),
                (right, left, payments[half:], "stock QUIC through Zig to stock TCP"),
            ):
                relay(src, dst, batch, known, label)
                wait_for(zig, "getrawmempool", known)
                for txid, wire in batch:
                    assert zig.call("getrawtransaction", txid, 0) == wire
            head = confirm(right, peers, 1801, known, tip)
            after = wait_bpv1_active(zig, False, right)
            assert after["accepted"] == before["accepted"] + 1, (before, after)
            assert after["parts_received"] > before["parts_received"]
            print("PASS accepted stock BPv1 body and served it over TCP", flush=True)
            compare_queries(zig, right, head, 1801, payments)
            head = confirm(left, peers, 1802, set(), head)
            head = confirm(zig, peers, 1803, set(), head)
            coins = zig.call("gettxoutsetinfo")
            assert coins["height"] == 1803 and coins["bestblock"] == head
            assert len(bytes.fromhex(coins["utxo_commitment"])) == 32
        except Exception:
            print("Zig peers", zig.call("getpeerinfo"), flush=True)
            raise
    # Rebuild from the journal with serial authorization and no peer input.
    with serve(binary, chain, network="modern") as fresh:
        assert fresh.call("gettxoutsetinfo") == coins
        assert fresh.call("getbestblockhash") == head
        for txid, wire in payments:
            assert fresh.call("getrawtransaction", txid, 0) == wire
    state = run(binary, "verify", chain, network="modern")
    assert f"modern height 1803 hash {head}" in state
    print("PASS restored all transactions and UTXO commitment", coins["utxo_commitment"])
    print(state, end="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--payments", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--count", type=int, default=1, choices=range(1, 17), metavar="N",
                        help="transactions per kind and direction")
    parser.add_argument("--workers", type=int, default=4, choices=range(1, 9))
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O so validation checks remain enabled")
    LAB.mkdir(exist_ok=True)
    stock = args.zakurad.resolve(strict=True)
    source = args.payments.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=LAB, prefix="stock-bridge-") as work:
        root = Path(work)
        with contextlib.ExitStack() as stack:
            left, tip, payments = start(stack, stock, root, source, args.count, False)
            right, check, same = start(stack, stock, root, source, args.count, True)
            assert tip == check and payments == same
            try:
                bridge(args.bin.resolve(strict=True), root, left, right, tip, payments, args.workers)
            except Exception:
                for ref in (left, right):
                    print(ref.log.read_text(errors="replace")[-1400:])
                raise


if __name__ == "__main__":
    main()
