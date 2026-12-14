#!/usr/bin/env python3
"""Check signed transaction propagation with a stock node on disposable private Regtest."""
import argparse
import tempfile
from pathlib import Path

from tools.support.node import run, serve
from tools.support.paths import LAB
from tools.interop.stock import NODE, Reference, terminate
from tools.support.discovery import discovery
from tools.support.propagation import serve_node, wait_bpv1_active
from tools.support.payments import recording, relay, wait_for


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
