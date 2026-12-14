#!/usr/bin/env python3
"""Exercise persistent identity, reconnection, two-way replication and bad pins on loopback."""
import argparse
import contextlib
from pathlib import Path
import stat
import tempfile
import time
from tools.support.node import run, serve


def check_pins(binary, root, profile):
    a, b, c = [root / name for name in ("source", "follower", "witness")]
    for path in (a, b, c):
        run(binary, "init", path, network=profile)

    # Keep followers alive across a source restart.
    with contextlib.ExitStack() as followers:
        with serve(binary, a, network=profile) as writer:
            pin, port, auth = writer.node_id, writer.udp, writer.auth
            first = writer.call("generate", 33)[-1]
            reader = followers.enter_context(serve(
                binary, b, network=profile, seeds=(f"{pin}@{port}",),
            ))
            wrong = followers.enter_context(serve(
                binary, c, network=profile, seeds=(f"{reader.node_id}@{port}",),
            ))
            genesis = wrong.call("getbestblockhash")
            reader.wait_tip(first)
            assert genesis != first and wrong.call("getblockcount") == 0
            assert len({pin, reader.node_id, wrong.node_id}) == 3
            assert not wrong.call("getpeerinfo")
            peers = reader.call("getpeerinfo")
            assert any(not item["inbound"] and item["subver"] == "p2p-v2/5" for item in peers), peers
            print("PASS pinned follower reached height 33, bad pin stayed at genesis", flush=True)

        started = time.monotonic()
        with serve(binary, a, network=profile, port=port) as restarted:
            assert restarted.node_id == pin and auth != restarted.auth
            assert restarted.call("getbestblockhash") == first
            second = restarted.call("generate", 6)[-1]
            reader.wait_tip(second)
            assert wrong.call("getbestblockhash") == genesis
            assert not wrong.call("getpeerinfo")
            elapsed = time.monotonic() - started
            print(f"PASS followed 6 new blocks after restart in {elapsed:.2f} s", flush=True)

    assert len(list(root.glob(".zakura-node-*.key"))) == 3
    for key in root.glob(".zakura-node-*.key"):
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
    left = run(binary, "fingerprint", a, network=profile)
    assert left == run(binary, "fingerprint", b, network=profile)
    print("PASS private key modes, rotating cookies, unchanged pins and identical state", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--modern", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-pin-") as work:
        check_pins(args.bin.resolve(strict=True), Path(work), "modern" if args.modern else "regtest")


if __name__ == "__main__":
    main()
