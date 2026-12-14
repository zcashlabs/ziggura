#!/usr/bin/env python3
"""Exercise optional BPv1 block propagation over private QUIC sessions on modern NU8.

Provenance:
- Harness layout, isolated cookie/RPC lifecycle, and NU8 v7 spend helpers adapt
  local `tools/daemon_test.py`, `tools/relay_test.py` (draft ZIP 248), and
  `tools/signed_discovery_test.py`.
- BPv1 capability negotiation and `getpeerinfo` `"bpv1"` counter semantics match
  Zakura BPv1 (`docs/specs/bpv1.md`, MIT OR Apache-2.0).
"""

import argparse
import contextlib
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from daemon_test import LIMIT, Rpc, run
from relay_test import v7_spend, wait_pool

BPV1_BOOLS = ("active", "negotiated")
BPV1_COUNTERS = (
    "headers_sent", "headers_received", "parts_sent", "parts_received",
    "recovered", "accepted", "fallbacks",
)
FINGERPRINT_RE = re.compile(r"state [0-9a-f]{64}")


def check_bpv1_schema(bp):
    assert isinstance(bp, dict), bp
    for key in BPV1_BOOLS:
        assert key in bp and type(bp[key]) is bool, (key, bp)
    for key in BPV1_COUNTERS:
        assert key in bp and type(bp[key]) is int and bp[key] >= 0, (key, bp)
    return bp


def find_peer(peers, inbound, remote):
    addr = f"127.0.0.1:{remote.udp}"
    matches = [p for p in peers if p.get("addr") == addr and p.get("inbound") is inbound]
    assert len(matches) <= 1, (addr, inbound, matches)
    return matches[0] if matches else None


def wait_bpv1(api, inbound, remote, predicate, label):
    end = time.monotonic() + LIMIT
    last = None
    while time.monotonic() < end:
        last = api.call("getpeerinfo")
        entry = find_peer(last, inbound, remote)
        if entry and "bpv1" in entry:
            bp = check_bpv1_schema(entry["bpv1"])
            if predicate(bp):
                return bp
        time.sleep(0.025)
    raise TimeoutError(f"BPv1 {label} timed out on {api.udp}->{remote.udp}: {last}")


def wait_bpv1_active(api, inbound, remote):
    return wait_bpv1(api, inbound, remote, lambda bp: bp["negotiated"] and bp["active"], "active")


def wait_bpv1_payment(writer, opted, w_prev, o_prev, label):
    w_now = wait_bpv1(
        writer, True, opted,
        lambda bp: (bp["headers_sent"] > w_prev["headers_sent"]
                    and bp["parts_sent"] > w_prev["parts_sent"]),
        f"{label} send",
    )
    o_now = wait_bpv1(
        opted, False, writer,
        lambda bp: (bp["headers_received"] > o_prev["headers_received"]
                    and bp["parts_received"] > o_prev["parts_received"]
                    and bp["accepted"] == o_prev["accepted"] + 1),
        f"{label} receive",
    )
    assert w_now["fallbacks"] == w_prev["fallbacks"], (w_prev, w_now)
    assert o_now["fallbacks"] == o_prev["fallbacks"], (o_prev, o_now)
    # A single direct neighbour sends the intact source first. A parity recovery
    # must only be counted when a source part was actually missing.
    assert o_now["recovered"] == o_prev["recovered"], (o_prev, o_now)
    return w_now, o_now


def assert_bpv1_disabled(api, inbound, remote):
    end = time.monotonic() + LIMIT
    last = None
    while time.monotonic() < end:
        last = api.call("getpeerinfo")
        entry = find_peer(last, inbound, remote)
        if entry is not None:
            if "bpv1" in entry:
                bp = check_bpv1_schema(entry["bpv1"])
                assert not bp["active"] and not bp["negotiated"], bp
                for key in BPV1_COUNTERS:
                    assert bp[key] == 0, (key, bp)
            return entry
        time.sleep(0.025)
    raise TimeoutError(f"peer {remote.udp} did not connect on {api.udp}: {last}")


@contextlib.contextmanager
def serve_node(binary, chain, seeds=(), port=0, propagate=False, discover=False):
    command = [binary, "daemon", "modern", chain, str(port), "0", "0", "0", *seeds]
    if propagate:
        command.append("--propagate")
    if discover:
        command.append("--discover")
    node = None
    with subprocess.Popen(command, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        try:
            node = Rpc(process, chain)
            yield node
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                trace, errors = process.communicate(timeout=LIMIT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if process.returncode:
                raise RuntimeError(f"daemon exit {process.returncode} {trace} {errors[-2000:]}")
            assert node is None or not node.path.exists(), "cookie left after normal stop"
            assert "shutdown " in trace, trace


def check_block_sync(block_hash, nodes, expected_txs, expected_raw_txs):
    raw_block = nodes[0].call("getblock", block_hash, 0)
    for api in nodes:
        api.wait_tip(block_hash)
        assert api.call("getblock", block_hash, 0) == raw_block
        assert api.call("getblock", block_hash, 1)["tx"][1:] == expected_txs
        wait_pool(api, [])
        assert api.call("getmempoolinfo")["size"] == 0
        for txid, raw_tx in expected_raw_txs:
            assert api.call("getrawtransaction", txid) == raw_tx
    return raw_block


def check_fingerprints(binary, chains, tip):
    digests = set()
    for chain in chains:
        report = run(binary, "fingerprint", chain, network="modern")
        assert tip in report, (chain, tip, report)
        head = report.splitlines()[0]
        assert FINGERPRINT_RE.fullmatch(head), head
        digests.add(head)
    assert len(digests) == 1, digests
    return digests.pop()


def check_dir_hygiene(node_dirs):
    for node_dir in node_dirs:
        assert not list(node_dir.glob(".zakura-rpc-*")), node_dir
        keys = list(node_dir.glob(".zakura-node-*.key"))
        assert len(keys) == 1, (node_dir, keys)
        assert stat.S_IMODE(keys[0].stat().st_mode) == 0o600, keys[0]


def exercise(binary, root, discover):
    dirs = [root / name for name in ("writer", "opted", "plain")]
    for node_dir in dirs:
        node_dir.mkdir()
    w_chain, o_chain, p_chain = [node_dir / "chain" for node_dir in dirs]
    for chain in (w_chain, o_chain, p_chain):
        run(binary, "init", chain, network="modern")

    with serve_node(binary, w_chain, propagate=True, discover=discover) as writer:
        writer_id, writer_auth = writer.node_id, writer.auth
        mined = writer.call("generate", 100)
        tip100 = mined[-1]
        assert writer.call("getblockcount") == 100
        cb_txid = writer.call("getblock", mined[0], 1)["tx"][0]
        vout0 = writer.call("getrawtransaction", cb_txid, 1)["vout"][0]
        assert vout0["scriptPubKey"]["hex"] == "51", vout0
        amount = vout0["valueZat"]

        seed = f"{writer.node_id}@{writer.udp}"
        with serve_node(
            binary, o_chain, seeds=(seed,), propagate=True, discover=discover,
        ) as opted:
            opted_id, opted_auth = opted.node_id, opted.auth
            assert opted_id != writer_id
            opted.wait_tip(tip100)
            assert opted.call("getblock", tip100, 0) == writer.call("getblock", tip100, 0)
            wait_bpv1_active(writer, True, opted)
            wait_bpv1_active(opted, False, writer)
            print("PASS NU8 h100 sync and mutual BPv1 activation", flush=True)

            # Two-way NU8 v7 parent+child payment relay before mining block 101.
            parent = v7_spend(cb_txid, amount - 100_000, 100_000)
            pid = writer.call("sendrawtransaction", parent)
            wait_pool(opted, [pid])
            assert opted.call("getrawtransaction", pid) == parent
            child = v7_spend(pid, amount - 200_000, 100_000)
            cid = opted.call("sendrawtransaction", child)
            for api in (writer, opted):
                wait_pool(api, [pid, cid])

            w_before = wait_bpv1_active(writer, True, opted)
            o_before = wait_bpv1_active(opted, False, writer)

            # Block 101: non-empty block carrying both v7 payments via BPv1 parts.
            block_pay = writer.call("generate", 1)[0]
            raw_pay = check_block_sync(
                block_pay, (writer, opted), [pid, cid], [(pid, parent), (cid, child)],
            )
            w_pay, o_pay = wait_bpv1_payment(writer, opted, w_before, o_before, "payment")
            print("PASS BPv1 payment block via direct source, raw match, and empty pools", flush=True)

            # Block 102: empty coinbase-only block via BPv1 header/acceptance path.
            block_empty = writer.call("generate", 1)[0]
            raw_empty = check_block_sync(block_empty, (writer, opted), [], [])
            w_emp = wait_bpv1(
                writer, True, opted,
                lambda bp: bp["headers_sent"] > w_pay["headers_sent"], "empty send",
            )
            o_emp = wait_bpv1(
                opted, False, writer,
                lambda bp: (bp["headers_received"] > o_pay["headers_received"]
                            and bp["accepted"] > o_pay["accepted"]),
                "empty receive",
            )
            assert w_emp["fallbacks"] == w_pay["fallbacks"], (w_pay, w_emp)
            assert o_emp["fallbacks"] == o_pay["fallbacks"], (o_pay, o_emp)
            print("PASS BPv1 empty block propagation and raw match", flush=True)

            # Third peer without --propagate catches up and follows live via regular sync.
            with serve_node(binary, p_chain, seeds=(seed,), propagate=False) as plain:
                assert len({writer_id, opted_id, plain.node_id}) == 3
                plain.wait_tip(block_empty)
                assert plain.call("getblock", block_pay, 0) == raw_pay
                assert plain.call("getblock", block_empty, 0) == raw_empty
                assert plain.call("getrawtransaction", pid) == parent
                assert plain.call("getrawtransaction", cid) == child
                assert_bpv1_disabled(plain, False, writer)
                assert_bpv1_disabled(writer, True, plain)

                # Block 103: concurrent BPv1 propagation (opted) + regular sync (plain).
                grand = v7_spend(cid, amount - 300_000, 100_000)
                gcid = writer.call("sendrawtransaction", grand)
                for api in (writer, opted, plain):
                    wait_pool(api, [gcid])
                block_live = writer.call("generate", 1)[0]
                check_block_sync(block_live, (writer, opted, plain), [gcid], [(gcid, grand)])
                wait_bpv1_payment(writer, opted, w_emp, o_emp, "concurrent payment")
                assert_bpv1_disabled(plain, False, writer)
                assert_bpv1_disabled(writer, True, plain)
                print("PASS disabled third peer regular sync alongside live BPv1", flush=True)

    check_dir_hygiene(dirs)
    digest = check_fingerprints(binary, (w_chain, o_chain, p_chain), block_live)

    # Restart opted-in peers: verify stable node IDs, rotated cookies, and BPv1 re-activation.
    with serve_node(binary, w_chain, propagate=True, discover=discover) as writer:
        assert writer.node_id == writer_id and writer.auth != writer_auth
        writer.post("getblockcount", auth=writer_auth, expected=401)
        assert writer.call("getbestblockhash") == block_live
        seed = f"{writer.node_id}@{writer.udp}"
        with serve_node(binary, o_chain, seeds=(seed,), propagate=True,
                        discover=discover) as opted:
            assert opted.node_id == opted_id and opted.auth != opted_auth
            assert opted.call("getbestblockhash") == block_live
            wait_bpv1_active(writer, True, opted)
            wait_bpv1_active(opted, False, writer)

    check_dir_hygiene(dirs)
    restarted_digest = check_fingerprints(binary, (w_chain, o_chain, p_chain), block_live)
    assert restarted_digest == digest, (digest, restarted_digest)
    print("PASS post-restart identity, cookie rotation, and fingerprints", digest, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--discover", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-propagation-") as work:
        exercise(args.bin.resolve(strict=True), Path(work), args.discover)


if __name__ == "__main__":
    main()
