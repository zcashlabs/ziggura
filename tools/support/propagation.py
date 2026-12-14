"""Check BPv1 activity, block sync and restart state on private nodes."""
import re
import stat
import time

from tools.support.node import serve, LIMIT, run
from tools.support.transactions import wait_pool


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


def serve_node(binary, chain, seeds=(), port=0, propagate=False, discover=False):
    return serve(binary, chain, network="modern", port=port, seeds=seeds,
                 propagate=propagate, discover=discover)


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
        assert not list(node_dir.glob(".ziggura-rpc-*")), node_dir
        keys = list(node_dir.glob(".ziggura-node-*.key"))
        assert len(keys) == 1, (node_dir, keys)
        assert stat.S_IMODE(keys[0].stat().st_mode) == 0o600, keys[0]
