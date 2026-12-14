#!/usr/bin/env python3
"""Exercise 4-node 3-hop BPv1 mesh propagation (A <- B <- C <- D) on modern NU8.

Provenance:
- Reuses isolated daemon lifecycle, NU8 v7 spend, and BPv1 peer helpers from local
  `tools/support/node.py`, `tools/support/transactions.py`, and `tools/support/propagation.py`.
- BPv1 multi-hop push, HAVE/WANT (`requests_sent`/`requests_received`), and empty-block
  counter semantics match local `src/p2p/propagation/mesh.zig`, `src/p2p/propagation/session.zig`, and Zakura BPv1
  (`docs/specs/bpv1.md`, MIT OR Apache-2.0).
"""

import argparse
import contextlib
from pathlib import Path
import tempfile

from tools.support.node import run
from tools.support.propagation import (
    check_block_sync,
    check_bpv1_schema,
    check_dir_hygiene,
    check_fingerprints,
    find_peer,
    serve_node,
    wait_bpv1,
    wait_bpv1_active,
)
from tools.support.transactions import v7_spend, wait_pool

EXTRA_COUNTERS = ("requests_sent", "requests_received")


def check_mesh_bpv1(bp):
    check_bpv1_schema(bp)
    for key in EXTRA_COUNTERS:
        assert key in bp and type(bp[key]) is int and bp[key] >= 0, (key, bp)
    assert not bp["active"] or bp["negotiated"], bp
    assert bp["recovered"] <= bp["accepted"], bp
    return bp


def check_topology(nodes):
    a, b, c, d = nodes
    expected = (
        (a, [(True, b)]),
        (b, [(False, a), (True, c)]),
        (c, [(False, b), (True, d)]),
        (d, [(False, c)]),
    )
    for api, links in expected:
        peers = api.call("getpeerinfo")
        assert len(peers) == len(links), (api.udp, peers)
        for inbound, remote in links:
            assert find_peer(peers, inbound, remote) is not None, (api.udp, inbound, remote.udp)


def snapshot_hops(hops):
    snap = {}
    for label, up, down in hops:
        up_bp = check_mesh_bpv1(wait_bpv1_active(up, True, down))
        down_bp = check_mesh_bpv1(wait_bpv1_active(down, False, up))
        snap[label] = (up_bp, down_bp)
    return snap


def check_utxo_parity(nodes, height, tip):
    ref = nodes[0].call("gettxoutsetinfo")
    assert ref["height"] == height and ref["bestblock"] == tip, ref
    for api in nodes[1:]:
        got = api.call("gettxoutsetinfo")
        assert got == ref, (api.udp, ref, got)
    return ref


def check_verify_all(binary, chains, height, tip):
    for chain in chains:
        out = run(binary, "verify", chain, network="modern")
        assert f"height {height} " in out and tip in out, (chain, height, tip, out)


def check_payment_hops(hops, before):
    after = {}
    summary = []
    for index, (label, up, down) in enumerate(hops):
        up_prev, down_prev = before[label]
        up_now = check_mesh_bpv1(wait_bpv1(
            up, True, down,
            lambda bp, p=up_prev: (
                bp["headers_sent"] > p["headers_sent"] and bp["parts_sent"] > p["parts_sent"]
            ),
            f"{label} payment send",
        ))
        down_now = check_mesh_bpv1(wait_bpv1(
            down, False, up,
            lambda bp, p=down_prev: (
                bp["headers_received"] > p["headers_received"]
                and bp["parts_received"] > p["parts_received"]
                and bp["accepted"] == p["accepted"] + 1
            ),
            f"{label} payment receive",
        ))
        assert up_now["fallbacks"] == up_prev["fallbacks"], (label, up_prev, up_now)
        assert down_now["fallbacks"] == down_prev["fallbacks"], (label, down_prev, down_now)
        assert down_now["recovered"] >= down_prev["recovered"], (label, down_prev, down_now)
        if index == 0:
            # Direct proposer hop pushes intact source first; no parity recovery expected.
            assert down_now["recovered"] == down_prev["recovered"], (label, down_prev, down_now)
        assert up_now["requests_sent"] == up_prev["requests_sent"], (label, up_prev, up_now)
        assert down_now["requests_received"] == down_prev["requests_received"], (
            label, down_prev, down_now,
        )
        sent_req = down_now["requests_sent"] - down_prev["requests_sent"]
        if sent_req > 0:
            up_now = check_mesh_bpv1(wait_bpv1(
                up, True, down,
                lambda bp, p=up_prev, n=sent_req: (
                    bp["requests_received"] >= p["requests_received"] + n
                ),
                f"{label} WANT receipt",
            ))
        recv_req = up_now["requests_received"] - up_prev["requests_received"]
        # A single source suffices. A and B push, C advertises to D. Repeated
        # pump turns must not request the parity copy while that pull is pending.
        if index == 2:
            assert sent_req == recv_req == 1, (label, sent_req, recv_req, up_now, down_now)
            assert up_now["parts_sent"] == up_prev["parts_sent"] + 1
            assert down_now["parts_received"] == down_prev["parts_received"] + 1
        else:
            assert (recv_req > 0) == (sent_req > 0), (label, sent_req, recv_req, up_now, down_now)
        after[label] = (up_now, down_now)
        summary.append(
            f"{label}(parts={up_now['parts_sent'] - up_prev['parts_sent']}/"
            f"{down_now['parts_received'] - down_prev['parts_received']},"
            f"want={sent_req}/{recv_req})"
        )
    return after, " ".join(summary)


def check_empty_hops(hops, before):
    after = {}
    for label, up, down in hops:
        up_prev, down_prev = before[label]
        up_now = check_mesh_bpv1(wait_bpv1(
            up, True, down,
            lambda bp, p=up_prev: bp["headers_sent"] > p["headers_sent"],
            f"{label} empty send",
        ))
        down_now = check_mesh_bpv1(wait_bpv1(
            down, False, up,
            lambda bp, p=down_prev: (
                bp["headers_received"] > p["headers_received"]
                and bp["accepted"] == p["accepted"] + 1
            ),
            f"{label} empty receive",
        ))
        assert up_now["fallbacks"] == up_prev["fallbacks"], (label, up_prev, up_now)
        assert down_now["fallbacks"] == down_prev["fallbacks"], (label, down_prev, down_now)
        assert down_now["recovered"] == down_prev["recovered"], (label, down_prev, down_now)
        assert down_now["requests_sent"] == down_prev["requests_sent"], (label, down_prev, down_now)
        assert up_now["requests_received"] == up_prev["requests_received"], (label, up_prev, up_now)
        assert up_now["requests_sent"] == up_prev["requests_sent"], (label, up_prev, up_now)
        assert down_now["requests_received"] == down_prev["requests_received"], (
            label, down_prev, down_now,
        )
        after[label] = (up_now, down_now)
    return after


def start_chain(stack, binary, chains, discover):
    nodes = []
    for chain in chains:
        seeds = (f"{nodes[-1].node_id}@{nodes[-1].udp}",) if nodes else ()
        nodes.append(stack.enter_context(
            serve_node(binary, chain, seeds=seeds, propagate=True, discover=discover),
        ))
    return tuple(nodes)


def exercise(binary, root, discover):
    names = ("node-a", "node-b", "node-c", "node-d")
    dirs = [root / name for name in names]
    for node_dir in dirs:
        node_dir.mkdir()
    chains = tuple(node_dir / "chain" for node_dir in dirs)
    # Establish fresh persistent identities first. Order the links so both sides of
    # the opener tiebreak always run, irrespective of the four random identity keys.
    ranked = []
    for chain in chains:
        run(binary, "init", chain, network="modern")
        with serve_node(binary, chain) as api:
            ranked.append((api.node_id, chain))
    ranked.sort()
    chains = tuple(ranked[i][1] for i in (3, 0, 2, 1))

    with contextlib.ExitStack() as stack:
        a = stack.enter_context(serve_node(binary, chains[0], propagate=True, discover=discover))
        mined = a.call("generate", 100)
        tip100 = mined[-1]
        assert a.call("getblockcount") == 100
        cb_txid = a.call("getblock", mined[0], 1)["tx"][0]
        vout0 = a.call("getrawtransaction", cb_txid, 1)["vout"][0]
        assert vout0["scriptPubKey"]["hex"] == "51", vout0
        amount = vout0["valueZat"]

        raw100 = a.call("getblock", tip100, 0)
        nodes = [a]
        for chain in chains[1:]:
            seed = f"{nodes[-1].node_id}@{nodes[-1].udp}"
            follower = stack.enter_context(
                serve_node(binary, chain, seeds=(seed,), propagate=True, discover=discover),
            )
            follower.wait_tip(tip100)
            assert follower.call("getblock", tip100, 0) == raw100
            nodes.append(follower)
        a, b, c, d = nodes
        ids = [n.node_id for n in nodes]
        auths = [n.auth for n in nodes]
        assert len(set(ids)) == 4, ids
        assert ids[0] > ids[1] < ids[2] > ids[3], ids

        hops = (("A->B", a, b), ("B->C", b, c), ("C->D", c, d))
        snapshot_hops(hops)
        check_topology(nodes)
        check_utxo_parity(nodes, 100, tip100)
        print("PASS 4-node NU8 h100 sync and 3-hop BPv1 activation", flush=True)

        # Relay parent A->D and child D->A before mining h101.
        parent = v7_spend(cb_txid, amount - 100_000, 100_000)
        pid = a.call("sendrawtransaction", parent)
        for api in (b, c, d):
            wait_pool(api, [pid])
            assert api.call("getrawtransaction", pid) == parent
        child = v7_spend(pid, amount - 200_000, 100_000)
        cid = d.call("sendrawtransaction", child)
        for api in nodes:
            wait_pool(api, [pid, cid])
            assert api.call("getrawtransaction", cid) == child

        before_pay = snapshot_hops(hops)
        block_pay = a.call("generate", 1)[0]
        check_block_sync(block_pay, nodes, [pid, cid], [(pid, parent), (cid, child)])
        check_utxo_parity(nodes, 101, block_pay)
        after_pay, pay_summary = check_payment_hops(hops, before_pay)
        print("PASS h101 payment block across 3 BPv1 hops", pay_summary, flush=True)

        block_empty = a.call("generate", 1)[0]
        check_block_sync(block_empty, nodes, [], [])
        check_utxo_parity(nodes, 102, block_empty)
        check_empty_hops(hops, after_pay)
        check_topology(nodes)
        print("PASS h102 empty block across 3 BPv1 hops", flush=True)

    check_dir_hygiene(dirs)
    check_verify_all(binary, chains, 102, block_empty)
    digest = check_fingerprints(binary, chains, block_empty)

    # Restart all 4 nodes: verify stable pins, cookie rotation, tip, and 3-hop BPv1 re-activation.
    with contextlib.ExitStack() as stack:
        restarted = start_chain(stack, binary, chains, discover)
        for api, old_id, old_auth in zip(restarted, ids, auths):
            assert api.node_id == old_id and api.auth != old_auth
            assert api.call("getbestblockhash") == block_empty
            assert api.call("getblockcount") == 102
        restarted[0].post("getblockcount", auth=auths[0], expected=401)
        ra, rb, rc, rd = restarted
        snapshot_hops((("A->B", ra, rb), ("B->C", rb, rc), ("C->D", rc, rd)))
        check_topology(restarted)
        check_utxo_parity(restarted, 102, block_empty)

    check_dir_hygiene(dirs)
    check_verify_all(binary, chains, 102, block_empty)
    restarted_digest = check_fingerprints(binary, chains, block_empty)
    assert restarted_digest == digest, (digest, restarted_digest)
    print("PASS post-restart pins, verify, and 4-node fingerprints", digest, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--discover", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-prop-mesh-") as work:
        exercise(args.bin.resolve(strict=True), Path(work), args.discover)


if __name__ == "__main__":
    main()
