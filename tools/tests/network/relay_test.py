#!/usr/bin/env python3
"""Check transaction relay and deployment of a parent and its child to a private chain."""
import argparse
from decimal import Decimal
from pathlib import Path
import struct
import tempfile

from tools.support.node import run, serve
from tools.support.transactions import sha256d, v4_spend, v7_spend, wait_pool, follow


def check_outputs(api, origin, parent, child, version, amount, confirmed):
    tip = api.call("getbestblockhash")
    assert api.call("gettxout", origin, 0) is None
    original = api.call("gettxout", origin, 0, False)
    if confirmed:
        assert original is None
    else:
        assert original["confirmations"] == 100 and original["coinbase"]
        assert original["version"] == (6 if version == 7 else 4)
    for include in (True, False):
        assert api.call("gettxout", parent, 0, include) is None
        out = api.call("gettxout", child, 0, include)
        if not (include or confirmed):
            assert out is None
            continue
        assert out["confirmations"] == int(confirmed) and not out["coinbase"], out
        assert out["bestblock"] == tip and out["version"] == version
        assert out["scriptPubKey"]["hex"] == "51"
        assert Decimal(str(out["value"])) * 100_000_000 == amount - 200_000
        assert api.call("gettxout", child, 1, include) is None


def check_template(writer, parent, child, pid, cid):
    before = writer.call("getbestblockhash")
    assert writer.call("getmininginfo")["blocks"] == 100
    template = writer.call("getblocktemplate", {"mode": "template"})
    assert template["height"] == 101 and template["previousblockhash"] == before
    assert template == writer.call("getblocktemplate")
    assert writer.post("getblocktemplate", [{"mode": "proposal"}])["error"]
    assert writer.post("getblocktemplate", [{"payout": "dummy"}])["error"]
    txs = template["transactions"]
    assert [t["hash"] for t in txs] == [pid, cid], txs
    assert [t["data"] for t in txs] == [parent, child]
    assert [t["depends"] for t in txs] == [[], [1]]
    assert [t["fee"] for t in txs] == [100_000, 100_000]
    assert writer.call("getbestblockhash") == before
    # Compute the root from the template transaction IDs without trusting the node.
    cb = template["coinbasetxn"]
    leaves = [bytes.fromhex(t["hash"])[::-1] for t in [cb, *txs]]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [bytes.fromhex(sha256d(x + y))[::-1] for x, y in zip(leaves[::2], leaves[1::2])]
    assert leaves[0][::-1].hex() == template["defaultroots"]["merkleroot"]
    print("PASS mining template, fees, ordering, dependencies and independent Merkle root",
          flush=True)


def legacy(binary, root, quic):
    a, b = root / "writer", root / "peer"
    for path in [a, b]:
        run(binary, "init", path)
    with serve(binary, a) as writer:
        generated = writer.call("generate", 99)
        txid = writer.call("getblock", generated[0], 1)["tx"][0]
        cb = bytes.fromhex(writer.call("getrawtransaction", txid))
        assert cb[:4] == bytes.fromhex("04000080") and sha256d(cb) == txid
        offset = 8 + 1 + 36
        offset += 1 + cb[offset] + 4
        assert cb[offset] == 1
        amount = struct.unpack_from("<Q", cb, offset + 1)[0]
        assert cb[offset + 9:offset + 11] == b"\x01\x51"
        parent, pid = v4_spend(txid, amount - 100_000, 180)
        conflict, _ = v4_spend(txid, amount - 100_001, 180)
        child, cid = v4_spend(pid, amount - 200_000, 181)
        assert writer.post("sendrawtransaction", [parent])["error"]
        assert writer.call("getrawmempool") == []
        tip = writer.call("generate", 1)[0]
        with follow(binary, b, writer, quic) as peer:
            peer.wait_tip(tip)
            assert writer.post("sendrawtransaction", [child])["error"]
            assert writer.call("sendrawtransaction", parent) == pid
            wait_pool(peer, [pid])
            assert peer.call("getrawtransaction", pid) == parent
            assert writer.post("sendrawtransaction", [conflict])["error"]
            assert writer.post("sendrawtransaction", [parent])["error"]
            assert peer.call("sendrawtransaction", child) == cid
            wait_pool(writer, [pid, cid])
            assert writer.call("getrawtransaction", cid) == child
            check_outputs(writer, txid, pid, cid, 4, amount, False)
            check_template(writer, parent, child, pid, cid)
            print("PASS immature, orphan, duplicate and conflict rejected, two-way relay", flush=True)
            block = writer.call("generate", 1)[0]
            assert writer.call("getblock", block, 1)["tx"][1:] == [pid, cid]
            peer.wait_tip(block)
            for api in (writer, peer):
                wait_pool(api, [])
                check_outputs(api, txid, pid, cid, 4, amount, True)
                assert api.call("getrawtransaction", pid) == parent
                assert api.call("getrawtransaction", cid) == child
                assert api.post("sendrawtransaction", [parent])["error"]
            print("PASS parent and child in order, peer accepted, pools cleared", flush=True)
    state = run(binary, "fingerprint", a)
    assert state == run(binary, "fingerprint", b)
    print("PASS restarted state", state.splitlines()[0], flush=True)


def modern(binary, root, local_only, quic):
    a, b = root / "writer", root / "peer"
    for path in [a, b]:
        run(binary, "init", path, network="modern")
    with serve(binary, a, network="modern") as writer:
        generated = writer.call("generate", 99)
        txid = writer.call("getblock", generated[0], 1)["tx"][0]
        output = writer.call("getrawtransaction", txid, 1)["vout"][0]
        assert output["scriptPubKey"]["hex"] == "51"
        amount = output["valueZat"]
        parent = v7_spend(txid, amount - 100_000, 100_000)
        conflict = v7_spend(txid, amount - 100_001, 100_001)
        early = writer.post("sendrawtransaction", [parent])["error"]
        assert "ImmatureCoinbase" in str(early), early
        tip = writer.call("generate", 1)[0]
        with follow(binary, b, writer, quic, "modern") as peer:
            peer.wait_tip(tip)
            pid = writer.call("sendrawtransaction", parent)
            assert writer.post("sendrawtransaction", [conflict])["error"]
            assert writer.call("getrawtransaction", pid, 1)["txid"] == pid
            child = v7_spend(pid, amount - 200_000, 100_000)
            if local_only:
                cid = writer.call("sendrawtransaction", child)
            else:
                wait_pool(peer, [pid])
                assert peer.call("getrawtransaction", pid) == parent
                cid = peer.call("sendrawtransaction", child)
            wait_pool(writer, [pid, cid])
            assert writer.call("getrawtransaction", cid) == child
            check_outputs(writer, txid, pid, cid, 7, amount, False)
            check_template(writer, parent, child, pid, cid)
            print("PASS NU8 v7 admission, conflicts, maturity and pending outputs", flush=True)
            block = writer.call("generate", 1)[0]
            assert writer.call("getblock", block, 1)["tx"][1:] == [pid, cid]
            peer.wait_tip(block)
            for api in (writer, peer):
                wait_pool(api, [])
                check_outputs(api, txid, pid, cid, 7, amount, True)
                assert api.call("getrawtransaction", pid) == parent
                assert api.call("getrawtransaction", cid) == child
                assert api.post("sendrawtransaction", [parent])["error"]
            print("PASS NU8 parent and child in order, peer accepted, pools cleared", flush=True)
    state = run(binary, "fingerprint", a, network="modern")
    assert state == run(binary, "fingerprint", b, network="modern")
    print("PASS restarted state", state.splitlines()[0], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--modern", action="store_true")
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--quic", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-relay-") as work:
        binary = args.bin.resolve(strict=True)
        if args.modern:
            modern(binary, Path(work), args.local_only, args.quic)
        else:
            legacy(binary, Path(work), args.quic)


if __name__ == "__main__":
    main()
