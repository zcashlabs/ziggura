#!/usr/bin/env python3
"""Exercise the full 100-block fork window on a disposable large private chain."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from tools.support.node import serve
from tools.support.transactions import v4_spend, wait_pool

DEPTH = 100
STARTUP = 180


def offline(binary, op, journal, *args):
    command = [binary, op, "regtest", journal, *map(str, args)]
    result = subprocess.run(command, capture_output=True, timeout=STARTUP, text=True)
    if result.returncode or result.stderr:
        raise RuntimeError(command, result.returncode, result.stderr[-2048:])
    return result.stdout


def exercise(binary, root, source, count, quic):
    old, new = root / "old" / "db", root / "new" / "db"
    for path in (old, new):
        path.parent.mkdir()
    if source:
        shutil.copyfile(source, old)
    else:
        offline(binary, "init", old)
        offline(binary, "fill", old, count, 17, 128)
    shutil.copyfile(old, new)
    # Diverge immediately. The parent and child remain valid at the other branch's tip.
    with serve(binary, old, startup_limit=STARTUP) as api:
        base = api.call("getblockcount")
        assert base >= 100
        common = api.call("gettxoutsetinfo")
        assert common["transactions"] == common["txouts"] == base
        first = api.call("getblockhash", 1)
        txid = api.call("getblock", first, 1)["tx"][0]
        amount = api.call("getrawtransaction", txid, 1)["vout"][0]["valueZat"]
        expiry = base + 2 * DEPTH
        parent, pid = v4_spend(txid, amount - 100_000, expiry)
        child, cid = v4_spend(pid, amount - 200_000, expiry)
        assert api.call("sendrawtransaction", parent) == pid
        removed = api.call("generate", 1)[0]
        assert api.call("sendrawtransaction", child) == cid
        api.call("generate", DEPTH - 1)
        assert api.call("getblockcount") == base + DEPTH
        assert api.call("getrawtransaction", pid, 1)["confirmations"] == DEPTH
        assert api.call("getrawtransaction", cid, 1)["confirmations"] == DEPTH - 1
        wait_pool(api, [])
        orphan = api.call("gettxoutsetinfo")
        assert orphan["transactions"] == orphan["txouts"] == base + DEPTH
    print("PASS old branch confirmed payments at", base + 1, "and", base + 2, flush=True)
    with serve(binary, new, startup_limit=STARTUP) as publisher:
        assert publisher.call("getblockcount") == base
        assert publisher.call("gettxoutsetinfo") == common
        proposed = publisher.call("generate", DEPTH + 1)
        assert proposed[0] != removed and len(proposed) == DEPTH + 1
        args = {"seeds": (f"{publisher.node_id}@{publisher.udp}",)} if quic else {
            "upstream": publisher.peer,
        }
        with serve(binary, old, startup_limit=STARTUP, **args) as reader:
            reader.wait_tip(proposed[-1])
            assert reader.call("getblockhash", base + 1) == proposed[0]
            assert reader.call("getblockhash", 1) == first
            selected = publisher.call("gettxoutsetinfo")
            assert reader.call("gettxoutsetinfo") == selected
            assert orphan["utxo_commitment"] != selected["utxo_commitment"]
            assert selected["txouts"] == selected["transactions"] == base + DEPTH + 1
            wait_pool(reader, [pid, cid])
            wait_pool(publisher, [pid, cid])
            print("PASS", "QUIC" if quic else "TCP", "replaced 100 blocks and relayed both",
                  flush=True)
            tip = publisher.call("generate", 1)[0]
            reader.wait_tip(tip)
            confirmed = publisher.call("gettxoutsetinfo")
            assert confirmed["txouts"] == confirmed["transactions"] == base + DEPTH + 2
            assert confirmed["utxo_commitment"] != selected["utxo_commitment"]
            for api in (publisher, reader):
                assert api.call("gettxoutsetinfo") == confirmed
                wait_pool(api, [])
                assert api.call("getblock", tip, 1)["tx"][1:] == [pid, cid]
                assert api.call("getblockstats", tip, ["totalfee"]) == {"totalfee": 200_000}
                assert api.call("getrawtransaction", pid) == parent
                assert api.call("getrawtransaction", cid) == child
                assert api.call("getchaintxstats", 128)["txcount"] == base + DEPTH + 5
    # Compare independently reopened journals, including every logical coin and pool.
    result = offline(binary, "compare", old, new)
    assert f"Equal state at height {base + DEPTH + 2}" in result, result
    verified = offline(binary, "verify", old)
    assert f"height {base + DEPTH + 2} hash {tip} " in verified
    print("PASS restart, equal state and invariants", verified.strip().splitlines()[-2], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--quic", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--source", type=Path, help="copy an idle private Regtest journal")
    group.add_argument("--blocks", type=int, default=32768, help="generate 100..1048576 blocks")
    args = parser.parse_args()
    if not 100 <= args.blocks <= 1048576:
        parser.error("--blocks must be in 100..1048576")
    binary = args.bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-scale-reorg-") as work:
        exercise(binary, Path(work), args.source, args.blocks, args.quic)


if __name__ == "__main__":
    main()
