#!/usr/bin/env python3
"""Exercise losing-branch transaction replay between real daemons on private Regtest."""
import argparse
from pathlib import Path
import tempfile
from tools.support.node import run, serve
from tools.support.transactions import follow, v4_spend, v7_spend, wait_pool


def exercise(binary, root, profile, quic):
    old, new, archive = root / "old", root / "new", root / "prefix"
    for path in (old, new):
        run(binary, "init", path, network=profile)
    with serve(binary, old, network=profile) as original:
        first = original.call("generate", 100)[0]
        txid = original.call("getblock", first, 1)["tx"][0]
        amount = original.call("getrawtransaction", txid, 1)["vout"][0]["valueZat"]
    run(binary, "dump", old, archive, network=profile)
    run(binary, "load", new, archive, network=profile)

    def spend(txid, value):
        if profile == "modern":
            return v7_spend(txid, value, 100_000)
        return v4_spend(txid, value, 180)[0]

    with serve(binary, old, network=profile) as original:
        pid = original.call("sendrawtransaction", spend(txid, amount - 100_000))
        h101 = original.call("generate", 1)[0]
        cid = original.call("sendrawtransaction", spend(pid, amount - 200_000))
        h102 = original.call("generate", 1)[0]
        wait_pool(original, [])
    with serve(binary, new, network=profile) as source:
        replacement = source.call("generate", 3)
        assert replacement[0] != h101 and replacement[1] != h102
    mismatch = run(binary, "compare", old, new, network=profile, check=False)
    assert "First differing height 101" in mismatch, mismatch
    assert h101 in mismatch and replacement[0] in mismatch
    with serve(binary, new, network=profile) as source:
        with follow(binary, old, source, quic, profile) as reader:
            reader.wait_tip(replacement[-1])
            wait_pool(reader, [pid, cid])
            assert reader.call("getblockhash", 101) == replacement[0]
            print("PASS removed 2 blocks, replayed parent and child", flush=True)
            wait_pool(source, [pid, cid])
            remine = source.call("generate", 1)[0]
            assert source.call("getblock", remine, 1)["tx"][1:] == [pid, cid]
            reader.wait_tip(remine)
            wait_pool(reader, [])
            assert reader.call("getrawtransaction", cid, 1)["confirmations"] == 1
    assert "Equal state at height 104" in run(binary, "compare", old, new, network=profile)
    state = run(binary, "fingerprint", old, network=profile).splitlines()[0]
    assert state == run(binary, "fingerprint", new, network=profile).splitlines()[0]
    print("PASS relayed both transactions, mined on the selected branch and restarted", state,
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--modern", action="store_true")
    parser.add_argument("--quic", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-reorg-") as work:
        exercise(args.bin.resolve(strict=True), Path(work),
                 "modern" if args.modern else "regtest", args.quic)


if __name__ == "__main__":
    main()
