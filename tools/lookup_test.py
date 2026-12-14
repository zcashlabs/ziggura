#!/usr/bin/env python3
"""Check exact historical queries, fees and counts across index rotation and restart."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
from daemon_test import run, serve
from relay_test import sha256d, v4_spend


def exercise(binary, chain):
    with serve(binary, chain, startup_limit=120) as api:
        height = api.call("getblockcount")
        assert height > 16384
        first = api.call("getblockhash", 1)
        txid = api.call("getblock", first, 1)["tx"][0]
        old = api.call("getrawtransaction", txid)
        assert sha256d(bytes.fromhex(old)) == txid
        missing = api.post("getrawtransaction", ["00" * 32])
        assert missing["error"]["code"] == -5, missing
        assert api.post("sendrawtransaction", [old])["error"]["code"] == -27
        counts = api.call("getchaintxstats", 128)
        assert counts["txcount"] == height + 1 and counts["window_tx_count"] == 128
        assert api.call("getblockstats", 1, ["totalfee"]) == {"totalfee": 0}
        genesis = api.call("getblockhash", 0)
        assert api.post("getrawtransaction", [txid, 0, genesis])["error"]
        data = bytes.fromhex(api.call("getrawtransaction", txid, 0, first))
        assert data.hex() == old
        coin = api.call("getrawtransaction", txid, 1, first)
        assert coin == api.call("getrawtransaction", txid, 1)
        assert coin["confirmations"] == height, coin
        amount = coin["vout"][0]["valueZat"]
        assert coin["vout"][0]["scriptPubKey"]["hex"] == "51"
        recent = api.call("getblock", api.call("getbestblockhash"), 1)["tx"][0]
        assert sha256d(bytes.fromhex(api.call("getrawtransaction", recent))) == recent
        tx, identifier = v4_spend(txid, amount - 100_000, height + 12)
        assert api.call("sendrawtransaction", tx) == identifier
        new = api.call("generate", 1)[0]
        assert api.call("getrawtransaction", identifier, 0, new) == tx
        assert api.call("getrawmempool") == []
        stats = api.call("getblockstats", new)
        assert stats["fees_available"] and stats["totalfee"] == 100_000, stats
        counts = api.call("getchaintxstats", 128)
        assert counts["txcount"] == height + 3 and counts["window_tx_count"] == 129
        print("PASS exact old and recent transactions, chain counts and fees", flush=True)
    with serve(binary, chain, startup_limit=120) as api:
        assert api.call("getrawtransaction", identifier) == tx
        assert api.post("sendrawtransaction", [tx])["error"]
        assert api.call("getrawtransaction", txid, 0, first) == data.hex()
        assert api.call("getblockcount") == height + 1
        assert api.call("getblockstats", new) == stats
        assert api.call("getchaintxstats", 128) == counts
        assert api.call("getrawtransaction", txid) == old
        print("PASS index rebuild and confirmation after restart at", height + 1, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--source", type=Path, help="copy an existing Regtest fixture")
    args = parser.parse_args()
    binary = args.bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-lookup-") as work:
        chain = Path(work) / "chain"
        if args.source:
            shutil.copyfile(args.source, chain)
        else:
            run(binary, "init", chain)
            for i in range(5):
                subprocess.run([binary, "mine", "regtest", chain, "4096", str(i)],
                               check=True, stdout=subprocess.DEVNULL, timeout=90)
        exercise(binary, chain)


if __name__ == "__main__":
    main()
