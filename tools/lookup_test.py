#!/usr/bin/env python3
"""Check historical and recent queries after two transaction index rotations."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
from daemon_test import run, serve
from relay_test import sha256d, v4_spend


def exercise(binary, chain):
    with serve(binary, chain) as api:
        height = api.call("getblockcount")
        assert height > 16384
        first = api.call("getblockhash", 1)
        txid = api.call("getblock", first, 1)["tx"][0]
        old = api.post("getrawtransaction", [txid])
        assert "block hash" in old["error"]["message"], old
        genesis = api.call("getblockhash", 0)
        assert api.post("getrawtransaction", [txid, 0, genesis])["error"]
        data = bytes.fromhex(api.call("getrawtransaction", txid, 0, first))
        assert sha256d(data) == txid
        coin = api.call("getrawtransaction", txid, 1, first)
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
        print("PASS old transaction with explicit block, recent lookup, mature spend", flush=True)
    with serve(binary, chain) as api:
        assert api.call("getrawtransaction", identifier) == tx
        assert api.post("sendrawtransaction", [tx])["error"]
        assert api.call("getrawtransaction", txid, 0, first) == data.hex()
        assert api.call("getblockcount") == height + 1
        print("PASS window rebuild and confirmation after restart at", height + 1, flush=True)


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
