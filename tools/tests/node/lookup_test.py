#!/usr/bin/env python3
"""Check exact historical queries, fees and counts across index rotation and restart."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from tools.audit.count_prefix import entry_hash, sha256d as digest
from tools.support.node import run, serve
from tools.support.transactions import sha256d, v4_spend


def original_coins(binary, chain):
    """Independently stream generated v4 coinbases, including zero-value UTXOs."""
    exported = chain.with_suffix(".blocks")
    subprocess.run([binary, "dump", "regtest", chain, exported], check=True,
                   timeout=240, stdout=subprocess.DEVNULL)
    height, total, accumulator, previous = 0, 0, 0, None
    with exported.open("rb") as stream:
        while size := stream.read(4):
            length, = struct.unpack("<I", size)
            assert 240 <= length <= 370
            raw = stream.read(length)
            height += 1
            header, tx = raw[:177], raw[178:]
            assert len(raw) == length and raw[177] == 1
            assert previous is None or header[4:36] == previous
            previous = digest(header)
            txid = digest(tx)
            assert header[36:68] == txid
            assert tx[:9] == struct.pack("<IIB", 0x80000004, 0x892F2085, 1)
            assert tx[9:45] == bytes(32) + b"\xff" * 4
            offset = 46 + tx[45]
            assert tx[offset:offset+5] == b"\xff" * 4 + b"\x01"
            amount, = struct.unpack_from("<Q", tx, offset + 5)
            assert tx[offset+13:] == struct.pack("<BBII", 1, 0x51, 0, height) + bytes(11)
            total += amount
            accumulator += entry_hash(txid, 0, height, True, amount, b"\x51")
    return height, previous[::-1].hex(), total, accumulator % (1 << 256)


def check_coins(api, height, tip, total, commitment):
    coins = api.call("gettxoutsetinfo")
    assert coins["transactions"] == coins["txouts"] == coins["legacy_txouts"] == height, coins
    assert coins["pq_txouts"] == 0 and coins["script_bytes"] == height
    assert coins["bogosize"] == height * 51 and coins["total_amount_zat"] == total
    assert coins["height"] == height and coins["bestblock"] == tip
    assert coins["utxo_commitment"] == f"{commitment:064x}", coins
    print("PASS independent UTXO projection at", height, coins["utxo_commitment"], flush=True)
    return coins


def exercise(binary, chain):
    expected = original_coins(binary, chain)
    with serve(binary, chain, startup_limit=120) as api:
        height = api.call("getblockcount")
        assert height > 16384
        before = check_coins(api, *expected)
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
        assert api.call("gettxoutsetinfo") == before
        new = api.call("generate", 1)[0]
        assert api.call("getrawtransaction", identifier, 0, new) == tx
        cbid = api.call("getblock", new, 1)["tx"][0]
        reward = api.call("getrawtransaction", cbid, 1)["vout"][0]["valueZat"]
        commitment = expected[3] - entry_hash(bytes.fromhex(txid)[::-1], 0, 1, True, amount, b"Q")
        commitment += entry_hash(bytes.fromhex(cbid)[::-1], 0, height + 1, True, reward, b"Q")
        commitment += entry_hash(bytes.fromhex(identifier)[::-1], 0, height + 1,
                                 False, amount - 100_000, b"Q")
        after = check_coins(api, height + 1, new, expected[2] + reward - 100_000,
                            commitment % (1 << 256))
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
        assert api.call("gettxoutsetinfo") == after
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
            run(binary, "fill", chain, 32769, 17, 128)
        exercise(binary, chain)


if __name__ == "__main__":
    main()
