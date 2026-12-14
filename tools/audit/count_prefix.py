#!/usr/bin/env python3
"""Independent counts and value conservation for early Sprout recordings."""
import argparse
from collections import Counter
import hashlib
import struct
from pathlib import Path
from io import BytesIO
from tools.fixtures.pack_prefix import ANCHORS, HEADER_SIZE, block_id, recording

GENESIS = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08"


def take(file, length):
    data = file.read(length)
    assert len(data) == length
    return data


def number(file, length):
    return int.from_bytes(take(file, length), "little")


def compact(file):
    first = number(file, 1)
    if first < 253:
        return first
    value = number(file, 2 ** (first - 252))
    assert value >= (253, 65536, 1 << 32)[first - 253]
    return value


def sha256d(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def merkle_root(leaves):
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha256d(a + b) for a, b in zip(leaves[::2], leaves[1::2])]
    return leaves[0]


def entry_hash(txid, index, height, coinbase, amount, script):
    # The node reports a commutative set digest in display order.
    key = struct.pack("<B32sI", 0, txid, index)
    meta = struct.pack("<I?q", height, coinbase, amount)
    digest = hashlib.blake2b(key + meta + script, digest_size=32, person=b"ZcashUtxoEntry01")
    return int.from_bytes(digest.digest(), "little")


def read_tx(stream, coins, stats, coinbase, height, txids):
    pos = stream.tell()
    version = number(stream, 4)
    assert version in (1, 2)
    stats[f"version_{version}"] += 1
    inputs = 0
    vin_count = compact(stream)
    if coinbase:
        assert vin_count == 1
    for _ in range(vin_count):
        source = take(stream, 32), number(stream, 4)
        take(stream, compact(stream))
        take(stream, 4)
        if coinbase:
            assert source == (bytes(32), 0xFFFFFFFF)
        else:
            amount, origin, reward, _ = coins.pop(source)
            if reward:
                assert origin + 100 <= height
            inputs += amount
            stats["spends"] += 1
    outputs, scripts = [], []
    for _ in range(compact(stream)):
        outputs.append(number(stream, 8))
        scripts.append(take(stream, compact(stream)))
    take(stream, 4)
    count = compact(stream) if version == 2 else 0
    for _ in range(count):
        old, new = number(stream, 8), number(stream, 8)
        assert old == 0 or new == 0
        to_pool = old - new
        inputs -= to_pool
        stats["sprout"] += to_pool
        take(stream, 1802 - 16)
    if count:
        take(stream, 32 + 64)
        stats["joinsplits"] += count
        stats["joinsplit_txs"] += 1
    raw = stream.getvalue()[pos:stream.tell()]
    txid = sha256d(raw)
    txids.append(txid)
    for i, amount in enumerate(outputs):
        assert (txid, i) not in coins
        coins[txid, i] = amount, height, coinbase, scripts[i]
    stats["txs"] += 1
    stats["outputs"] += len(outputs)
    if coinbase:
        assert count == 0
        return sum(outputs)
    fee = inputs - sum(outputs)
    assert fee >= 0
    return fee


def audit(data, through=400, per_block=None):
    if not __debug__:
        raise RuntimeError("Run without -O so reference checks are enabled")
    assert through in ANCHORS and through < 10_000
    prev = bytes.fromhex(GENESIS)[::-1]
    coins, stats = {}, Counter()
    archive = BytesIO(data)
    for height in range(1, through + 1):
        block = BytesIO(take(archive, number(archive, 4)))
        header = take(block, HEADER_SIZE)
        assert header[4:36] == prev
        prev = block_id(block.getvalue())
        if height in ANCHORS:
            assert prev[::-1].hex() == ANCHORS[height]
        tx_count = compact(block)
        assert tx_count >= 1
        txids = []
        reward = read_tx(block, coins, stats, True, height, txids)
        fees = sum(read_tx(block, coins, stats, False, height, txids) for _ in range(tx_count - 1))
        assert len(set(txids)) == tx_count
        assert merkle_root(txids) == header[36:68]
        assert not block.read(1)
        assert reward <= height * 62_500 + fees
        stats["unclaimed"] += height * 62_500 + fees - reward
        stats["fees"] += fees
        if per_block is not None:
            per_block.append((height, tx_count, fees))
    assert not archive.read(1) and prev[::-1].hex() == ANCHORS[through]
    stats["utxos"] = len(coins)
    stats["transparent"] = sum(c[0] for c in coins.values())
    stats["origins"] = len({txid for txid, _ in coins})
    stats["script_bytes"] = sum(len(c[3]) for c in coins.values())
    stats["commitment"] = sum(
        entry_hash(txid, n, h, minted, value, script)
        for (txid, n), (value, h, minted, script) in coins.items()
    ) % (1 << 256)
    issued = 62_500 * through * (through + 1) // 2
    assert stats["transparent"] + stats["sprout"] + stats["unclaimed"] == issued
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=int, default=400, choices=sorted(ANCHORS))
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    data = args.archive.read_bytes() if args.archive else recording(args.through)
    print(audit(data, args.through))
