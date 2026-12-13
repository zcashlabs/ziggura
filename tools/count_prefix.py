#!/usr/bin/env python3
"""Independent counts and value conservation for the 400-block Sprout recording."""
from collections import Counter
import hashlib
from pathlib import Path
from io import BytesIO
from pack_prefix import ANCHOR, HEADER_SIZE, block_id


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
    return number(file, 2 ** (first - 252))


def read_tx(stream, coins, stats, coinbase, height):
    pos = stream.tell()
    version = number(stream, 4)
    assert version in (1, 2)
    stats[f"version_{version}"] += 1
    inputs = 0
    for _ in range(compact(stream)):
        source = take(stream, 32), number(stream, 4)
        take(stream, compact(stream))
        take(stream, 4)
        if coinbase:
            assert source == (bytes(32), 0xFFFFFFFF)
        else:
            amount, origin = coins.pop(source)
            if origin:
                assert origin + 100 <= height
            inputs += amount
            stats["spends"] += 1
    outputs = []
    for _ in range(compact(stream)):
        outputs.append(number(stream, 8))
        take(stream, compact(stream))
    take(stream, 4)
    count = compact(stream) if version == 2 else 0
    for _ in range(count):
        to_pool = number(stream, 8) - number(stream, 8)
        inputs -= to_pool
        stats["sprout"] += to_pool
        take(stream, 1802 - 16)
    if count:
        take(stream, 32 + 64)
        stats["joinsplits"] += count
        stats["joinsplit_txs"] += 1
    raw = stream.getvalue()[pos:stream.tell()]
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    for i, amount in enumerate(outputs):
        assert (txid, i) not in coins
        coins[txid, i] = amount, height if coinbase else 0
    stats["txs"] += 1
    stats["outputs"] += len(outputs)
    if coinbase:
        assert count == 0
        return sum(outputs)
    fee = inputs - sum(outputs)
    assert fee >= 0
    return fee


def audit(data):
    coins, stats = {}, Counter()
    archive = BytesIO(data)
    for height in range(1, 401):
        block = BytesIO(take(archive, number(archive, 4)))
        header = take(block, HEADER_SIZE)
        assert height == 1 or header[4:36] == prev
        prev = block_id(block.getvalue())
        tx_count = compact(block)
        reward = read_tx(block, coins, stats, True, height)
        fees = sum(read_tx(block, coins, stats, False, height) for _ in range(tx_count - 1))
        assert not block.read(1)
        assert reward <= height * 62_500 + fees
        stats["unclaimed"] += height * 62_500 + fees - reward
        stats["fees"] += fees
    assert not archive.read(1) and prev[::-1].hex() == ANCHOR
    stats["utxos"] = len(coins)
    stats["transparent"] = sum(value for value, _ in coins.values())
    assert stats["transparent"] + stats["sprout"] + stats["unclaimed"] == 62_500 * 400 * 401 // 2
    return stats


if __name__ == "__main__":
    print(audit(Path("fixtures/main-400.bin").read_bytes()))
