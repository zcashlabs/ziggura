"""Reproduce the local public block fixture from the earlier validation study.

The expected hashes, tree roots and value pool balances came from independent
RPC data. They are never authority for accepting a block into a live chain.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct

ORIGINAL = '301048c7634cf13e245e00cc7644d1150a99e92c37ba30c81fe8a0f70b49197e'
FIRST = 3543291
END = 3543691
POOLS = ['transparent', 'sprout', 'sapling', 'orchard', 'ironwood', 'lockbox']


def raw_hash(display):
    result = bytes.fromhex(display)[::-1]
    assert len(result) == 32
    return result


def pack(source):
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != ORIGINAL:
        raise ValueError('Unknown recording')
    sample = json.loads(gzip.decompress(data))
    out = io.BytesIO()
    out.write(b'ZREF0001')
    out.write(struct.pack('<IIII', FIRST, len(sample['records']), len(sample['coins']),
                          len(sample['anchors'])))
    for key, (value, script, height, coinbase) in sorted(sample['coins'].items()):
        hash_text, index = key.split(':')
        script_bytes = bytes.fromhex(script)
        out.write(raw_hash(hash_text))
        out.write(struct.pack('<IqIBI', int(index), value, height, coinbase, len(script_bytes)))
        out.write(script_bytes)
    for pool, root, height, _ in sample['anchors']:
        out.write(struct.pack('<BI', POOLS.index(pool) - 2, height))
        out.write(bytes.fromhex(root))
    for encoded in sample['trees']:
        tree = bytes.fromhex(encoded)
        out.write(struct.pack('<I', len(tree)))
        out.write(tree)

    previous = None
    for height, item in zip(range(FIRST, END + 1), sample['records'], strict=True):
        assert item['height'] == height
        block = bytes.fromhex(item['raw'])
        block_hash = hashlib.sha256(hashlib.sha256(block[:1487]).digest()).digest()
        assert previous is None or block[4:36] == previous
        assert block_hash == raw_hash(item['hash'])
        previous = block_hash
        out.write(struct.pack('<II', height, len(block)))
        out.write(block_hash + raw_hash(item['auth']) + raw_hash(item['history']))
        sapling, orchard, ironwood = item['roots']
        out.write(raw_hash(sapling) + bytes.fromhex(orchard) + bytes.fromhex(ironwood))
        out.write(struct.pack('<6q', *[item['pools'][pool] for pool in POOLS]))
        out.write(block)
    return out.getvalue()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    blob = pack(args.source)
    if args.destination.exists():
        if blob != args.destination.read_bytes():
            raise ValueError('The destination already contains different bytes')
    else:
        args.destination.write_bytes(blob)
    print(hashlib.sha256(blob).hexdigest(), args.destination)
