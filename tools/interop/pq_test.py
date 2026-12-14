#!/usr/bin/env python3
"""Check real Bonsai and mixed ECDSA/Bonsai payments against stock Modern Regtest.

Public fixture, no wallet or runtime signer. Three little-endian u16 lengths
each precede one wire transaction. The first spends the first block's OP_TRUE
coin from 'mine modern DB 100 19'. The second moves a PQ coin. The third spends
both unconfirmed outputs of the second, so it has one parent.

Generation used the reference zpq-blake2-160 0.4.0-rc.2 signer from the stock
Cargo.lock. SigningKey::from_seed(KeyMode::Regular, [0x55; 40], [0x89; 20])
signed the two raw PQ digests below with context b"ZcashT". The ECDSA fixture
uses public scalar 1, RFC 6979 HMAC-SHA256, low S, and a final SIGHASH_ALL byte.
Only use these public example values in disposable private tests.
"""
import argparse
from decimal import Decimal
from hashlib import blake2b, sha256
from pathlib import Path
from struct import pack
import tempfile

from tools.support.node import run, serve
from tools.interop.stock import NODE, Reference, terminate
from tools.support.payments import wait_for
from tools.support.paths import LAB, ROOT

COINBASE = "535072a874a96d20dd71b46c049250b9b9ea48087faae1549485d58c3a806e1e"
AMOUNT = 208_333_333
BRANCH = pack("<I", 0x42E13092)
HEADER = pack("<IIII", 0x80000007, 0x8787A320, 0x42E13092, 180)
T = bytes(2)
SEQUENCE = bytes.fromhex("ffffffff")
LOCK = bytes(4)
PARENT_FEE = 100_000
CHILD_FEE = 500_000
CHANGE = 1_000_000
LOCKED = AMOUNT - CHANGE - PARENT_FEE
RETURNED = LOCKED - CHILD_FEE
P2PKH = bytes.fromhex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")

VECTOR = ROOT / "src/testdata/pq/bonsai-v7.bin"
VECTOR_SHA256 = "9481f4f5db2a4b54a4689de559a5438ca61415c3a1bc3e39f6dba0f4b3411221"
SECP_KEY = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
MOVING = "47bb21a6f4c815adf047c287a8be681df5d5a617a2c23e8a4855012ab9d60790"
CLOSING = "44efb9f193ab3b18b9dd091c08cea957f3f40a49ee8f55090e134a755decb75c"
LEGACY = "676b63f2f6f850037659d77c81f45a22934acdbdd827033428093f6bbac995e4"


def h(tag, *parts):
    assert len(tag) == 16
    return blake2b(b"".join(parts), person=tag, digest_size=32).digest()


def compact(n):
    assert 0 <= n < 65536
    return bytes([n]) if n < 253 else b"\xfd" + pack("<H", n)


def bundle(raw):
    return b"\x01" + T + compact(len(raw)) + raw


def effects(fee, prevout, value, pq):
    # One legacy output. The PQ part includes both counts. Legacy output and
    # delta hashes omit their counts. Both transactions have locktime zero.
    inputs = b"\x01" + prevout + SEQUENCE if prevout else b"\x00"
    output = pack("<QB", value, len(P2PKH)) + P2PKH
    deltas = pack("<BBqBBq", 0, 0, fee, 5, 0, -fee)
    raw = HEADER + b"\x02" + deltas + bundle(inputs + b"\x01" + output + pq + LOCK)
    transparent = h(b"ZTxIdTranspaH_v7", h(b"ZTxIdPrevoutHash", prevout),
                    h(b"ZTxIdSequencHash", SEQUENCE if prevout else b""),
                    h(b"ZTxIdOutputsHash", output), h(b"ZTxIdPqTrnspHash", pq), LOCK)
    txid = h(b"ZcashTxHash_" + BRANCH, h(b"ZTxIdHeadersH_v7", HEADER),
             h(b"ZTxIdVPDeltaHash", deltas), h(b"ZTxIdEffBnd_Hash", T, transparent))
    return raw, txid


def fixture():
    source = VECTOR.read_bytes()
    assert sha256(source).hexdigest() == VECTOR_SHA256
    result = []
    pos = 0
    for length in (172, 8034, 8142):
        assert source[pos:pos + 2] == pack("<H", length)
        pos += 2
        result.append(source[pos:pos + length])
        pos += length
    assert pos == len(source)
    return result


def pq_unlock(blob, body):
    # Both authorizations end with a PUSHDATA2 signature and a 42-byte body.
    pushes = blob[-(3 + 7812 + 1 + 42):]
    assert pushes[:3] == pack("<BH", 0x4d, 7812)
    assert pushes[-43:] == b"\x2a" + body
    return b"\x01\x00" + compact(len(pushes)) + pushes


def payment(wire, raw, txid, legacy=b"", pq=b""):
    assert raw + bundle(legacy + pq) == wire
    auth = h(b"ZTxAuthTransH_v7", legacy, h(b"ZTxAuthPqTrnHash", pq))
    digest = h(b"ZTxAuthHash_" + BRANCH, h(b"ZTxAuthBnd__Hash", T, auth))
    return txid[::-1].hex(), digest[::-1].hex(), wire.hex()


def payments():
    # Build the effects and all signature digests independently of either node.
    fund, move, close = fixture()
    body = move[-42:]
    assert body[0] == 40 and body[-1] == 0xba
    lock = b"\x00\x01" + h(b"ZcashIP273Script", body)
    coin = pack("<Q", LOCKED) + lock
    prev = bytes.fromhex(COINBASE)[::-1] + bytes(4)
    a, pid = effects(PARENT_FEE, prev, CHANGE, b"\x00\x01" + coin)
    spent = pid + pack("<I", 1)
    renewed = pack("<Q", RETURNED - CHANGE) + lock
    b, mid = effects(CHILD_FEE, b"", CHANGE, b"\x01" + spent + SEQUENCE + b"\x01" + renewed)
    sig = h(b"ZcashSigHash_v7_", b"\x00", mid, h(b"ZTxTrAmountsHash"),
            h(b"ZTxTrScriptsHash"), h(b"ZTxPqSpentOutHsh", coin), T,
            b"ZTxPqSigContext_", spent, coin, SEQUENCE, bytes(2))
    assert sig.hex() == MOVING

    # Legacy index zero and PQ index one share a txid. The input positions
    # are both zero because each input belongs to a different list.
    first, second = mid + bytes(4), mid + pack("<I", 1)
    c, cid = effects(CHILD_FEE, first, RETURNED - CHILD_FEE, b"\x01" + second + SEQUENCE + b"\x00")
    amount = pack("<Q", CHANGE)
    lock_script = compact(len(P2PKH)) + P2PKH
    prefix = (b"ZcashSigHash_v7_", b"\x00", cid, h(b"ZTxTrAmountsHash", amount),
              h(b"ZTxTrScriptsHash", lock_script), h(b"ZTxPqSpentOutHsh", renewed), T)
    assert h(*prefix, first, amount, lock_script, SEQUENCE, bytes(2)).hex() == LEGACY
    assert h(*prefix, b"ZTxPqSigContext_", second, renewed, SEQUENCE, bytes(2)).hex() == CLOSING
    pq = pq_unlock(close, body)
    legacy = close[-len(pq)-110:-len(pq)]
    assert legacy[:5] == b"\x01\x00\x6b\x48\x30" and legacy.endswith(b"\x01\x21" + SECP_KEY)
    return (payment(fund, a, pid, b"\x01\x00\x00"),
            payment(move, b, mid, pq=pq_unlock(move, body)),
            payment(close, c, cid, legacy, pq))


def check_bytes(zig, ref, rows):
    for txid, digest, wire in rows:
        assert ref.call("getrawtransaction", txid, 0) == wire
        verbose = zig.call("getrawtransaction", txid, 1)
        assert verbose["hex"] == wire and verbose["txid"] == txid
        assert verbose["authdigest"] == digest, (txid, verbose.get("authdigest"), digest)


def setup(binary, db, fund):
    # The private generator pays OP_TRUE. Stock rejects this input under relay
    # policy, so confirm the funding transaction before asking it to relay.
    run(binary, "init", db, network="modern")
    rows = run(binary, "mine", db, 100, 19, network="modern").splitlines()[:-1]
    assert len(rows) == 100
    with serve(binary, db, network="modern", workers=4) as source:
        first = source.call("getblockhash", 1)
        assert source.call("getblock", first, 1)["tx"] == [COINBASE]
        assert source.call("sendrawtransaction", fund[2]) == fund[0]
        tip = source.call("generate", 1)[0]
        assert source.call("getblock", tip, 1)["tx"][1:] == [fund[0]]
        funding = source.call("getblock", tip, 0)
    report = run(binary, "verify", db, network="modern")
    assert " PQ 1 total " in report and tip in report
    return tip, [row.split()[3] for row in rows] + [funding]


def exercise(binary, ref, root, quic, rows):
    tip, blocks = setup(binary, root / "source", rows[0])
    ref.wait()
    for height, raw in enumerate(blocks, 1):
        assert ref.call("submitblock", raw) is None, height
    wait_for(ref, "getbestblockhash", tip)
    print("PASS stock accepted funding block 101 with PQ output at index 1", flush=True)

    db = root / "synced"
    run(binary, "init", db, network="modern")
    seeds = (f"{NODE}@{ref.udp}",) if quic else ()
    upstream = 0 if quic else ref.tcp
    parent, child = rows[1:]
    with serve(binary, db, upstream, "modern", seeds, workers=4) as zig:
        wait_for(zig, "getbestblockhash", tip)
        check_bytes(zig, ref, rows[:1])
        assert ref.call("sendrawtransaction", parent[2]) == parent[0]
        wait_for(zig, "getrawmempool", {parent[0]})
        assert zig.call("sendrawtransaction", child[2]) == child[0]
        pair = [parent[0], child[0]]
        for api in (ref, zig):
            wait_for(api, "getrawmempool", set(pair))
        check_bytes(zig, ref, rows[1:])
        block_txs = zig.call("getblocktemplate")["transactions"]
        assert [x["hash"] for x in block_txs] == pair
        assert [x["depends"] for x in block_txs] == [[], [1]]
        assert [x["fee"] for x in block_txs] == [CHILD_FEE] * 2
        print("PASS signed Bonsai parent and mixed child, both directions, one dependency",
              flush=True)
        miner = zig if quic else ref
        head = miner.call("generate", 1)[0]
        for api in (ref, zig):
            wait_for(api, "getbestblockhash", head)
            wait_for(api, "getrawmempool", set())
            assert api.call("getblock", head, 1)["tx"][1:] == pair
        assert zig.call("getblock", head, 0) == ref.call("getblock", head, 0)
        check_bytes(zig, ref, rows)
        final = zig.call("gettxout", child[0], 0)
        assert Decimal(str(final["value"])) * 100_000_000 == RETURNED - CHILD_FEE
        assert zig.call("gettxout", parent[0], 0) is None
        print("PASS identical block 102", head, "via", "QUIC" if quic else "TCP", flush=True)

    report = run(binary, "verify", db, network="modern")
    assert " PQ 0 total " in report and head in report
    with serve(binary, db, network="modern") as reopened:
        assert reopened.call("getbestblockhash") == head
        assert reopened.call("gettxout", child[0], 0) == final
        check_bytes(reopened, ref, rows)
    print("PASS restarted, no remaining PQ coins, exact transaction and auth digests", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "zig-out/bin/zakura-zig")
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--quic", action="store_true", help="use QUIC and let Zig mine block 102")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O so Python assertions are active")
    binary = args.bin.resolve(strict=True)
    stock = args.zakurad.resolve(strict=True)
    rows = payments()
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pq-", dir=LAB) as tmp:
        root = Path(tmp)
        ref = Reference(stock, root, modern=True, quic=args.quic, force_mempool=True)
        try:
            exercise(binary, ref, root, args.quic, rows)
        finally:
            terminate(ref.child)


if __name__ == "__main__":
    main()
