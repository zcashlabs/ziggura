"""Build synthetic Regtest transactions and observe private relay."""
import hashlib
import struct
import time

from tools.support.node import LIMIT, serve


def sha256d(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def v4_spend(txid, value, expiry):
    # The private generator uses a one-byte OP_TRUE script at index zero.
    tx = struct.pack("<IIB", 0x80000004, 0x892F2085, 1)
    tx += bytes.fromhex(txid)[::-1] + struct.pack("<IBIB", 0, 0, 0xffffffff, 1)
    tx += struct.pack("<QBBIIqBBB", value, 1, 0x51, 0, expiry, 0, 0, 0, 0)
    return tx.hex(), sha256d(tx)


def wait_pool(api, expected):
    end = time.monotonic() + LIMIT
    while time.monotonic() < end:
        got = api.call("getrawmempool")
        if sorted(got) == sorted(expected):
            return
        time.sleep(0.05)
    raise AssertionError((expected, got, api.call("getpeerinfo")))


def follow(binary, chain, writer, quic, network="regtest"):
    if quic:
        return serve(binary, chain, 0, network, (f"{writer.node_id}@{writer.udp}",))
    return serve(binary, chain, writer.peer, network)


def v7_spend(txid, value, fee, expiry=180):
    # Draft ZIP 248. Spend an OP_TRUE coin with an empty input script.
    # Fixed one-byte counts suffice for this fixture.
    header = struct.pack("<IIII", 0x80000007, 0x8787A320, 0x42E13092, expiry)
    deltas = struct.pack("<BBBqBBq", 2, 0, 0, fee, 5, 0, -fee)
    effects = b"\x01" + bytes.fromhex(txid)[::-1]
    effects += struct.pack("<IIBQBBBBI", 0, 0xffffffff, 1, value, 1, 0x51, 0, 0, 0)
    auth = bytes([1, 0, 0])
    def bundle(payload):
        return bytes([1, 0, 0, len(payload)]) + payload
    return (header + deltas + bundle(effects) + bundle(auth)).hex()
