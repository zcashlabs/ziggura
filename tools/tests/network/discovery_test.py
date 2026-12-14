#!/usr/bin/env python3
"""Check legacy discovery on loopback with an independent Python wire peer."""
import argparse
from hashlib import sha256
from pathlib import Path
import select
import socket
import struct
import tempfile
import time

from tools.support.node import HOST, run, serve

REGTEST = bytes.fromhex("aae83f5f")
V4 = bytes(10) + b"\xff\xff"


def checksum(payload):
    return sha256(sha256(payload).digest()).digest()[:4]


def frame(cmd, payload=b""):
    return struct.pack("<4s12sI4s", REGTEST, cmd, len(payload), checksum(payload)) + payload


def read_frame(peer, want):
    head = peer.recv(24, socket.MSG_WAITALL)
    magic, cmd, size, check = struct.unpack("<4s12sI4s", head)
    assert magic == REGTEST and cmd.rstrip(b"\0") == want and size <= 2_000_000, head
    payload = peer.recv(size, socket.MSG_WAITALL) if size else b""
    assert len(payload) == size and checksum(payload) == check
    return payload


def address(port, host=HOST):
    return struct.pack("<Q", 1) + V4 + socket.inet_aton(host) + struct.pack(">H", port)


def negotiate(peer, port):
    local = peer.getsockname()[1]
    version = read_frame(peer, b"version")
    assert len(version) >= 85
    proto, = struct.unpack_from("<I", version)
    header = struct.pack("<IQq", proto, 1, int(time.time()))
    nonce = bytes(i ^ 0x55 for i in version[72:80])
    payload = header + address(port) + address(local) + nonce + struct.pack("<BIB", 0, 0, 1)
    peer.sendall(frame(b"version", payload))
    assert read_frame(peer, b"verack") == b""
    peer.sendall(frame(b"verack"))


def getaddr(peer):
    peer.sendall(frame(b"getaddr"))
    payload = read_frame(peer, b"addr")
    assert len(payload) == 1 + payload[0] * 30
    ports = set()
    for i in range(payload[0]):
        pos = 1 + i * 30
        stamp, = struct.unpack_from("<I", payload, pos)
        assert stamp % 1800 == 0
        port, = struct.unpack_from(">H", payload, pos + 28)
        assert payload[pos + 4:pos + 30] == address(port)
        ports.add(port)
    assert len(ports) == payload[0]
    return ports


def exercise(binary, chain):
    run(binary, "init", chain)
    with serve(binary, chain) as api, socket.socket() as unused:
        unused.bind((HOST, 0))
        unused.listen(1)
        contact = unused.getsockname()[1]
        with socket.create_connection((HOST, api.peer), timeout=5) as peer:
            negotiate(peer, api.peer)
            assert getaddr(peer) == {api.peer}
            stamp = struct.pack("<I", int(time.time()))
            payload = (b"\x03" + stamp + address(contact) + stamp + address(contact) +
                       stamp + address(8233, "192.0.2.1"))
            # A second getaddr on this connection gets no reply. Confirm liveness with ping.
            peer.sendall(frame(b"addr", payload) + frame(b"getaddr") + frame(b"ping", b"Zig-node"))
            assert read_frame(peer, b"pong") == b"Zig-node"
        with socket.create_connection((HOST, api.peer), timeout=5) as peer:
            negotiate(peer, api.peer)
            observed = getaddr(peer)
            assert observed in ({api.peer}, {contact}), observed
        assert api.call("getblockcount") == 0
        assert not select.select([unused], [], [], 0.2)[0]
        print("PASS TCP version, getaddr, address filtering, repeat suppression and ping", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-discovery-") as work:
        exercise(args.bin.resolve(strict=True), Path(work) / "chain")


if __name__ == "__main__":
    main()
