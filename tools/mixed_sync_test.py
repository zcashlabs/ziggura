#!/usr/bin/env python3
"""Hold one genuine TCP response until a concurrent QUIC follower publishes the same tip."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import select
import socket
import tempfile
import threading
import time

from daemon_test import HOST, LIMIT, run, serve
from endpoint_test import bridge_udp


def exact(sock, count):
    buf = bytearray()
    while len(buf) < count:
        block = sock.recv(count - len(buf))
        if not block:
            raise ConnectionError("original TCP connection closed")
        buf.extend(block)
    return bytes(buf)


def tcp_gate(front, back, command, held, release, synced, stop):
    """Observe one connection only. A successful reconnect cannot mask a dropped session."""
    front.settimeout(LIMIT)
    with front.accept()[0] as client, socket.create_connection((HOST, back), LIMIT) as server:
        client.settimeout(LIMIT)
        deadline = time.monotonic() + 2 * LIMIT
        while not stop.is_set() and time.monotonic() < deadline:
            for current in select.select([client, server], [], [], 0.1)[0]:
                prefix = exact(current, 24)
                cmd = prefix[4:16].rstrip(b"\0")
                n = int.from_bytes(prefix[16:20], "little")
                assert n <= 2 * 1024 * 1024
                body = exact(current, n)
                if current is server and cmd == command and not held.is_set():
                    held.set()
                    if not release.wait(LIMIT):
                        raise TimeoutError("no concurrent tip")
                if current is client and cmd == b"mempool" and release.is_set():
                    synced.set()
                (client if current is server else server).sendall(prefix + body)


def wait_until(event, task):
    deadline = time.monotonic() + LIMIT
    while not event.wait(0.05):
        if task.done():
            task.result()
            raise RuntimeError("proxy stopped before sync")
        if time.monotonic() >= deadline:
            raise TimeoutError("expected message missing")


def exercise(binary, writer, dest, command, fork):
    run(binary, "init", dest, network="modern")
    if fork:
        run(binary, "mine", dest, 3, 43, network="modern")
    held, release, synced, stop = (threading.Event() for _ in range(4))
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        tcp.listen(1)
        udp.bind((HOST, 0))
        target = writer.call("getbestblockhash")
        with ThreadPoolExecutor(2) as pool:
            gate = pool.submit(tcp_gate, tcp, writer.peer, command, held, release, synced, stop)
            seeds = [f"{writer.node_id}@{udp.getsockname()[1]}"]
            with serve(binary, dest, tcp.getsockname()[1], "modern", seeds) as reader:
                path = None
                try:
                    wait_until(held, gate)
                    path = pool.submit(bridge_udp, udp, writer.udp, stop)
                    reader.wait_tip(target)
                    release.set()
                    wait_until(synced, gate)
                    tip = writer.call("generate", 1)[0]
                    reader.wait_tip(tip)
                    assert reader.call("gettxoutsetinfo") == writer.call("gettxoutsetinfo")
                    assert not gate.done()
                finally:
                    stop.set()
                    release.set()
                    gate.result(timeout=LIMIT)
                    if path is not None:
                        path.result(timeout=LIMIT)
    state = run(binary, "verify", dest, network="modern")
    assert tip in state
    print("PASS retained TCP after concurrent QUIC", command.decode(), "fork", fork, tip,
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    binary = parser.parse_args().bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-mixed-sync-") as work:
        root = Path(work)
        origin = root / "writer"
        run(binary, "init", origin, network="modern")
        with serve(binary, origin, network="modern") as writer:
            writer.call("generate", 33)
            for i, (cmd, fork) in enumerate(((b"headers", False), (b"block", False),
                                              (b"block", True))):
                exercise(binary, writer, root / f"reader{i}", cmd, fork)


if __name__ == "__main__":
    main()
