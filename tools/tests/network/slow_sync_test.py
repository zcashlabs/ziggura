#!/usr/bin/env python3
"""Verify single-connection TCP and QUIC catchup past the old wall-clock limits.

This opt-in test takes about six minutes. It uses only loopback, two empty
follower journals and the pinned early Mainnet recording. The relay accepts
a single client address per protocol so a reconnect cannot hide an expiry.
"""

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading
import time

from tools.audit.count_prefix import audit
from tools.support.node import HOST, serve
from tools.support.history import HEIGHT, INPUT_HASH, STATE, TIMEOUT, check_state, run
from tools.support.paths import BINARY, LAB
from tools.support.sockets import exact
from tools.fixtures.pack_prefix import ANCHORS, recording

LIMIT = 540


def tcp_gate(front, port, stop):
    front.settimeout(30)
    count = 0
    with front.accept()[0] as client, socket.create_connection((HOST, port), 30) as server:
        client.settimeout(30)
        while not stop.is_set():
            for src in select.select([client, server], [], [], 0.1)[0]:
                if not src.recv(1, socket.MSG_PEEK):
                    return count
                head = exact(src, 24)
                n = int.from_bytes(head[16:20], "little")
                assert n <= 2 * 1024 * 1024
                body = exact(src, n)
                block = src is server and head[4:16].rstrip(b"\0") == b"block"
                if block:
                    time.sleep(0.26)
                (client if src is server else server).sendall(head + body)
                if block:
                    count += 1
                    if count % 200 == 0:
                        print("TCP delivered", count, "blocks", flush=True)
                    # The follower closes after the target, possibly with an unread ping.
                    # Keep both sockets open for it until the process reports completion.
                    if count == HEIGHT:
                        assert stop.wait(35), "TCP follower did not exit after final block"
                        return count
    return count


def quic_gate(front, port, stop):
    sent, peer = 0, None
    queue = deque()
    next_send = time.monotonic()
    # Pace only server traffic. Forward ACKs immediately and in order.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.connect((HOST, port))
        while not stop.is_set():
            now = time.monotonic()
            if queue and now >= next_send:
                data = queue.popleft()
                sent += front.sendto(data, peer)
                next_send = now + len(data) / 55_000
            delay = min(0.1, max(next_send - now, 0)) if queue else 0.1
            for src in select.select([front, server], [], [], delay)[0]:
                if src is front:
                    data, sender = front.recvfrom(65536)
                    if peer is None:
                        peer = sender
                    assert sender == peer, "QUIC client reconnected"
                    server.send(data)
                else:
                    assert peer is not None and len(queue) < 1024
                    queue.append(server.recv(65536))
    return sent


def follow(binary, workers, root, source, cmd, stats):
    tcp = cmd == "sync"
    dest = root / cmd
    run(binary, 1, "init", dest)
    stop = threading.Event()
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as front, ThreadPoolExecutor(max_workers=1) as pool:
        front.bind((HOST, 0))
        args = [binary, "--workers", str(workers), cmd, "mainnet", dest,
                str(front.getsockname()[1])]
        if tcp:
            front.listen(1)
            task = pool.submit(tcp_gate, front, source.peer, stop)
        else:
            args.append(source.node_id)
            task = pool.submit(quic_gate, front, source.udp, stop)
        start = time.monotonic()
        try:
            result = subprocess.run([*args, str(HEIGHT)], capture_output=True,
                                    text=True, timeout=LIMIT)
            elapsed = time.monotonic() - start
        finally:
            stop.set()
            transferred = task.result(timeout=35)
    if result.returncode or result.stderr:
        raise RuntimeError(cmd, result.returncode, result.stderr[-2048:])
    assert transferred == HEIGHT if tcp else transferred >= 6_757_046
    assert elapsed > (300 if tcp else 120), (cmd, elapsed)
    assert ANCHORS[HEIGHT] in result.stdout, result.stdout
    assert f"accepted {HEIGHT} removed 0 " in result.stdout, result.stdout
    check_state(run(binary, workers, "verify", dest), stats)
    print("PASS", cmd, "one connection", round(elapsed, 2), "seconds", STATE, flush=True)


def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=BINARY)
    parser.add_argument("--workers", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    binary = args.bin.resolve(strict=True)
    raw = recording(HEIGHT)
    stats = audit(raw, HEIGHT)
    assert sha256(raw).hexdigest() == INPUT_HASH
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB) as tmp:
        root = Path(tmp)
        source, stream = root / "source", root / "stream"
        stream.write_bytes(raw)
        run(binary, 1, "init", source)
        assert INPUT_HASH in run(binary, args.workers, "load", source, stream, 1, 128)
        with serve(binary, source, network="mainnet", workers=args.workers,
                   startup_limit=TIMEOUT) as api, ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(follow, binary, args.workers, root, api, cmd, stats)
                    for cmd in ("quic", "sync")]
            for job in jobs:
                job.result()


if __name__ == "__main__":
    main()
