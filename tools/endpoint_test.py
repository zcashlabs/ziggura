#!/usr/bin/env python3
"""Exercise explicit numeric peer addresses using only disposable loopback sockets."""
import argparse
import ipaddress
import select
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from daemon_test import HOST, LIMIT, run, serve


def check_version(prefix, host, port):
    # 24-byte message header, then version, services, time, addr_recv services.
    address = ipaddress.ip_address(host)
    raw = address.packed
    if address.version == 4:
        raw = bytes(10) + b'\xff\xff' + raw
    assert prefix[4:16].rstrip(b'\x00') == b'version'
    assert prefix[52:68] == raw, (prefix[52:68].hex(), raw.hex())
    assert int.from_bytes(prefix[68:70], "big") == port


def bridge_tcp(front, back, stop):
    front.settimeout(LIMIT)
    end = time.monotonic() + LIMIT
    with front.accept()[0] as client:
        with socket.create_connection((HOST, back), timeout=LIMIT) as server:
            client.settimeout(LIMIT)
            prefix = bytearray()
            while time.monotonic() < end and not stop.is_set():
                ready = select.select([client, server], [], [], 0.1)[0]
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return bytes(prefix)
                    if source is client and len(prefix) < 70:
                        prefix.extend(data[:70 - len(prefix)])
                    (server if source is client else client).sendall(data)
            return bytes(prefix)


def bridge_udp(front, back, stop):
    end = time.monotonic() + LIMIT
    peer = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.connect((HOST, back))
        while time.monotonic() < end and not stop.is_set():
            ready = select.select([front, server], [], [], 0.1)[0]
            for source in ready:
                if source is front:
                    data, sender = front.recvfrom(65536)
                    if peer is None:
                        peer = sender
                    if sender == peer:
                        server.send(data)
                else:
                    assert peer is not None
                    front.sendto(server.recv(65536), peer)
    assert peer is not None


def follow(binary, chain, api, host, proto, expected):
    v6 = ":" in host
    family = socket.AF_INET6 if v6 else socket.AF_INET
    tcp = proto == "sync"
    run(binary, "init", chain, network="modern")
    stop = threading.Event()
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as front:
        front.bind((host, 0))
        port = front.getsockname()[1]
        address = f"[{host}]:{port}" if v6 else f"{host}:{port}"
        args = [address]
        if tcp:
            front.listen(1)
        else:
            args.append(api.node_id)
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(bridge_tcp if tcp else bridge_udp, front,
                                 api.peer if tcp else api.udp, stop)
            try:
                run(binary, proto, chain, *args, 33, network="modern")
            finally:
                stop.set()
            data = result.result(timeout=LIMIT)
            if tcp:
                check_version(data, host, port)
    assert run(binary, "fingerprint", chain, network="modern") == expected
    print("PASS", proto, host, "matched state across NU8 after restart", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    binary = parser.parse_args().bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-endpoint-") as directory:
        root = Path(directory)
        chain = root / "source"
        run(binary, "init", chain, network="modern")
        run(binary, "load", chain, "src/testdata/regtest-nu8.bin", network="modern")
        expected = run(binary, "fingerprint", chain, network="modern")
        with serve(binary, chain, network="modern") as api:
            assert api.call("getblockcount") == 33
            for host in ("127.0.0.2", "::1"):
                for proto in ("sync", "quic"):
                    follow(binary, root / (proto + host), api, host, proto, expected)


if __name__ == "__main__":
    main()
