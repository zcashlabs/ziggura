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
    end = time.monotonic() + 2 * LIMIT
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


def follow(binary, chain, api, host, proto, expected, persistent):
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
                if persistent:
                    seeds = () if tcp else (f"{api.node_id}@{address}",)
                    with serve(binary, chain, address if tcp else 0, "modern", seeds,
                               workers=2) as dst:
                        dst.wait_tip(api.call("getbestblockhash"))
                        peers = dst.call("getpeerinfo")
                        assert any(p["addr"] == address and not p["inbound"] for p in peers), peers
                else:
                    run(binary, proto, chain, *args, 33, network="modern")
            finally:
                stop.set()
            data = result.result(timeout=LIMIT)
            if tcp:
                check_version(data, host, port)
    assert run(binary, "fingerprint", chain, network="modern") == expected
    print("PASS", "persistent" if persistent else "one-shot", proto, host, "matched state across NU8 after restart", flush=True)


def failover(binary, root, source):
    """Two independent pins on one numeric port must not alias each other."""
    other = root / "other"
    chain = root / "consumer"
    for path in (other, chain):
        run(binary, "init", path, network="modern")
    run(binary, "load", other, "src/testdata/regtest/regtest-nu8.bin", network="modern")
    with serve(binary, other, network="modern") as second, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6, \
            ThreadPoolExecutor(max_workers=2) as pool:
        v4.bind(("127.0.0.2", 0))
        port = v4.getsockname()[1]
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v6.bind(("::1", port))
        addresses = (f"127.0.0.2:{port}", f"[::1]:{port}")
        sources = (source, second)
        seeds = [f"{api.node_id}@{addr}" for api, addr in zip(sources, addresses)]
        stops = [threading.Event() for _ in sources]
        jobs = [pool.submit(bridge_udp, sock, api.udp, stop)
                for sock, api, stop in zip((v4, v6), sources, stops)]
        try:
            with serve(binary, chain, network="modern", seeds=seeds) as dst:
                dst.wait_tip(source.call("getbestblockhash"))
                peers = dst.call("getpeerinfo")
                assert len(peers) == 1 and not peers[0]["inbound"], peers
                active = addresses.index(peers[0]["addr"])
                stops[active].set()
                jobs[active].result(timeout=LIMIT)
                target = sources[1 - active].call("generate", 2)[-1]
                started = time.monotonic()
                dst.wait_tip(target)
                elapsed = time.monotonic() - started
                peers = dst.call("getpeerinfo")
                assert [p["addr"] for p in peers] == [addresses[1 - active]], peers
        finally:
            for stop in stops:
                stop.set()
        for job in jobs:
            job.result(timeout=LIMIT)
    assert target in run(binary, "verify", chain, network="modern")
    print(f"PASS two pins at one port, opposite IP families, failover in {elapsed:.2f}s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    binary = parser.parse_args().bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-endpoint-") as directory:
        root = Path(directory)
        chain = root / "source"
        run(binary, "init", chain, network="modern")
        run(binary, "load", chain, "src/testdata/regtest/regtest-nu8.bin", network="modern")
        expected = run(binary, "fingerprint", chain, network="modern")
        with serve(binary, chain, network="modern") as api:
            assert api.call("getblockcount") == 33
            for host in ("127.0.0.2", "::1"):
                for proto in ("sync", "quic"):
                    for persistent in (False, True):
                        target = root / (proto + host + str(persistent))
                        follow(binary, target, api, host, proto, expected, persistent)
            failover(binary, root, api)


if __name__ == "__main__":
    main()
