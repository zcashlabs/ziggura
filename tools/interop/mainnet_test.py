#!/usr/bin/env python3
"""Check both directions of Mainnet block exchange with an unmodified zakurad.

Run inside a fresh Linux network namespace with only loopback up. All chain
data comes from the repository. The reference uses its regular checkpoint
verifier. The Zig publisher and two new Zig followers execute every block.
Each follower stops at 400, resumes to 1200, then reopens the journal.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from tools.audit.count_prefix import GENESIS, audit, number, take
from tools.support.node import serve
from tools.support.history import HEIGHT, INPUT_HASH, STATE, TIMEOUT, check_state, run
from tools.interop.stock import LOOP, NODE, Reference, ports, terminate
from tools.support.paths import BINARY, LAB, ROOT
from tools.fixtures.pack_prefix import ANCHORS, block_id, recording


def require_loopback():
    if not __debug__:
        raise RuntimeError("Run without -O to enable all reference checks")
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("Use a private network namespace with only lo")
    with socket.socket() as probe:
        probe.bind((LOOP, 0))


class Mainnet(Reference):
    """Reuse the stock JSON client with a temporary isolated Mainnet profile."""

    def __init__(self, path, home, quic, upstream):
        self.home = home
        self.tcp, self.rpc = ports(2)
        self.udp = ports(1, socket.SOCK_DGRAM)[0] if quic else None
        peers = [] if quic else [f"{LOOP}:{upstream.peer}"]
        transport = ""
        if quic:
            # The published test identity from tools.interop.stock is only for this namespace.
            transport = f'''zakura_node_secret_key = "{'01' * 32}"
[network.zakura]
listen_addr = "{LOOP}:{self.udp}"
nat_traversal = false
bootstrap_peers = ["{upstream.node_id}@{LOOP}:{upstream.udp}"]
'''
        cfg = home / "mainnet.toml"
        cfg.write_text(f'''[network]
network = "Mainnet"
listen_addr = "{LOOP}:{self.tcp}"
p2p_stack = "{'zakura' if quic else 'legacy'}"
cache_dir = false
identity_dir = {json.dumps(str(home / 'identity'))}
initial_mainnet_peers = {json.dumps(peers)}
initial_testnet_peers = []
max_connections_per_ip = 10
{transport}[state]
cache_dir = {json.dumps(str(home / 'db'))}
ephemeral = false
[consensus]
checkpoint_sync = true
vct_fast_sync = false
[sync]
parallel_cpu_threads = 2
full_verify_concurrency_limit = 4
[rpc]
listen_addr = "{LOOP}:{self.rpc}"
enable_cookie_auth = false
[tracing]
filter = "info"
''')
        env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home),
                   XDG_CACHE_HOME=str(home / "cache"), XDG_CONFIG_HOME=str(home / "config"),
                   RAYON_NUM_THREADS="2", TOKIO_WORKER_THREADS="2")
        self.log = home / "reference.log"
        with self.log.open("wb") as stream:
            self.child = subprocess.Popen([path, "-c", cfg, "start"], cwd=home, env=env,
                                          stdout=stream, stderr=stream)

    def sync(self):
        height = -1
        limit = time.monotonic() + 120
        while time.monotonic() < limit and self.child.poll() is None:
            try:
                height = self.call("getblockcount")
            except (OSError, ValueError):
                pass
            if height == HEIGHT:
                return
            time.sleep(0.1)
        raise RuntimeError("Stock stopped or timed out", self.child.poll(), height)


@contextmanager
def peer(path, home, quic, publisher):
    require_loopback()
    home.mkdir()
    stock = Mainnet(path, home, quic, publisher)
    try:
        stock.sync()
        yield stock
    except Exception:
        print(stock.log.read_bytes()[-2000:].decode(errors="replace"), flush=True)
        raise
    finally:
        terminate(stock.child)


def check_blocks(stock, raw):
    stream = BytesIO(raw)
    for height in range(HEIGHT + 1):
        if height == 0:
            body = (ROOT / "src/testdata/mainnet/main-0.bin").read_bytes()
        else:
            body = take(stream, number(stream, 4))
        digest = block_id(body)[::-1].hex()
        if height == 0:
            assert digest == GENESIS
        if height in ANCHORS:
            assert digest == ANCHORS[height]
        assert stock.call("getblockhash", height) == digest, height
        assert bytes.fromhex(stock.call("getblock", digest, 0)) == body, height
    assert stream.read() == b""


def check_pools(zig, stock, stats):
    actual = zig.call("getblockchaininfo")
    expected = stock.call("getblockchaininfo")
    for field in ("chain", "blocks", "headers", "bestblockhash", "consensus",
                  "chainSupply", "valuePools", "nsmValueBalance", "nsmValueBalanceZat"):
        assert expected[field] == actual[field], (field, expected[field], actual[field])
    expected_diff = stock.call("getdifficulty")
    assert expected_diff == expected["difficulty"] == actual["difficulty"]
    assert zig.call("getdifficulty") == zig.call("getinfo")["difficulty"] == expected_diff
    tip = ANCHORS[HEIGHT]
    historical = zig.call("getblockheader", tip, True)["difficulty"]
    assert historical == zig.call("getblock", tip, 1)["difficulty"]
    assert historical == 41205.91139205592 and expected_diff == 41586.59053520854
    pools = {p["id"]: p["chainValueZat"] for p in actual["valuePools"]}
    assert len(pools) == 7
    assert pools["transparent"] == stats["transparent"] and pools["sprout"] == stats["sprout"]
    assert sum(pools.values()) == actual["chainSupply"]["chainValueZat"]
    assert actual["nsmValueBalanceZat"] == 0 and not actual["nsmValueBalance"]["monitored"]


def follow(binary, workers, home, stock, stats):
    log = home / "receiver"
    cmd, remote = ("quic", [stock.udp, NODE]) if stock.udp else ("sync", [stock.tcp])
    run(binary, 1, "init", log)
    last = 0
    for height in (400, HEIGHT):
        text = run(binary, workers, cmd, log, *remote, height)
        assert f"accepted {height - last} removed 0 " in text, text
        assert f"mainnet height {height} hash {ANCHORS[height]} " in text, text
        last = height
    disk = log.read_bytes()
    check_state(run(binary, workers, "verify", log), stats)
    assert log.read_bytes() == disk


def check_archive(binary, workers, home, stock, stats, pins):
    from tools.audit.mainnet_audit import audit as ingest, Archive, checkpoints
    source = Archive(stock.rpc)
    table = checkpoints(pins.read_bytes())
    db = home / "archival"
    ingest(binary, source, db, table, 400, workers, TIMEOUT, resume=False, reopen=False)
    text = ingest(binary, source, db, table, HEIGHT, workers, TIMEOUT, resume=True, reopen=True)
    check_state(text, stats)
    print("PASS stock RPC archive replay, resume and independent restart", STATE, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=BINARY)
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--checkpoints", type=Path,
                        help="also audit stock RPC history using main-checkpoints.txt")
    parser.add_argument("--workers", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    require_loopback()
    binary, path = args.bin.resolve(strict=True), args.zakurad.resolve(strict=True)
    raw = recording(HEIGHT)
    assert sha256(raw).hexdigest() == INPUT_HASH
    stats = audit(raw, HEIGHT)
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB) as tmp:
        root = Path(tmp)
        source, stream = root / "publisher", root / "blocks"
        stream.write_bytes(raw)
        run(binary, 1, "init", source)
        receipt = run(binary, args.workers, "load", source, stream, 1, 128)
        assert ANCHORS[HEIGHT] in receipt and INPUT_HASH in receipt, receipt
        with serve(binary, source, network="mainnet", workers=args.workers,
                   startup_limit=TIMEOUT) as zig:
            def exchange(protocol):
                home = root / protocol
                with peer(path, home, protocol == "quic", zig) as stock:
                    check_pools(zig, stock, stats)
                    check_blocks(stock, raw)
                    print("PASS", protocol, "Zig to stock, 1201 raw blocks and pools", flush=True)
                    follow(binary, args.workers, home, stock, stats)
                    print("PASS", protocol, "stock to Zig, restart at 400 and 1200", STATE,
                          flush=True)
                    if protocol == "tcp" and args.checkpoints is not None:
                        check_archive(binary, args.workers, home, stock, stats, args.checkpoints)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(exchange, name) for name in ("tcp", "quic")]
                for result in results:
                    result.result()


if __name__ == "__main__":
    main()
