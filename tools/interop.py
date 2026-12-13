#!/usr/bin/env python3
"""Exercise the actual wire with a disposable isolated Regtest chain. Stdlib only."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".lab"
LOOP = "127.0.0.1"
# Public Regtest payout from Zakura's checked-in node1.toml. No keys required.
MINER = "tmJymvcUCn1ctbghvTJpXBwHiMEB8P6wxNV"


def ports(n):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(n)]
        for sock in sockets:
            sock.bind((LOOP, 0))
        return [sock.getsockname()[1] for sock in sockets]


def terminate(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=8)


class Reference:
    def __init__(self, path, home):
        self.home = home
        self.tcp, self.rpc = ports(2)
        self.log = home / "reference.log"
        self.cfg = home / "private.toml"
        self.cfg.write_text(f'''[network]
network = {{ params = {{ checkpoints = false }} }}
listen_addr = "{LOOP}:{self.tcp}"
p2p_stack = "legacy"
cache_dir = false
identity_dir = "{home}/identity"
initial_mainnet_peers = []
initial_testnet_peers = []
max_connections_per_ip = 10
[state]
cache_dir = "{home}/db"
ephemeral = false
[consensus]
checkpoint_sync = false
[sync]
parallel_cpu_threads = 2
full_verify_concurrency_limit = 4
[rpc]
listen_addr = "{LOOP}:{self.rpc}"
enable_cookie_auth = false
[mining]
internal_miner = false
miner_address = "{MINER}"
[tracing]
filter = "info"
''')
        env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home),
                   XDG_CACHE_HOME=str(home / "cache"), XDG_CONFIG_HOME=str(home / "cfg"),
                   RAYON_NUM_THREADS="2", TOKIO_WORKER_THREADS="2")
        with self.log.open("wb") as stream:
            self.child = subprocess.Popen([path, "-c", self.cfg, "start"], cwd=home, env=env,
                                          stdout=stream, stderr=stream)

    def call(self, operation, *params):
        body = json.dumps(dict(method=operation, params=list(params), id=1, jsonrpc="2.0"))
        conn = http.client.HTTPConnection(LOOP, self.rpc, timeout=30)
        with contextlib.closing(conn):
            conn.request("POST", "/", body, {"Content-Type": "application/json"})
            result = json.load(conn.getresponse())
            if result.get("error"):
                raise ValueError(operation, result["error"])
            return result["result"]

    def wait(self):
        for _ in range(500):
            if self.child.poll() is not None:
                raise RuntimeError("Reference exited during startup")
            try:
                if self.call("getblockcount") == 0:
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.06)
        raise TimeoutError("Genesis")

    def generate(self, count):
        assert 0 < count <= 4096
        hashes = []
        while len(hashes) < count:
            batch = min(32, count - len(hashes))
            fresh = self.call("generate", batch)
            assert len(fresh) == batch
            hashes.extend(fresh)
        assert hashes[-1] == self.call("getbestblockhash")
        return hashes

    def export(self, hashes):
        directory = LAB / "regtest"
        directory.mkdir(exist_ok=True)
        for height, expected in enumerate(hashes, 1):
            raw = bytes.fromhex(self.call("getblock", expected, 0))
            assert 177 < len(raw) <= 2_000_000
            (directory / f"{height}.bin").write_bytes(raw)
        (directory / "hashes").write_text("\n".join(hashes) + "\n")


def zig(*args, expected=0, verbose=True):
    cmd = [ROOT / "zig-out/bin/zakura-zig", *map(str, args)]
    result = subprocess.run(cmd, timeout=180, capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(cmd, result.returncode, result.stdout, result.stderr)
    if verbose:
        print(result.stdout.strip() or result.stderr.strip(), flush=True)
    return (result.stdout or result.stderr).strip()


def match(text, hashes):
    actual = text.splitlines()[-1].split()
    if actual[:5] != ["regtest", "height", str(len(hashes)), "hash", hashes[-1]]:
        raise ValueError("Tip differs", actual, hashes[-1])


def follow_and_serve(ref, hashes):
    source = ref.home / "zig.journal"
    dest = ref.home / "downstream.journal"
    zig("init", "regtest", source, verbose=False)
    if len(hashes) >= 3:
        split = len(hashes) // 2
        match(zig("sync", "regtest", source, ref.tcp, split), hashes[:split])
        match(zig("status", "regtest", source, verbose=False), hashes[:split])
    match(zig("sync", "regtest", source, ref.tcp, len(hashes)), hashes)
    match(zig("status", "regtest", source), hashes)
    zig("init", "regtest", dest, verbose=False)
    cmd = [ROOT / "zig-out/bin/zakura-zig", "serve", "regtest", source, "0"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as peer:
        try:
            if not select.select([peer.stdout], [], [], 40)[0]:
                raise TimeoutError("Zig listen")
            ready = peer.stdout.readline().strip().split()
            if ready[:2] != ["listening", LOOP]:
                raise RuntimeError(ready, peer.poll())
            port = int(ready[2])
            match(zig("sync", "regtest", dest, port), hashes)
            output, error = peer.communicate(timeout=20)
            if peer.returncode != 0:
                raise RuntimeError(error)
            match(output, hashes)
            assert f"served {len(hashes)} " in output
            print(output.strip(), flush=True)
        finally:
            terminate(peer)
    match(zig("status", "regtest", dest, verbose=False), hashes)
    print("MATCH  Zakura -> Zig -> Zig after restart", len(hashes), hashes[-1], flush=True)


def fork_test(ref, known, depth):
    assert 1 <= depth <= min(100, len(known) - 1)
    log = ref.home / "fork.journal"
    zig("init", "regtest", log, verbose=False)
    match(zig("sync", "regtest", log, ref.tcp, len(known)), known)
    ref.call("invalidateblock", known[-depth])
    assert ref.call("getbestblockhash") == known[-depth - 1]
    alternate = known[:-depth] + ref.generate(depth)
    assert known[-depth] != alternate[-depth]
    failure = zig("sync", "regtest", log, ref.tcp, len(known) + 1, expected=1)
    if "InsufficientWork" not in failure:
        raise RuntimeError("Unexpected equal-work result", failure)
    match(zig("status", "regtest", log), known)
    alternate.extend(ref.generate(1))
    result = zig("sync", "regtest", log, ref.tcp, len(alternate))
    match(result, alternate)
    assert f"removed {depth} " in result
    match(zig("status", "regtest", log), alternate)
    print("MATCH  equal work retained, heavier branch survived restart", depth, flush=True)
    return alternate


def zig_to_reference(ref, hashes, extra):
    """Submit Zig-generated, deterministic coinbases to an independent node."""
    assert 0 < extra <= 512
    log = ref.home / "reverse.journal"
    zig("init", "regtest", log, verbose=False)
    match(zig("sync", "regtest", log, ref.tcp, len(hashes)), hashes)
    result = zig("mine", "regtest", log, extra, "0x66", verbose=False)
    for row in result.splitlines()[:-1]:
        tag, height, block_hash, raw = row.split()
        assert tag == "mined" and int(height) == len(hashes) + 1
        status = ref.call("submitblock", raw)
        if status is not None:
            raise RuntimeError("Reference rejected Zig block", height, status)
        hashes.append(block_hash)
        for _ in range(50):
            if ref.call("getbestblockhash") == block_hash:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("Reference did not publish", height, block_hash)
    match(result, hashes)
    match(zig("status", "regtest", log, verbose=False), hashes)
    print("MATCH  stock Zakura accepted Zig blocks", extra, hashes[-1], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--mine", type=int, default=6)
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--sync", action="store_true")
    parser.add_argument("--fork", type=int, default=0)
    parser.add_argument("--return-trip", type=int, default=0)
    args = parser.parse_args()
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB, prefix="private-") as work:
        ref = Reference(args.zakurad.resolve(strict=True), Path(work))
        try:
            ref.wait()
            hashes = ref.generate(args.mine)
            print("Regtest reference", len(hashes), hashes[-1], flush=True)
            if args.export:
                ref.export(hashes)
            if args.sync:
                follow_and_serve(ref, hashes)
            if args.fork:
                hashes = fork_test(ref, hashes, args.fork)
            if args.return_trip:
                zig_to_reference(ref, hashes, args.return_trip)
        except BaseException:
            print(ref.log.read_text(errors="replace")[-2000:])
            raise
        finally:
            terminate(ref.child)


if __name__ == "__main__":
    main()
