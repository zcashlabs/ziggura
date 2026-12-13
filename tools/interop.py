#!/usr/bin/env python3
"""Exercise the actual wire with a disposable isolated Regtest chain. Stdlib only."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".lab"
BINARY = ROOT / "zig-out/bin/zakura-zig"
LOOP = "127.0.0.1"
# Public Regtest payout from Zakura's checked-in node1.toml. No keys required.
MINER = "tmJymvcUCn1ctbghvTJpXBwHiMEB8P6wxNV"


# Public test receiver from zakura-rpc/src/config/mining.rs.
SHIELDED = (
    "uregtest1efxggx6lduhm2fx5lnrhxv7h7kpztlpa3ahf3n4w0q0zj5epj4av9xjq6ljsja3xk8z7rzd067kc7mg"
    "py9448rdfzpfjz5gq389zdmpgnk6rp4ykk0xk6cmqw6zqcrnmsuaxv3yzsvcwsd4gagtalh0uzrdvy03nhmltjz"
    "2eu0232qlcs0zvxuqyut73yucd9gy5jaudnyt7yqhgpqv"
)
# Synthetic published identity from docker/zakura-regtest-e2e/node{1,2}.toml.
NODE = "bee4ed7d2e07dd73d681bdc52e8efb8aa4860cfbe832ef5b1479d7b313a9b72f"
MODERN = (
    ', lockbox_disbursements = [{address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8", amount = 0}]'
    ', initial_nsm_value_balance = 1000000000'
    ', activation_heights = { "NU6.3" = 1, NU7 = 1, NU8 = 25 }'
)


def ports(n, kind=socket.SOCK_STREAM):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket(socket.AF_INET, kind)) for _ in range(n)]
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
    def __init__(self, path, home, *, modern=False, shielded=False, quic=False, upstream=None,
                 force_mempool=False):
        self.home = home
        self.tcp, self.rpc = ports(2)
        self.profile = "modern" if modern else "regtest"
        self.payout = SHIELDED if shielded else MINER
        self.directory = LAB / (self.profile + ("-shielded" if shielded else ""))
        self.udp = ports(1, socket.SOCK_DGRAM)[0] if quic else None
        self.log = home / "reference.log"
        transport = ""
        if self.udp:
            peers = [] if upstream is None else [f"{upstream[0]}@{LOOP}:{upstream[1]}"]
            transport = f'''zakura_node_secret_key = "{'01' * 32}"
[network.zakura]
listen_addr = "{LOOP}:{self.udp}"
nat_traversal = false
bootstrap_peers = {json.dumps(peers)}
'''
        pool = "[mempool]\ndebug_enable_at_height = 0\n" if force_mempool else ""
        self.cfg = home / "private.toml"
        self.cfg.write_text(f'''[network]
network = {{ params = {{ checkpoints = false{MODERN if modern else ""} }} }}
listen_addr = "{LOOP}:{self.tcp}"
p2p_stack = "{'zakura' if quic else 'legacy'}"
cache_dir = false
identity_dir = "{home}/identity"
initial_mainnet_peers = []
initial_testnet_peers = []
max_connections_per_ip = 10
{transport}[state]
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
miner_address = "{self.payout}"
{pool}[tracing]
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

    def wait(self, height=0):
        for _ in range(500):
            if self.child.poll() is not None:
                raise RuntimeError("Reference exited during startup")
            try:
                if self.call("getblockcount") == height:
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
        directory = self.directory
        directory.mkdir(exist_ok=True)
        for height, expected in enumerate(hashes, 1):
            raw = bytes.fromhex(self.call("getblock", expected, 0))
            assert 140 < len(raw) <= 2_000_000
            (directory / f"{height}.bin").write_bytes(raw)
        (directory / "hashes").write_text("\n".join(hashes) + "\n")


def zig(*args, expected=0, verbose=True):
    cmd = [BINARY, *map(str, args)]
    result = subprocess.run(cmd, timeout=180, capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(cmd, result.returncode, result.stdout, result.stderr)
    if verbose:
        print(result.stdout.strip() or result.stderr.strip(), flush=True)
    return (result.stdout or result.stderr).strip()


def match(text, hashes):
    actual = text.splitlines()[-1].split()
    if not actual or actual[0] not in ("regtest", "modern"):
        raise ValueError("Unexpected network", actual)
    if actual[1:5] != ["height", str(len(hashes)), "hash", hashes[-1]]:
        raise ValueError("Tip differs", actual, hashes[-1])


def get_blocks(ref, source, target, expected=0):
    if ref.udp:
        return zig("quic", ref.profile, source, ref.udp, NODE, target, expected=expected)
    return zig("sync", ref.profile, source, ref.tcp, target, expected=expected)


def follow_and_serve(ref, hashes):
    source = ref.home / "zig.journal"
    dest = ref.home / "downstream.journal"
    zig("init", ref.profile, source, verbose=False)
    if len(hashes) >= 3:
        split = len(hashes) // 2
        match(get_blocks(ref, source, split), hashes[:split])
        match(zig("status", ref.profile, source, verbose=False), hashes[:split])
    match(get_blocks(ref, source, len(hashes)), hashes)
    match(zig("status", ref.profile, source), hashes)
    zig("init", ref.profile, dest, verbose=False)
    service = "listen" if ref.udp else "serve"
    cmd = [BINARY, service, ref.profile, source, "0"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as peer:
        try:
            # Opening the journal verifies every proof before announcing the listener.
            if not select.select([peer.stdout], [], [], 180)[0]:
                raise TimeoutError("Zig listen after full replay")
            ready = peer.stdout.readline().strip().split()
            if ready[:2] != ["listening", LOOP]:
                raise RuntimeError(ready, peer.poll())
            port = int(ready[2])
            if ref.udp:
                match(zig("quic", ref.profile, dest, port, ready[3], len(hashes)), hashes)
            else:
                match(zig("sync", ref.profile, dest, port), hashes)
            output, error = peer.communicate(timeout=20)
            if peer.returncode != 0:
                raise RuntimeError(error)
            match(output, hashes)
            assert f"served {len(hashes)} " in output
            print(output.strip(), flush=True)
        finally:
            terminate(peer)
    source_state = zig("fingerprint", ref.profile, source, verbose=False)
    dest_state = zig("fingerprint", ref.profile, dest, verbose=False)
    match(source_state, hashes)
    match(dest_state, hashes)
    fingerprint = source_state.splitlines()[0]
    assert fingerprint.startswith("state ") and fingerprint == dest_state.splitlines()[0]
    print("MATCH ", fingerprint, flush=True)
    medium = "QUIC" if ref.udp else "TCP"
    print("MATCH ", medium, "Zakura -> Zig -> Zig after restart",
          len(hashes), hashes[-1], flush=True)


def fork_test(ref, known, depth):
    assert 1 <= depth <= min(100, len(known) - 1)
    log = ref.home / "fork.journal"
    zig("init", ref.profile, log, verbose=False)
    match(get_blocks(ref, log, len(known)), known)
    ref.call("invalidateblock", known[-depth])
    assert ref.call("getbestblockhash") == known[-depth - 1]
    alternate = known[:-depth] + ref.generate(depth)
    assert known[-depth] != alternate[-depth]
    failure = get_blocks(ref, log, len(known) + 1, expected=1)
    if "InsufficientWork" not in failure:
        raise RuntimeError("Unexpected equal-work result", failure)
    match(zig("status", ref.profile, log), known)
    alternate.extend(ref.generate(1))
    result = get_blocks(ref, log, len(alternate))
    match(result, alternate)
    assert f"removed {depth} " in result
    match(zig("status", ref.profile, log), alternate)
    print("MATCH  equal work retained, heavier branch survived restart", depth, flush=True)
    return alternate


def zig_to_reference(ref, hashes, extra):
    """Submit Zig-generated, deterministic coinbases to an independent node."""
    assert 0 < extra <= 512
    log = ref.home / "reverse.journal"
    zig("init", ref.profile, log, verbose=False)
    match(get_blocks(ref, log, len(hashes)), hashes)
    result = zig("mine", ref.profile, log, extra, "0x66", verbose=False)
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
    match(zig("status", ref.profile, log, verbose=False), hashes)
    print("MATCH  stock Zakura accepted Zig blocks", extra, hashes[-1], flush=True)


def inbound(path, home, count, modern):
    """Make an unmodified Zakura node fetch a new chain from the Zig QUIC listener."""
    assert 0 < count <= 512
    profile = "modern" if modern else "regtest"
    source = home / "inbound.journal"
    zig("init", profile, source, verbose=False)
    output = zig("mine", profile, source, count, 2707, verbose=False)
    hashes = [line.split()[2] for line in output.splitlines()[:-1]]
    assert len(hashes) == count
    cmd = [BINARY, "listen", profile, source, "0", "4"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as peer:
        try:
            if not select.select([peer.stdout], [], [], 40)[0]:
                raise TimeoutError("Zig QUIC listen")
            ready = peer.stdout.readline().strip().split()
            if ready[:2] != ["listening", LOOP]:
                raise RuntimeError(ready, peer.poll())
            upstream = (ready[3], int(ready[2]))
            ref = Reference(path, home, quic=True, upstream=upstream, modern=modern)
            try:
                deadline = time.monotonic() + 55
                head = None
                while time.monotonic() < deadline:
                    if ref.child.poll() is not None or peer.poll() is not None:
                        break
                    try:
                        head = ref.call("getblockcount")
                    except (OSError, ValueError):
                        pass
                    if head == count:
                        assert ref.call("getbestblockhash") == hashes[-1]
                        for n in {0, count // 2, count - 1}:
                            assert ref.call("getblockhash", n + 1) == hashes[n]
                        print("MATCH  Zig -> stock Zakura over QUIC", head, hashes[-1], flush=True)
                        return
                    time.sleep(.08)
                print(ref.log.read_text(errors="replace")[-1700:])
                if peer.poll() is not None:
                    print(peer.stderr.read()[-1500:])
                raise RuntimeError("Stock peer failed to reach height", head, count)
            finally:
                terminate(ref.child)
        finally:
            terminate(peer)


def main():
    global BINARY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zakurad", type=Path, required=True)
    parser.add_argument("--mine", type=int, default=6)
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--sync", action="store_true")
    parser.add_argument("--fork", type=int, default=0)
    parser.add_argument("--return-trip", type=int, default=0)
    parser.add_argument("--bin", type=Path, default=BINARY)
    parser.add_argument("--quic", action="store_true")
    parser.add_argument("--inbound", action="store_true")
    parser.add_argument("--modern", action="store_true")
    parser.add_argument("--shielded", action="store_true")
    parser.add_argument("--archive", type=Path,
                        help="copy an existing private phase-7 Regtest recording into a fresh home")
    args = parser.parse_args()
    BINARY = args.bin.resolve(strict=True)
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB, prefix="private-") as work:
        hashes = None
        if args.archive:
            if args.inbound or not args.modern:
                parser.error("--archive requires --modern and excludes --inbound")
            source = args.archive.resolve(strict=True)
            hashes = json.loads((source / "chain.json").read_text())["hashes"]
            if not hashes or not (source / "disk/state/v35/regtest").is_dir():
                parser.error("expected a Regtest recording")
            if any(p.is_symlink() for p in (source / "disk").rglob("*")):
                parser.error("symlink in recording")
            shutil.copytree(source / "disk", Path(work) / "db")
        if args.inbound:
            return inbound(args.zakurad.resolve(strict=True), Path(work), args.mine, args.modern)
        ref = Reference(args.zakurad.resolve(strict=True), Path(work), modern=args.modern,
                        quic=args.quic, shielded=args.shielded)
        try:
            ref.wait(len(hashes) if hashes else 0)
            if hashes is None:
                hashes = ref.generate(args.mine)
            elif ref.call("getbestblockhash") != hashes[-1]:
                raise ValueError("recording tip disagrees with reference")
            print("Regtest reference", len(hashes), hashes[-1], flush=True)
            if args.export:
                ref.export(hashes)
            if args.quic:
                result = zig("handshake", ref.udp, NODE)
                if not result.startswith(f"authenticated p2p-v2/5 {NODE} "):
                    raise RuntimeError("Unexpected QUIC identity", result)
                print("MATCH  hybrid QUIC and TLS peer identity", flush=True)
                wrong = "0" + NODE[1:]
                rejection = zig("handshake", ref.udp, wrong, expected=1, verbose=False)
                if "PeerIdMismatch" not in rejection:
                    raise RuntimeError("Unexpected QUIC rejection", rejection)
                print("MATCH  wrong identity rejected by Zig", flush=True)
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
