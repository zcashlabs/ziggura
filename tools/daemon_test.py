#!/usr/bin/env python3
"""Exercise real, private loopback sockets and disposable journals only."""
import argparse
import base64
import concurrent.futures
import contextlib
import functools
import hashlib
import http.client
import json
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import tempfile
import time

HOST = "127.0.0.1"
LIMIT = 25
READY = re.compile(r"daemon 127\.0\.0\.1 p2p (\d+) rpc (\d+) cookie (\.zakura-rpc-[a-f0-9]+) quic (\d+) ([a-f0-9]{64})")


def run(binary, command, chain, *args, check=True, network="regtest"):
    result = subprocess.run(
        [binary, command, network, chain, *map(str, args)],
        capture_output=True, text=True, timeout=LIMIT,
    )
    if check and result.returncode:
        raise RuntimeError(f"{command} failed ({result.returncode}) {result.stderr[-2000:]}")
    if not check and result.returncode == 0:
        raise AssertionError(f"{command} succeeded unexpectedly")
    return result.stdout


class Rpc:
    def __init__(self, process, chain, startup_limit=LIMIT):
        self.process = process
        if not select.select([process.stdout], [], [], startup_limit)[0]:
            raise TimeoutError("no announcement")
        line = process.stdout.readline().strip()
        match = READY.fullmatch(line)
        if not match:
            raise RuntimeError(f"bad announcement {line!r}")
        self.peer = int(match[1])
        self.port = int(match[2])
        self.path = chain.parent / match[3]
        self.udp = int(match[4])
        self.node_id = match[5]
        assert stat.S_IMODE(self.path.stat().st_mode) == 0o600
        self.auth = "Basic " + base64.b64encode(self.path.read_bytes()).decode()

    def post(self, method, params=(), auth=None, notify=False, expected=200):
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            body["id"] = 42
        conn = http.client.HTTPConnection(HOST, self.port, timeout=LIMIT)
        try:
            headers = {"Content-Type": "application/json"}
            if auth != "":
                headers["Authorization"] = self.auth if auth is None else auth
            conn.request("POST", "/", json.dumps(body), headers)
            reply = conn.getresponse()
            raw = reply.read()
            assert reply.status == expected, (method, reply.status, raw[:200])
            if expected not in (200, 500):
                return None
            value = json.loads(raw)
            assert value["id"] == body["id"]
            return value
        finally:
            conn.close()

    def call(self, method, *params):
        obj = self.post(method, params)
        if obj.get("error"):
            raise RuntimeError(f"{method} returned {obj['error']}")
        return obj["result"]

    def wait_tip(self, target):
        end = time.monotonic() + LIMIT
        while time.monotonic() < end:
            if self.call("getbestblockhash") == target:
                return
            time.sleep(0.05)
        raise TimeoutError(f"wanted tip {target}, got {self.call('getblockchaininfo')}")


@contextlib.contextmanager
def serve(binary, chain, upstream=0, network="regtest", seeds=(), port=0, discover=False,
          *, workers=None, startup_limit=LIMIT):
    command = [binary]
    if workers is not None:
        command.extend(["--workers", str(workers)])
    command.extend(["daemon", network, chain, str(port), "0", "0", str(upstream), *seeds])
    if discover:
        command.append("--discover")
    node = None
    with subprocess.Popen(command, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        try:
            node = Rpc(process, chain, startup_limit)
            yield node
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                trace, errors = process.communicate(timeout=LIMIT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if process.returncode:
                raise RuntimeError(f"daemon exit {process.returncode} {trace} {errors[-2000:]}")
            assert node is None or not node.path.exists(), "cookie left after normal stop"
            assert "shutdown " in trace, trace


def query_tip(api, height, tip):
    state = api.call("getblockchaininfo")
    assert state["blocks"] == height and state["bestblockhash"] == tip, state
    assert api.call("getblockcount") == height
    assert api.call("getblockhash", height) == tip
    assert api.call("getbestblockhash") == tip
    assert api.call("getbestblockheightandhash") == {
        "height": height, "hash": list(bytes.fromhex(tip)[::-1]),
    }
    for pool in ("sapling", "orchard", "ironwood"):
        for start in (0, 65535):
            rows = api.call("z_getsubtreesbyindex", pool, start, 32)
            assert rows == {"pool": pool, "start_index": start, "subtrees": []}, rows
    assert api.call("getinfo")["blocks"] == height
    assert api.call("z_gettreestate", tip)["height"] == height
    block = api.call("getblock", tip, 1)
    assert block["height"] == height and block["hash"] == tip
    coinbase = block["tx"][0]
    raw = api.call("getrawtransaction", coinbase)
    if height > 0:
        output = api.call("gettxout", coinbase, 0)
        assert output == api.call("gettxout", coinbase, 0, False)
        assert output["coinbase"] and output["bestblock"] == tip, output
        assert output["confirmations"] == 1
        assert output["version"] == int.from_bytes(bytes.fromhex(raw[:8]), "little") & 0x7fffffff
        assert api.call("gettxout", coinbase, 0xffffffff) is None
    assert api.call("getblock", tip, 0).endswith(raw)
    assert api.call("getrawtransaction", coinbase, 1)["txid"] == coinbase
    assert api.call("getblock", tip, 2)["tx"][0]["txid"] == coinbase
    header = api.call("getblockheader", tip, False)
    assert api.call("getblockheader", tip, True)["height"] == height
    assert hashlib.sha256(hashlib.sha256(bytes.fromhex(header)).digest()).digest()[::-1].hex() == tip
    return raw


def check_metrics(api, height, tip, modern):
    metadata = api.call("getnetworkinfo")
    peers = api.call("getpeerinfo")
    assert metadata["networkactive"] and metadata["localrelay"]
    assert metadata["connections"] == len(peers)
    assert metadata["connections_in"] + metadata["connections_out"] == len(peers)
    assert api.call("getdifficulty") == api.call("getmininginfo")["difficulty"] == 1
    pool = api.call("getmempoolinfo")
    assert pool["size"] == pool["bytes"] == len(api.call("getrawmempool")) == 0
    assert pool["loaded"] and pool["maxmempool"] > 0
    stats = api.call("getblockstats", height)
    assert stats == api.call("getblockstats", tip)
    assert stats["block_size"] * 2 == len(api.call("getblock", tip, 0))
    assert stats["v7_txs"] == int(modern and height >= 25)
    assert stats["fees_available"] and stats["totalfee"] == 0
    fields = {"height": height, "txs": 1, "totalfee": 0, "blockhash": tip}
    assert api.call("getblockstats", tip, list(fields)) == fields
    error = api.post("getblockstats", [height, ["invalid-field"]], expected=500)
    assert error["error"]["code"] == -8
    chain = api.call("getchaintxstats", min(height, 7))
    assert chain["window_final_block_hash"] == tip
    assert chain["window_final_block_height"] == height
    assert chain["txcount"] == height + 1
    assert chain["window_tx_count"] == chain["window_block_count"] == min(height, 7)
    coins = api.call("gettxoutsetinfo")
    assert coins["transactions"] == height
    assert coins["txouts"] == coins["legacy_txouts"] >= height and coins["pq_txouts"] == 0
    assert coins["bestblock"] == tip and coins["height"] == height
    assert round(coins["total_amount"] * 100_000_000) == coins["total_amount_zat"] > 0
    assert len(bytes.fromhex(coins["utxo_commitment"])) == 32
    return coins


def exercise(binary, root, count, profile):
    invoke = functools.partial(run, network=profile)
    daemon = functools.partial(serve, network=profile)
    source, follower, copy = (root / name for name in ("source", "follower", "copy"))
    for chain in (source, follower, copy):
        invoke(binary, "init", chain)
    with daemon(binary, source) as a:
        invoke(binary, "status", source, check=False)
        a.post("generate", [1], auth="", expected=401)
        a.post("generate", [1], auth="Basic d3Jvbmc=", expected=401)
        assert a.call("getblockcount") == 0
        assert a.call("getrawmempool") == []
        assert a.call("getpeerinfo") == []
        a.post("gettxoutsetinfo", auth="", expected=401)
        assert a.call("gettxoutsetinfo")["txouts"] == 0
        assert a.post("generate", [257])["error"]
        assert a.post("sendrawtransaction", ["00"])["error"]
        assert a.call("getblockcount") == 0
        with socket.create_connection((HOST, a.port), timeout=LIMIT) as stalled:
            stalled.sendall(b"POST / HTTP/1.1\r\n")
            generated = a.call("generate", count)
            tip = generated[-1]
            assert len(generated) == count
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                got = list(pool.map(lambda h: a.call("getblockhash", h), range(1, count + 1)))
            assert got == generated
        raw = query_tip(a, count, tip)
        assert a.post("sendrawtransaction", [raw])["error"]
        assert a.call("submitblock", a.call("getblock", tip, 0)) is not None
        a.post("getblockcount", notify=True, expected=204)
        assert a.call("getblockcount") == count
        print(f"PASS auth, writer lock, stalled request, three callers, {count} hashes, raw data",
              flush=True)
        with daemon(binary, follower, a.peer) as b:
            b.wait_tip(tip)
            query_tip(b, count, tip)
            current = check_metrics(a, count, tip, profile == "modern")
            assert current == check_metrics(b, count, tip, profile == "modern")
            print("PASS six node statistics methods, filters, and matching UTXO commitments",
                  flush=True)
            tip = a.call("generate", 7)[-1]
            b.wait_tip(tip)
            query_tip(b, count + 7, tip)
            assert tip in invoke(binary, "sync", copy, b.peer)
            clients = [root / f"quic-{i}" for i in range(3)]
            for chain in clients:
                invoke(binary, "init", chain)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                tasks = [
                    pool.submit(invoke, binary, "quic", chain, b.udp, b.node_id, count + 7)
                    for chain in clients
                ]
                assert b.call("getbestblockhash") == tip
                for task in tasks:
                    assert tip in task.result()
            print("PASS three simultaneous QUIC clients and an RPC read", flush=True)
            print("PASS live follow, 7 new blocks, downstream sync", flush=True)
        identity = a.node_id
        old = a.auth
    fingerprints = set()
    for chain in (source, follower, copy, *clients):
        report = invoke(binary, "fingerprint", chain)
        assert tip in report
        digest = report.splitlines()[0]
        if not re.fullmatch(r"state [0-9a-f]{64}", digest):
            raise AssertionError(digest)
        fingerprints.add(digest)
    assert len(fingerprints) == 1, fingerprints
    print("PASS six identical state fingerprints", fingerprints.pop(), flush=True)
    with daemon(binary, source) as restarted:
        assert restarted.node_id == identity
        assert old != restarted.auth
        restarted.post("generate", [1], auth=old, expected=401)
        query_tip(restarted, count + 7, tip)
    new = invoke(binary, "mine", copy, 1, 12345).splitlines()[0].split()
    with daemon(binary, follower) as importer:
        assert importer.call("submitblock", new[3]) is None
        query_tip(importer, count + 8, new[2])
    assert new[2] in invoke(binary, "status", follower)
    assert not list(root.glob(".zakura-rpc-*"))
    print(f"PASS restart, cookie rotation, submitblock, height {count + 8}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--count", type=int, default=111, choices=range(1, 257), metavar="N")
    parser.add_argument("--modern", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-daemon-") as work:
        exercise(args.bin.resolve(strict=True), Path(work), args.count,
                 "modern" if args.modern else "regtest")


if __name__ == "__main__":
    main()
