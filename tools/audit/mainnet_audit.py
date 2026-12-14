#!/usr/bin/env python3
"""Replay an explicit Mainnet range from a local archival node into a Zig journal.

The source only receives read-only RPCs on 127.0.0.1. The importer opens a
separate Zig daemon with no upstream peers. Give it a new journal, or pass
--resume with a journal from an earlier run. The daemon fully validates and
commits each block. Checkpoints never skip a verification step. Use --reopen
for an independent cold restart, which revalidates the entire journal.
"""

import argparse
import base64
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from tools.audit.count_prefix import GENESIS
from tools.support.node import HOST, serve
from tools.support.paths import BINARY
from tools.fixtures.pack_prefix import ANCHORS, MAX_SIZE, block_id

STEP = 400
MAX_HEIGHT = (1 << 23) - 1
MAX_TABLE_BYTES = 4 << 20
MAX_REPLY = 2 * MAX_SIZE + 65_536
HASH = re.compile(r"[0-9a-f]{64}")
FIELDS = ("chain", "blocks", "bestblockhash", "consensus", "chainSupply", "valuePools",
          "nsmValueBalance", "nsmValueBalanceZat")


def checkpoints(raw):
    """Validate stock main-checkpoints.txt before creating or reopening the journal."""
    if len(raw) > MAX_TABLE_BYTES:
        raise ValueError("Checkpoint file exceeds limit")
    pins = {}
    previous = -1
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"(0|[1-9][0-9]{0,6}) ([0-9a-f]{64})", line)
        if not match:
            raise ValueError("Invalid checkpoint record")
        height, digest = int(match[1]), match[2]
        if height > MAX_HEIGHT or not previous < height <= previous + STEP:
            raise ValueError(f"Bad checkpoint interval at {height}")
        pins[height] = digest
        previous = height
    for height, digest in {0: GENESIS, **ANCHORS}.items():
        if pins.get(height) != digest:
            raise ValueError(f"Missing or incorrect Mainnet checkpoint at {height}")
    return pins


def call(port, authorization, method, *params):
    payload = json.dumps(dict(jsonrpc="2.0", method=method, params=params, id=1))
    headers = {"Content-Type": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    conn = http.client.HTTPConnection(HOST, port, timeout=600)
    try:
        conn.request("POST", "/", payload, headers)
        reply = conn.getresponse()
        data = reply.read(MAX_REPLY + 1)
        if reply.status != 200 or len(data) > MAX_REPLY:
            raise RuntimeError(f"{method} returned HTTP {reply.status}, {len(data)} bytes")
        obj = json.loads(data)
        if obj.get("id") != 1 or obj.get("error") or "result" not in obj:
            raise RuntimeError(f"{method} failed on loopback port {port}")
        return obj["result"]
    finally:
        conn.close()


class Archive:
    """Only the disposable local validator can receive submitblock."""

    def __init__(self, port, cookie=None):
        if not 1 <= port <= 65535:
            raise ValueError("Invalid archive port")
        self.port = port
        self.authorization = None
        if cookie is not None:
            with cookie.open("rb") as f:
                raw = f.read(513).rstrip(b"\r\n")
            if len(raw) > 512 or b":" not in raw:
                raise ValueError("Invalid RPC cookie")
            self.authorization = "Basic " + base64.b64encode(raw).decode("ascii")

    def read(self, method, *params):
        if method not in ("getblockchaininfo", "getblockhash", "getblock"):
            raise ValueError("Unknown archive operation")
        return call(self.port, self.authorization, method, *params)


def checked_hash(value, height):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError(f"Bad hash for block {height}")
    return value


def stage_range(source, stream, start, end, parent, target):
    """Read backwards from the selected hash. Check every link before submission."""
    if not 0 <= start < end <= min(start + STEP, MAX_HEIGHT):
        raise ValueError("Bad range")
    entries = []
    digest = checked_hash(target, end)
    for height in range(end, start, -1):
        try:
            text = source.read("getblock", digest, 0)
            if not isinstance(text, str) or len(text) > MAX_SIZE * 2:
                raise ValueError("Block hex size")
            raw = bytes.fromhex(text)
            if len(text) != len(raw) * 2 or block_id(raw)[::-1].hex() != digest:
                raise ValueError("Block header mismatch")
            entries.append((stream.tell(), len(raw)))
            if stream.write(raw) != len(raw):
                raise OSError("Short write")
            digest = raw[4:36][::-1].hex()
        except Exception as exc:
            raise RuntimeError(f"Failed to stage height {height}, hash {digest}") from exc
    if digest != parent:
        raise ValueError(f"Archive diverges from the journal at height {start}")
    return entries


def publish_range(source, local, directory, start, end, parent, target):
    # The temporary file holds at most STEP * MAX_SIZE bytes. It closes on all paths.
    with tempfile.TemporaryFile(dir=directory) as stream:
        entries = stage_range(source, stream, start, end, parent, target)
        for height, (pos, size) in enumerate(reversed(entries), start + 1):
            stream.seek(pos)
            raw = stream.read(size)
            if len(raw) != size:
                raise OSError(f"Short read at height {height}")
            try:
                result = local("submitblock", raw.hex())
            except Exception as exc:
                raise RuntimeError(f"Check the journal after RPC failure at {height}") from exc
            if result is not None:
                raise RuntimeError(f"Zig rejected height {height} with {result}")
        state = local("getblockchaininfo")
        if (state["blocks"], state["bestblockhash"]) != (end, target):
            raise RuntimeError(f"Zig failed to commit the range ending at {end}")
        return state


def report(**info):
    print(json.dumps(info, sort_keys=True, separators=(",", ":")), flush=True)


def endpoints(pins, start, stop):
    pos = start
    for height in pins:
        if start < height <= stop:
            yield height
            pos = height
    while pos < stop:
        pos = min(pos + STEP, stop)
        yield pos


def check_state(actual, expected):
    for name in FIELDS:
        if name not in actual or name not in expected or actual[name] != expected[name]:
            raise RuntimeError(f"Mismatch in {name} at height {actual.get('blocks')}")
    if len(actual["valuePools"]) != 7:
        raise RuntimeError("Expected seven value pools")


def ingest(source, local, path, pins, target, target_hash):
    current = local("getblockchaininfo")
    start = current["blocks"]
    if current["chain"] != "main" or not 0 <= start <= target:
        raise ValueError("Expected a Mainnet journal at or below the target")
    parent = checked_hash(current["bestblockhash"], start)
    if parent != source.read("getblockhash", start):
        raise ValueError(f"Source and journal disagree at height {start}")
    for height, digest in pins.items():
        if height > start:
            break
        if local("getblockhash", height) != digest:
            raise ValueError(f"Journal checkpoint mismatch at height {height}")
    report(resume=start, hash=parent, target=target, file_bytes=path.stat().st_size)
    for end in endpoints(pins, start, target):
        digest = checked_hash(source.read("getblockhash", end), end)
        if end in pins and pins[end] != digest:
            raise ValueError(f"Source checkpoint mismatch at height {end}")
        if end == target and digest != target_hash:
            raise ValueError(f"Source changed at target {target}")
        before = time.monotonic()
        current = publish_range(source, local, path.parent, start, end, parent, digest)
        report(height=end, hash=digest, pinned=end in pins, file_bytes=path.stat().st_size,
               seconds=round(time.monotonic() - before, 3))
        start, parent = end, digest
    if parent != target_hash or source.read("getblockhash", target) != target_hash:
        raise ValueError(f"Source changed at target {target}")
    return current


def audit(binary, source, path, pins, target, workers, timeout, *, resume, reopen):
    if not 1 <= target <= MAX_HEIGHT:
        raise ValueError("Target outside catalog")
    snapshot = source.read("getblockchaininfo")
    if snapshot["chain"] != "main" or snapshot["blocks"] < target:
        raise ValueError("Source must have Mainnet history through the requested height")
    digest = checked_hash(source.read("getblockhash", target), target)
    if target in pins and digest != pins[target]:
        raise ValueError(f"Source checkpoint mismatch at height {target}")
    at_tip = snapshot["blocks"] == target
    if at_tip and snapshot["bestblockhash"] != digest:
        raise ValueError("Archive tip changed during startup")
    if path.is_symlink() or (resume and not path.is_file()) or (not resume and path.exists()):
        raise ValueError("Use a new journal or specify --resume for an existing journal")
    if not resume:
        subprocess.run([binary, "init", "mainnet", path], check=True,
                       stdout=subprocess.DEVNULL, timeout=60)
    before = time.monotonic()
    with serve(binary, path, network="mainnet", workers=workers, startup_limit=timeout) as node:
        report(startup_seconds=round(time.monotonic() - before, 3), workers=workers)

        def local(method, *params):
            return call(node.port, node.auth, method, *params)

        current = ingest(source, local, path, pins, target, digest)
        if at_tip:
            check_state(current, snapshot)
    report(verified=target, hash=digest, last_checkpoint=max(h for h in pins if h <= target),
           pool_comparison="matched" if at_tip else "unavailable at historical target")
    if reopen:
        before = time.monotonic()
        proc = subprocess.run([binary, "--workers", str(workers), "verify", "mainnet", path],
                              text=True, capture_output=True, check=True, timeout=timeout)
        if f"mainnet height {target} hash {digest} " not in proc.stdout:
            raise RuntimeError("Wrong reopened tip")
        report(reopen_seconds=round(time.monotonic() - before, 3), receipt=proc.stdout)
        return proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=BINARY)
    parser.add_argument("--rpc-port", type=int, required=True, help="stock RPC on 127.0.0.1")
    parser.add_argument("--cookie-file", type=Path, help="stock RPC cookie, if required")
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--through", type=int, required=True)
    parser.add_argument("--checkpoints", type=Path, required=True, help="main-checkpoints.txt")
    parser.add_argument("--workers", type=int, choices=range(1, 33), default=4)
    parser.add_argument("--replay-timeout", type=int, default=7 * 86400,
                        help="maximum seconds for each full replay")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    if not __debug__ or args.replay_timeout <= 0:
        parser.error("Use a positive timeout and enable Python assertions")
    with args.checkpoints.open("rb") as f:
        data = f.read(MAX_TABLE_BYTES + 1)
    pins = checkpoints(data)
    report(checkpoints=len(pins), sha256=sha256(data).hexdigest())
    audit(args.bin.resolve(strict=True), Archive(args.rpc_port, args.cookie_file),
          args.journal.absolute(), pins, args.through, args.workers, args.replay_timeout,
          resume=args.resume, reopen=args.reopen)


if __name__ == "__main__":
    main()
