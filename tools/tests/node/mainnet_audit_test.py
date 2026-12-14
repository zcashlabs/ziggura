#!/usr/bin/env python3
"""Check bounded archive ranges, checkpoint mismatches, interruption and recovery."""

import argparse
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile

from tools.audit.count_prefix import GENESIS, number, take
from tools.support.node import serve
from tools.support.history import TIMEOUT, run
from tools.support.paths import BINARY, LAB
from tools.audit.mainnet_audit import (Archive, MAX_TABLE_BYTES, audit, check_state, checkpoints,
                           endpoints, stage_range)
from tools.fixtures.pack_prefix import ANCHORS, block_id, recording

TABLE = {0: GENESIS, **ANCHORS}
TEXT = "".join(f"{h} {digest}\n" for h, digest in TABLE.items()).encode("ascii")


def fails(kind, message, operation, *args, **opts):
    try:
        operation(*args, **opts)
    except kind as exc:
        assert message in str(exc), (message, exc)
        return
    raise AssertionError(f"Expected {message}")


class Sample:
    """Supply the raw blocks from the beginning of the pinned Mainnet recording."""

    def __init__(self):
        raw = BytesIO(recording(400))
        self.hashes = [GENESIS]
        self.data = {}
        for _ in range(10):
            block = take(raw, number(raw, 4))
            digest = block_id(block)[::-1].hex()
            self.hashes.append(digest)
            self.data[digest] = block

    def read(self, method, *params):
        if method == "getblockchaininfo":
            return {"chain": "main", "blocks": 10, "bestblockhash": self.hashes[10]}
        if method == "getblockhash":
            return self.hashes[params[0]]
        assert method == "getblock" and params[1] == 0
        return self.data[params[0]].hex()


def offline():
    assert checkpoints(TEXT) == TABLE
    for bad in (b"", TEXT[67:], TEXT + b"bad", TEXT + TEXT, TEXT.upper(),
                TEXT.replace(b"400 ", b"0400 "), TEXT.replace(b"800 ", b"801 "),
                TEXT.replace(b"1200 ", b"1199 "), b"a" * (MAX_TABLE_BYTES + 1)):
        fails(ValueError, "", checkpoints, bad)
    assert list(endpoints(TABLE, 100, 800)) == [400, 800]
    assert list(endpoints(TABLE, 10, 10)) == []
    assert list(endpoints(TABLE, 1195, 2100)) == [1200, 1600, 2000, 2100]
    assert list(endpoints(TABLE, 1301, 2000)) == [1701, 2000]
    fails(ValueError, "Unknown archive operation", Archive(1).read, "submitblock")
    fails(ValueError, "Invalid archive port", Archive, 65536)
    sample = Sample()
    target = sample.hashes[-1]
    stream = BytesIO()
    entries = stage_range(sample, stream, 1, 10, sample.hashes[1], target)
    expected = [sample.data[digest] for digest in reversed(sample.hashes[2:])]
    assert [stream.getvalue()[offset:offset + size] for offset, size in entries] == expected
    fails(ValueError, "diverges", stage_range, sample, BytesIO(), 1, 10, GENESIS, target)
    fails(ValueError, "Bad range", stage_range, sample, BytesIO(), 0, 401, GENESIS, target)
    sample.data[sample.hashes[4]] = sample.data[sample.hashes[3]]
    fails(RuntimeError, "height 4", stage_range, sample, BytesIO(), 0, 10, GENESIS, target)
    fails(RuntimeError, "Mismatch in", check_state, {"chain": "main"}, {"chain": "test"})
    print("PASS strict checkpoint table, intervals, source methods, ancestry and header checks")


def on_disk(binary, root):
    sample = Sample()
    journal = root / "log"
    args = (binary, sample, journal, TABLE, 5, 2, TIMEOUT)
    key = sample.hashes[3]
    good = sample.data[key]
    # The header is authentic. The node must still validate the transaction body.
    sample.data[key] = good[:-1]
    fails(RuntimeError, "Zig rejected height 3", audit, *args, resume=False, reopen=False)
    assert f"mainnet height 2 hash {sample.hashes[2]} " in run(binary, 1, "verify", journal)
    prefix = journal.read_bytes()
    sample.data[key] = good
    fails(ValueError, "new journal", audit, *args, resume=False, reopen=False)
    wrong = {0: GENESIS, 4: sample.hashes[5], **ANCHORS}
    fails(ValueError, "mismatch at height 4", audit, binary, sample, journal, wrong, 5,
          2, TIMEOUT, resume=True, reopen=False)
    assert journal.read_bytes() == prefix
    final = audit(*args, resume=True, reopen=True)
    assert f"mainnet height 5 hash {sample.hashes[5]} " in final
    assert run(binary, 1, "verify", journal) == final
    print("PASS rejected body, retained prefix, refused wrong checkpoint and resumed")


def client(binary, root):
    source, dest = root / "log", root / "follower"
    table = root / "checkpoints"
    table.write_bytes(TEXT)
    with serve(binary, source, network="mainnet", startup_limit=TIMEOUT) as node:
        command = [sys.executable, "-B", "-m", "tools.audit.mainnet_audit", "--bin", binary,
                   "--rpc-port", str(node.port), "--cookie-file", node.path, "--journal", dest,
                   "--through", "5", "--checkpoints", table, "--reopen"]
        text = subprocess.check_output(command, text=True, timeout=TIMEOUT)
        assert '"pool_comparison":"matched"' in text and '"verified":5' in text
    assert run(binary, 1, "verify", source) == run(binary, 1, "verify", dest)
    print("PASS cookie-authenticated local archive, CLI and independent state comparison")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=BINARY)
    parser.add_argument("--sockets", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Use normal Python assertions")
    offline()
    if args.sockets:
        binary = args.bin.resolve(strict=True)
        LAB.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=LAB) as tmp:
            on_disk(binary, Path(tmp))
            client(binary, Path(tmp))


if __name__ == "__main__":
    main()
