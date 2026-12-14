#!/usr/bin/env python3
"""Compare durable offline loads of one identical private block stream on the same filesystem."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def run(binary, operation, journal, *args):
    argv = [binary, operation, "regtest", journal, *map(str, args)]
    result = subprocess.run(argv, capture_output=True, timeout=600, text=True)
    if result.returncode or result.stderr:
        raise RuntimeError(operation, result.returncode, result.stderr[-2048:])
    return result.stdout


def logical(output):
    # The last line has the tip followed by the physical record count and file size.
    head, sep, _ = output.rpartition(" records ")
    if not sep or "state " not in head:
        raise ValueError(output)
    return head


def exercise(binary, root, blocks, group, trials):
    original = root / "reference"
    stream = root / "blocks"
    run(binary, "init", original)
    run(binary, "fill", original, blocks, 17, 128)
    expected = logical(run(binary, "verify", original))
    summary = run(binary, "dump", original, stream)
    data = stream.read_bytes()
    source = sha256(data).hexdigest()
    if source not in summary:
        raise ValueError("unexpected stream digest")
    elapsed = {1: [], group: []}
    sizes = {1: [], group: []}
    for trial in range(trials):
        for size in ((1, group) if trial % 2 == 0 else (group, 1)):
            path = root / f"{size}-{trial}.db"
            run(binary, "init", path)
            start = time.perf_counter_ns()
            receipt = run(binary, "load", path, stream, 1, size)
            elapsed[size].append(time.perf_counter_ns() - start)
            sizes[size].append(path.stat().st_size)
            if source not in receipt or f"reused 0 records {blocks} " not in receipt:
                raise ValueError(receipt)
            if logical(run(binary, "verify", path)) != expected:
                raise ValueError("reopened state differs")
            output = root / f"{size}-{trial}.bin"
            run(binary, "dump", path, output)
            if output.read_bytes() != data:
                raise ValueError("export differs")
    median = {size: statistics.median(values) for size, values in elapsed.items()}
    return {
        "command": "load regtest LOG STREAM 1 GROUP", "blocks": blocks, "trials": trials,
        "affinity": sorted(os.sched_getaffinity(0)), "stream_sha256": source,
        "binary_sha256": sha256(binary.read_bytes()).hexdigest(),
        "wall_time_ns": elapsed, "median_ns": median, "journal_bytes": sizes,
        "throughput_ratio": median[1] / median[group],
        "elapsed_reduction_percent": (1 - median[group] / median[1]) * 100,
        "verified_result": expected.splitlines(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    parser.add_argument("--blocks", type=int, default=4096)
    parser.add_argument("--group", type=int, default=128)
    parser.add_argument("--trials", type=int, choices=range(2, 13, 2), default=6)
    parser.add_argument("--cpu", type=int)
    args = parser.parse_args()
    if not (1 <= args.blocks <= 65536 and 2 <= args.group <= 160):
        parser.error("blocks must be in 1..65536 and group in 2..160")
    if args.cpu is not None:
        if args.cpu not in os.sched_getaffinity(0):
            parser.error("CPU is unavailable")
        os.sched_setaffinity(0, {args.cpu})
    root = Path(__file__).resolve().parents[1] / ".lab"
    root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="groups-", dir=root) as temp:
        result = exercise(args.bin.resolve(strict=True), Path(temp), args.blocks,
                          args.group, args.trials)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
