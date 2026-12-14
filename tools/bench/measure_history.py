#!/usr/bin/env python3
"""Measure a full verification of immutable Mainnet block files from genesis.

Example using the checked-in sample, with a serial run as the reference

    python3 -m tools.bench.measure_history --workers 8 --baseline-workers 1 --trials 2

For a different chain prefix, pass --height H --tip HASH and the ordered files
from 'dump'. Supply --sha256 for an already pinned byte stream to avoid an extra
disk pass. Progress goes to stderr. JSON is emitted only after all receipts match.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = [ROOT / "fixtures" / f"main-{name}.bin" for name in ("400", "401-800", "801-1200")]
SAMPLE_TIP = "00000009a3826143f06c460c2ef739934ca382be65210fab93d44160af5582cd"
SAMPLE_SHA = "0b17d624386922cbb58c8375e46229c70c4a89efbec37e07016243ec50dae210"


def digest(paths):
    hasher = hashlib.sha256()
    for path in paths:
        with path.open("rb") as file:
            while chunk := file.read(1 << 20):
                hasher.update(chunk)
    return hasher.hexdigest()


def hex32(text):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", text):
        raise argparse.ArgumentTypeError("expected 32 bytes of hex")
    return text.lower()


def validate(receipt, height, tip, size, sha):
    lines = receipt.decode("ascii").splitlines()
    if len(lines) < 3 or not lines[0].startswith(f"Verified Mainnet genesis through {height} "
                                                  f"({tip}). Chain work "):
        raise ValueError("unexpected height or tip in verification receipt")
    if lines[2] != f"{size} framed bytes, SHA-256 {sha}.":
        raise ValueError("input length or SHA-256 differs")
    txs = re.fullmatch(r"(\d+) post-genesis transactions, \d+ spent, \d+ created, "
                       r"\d+ zatoshis in fees\.", lines[1])
    if not txs or int(txs[1]) < height:
        raise ValueError("unexpected transaction count")
    return int(txs[1])


def measure(command):
    # wait4 reports the individual process, including its worker threads. A
    # temporary file keeps stdout independent of pipe capacity while we wait.
    with tempfile.TemporaryFile() as output:
        start = time.perf_counter_ns()
        with subprocess.Popen(command, stdout=output) as child:
            try:
                _, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
            except BaseException:
                child.terminate()
                raise
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, command)
        elapsed = (time.perf_counter_ns() - start) / 1e9
        output.seek(0)
        receipt = output.read()
    cpu = usage.ru_utime + usage.ru_stime
    rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return receipt, dict(seconds=elapsed, cpu_seconds=cpu, avg_cores=cpu / elapsed,
                         peak_rss_bytes=rss)


def exercise(args):
    targets = {"candidate": (args.bin.resolve(), args.workers)}
    if args.baseline or args.baseline_workers:
        targets["baseline"] = ((args.baseline or args.bin).resolve(),
                               args.baseline_workers or args.workers)
    size = sum(path.stat().st_size for path in args.files)
    sha = args.sha256 or digest(args.files)
    hashes = {key: digest([path]) for key, (path, _) in targets.items()}
    reference = None
    samples = []
    for trial in range(1, args.trials + 1):
        order = list(targets) if trial % 2 else reversed(targets)
        for key in order:
            path, workers = targets[key]
            print(f"Trial {trial} {key} with {workers} workers", file=sys.stderr)
            command = [path, "--workers", str(workers), "history", str(args.height),
                       args.tip, *args.files]
            receipt, metrics = measure(command)
            count = validate(receipt, args.height, args.tip, size, sha)
            if reference is not None and receipt != reference:
                raise ValueError(f"{key} trial {trial} disagrees with the first receipt")
            reference = receipt
            sec = metrics["seconds"]
            samples.append(dict(trial=trial, build=key, workers=workers, **metrics,
                                blocks_per_second=args.height / sec,
                                transactions_per_second=count / sec, bytes_per_second=size / sec))
    for key, (path, _) in targets.items():
        if digest([path]) != hashes[key]:
            raise ValueError(f"{key} binary changed during measurement")
    median = {key: statistics.median(s["seconds"] for s in samples if s["build"] == key)
              for key in targets}
    result = dict(binary_sha256=hashes, samples=samples, median_seconds=median,
                  receipt=reference.decode().splitlines())
    if "baseline" in targets:
        result["throughput_ratio"] = median["baseline"] / median["candidate"]
    if hasattr(os, "sched_getaffinity"):
        result["affinity"] = sorted(os.sched_getaffinity(0))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path, default=ROOT / "zig-out/bin/ziggura")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--workers", type=int, choices=range(1, 33),
                        default=max(1, min(32, (os.cpu_count() or 1) - 1)))
    parser.add_argument("--baseline-workers", type=int, choices=range(1, 33))
    parser.add_argument("--trials", type=int, choices=range(1, 13), default=1)
    parser.add_argument("--height", type=int)
    parser.add_argument("--tip", type=hex32)
    parser.add_argument("--sha256", type=hex32)
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()
    if args.files:
        if not args.height or args.height < 1 or not args.tip:
            parser.error("custom files need a positive --height and --tip")
    else:
        if args.height is not None or args.tip is not None or args.sha256 is not None:
            parser.error("supply block files with a custom target")
        args.files, args.height, args.tip, args.sha256 = SAMPLE, 1200, SAMPLE_TIP, SAMPLE_SHA
    print(json.dumps(exercise(args), indent=2))


if __name__ == "__main__":
    main()
