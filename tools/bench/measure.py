#!/usr/bin/env python3
"""Compare local node executables on NU7 or the 1,200-block Mainnet test journal."""
import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path


def measure(binary, command, workers):
    prefix = ["--workers", str(workers)] if workers is not None else []
    start = time.perf_counter_ns()
    run = subprocess.run([binary, *prefix, *command], capture_output=True, timeout=180, check=True)
    elapsed = time.perf_counter_ns() - start
    if run.stderr:
        raise RuntimeError(run.stderr.decode()[-1500:])
    if command[0] == "verify":
        fingerprint = b"17d01ea123d6bf885a8bba881a318e47057d673c86551f149501ad303609da10"
        if b"Checked 1201 blocks," not in run.stdout or b"state " + fingerprint not in run.stdout:
            raise ValueError("unexpected Mainnet journal state")
        return elapsed, run.stdout
    if b"Checked 48 Groth16 proofs, 266 Halo 2 proofs" not in run.stdout:
        raise ValueError("unexpected workload")
    if b"Rejected 11 modified authorizations at the expected checks." not in run.stdout:
        raise ValueError("missing rejection checks")
    return elapsed, run.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--trials", type=int, default=6, choices=range(2, 13))
    parser.add_argument("--cpu", type=int, action="append", help="repeat to use a CPU set")
    parser.add_argument("--early-journal", type=Path, help="reopen a test Mainnet journal at 1200")
    parser.add_argument("--candidate-workers", type=int, choices=range(1, 33))
    args = parser.parse_args()
    if args.cpu is not None:
        if not set(args.cpu) <= os.sched_getaffinity(0):
            parser.error("CPU is unavailable")
        os.sched_setaffinity(0, set(args.cpu))
    command = ["audit"]
    if args.early_journal:
        command = ["verify", "mainnet", str(args.early_journal.resolve(strict=True))]
    workers = {"baseline": None, "candidate": args.candidate_workers}
    binaries = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    hashes = {k: hashlib.sha256(path.read_bytes()).hexdigest() for k, path in binaries.items()}
    times = {key: [] for key in binaries}
    reference = None
    for i in range(args.trials):
        for name in (list(binaries) if i % 2 == 0 else list(reversed(binaries))):
            ns, result = measure(binaries[name], command, workers[name])
            if reference is None:
                reference = result
            if result != reference:
                raise RuntimeError(f"Different verification output from {name} in pair {i + 1}")
            times[name].append(ns)
            print(f"Pair {i+1} {name} {ns/1e9:.4f} s", file=sys.stderr, flush=True)
    median = {key: statistics.median(sample) for key, sample in times.items()}
    ratio = median["candidate"] / median["baseline"]
    cpu = args.cpu[0] if args.cpu and len(args.cpu) == 1 else args.cpu
    print(json.dumps({"command": " ".join(command), "cpu": cpu, "binary_sha256": hashes,
                      "candidate_workers": args.candidate_workers,
                      "pairs": args.trials, "wall_time_ns": times, "median_ns": median,
                      "elapsed_reduction_percent": 100 * (1 - ratio),
                      "throughput_ratio": 1 / ratio, "result": reference.decode().splitlines()},
                     indent=2))


if __name__ == "__main__":
    main()
