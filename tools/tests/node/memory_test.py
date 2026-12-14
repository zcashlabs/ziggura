#!/usr/bin/env python3
"""Measure Linux memory reservations in fresh Zig node processes.

Optional developer check with strace. No tracing of running peers. Only the
test child and its worker threads are observed, with read/write buffers hidden.
System calls measure new mappings and heap growth, not suballocations within
reserved memory, page faults, resident size or stack consumption.
"""
import argparse
from hashlib import sha256
from os import sysconf
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from tools.support.node import Rpc, run
from tools.support.transactions import v7_spend
from tools.support.paths import ROOT

AUDIT = "bd9e51492954306a30a7be6ad5f79730bd44590b5c672f4107792c0aaaaad056"
EVENTS = "mmap,mremap,munmap,brk,clone,clone3,read,write"
CALL = re.compile(r"^(?:\d+\s+)?([a-z0-9]+)\((.*)$")


def traced(args, log, *cmd):
    return [args.strace, "-f", "-qq", "-e", "trace=" + EVENTS, "-e", "raw=read,write",
            "-o", log, args.bin, *map(str, cmd)]


def events(path):
    calls = []
    for line in path.read_text().splitlines():
        match = CALL.match(line)
        if match is None:
            if "resumed>" in line or "--- SIG" in line:
                continue
            raise ValueError("unrecognized strace line", line[:80])
        name, fields = match.groups()
        if name in ("read", "write"):
            # strace raw mode prints the descriptor and buffer pointer in hex.
            value = int(fields.split(",", 1)[0], 0)
        elif name == "mmap":
            value = int(fields.split(",", 2)[1], 0)
        else:
            value = 0
        calls.append((name, value))
    if not any(name == "mmap" for name, _ in calls):
        raise ValueError("no mmap observed, check strace and binary format")
    return calls


def bounds(calls, start, stop, workers, label):
    assert 0 < start < stop < len(calls), label
    launched = sum(name.startswith("clone") for name, _ in calls[:start])
    assert launched == (0 if workers == 1 else workers), (label, launched)
    # No new reservations or thread creation after the first input / readiness.
    # Retain scratch until the final report, then allow its release.
    for i, (name, value) in enumerate(calls[start:], start):
        if name in ("read", "write") or (i > stop and name == "munmap"):
            continue
        raise AssertionError((label, "unexpected system call", name, value, i))
    sizes = [size for name, size in calls[:start] if name == "mmap"]
    print(f"PASS {label}, {len(sizes)} startup mappings, {sum(sizes)} mapped bytes, "
          "zero additional reservations", flush=True)


def audit(args, log, workers):
    result = subprocess.run(traced(args, log, "--workers", workers, "audit"),
                            cwd=ROOT, timeout=900, check=True, stdout=subprocess.PIPE)
    assert sha256(result.stdout).hexdigest() == AUDIT, "different audit results"
    calls = events(log)
    start = next(i for i, (name, fd) in enumerate(calls) if name == "read" and fd >= 3)
    stop = calls.index(("write", 1))
    bounds(calls, start, stop, workers, f"NU7 audit with {workers} worker(s)")


def powercut_shape(calls, steps):
    # One trial workspace and two disk images. Each image holds the superblock,
    # genesis, sixteen spare records and one 1 KiB record per requested step.
    page = sysconf("SC_PAGE_SIZE")
    raw = 8192 + 4096 + (steps + 16) * 1024
    aligned = (raw + 4095) // 4096 * 4096
    size = (aligned + page - 1) // page * page
    assert calls[0][0] == "mmap" and calls[0][1] > 0
    assert calls[1:] == [("mmap", size)] * 2 + [("munmap", 0)] * 3, (steps, calls)
    return calls[0]


def models(args, log):
    for program in ("proptest", "simulate", "powercut", "chaos", "swarm", "propagate"):
        small = None
        for cases in (1, 32):
            cmd = [program, 1, cases]
            if program == "proptest":
                cmd.append("all")
            result = subprocess.run(traced(args, log, *cmd), cwd=ROOT, timeout=300,
                                    stdout=subprocess.PIPE, check=True)
            assert result.stdout, cmd
            memory = [item for item in events(log) if item[0] not in ("read", "write")]
            if program == "powercut":
                memory = powercut_shape(memory, cases)
            if small is None:
                small = memory
            else:
                assert small == memory, (program, small, memory)
        if program == "powercut":
            print("PASS powercut, one workspace and two step-sized disks for 1 and 32", flush=True)
        else:
            print(f"PASS {program}, identical memory calls for counts 1 and 32", flush=True)


def workload(binary, work, api):
    # Exercise regular admission and publication across the v6 -> v7 upgrade.
    first = api.call("generate", 100)[0]
    txid = api.call("getblock", first, 1)["tx"][0]
    amount = api.call("getrawtransaction", txid, 1)["vout"][0]["valueZat"]
    parent = api.call("sendrawtransaction", v7_spend(txid, amount - 100_000, 100_000))
    child = api.call("sendrawtransaction", v7_spend(parent, amount - 200_000, 100_000))
    assert set(api.call("getrawmempool")) == {parent, child}
    assert len(api.call("getblocktemplate")["transactions"]) == 2
    tip = api.call("generate", 1)[0]
    assert api.call("getrawmempool") == []
    assert api.call("getblockcount") == 101
    for cmd, peer in (("sync", [api.peer]), ("quic", [api.udp, api.node_id])):
        client = work / cmd
        run(binary, "init", client, network="modern")
        run(binary, cmd, client, *peer, 101, network="modern")
        assert tip in run(binary, "verify", client, network="modern")
    return tip


def daemon(args, log, work):
    db = work / "server"
    run(args.bin, "init", db, network="modern")
    # Use the node's own shutdown timer. The outer process is strace, not the node.
    cmd = traced(args, log, "--workers", 4, "daemon", "modern", db, 0, 0, 15000, 0)
    with subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        api = Rpc(process, db)
        tip = workload(args.bin, work, api)
        out, err = process.communicate(timeout=45)
    assert process.returncode == 0 and "shutdown " in out, (out, err[-256:])
    assert not api.path.exists()
    assert tip in run(args.bin, "verify", db, network="modern")
    calls = events(log)
    # Rpc consumed the first line. The daemon reports shutdown before the CLI
    # releases the listener and prints the final persistent chain summary.
    shutdown, summary = out.splitlines()
    assert shutdown.startswith("shutdown changes ") and "height 101 " in summary
    assert tip in summary
    ready, stop, _ = [i for i, item in enumerate(calls) if item == ("write", 1)]
    bounds(calls, ready, stop, 4, "101 blocks, v7 parent and child, RPC, TCP and QUIC")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "zig-out/bin/zakura-zig")
    parser.add_argument("--strace", default="strace")
    parser.add_argument("--sockets", action="store_true", help="include a loopback daemon")
    args = parser.parse_args()
    args.bin = args.bin.resolve(strict=True)
    found = shutil.which(args.strace)
    if not found or sys.platform != "linux" or not __debug__:
        parser.error("requires Linux, strace and Python without -O")
    args.strace = Path(found).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zig-memory-") as directory:
        work = Path(directory)
        log = work / "trace"
        for workers in (1, 4):
            audit(args, log, workers)
        models(args, log)
        if args.sockets:
            daemon(args, log, work)


if __name__ == "__main__":
    main()
