#!/usr/bin/env python3
"""Repeatable verification driver for zakura-zig. Stdlib only, offline by default.

Default offline stages:
  1. `tools/zig build check --summary all -Doptimize=ReleaseSafe -jN`
  2. `tools/zig build -p .lab/check-{release,debug}` for ReleaseSafe and Debug (`-jN`)
  3. `tools/lint/stack_check.py` on the Debug node and test binaries on x86_64 Linux
  4. Exact stdout equality across 2x ReleaseSafe + 1x Debug for `simulate`, `powercut`,
     `proptest ... all`, `chaos`, `swarm`, and `propagate` using smoke seeds `1` and `2^64 - 2` (u64 wrap).

Provenance & bounds:
  - Uses local Zig 0.15.2 wrapper `tools/zig`; never invokes a shell (`shell=False`).
  - Wrap seed `2^64 - 2 = 18446744073709551614` spans `u64::MAX - 1 -> u64::MAX -> 0 -> 1`
    across >=4 cases; `65536` matches `max_cases` across all property/sim/QUIC labs;
    `powercut` uses 64 steps (`<= powercut.steps_max = 2048`).
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".lab"
ZIG = ROOT / "tools/zig"
RELEASE_PREFIX = LAB / "check-release"
DEBUG_PREFIX = LAB / "check-debug"

U64_WRAP_SEED = str((1 << 64) - 2)
SMOKE_SEEDS = ("1", U64_WRAP_SEED)
LONG_SEED = "1"
LONG_CASES = "65536"
DEFAULT_JOBS = 4
MAX_JOBS = 64

SOCKET_SUITES = (
    ("tests.node.archive_test", (("--sockets",),)),
    ("tests.node.mainnet_audit_test", (("--sockets",),)),
    ("tests.node.daemon_test", ((), ("--modern",))),
    ("tests.network.relay_test", ((), ("--quic",), ("--modern",), ("--modern", "--quic"))),
    ("tests.network.reorg_test", ((), ("--quic",), ("--modern",), ("--modern", "--quic"))),
    ("tests.network.scale_reorg_test", ((), ("--quic",))),
    ("tests.network.pin_test", ((), ("--modern",))),
    ("tests.network.discovery_test", ((),)),
    ("tests.network.signed_discovery_test", ((),)),
    ("tests.network.endpoint_test", ((),)),
    ("tests.network.mixed_sync_test", ((),)),
    ("tests.node.lookup_test", ((),)),
    ("tests.network.propagation_test", ((), ("--discover",))),
    ("tests.network.propagation_mesh_test", ((), ("--discover",))),
)

STOCK_MODES = (
    ("--mine", "6", "--sync", "--fork", "2", "--return-trip", "2"),
    ("--mine", "6", "--quic", "--sync", "--fork", "2", "--return-trip", "2"),
    ("--mine", "6", "--inbound"),
    ("--modern", "--mine", "28", "--sync", "--fork", "2", "--return-trip", "2"),
    ("--modern", "--mine", "28", "--quic", "--sync", "--fork", "2", "--return-trip", "2"),
    ("--modern", "--mine", "28", "--inbound"),
    ("--modern", "--shielded", "--mine", "6", "--quic", "--sync"),
)


def fmt_cmd(argv):
    return shlex.join(str(part) for part in argv)


def run_checked(argv):
    cmd = [str(part) for part in argv]
    print(f"$ {fmt_cmd(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    if proc.returncode != 0:
        print(f"FAIL (exit {proc.returncode}): {fmt_cmd(cmd)}", file=sys.stderr, flush=True)
        raise SystemExit(proc.returncode)


def run_captured(argv):
    cmd = [str(part) for part in argv]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False, timeout=5400)
    if proc.returncode != 0:
        if proc.stdout:
            sys.stdout.write(proc.stdout)
            sys.stdout.flush()
        if proc.stderr:
            sys.stderr.write(proc.stderr)
            sys.stderr.flush()
        print(f"FAIL (exit {proc.returncode}): {fmt_cmd(cmd)}", file=sys.stderr, flush=True)
        raise SystemExit(proc.returncode)
    return proc.stdout


def fail_mismatch(label, left_name, left_cmd, left_out, right_name, right_cmd, right_out):
    print(f"FAIL stdout mismatch in {label}:", file=sys.stderr)
    print(f"  {left_name}: {fmt_cmd(left_cmd)}", file=sys.stderr)
    print(f"  {right_name}: {fmt_cmd(right_cmd)}", file=sys.stderr)
    diff = difflib.unified_diff(
        left_out.splitlines(keepends=True), right_out.splitlines(keepends=True),
        fromfile=left_name, tofile=right_name,
    )
    sys.stderr.writelines(diff)
    sys.stderr.flush()
    raise SystemExit(1)


def compare_deterministic(rel_bin, dbg_bin, cli_args):
    rel_cmd = [rel_bin, *cli_args]
    label = " ".join(str(part) for part in cli_args)
    rel_first = run_captured(rel_cmd)
    if not rel_first.strip():
        print(f"FAIL empty stdout: {fmt_cmd(rel_cmd)}", file=sys.stderr, flush=True)
        raise SystemExit(1)
    rel_second = run_captured(rel_cmd)
    if rel_first != rel_second:
        fail_mismatch(label, "ReleaseSafe#1", rel_cmd, rel_first,
                      "ReleaseSafe#2", rel_cmd, rel_second)
    mode = "rel x2"
    if dbg_bin is not None:
        dbg_cmd = [dbg_bin, *cli_args]
        dbg_out = run_captured(dbg_cmd)
        if rel_first != dbg_out:
            fail_mismatch(label, "ReleaseSafe#1", rel_cmd, rel_first, "Debug", dbg_cmd, dbg_out)
        mode = "rel x2 + dbg"
    summary = rel_first.strip().splitlines()[-1]
    print(f"PASS [{mode}] {label} | {summary}", flush=True)


def check_help(rel_bin, dbg_bin):
    usage = run_captured([rel_bin])
    assert usage.startswith("zakura-zig ") and "PEER is a loopback port" in usage
    for binary in (rel_bin, dbg_bin):
        for args in ([], ["-h"], ["--help"]):
            assert run_captured([binary, *args]) == usage
    print("PASS help output in Debug and ReleaseSafe", flush=True)


def smoke_commands():
    return tuple(
        cmd for seed in SMOKE_SEEDS for cmd in (
            ("simulate", seed, "4"),
            ("powercut", seed, "64"),
            ("proptest", seed, "8", "all"),
            ("chaos", seed, "4"),
            ("swarm", seed, "4"),
            ("propagate", seed, "4"),
        )
    )


def long_commands():
    return (
        ("proptest", LONG_SEED, LONG_CASES, "all"),
        ("chaos", LONG_SEED, LONG_CASES),
        ("swarm", LONG_SEED, LONG_CASES),
        ("propagate", LONG_SEED, LONG_CASES),
        ("simulate", LONG_SEED, LONG_CASES),
    )


def python_module(module, *args):
    return [sys.executable, "-B", "-m", f"tools.{module}", *args]


def socket_commands(rel_bin):
    return tuple(
        python_module(module, "--bin", rel_bin, *extra)
        for module, variants in SOCKET_SUITES
        for extra in variants
    )


def stock_commands(rel_bin, stock_bin):
    base = python_module("interop.stock", "--zakurad", stock_bin, "--bin", rel_bin)
    return tuple([*base, *flags] for flags in STOCK_MODES)


def run_builds(jobs):
    if not ZIG.is_file():
        print(f"FAIL missing zig wrapper: {ZIG}", file=sys.stderr, flush=True)
        raise SystemExit(1)
    LAB.mkdir(exist_ok=True)
    jflag = f"-j{jobs}"
    print("\n=== Build Check & Binaries ===", flush=True)
    run_checked([ZIG, "build", "check", "--summary", "all", "-Doptimize=ReleaseSafe", jflag])
    run_checked([ZIG, "build", "-p", RELEASE_PREFIX, "-Doptimize=ReleaseSafe", jflag])
    run_checked([ZIG, "build", "-p", DEBUG_PREFIX, "-Doptimize=Debug", jflag])
    rel_bin = RELEASE_PREFIX / "bin/zakura-zig"
    dbg_bin = DEBUG_PREFIX / "bin/zakura-zig"
    for binary in (rel_bin, dbg_bin):
        if not binary.is_file():
            print(f"FAIL expected built binary missing: {binary}", file=sys.stderr, flush=True)
            raise SystemExit(1)
    print("\n=== Stack Frame Check (x86_64 Linux Debug) ===", flush=True)
    machine = platform.machine()
    if sys.platform == "linux" and machine in ("x86_64", "amd64"):
        run_checked(python_module("lint.stack_check", dbg_bin))
        debug_tests = DEBUG_PREFIX / "tests"
        run_checked([ZIG, "test", "src/tests.zig", "-O", "Debug", jflag, "--test-no-exec",
                     f"-femit-bin={debug_tests}"])
        run_checked(python_module("lint.stack_check", "--tests", debug_tests))
    else:
        print(f"SKIP stack_check.py ({sys.platform}/{machine} is not x86_64 Linux)", flush=True)
    return rel_bin, dbg_bin


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Repeatable verification driver for zakura-zig (offline by default).",
        epilog=(
            "Default offline run: zig build check (ReleaseSafe), build ReleaseSafe + Debug "
            "under .lab/, stack_check.py on x86_64 Linux Debug, and deterministic smoke "
            "comparisons (2x ReleaseSafe vs Debug, seeds 1 and 2^64-2)."
        ),
    )
    parser.add_argument("--long", action="store_true",
                        help="add 2x ReleaseSafe 65536-case checks (proptest all, chaos, swarm, "
                             "propagate, simulate), Mainnet replay to height 1200 and journal cuts")
    parser.add_argument("--sockets", action="store_true",
                        help="run private loopback suites in tools/tests (no public peers)")
    parser.add_argument("--stock", type=Path, metavar="PATH",
                        help="with --sockets, run disposable tools.interop.stock modes against "
                             "stock zakurad at PATH")
    parser.add_argument("--payments", type=Path, metavar="DIR",
                        help="with --stock, bridge two stock nodes using the saved private "
                             "prefix-1800 and payment-proof-set in DIR")
    parser.add_argument("-j", "--jobs", type=int, default=DEFAULT_JOBS, metavar="N",
                        help=f"zig build parallelism (1..{MAX_JOBS}, default {DEFAULT_JOBS})")
    args = parser.parse_args(argv)
    if not (1 <= args.jobs <= MAX_JOBS):
        parser.error(f"--jobs must be between 1 and {MAX_JOBS}")
    if args.stock is not None:
        if not args.sockets:
            parser.error("--stock requires --sockets")
        try:
            stock = args.stock.resolve(strict=True)
        except OSError as exc:
            parser.error(f"--stock path invalid: {exc}")
        if not (stock.is_file() and os.access(stock, os.X_OK)):
            parser.error(f"--stock is not an executable file: {stock}")
        args.stock = stock
    if args.payments is not None:
        if args.stock is None:
            parser.error("--payments requires --stock")
        args.payments = args.payments.resolve()
        for part in ("prefix-1800/chain.json", "payment-proof-set/proved.txt"):
            if not (args.payments / part).is_file():
                parser.error(f"missing recorded private fixture {args.payments / part}")
    return args


def main(argv=None):
    args = parse_args(argv)
    started = time.monotonic()
    rel_bin, dbg_bin = run_builds(args.jobs)
    if not __debug__:
        raise RuntimeError("Run without -O so validation checks remain enabled")
    run_checked(python_module("audit.count_prefix", "--through", "1200"))
    if not args.sockets:
        run_checked(python_module("tests.node.mainnet_audit_test"))
    print("\n=== Deterministic Smoke Comparisons (ReleaseSafe x2 vs Debug) ===", flush=True)
    check_help(rel_bin, dbg_bin)
    for cli_args in smoke_commands():
        compare_deterministic(rel_bin, dbg_bin, cli_args)
    if args.long:
        print("\n=== Long Deterministic Comparisons (ReleaseSafe x2, 65536 cases) ===", flush=True)
        # Each pair runs in order. Separate suites use distinct processes and no shared state.
        with ThreadPoolExecutor(max_workers=min(args.jobs, 4)) as pool:
            jobs = [pool.submit(compare_deterministic, rel_bin, None, cmd)
                    for cmd in long_commands()]
            for job in jobs:
                job.result()
        replay = python_module("tests.node.early_history_test",
                  "--bin", rel_bin, "--group", "128")
        if args.sockets:
            replay.append("--sockets")
        run_checked(replay)
        cuts = python_module("tests.node.recovery_test", "--bin", rel_bin)
        if args.sockets:
            cuts.append("--sockets")
        run_checked(cuts)
    if args.sockets:
        print("\n=== Private Loopback Socket Suites ===", flush=True)
        for cmd in socket_commands(rel_bin):
            run_checked(cmd)
        if args.stock is not None:
            print("\n=== Stock Zakura Disposable Interop Modes ===", flush=True)
            for cmd in stock_commands(rel_bin, args.stock):
                run_checked(cmd)
            run_checked(python_module("interop.stock_work_test",
                         "--bin", rel_bin, "--zakurad", args.stock))
            for flags in ((), ("--quic",)):
                run_checked(python_module("interop.pq_test",
                             "--bin", rel_bin, "--zakurad", args.stock, *flags))
            if args.payments is not None:
                run_checked(python_module("interop.stock_bridge_test",
                             "--bin", rel_bin, "--zakurad", args.stock,
                             "--payments", args.payments, "--count", "16"))
    print(f"\nALL CHECKS PASSED ({time.monotonic() - started:.1f}s)", flush=True)


if __name__ == "__main__":
    main()
