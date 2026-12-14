#!/usr/bin/env python3
"""Differential consensus fuzzer: Ziggura vs Rust Zakura (strictly read-only).

Runs deterministic seeded single-bit, structural, boundary, and epoch/height
mutations on real Mainnet and NU7 blocks (`fixtures/main-400.bin`,
`src/testdata/mainnet/main-*.bin`, and `fixtures/nu7.zref`) against BOTH:
  - Ziggura (`ziggura inspect mainnet <HEIGHT> <PATH>`, ReleaseSafe)
  - Rust Zakura (`zakura-chain` + `zakura-header-chain` read-only oracle built
    into `.lab/diff-target` via `CARGO_TARGET_DIR`)

Asserts:
  1. Zero crashes, panics, or non-clean exits in Ziggura ReleaseSafe.
  2. 100% agreement between Ziggura and Zakura on ACCEPT vs REJECT verdicts.
  3. 100% exact block hash and transaction count equality on every accepted block.

Cleanly skips (exit 0) when the sibling Rust `zakura` repository is absent
unless `--require-zakura` is passed. Never writes to the `zakura` repository.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / ".lab"
ZIG = ROOT / "tools/zig"
ORACLE_SRC = Path(__file__).resolve().parent / "zakura_oracle.rs"
ORACLE_WORK = LAB / "diff-oracle"
ORACLE_TARGET = LAB / "diff-target"

MAINNET_HEADER_BYTES = 1487
MAX_BLOCK_BYTES = 2_000_000

INSPECT_HASH_RE = re.compile(r"^mainnet height (\d+)\s+([0-9a-f]{64})$", re.MULTILINE)
INSPECT_TX_RE = re.compile(r"^(\d+) transactions,", re.MULTILINE)

PANIC_MARKERS = (
    "panic:",
    "reached unreachable code",
    "integer overflow",
    "index out of bounds",
    "Segmentation fault",
    "Aborted",
)


@dataclass(frozen=True)
class CorpusBlock:
    name: str
    height: int
    raw: bytes


@dataclass(frozen=True)
class TestCase:
    case_id: int
    category: str
    label: str
    height: int
    path: Path


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    block_hash: str
    tx_count: int
    detail: str
    crashed: bool = False


def find_zakura_repo(explicit: Path | None) -> Path | None:
    candidates = []
    if explicit is not None:
        candidates.append(explicit)
    else:
        candidates.extend([
            ROOT.parent / "zakura",
            Path("/home/ryqford/dev/zcash/zakura"),
        ])
    for cand in candidates:
        resolved = cand.resolve()
        if (resolved / "crates/zakura-chain/Cargo.toml").is_file() and (
            resolved / "crates/zakura-header-chain/Cargo.toml"
        ).is_file():
            return resolved
    return None


def find_cargo() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    home_cargo = Path.home() / ".cargo/bin/cargo"
    if home_cargo.is_file() and os.access(home_cargo, os.X_OK):
        return str(home_cargo)
    return None


def ensure_ziggura_bin(explicit: Path | None, jobs: int) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        if not resolved.is_file():
            raise SystemExit(f"FAIL: --bin not found: {resolved}")
        return resolved
    for cand in (LAB / "check-release/bin/ziggura", ROOT / "zig-out/bin/ziggura"):
        if cand.is_file():
            return cand
    out_prefix = LAB / "diff-ziggura"
    cmd = [str(ZIG), "build", "-p", str(out_prefix), "-Doptimize=ReleaseSafe", f"-j{jobs}"]
    print(f"$ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: could not build ziggura (exit {proc.returncode})")
    built = out_prefix / "bin/ziggura"
    if not built.is_file():
        raise SystemExit(f"FAIL: built ziggura missing at {built}")
    return built


def build_zakura_oracle(zakura_repo: Path, cargo: str) -> Path:
    ORACLE_WORK.mkdir(parents=True, exist_ok=True)
    ORACLE_TARGET.mkdir(parents=True, exist_ok=True)
    src_dir = ORACLE_WORK / "src"
    src_dir.mkdir(exist_ok=True)

    # Strictly read-only path dependencies against zakura_repo.
    cargo_toml = f"""[workspace]

[package]
name = "zakura-diff-oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
chrono = {{ version = "0.4", default-features = false, features = ["std"] }}
zakura-chain = {{ path = "{(zakura_repo / "crates/zakura-chain").as_posix()}" }}
zakura-header-chain = {{ path = "{(zakura_repo / "crates/zakura-header-chain").as_posix()}" }}
"""
    toml_path = ORACLE_WORK / "Cargo.toml"
    if not toml_path.is_file() or toml_path.read_text() != cargo_toml:
        toml_path.write_text(cargo_toml)

    main_rs = src_dir / "main.rs"
    desired_rs = ORACLE_SRC.read_text()
    if not main_rs.is_file() or main_rs.read_text() != desired_rs:
        main_rs.write_text(desired_rs)

    # Copy Zakura's Cargo.lock locally (never mutating zakura_repo) so offline builds
    # reuse the exact pinned dependency graph.
    lock_src = zakura_repo / "Cargo.lock"
    lock_dst = ORACLE_WORK / "Cargo.lock"
    if lock_src.is_file() and not lock_dst.is_file():
        shutil.copy2(lock_src, lock_dst)

    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(ORACLE_TARGET)
    cargo_bin_dir = str(Path(cargo).parent)
    if cargo_bin_dir not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = cargo_bin_dir + os.pathsep + env.get("PATH", "")

    cmd = [cargo, "build", "--release", "--offline", "--manifest-path", str(toml_path)]
    print(f"$ CARGO_TARGET_DIR={ORACLE_TARGET} {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: building zakura-diff-oracle failed (exit {proc.returncode})")

    oracle_bin = ORACLE_TARGET / "release/zakura-diff-oracle"
    if not oracle_bin.is_file():
        raise SystemExit(f"FAIL: zakura-diff-oracle binary missing at {oracle_bin}")
    return oracle_bin


def load_main_400(rng: random.Random, sample_count: int) -> list[CorpusBlock]:
    data = (ROOT / "fixtures/main-400.bin").read_bytes()
    blocks: list[bytes] = []
    pos = 0
    while pos < len(data):
        (length,) = struct.unpack_from("<I", data, pos)
        pos += 4
        blocks.append(data[pos : pos + length])
        pos += length
    assert len(blocks) == 400 and pos == len(data)

    pinned = [1, 2, 16, 17, 127, 128, 129, 256, 384, 396, 397, 400]
    chosen = set(pinned)
    while len(chosen) < min(400, len(pinned) + sample_count):
        chosen.add(rng.randint(1, 400))
    return [
        CorpusBlock(f"main400-h{h}", h, blocks[h - 1])
        for h in sorted(chosen)
    ]


def load_testdata_mainnet() -> list[CorpusBlock]:
    out: list[CorpusBlock] = []
    td = ROOT / "src/testdata/mainnet"
    for p in sorted(td.glob("main-*.bin")):
        m = re.fullmatch(r"main-(\d+)\.bin", p.name)
        if not m:
            continue
        h = int(m.group(1))
        out.append(CorpusBlock(p.stem, h, p.read_bytes()))
    return out


def load_nu7_zref(rng: random.Random, sample_count: int) -> list[CorpusBlock]:
    zref = ROOT / "fixtures/nu7.zref"
    if not zref.is_file():
        return []
    data = zref.read_bytes()
    assert data[:8] == b"ZREF0001"
    first, count, coins, anchors = struct.unpack_from("<IIII", data, 8)
    pos = 24
    for _ in range(coins):
        # id(32) + index(4) + amount(8) + height(4) + flag(1) + script_len(4)
        (script_len,) = struct.unpack_from("<I", data, pos + 49)
        pos += 53 + script_len
    pos += anchors * 37
    for _ in range(3):
        (tree_len,) = struct.unpack_from("<I", data, pos)
        pos += 4 + tree_len

    records: list[tuple[int, bytes]] = []
    for _ in range(count):
        h, length = struct.unpack_from("<II", data, pos)
        body = data[pos + 248 : pos + 248 + length]
        records.append((h, body))
        pos += 248 + length
    assert pos == len(data) and len(records) == count

    pinned_heights = {
        first,
        3_543_404,  # last NU6.3 block
        3_543_405,  # NU7 activation block
        3_543_406,
        3_543_500,
        first + count - 1,
    }
    by_h = {h: b for h, b in records}
    selected = [h for h in sorted(pinned_heights) if h in by_h]
    extra_pool = [h for h, _ in records if h not in pinned_heights]
    rng.shuffle(extra_pool)
    selected.extend(extra_pool[:sample_count])
    return [CorpusBlock(f"nu7-h{h}", h, by_h[h]) for h in sorted(set(selected))]


def write_case(tmpdir: Path, cases: list[TestCase], cat: str, label: str, height: int, raw: bytes):
    cid = len(cases)
    path = tmpdir / f"case_{cid:05d}.bin"
    path.write_bytes(raw)
    cases.append(TestCase(cid, cat, label, height, path))


def generate_cases(
    corpus: list[CorpusBlock],
    rng: random.Random,
    mutations: int,
    tmpdir: Path,
) -> list[TestCase]:
    cases: list[TestCase] = []

    # 1) Unmodified valid baseline blocks across every Zcash epoch (Genesis..NU7).
    for blk in corpus:
        write_case(tmpdir, cases, "baseline_valid", blk.name, blk.height, blk.raw)

    # 2) Height-mismatch / epoch-boundary probes (valid PoW & Merkle root, wrong height!).
    epoch_probes = [
        (0, 1),
        (1, 0),
        (1, 2),
        (128, 127),
        (347_500, 347_499),
        (419_200, 419_199),
        (1_046_400, 1_046_399),
        (1_687_106, 1_687_103),
        (3_543_338, 3_543_405),
        (3_543_405, 3_543_404),
        (3_543_405, 3_543_406),
        (3_543_691, 3_543_404),
    ]
    by_height = {b.height: b for b in corpus}
    for real_h, wrong_h in epoch_probes:
        if real_h in by_height:
            blk = by_height[real_h]
            write_case(
                tmpdir, cases, "height_epoch_mismatch",
                f"{blk.name}@h{wrong_h}", wrong_h, blk.raw,
            )

    # 3) Explicit header/boundary edge mutations on representative blocks (Sprout, Sapling, NU5, NU7).
    reps = [
        by_height[h]
        for h in (0, 1, 396, 419_200, 1_687_106, 3_543_405, 3_543_691)
        if h in by_height
    ]
    for blk in reps:
        # Header version boundaries: 0, 3, 0x80000004 (sign bit set), 0xffffffff
        for bad_ver in (0, 3, 0x8000_0004, 0xFFFF_FFFF):
            mut = bytearray(blk.raw)
            struct.pack_into("<I", mut, 0, bad_ver)
            write_case(tmpdir, cases, "boundary_version", f"{blk.name}:v={bad_ver:#x}", blk.height, bytes(mut))

        # Compact target (nBits) boundaries: 0, negative sign bit, overflow, easier than PoWLimit
        for bad_bits in (0x0000_0000, 0x1D80_0000, 0x1F08_0000, 0x2000_FFFF, 0xFF00_0001):
            mut = bytearray(blk.raw)
            struct.pack_into("<I", mut, 104, bad_bits)
            write_case(tmpdir, cases, "boundary_nbits", f"{blk.name}:bits={bad_bits:#x}", blk.height, bytes(mut))

        # Regtest 36-byte solution downgrade attempt on Mainnet
        downgrade = blk.raw[:140] + bytes([36]) + (b"\x00" * 36) + blk.raw[MAINNET_HEADER_BYTES:]
        write_case(tmpdir, cases, "boundary_solution", f"{blk.name}:sol36", blk.height, downgrade)

        # Truncation boundaries
        for cut in (0, 4, 139, 140, 1486, 1487, 1488, len(blk.raw) - 1):
            if cut < len(blk.raw):
                write_case(tmpdir, cases, "structural_trunc", f"{blk.name}:cut={cut}", blk.height, blk.raw[:cut])

        # Trailing bytes
        write_case(tmpdir, cases, "structural_trailing", f"{blk.name}+1B", blk.height, blk.raw + b"\x00")
        write_case(tmpdir, cases, "structural_trailing", f"{blk.name}+16B", blk.height, blk.raw + b"\xAB" * 16)

        # Empty block (tx_count = 0)
        empty = blk.raw[:MAINNET_HEADER_BYTES] + b"\x00"
        write_case(tmpdir, cases, "structural_empty_tx", f"{blk.name}:tx0", blk.height, empty)

    # Oversized block (> 2,000,000 bytes)
    if reps:
        oversize = reps[0].raw + (b"\x00" * (MAX_BLOCK_BYTES + 1 - len(reps[0].raw)))
        write_case(tmpdir, cases, "boundary_oversize", f"{reps[0].name}:2MB+1", reps[0].height, oversize)

    # Raw Sapling tx fixture fed as block (and mutated) must be rejected cleanly by both.
    sapling_tx = ROOT / "src/testdata/mainnet/sapling-1694863-6.bin"
    if sapling_tx.is_file():
        tx_raw = sapling_tx.read_bytes()
        write_case(tmpdir, cases, "structural_nonblock", "sapling-tx-as-block", 1_694_863, tx_raw)
        mut = bytearray(tx_raw)
        mut[0] ^= 0x01
        write_case(tmpdir, cases, "structural_nonblock", "sapling-tx-mutated", 1_694_863, bytes(mut))

    # 4) Seeded random single-bit & structural mutations across the full corpus.
    for m in range(mutations):
        blk = corpus[rng.randrange(len(corpus))]
        raw = blk.raw
        roll = rng.randrange(100)
        if roll < 35:
            # Single-bit flip in header (0..1487)
            pos = rng.randrange(MAINNET_HEADER_BYTES)
            bit = 1 << rng.randrange(8)
            mut = bytearray(raw)
            mut[pos] ^= bit
            write_case(tmpdir, cases, "bitflip_header", f"{blk.name}@h[{pos}]^{bit:#x}", blk.height, bytes(mut))
        elif roll < 70:
            # Single-bit flip in transactions body
            pos = MAINNET_HEADER_BYTES + rng.randrange(len(raw) - MAINNET_HEADER_BYTES)
            bit = 1 << rng.randrange(8)
            mut = bytearray(raw)
            mut[pos] ^= bit
            write_case(tmpdir, cases, "bitflip_tx", f"{blk.name}@b[{pos}]^{bit:#x}", blk.height, bytes(mut))
        elif roll < 85:
            # Random truncation inside header or tx payload
            cut = rng.randrange(1, len(raw))
            write_case(tmpdir, cases, "rand_trunc", f"{blk.name}:cut={cut}", blk.height, raw[:cut])
        elif roll < 93:
            # Random splice / byte overwrite (2..16 bytes)
            mut = bytearray(raw)
            span = rng.randint(2, min(16, len(mut)))
            pos = rng.randrange(len(mut) - span + 1)
            for k in range(span):
                mut[pos + k] = rng.randrange(256)
            write_case(tmpdir, cases, "rand_splice", f"{blk.name}:splice@{pos}+{span}", blk.height, bytes(mut))
        else:
            # Random height mismatch on a valid block
            delta = rng.choice([-1000, -1, 1, 1000])
            bad_h = max(0, blk.height + delta)
            if bad_h == blk.height:
                bad_h = blk.height + 1
            write_case(tmpdir, cases, "rand_height", f"{blk.name}@h{bad_h}", bad_h, raw)

    return cases


def run_ziggura_one(ziggura_bin: Path, tc: TestCase) -> Verdict:
    cmd = [str(ziggura_bin), "inspect", "mainnet", str(tc.height), str(tc.path)]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False, timeout=30)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode < 0 or any(marker in combined for marker in PANIC_MARKERS):
        return Verdict(False, "-", 0, f"CRASH(rc={proc.returncode}): {combined.strip()[:200]}", crashed=True)
    if proc.returncode == 0:
        hm = INSPECT_HASH_RE.search(proc.stdout)
        tm = INSPECT_TX_RE.search(proc.stdout)
        if not hm or not tm:
            return Verdict(False, "-", 0, f"UNPARSED_OK: {proc.stdout.strip()[:200]}", crashed=True)
        return Verdict(True, hm.group(2), int(tm.group(1)), "ok")
    detail = (proc.stderr or proc.stdout).strip().splitlines()
    return Verdict(False, "-", 0, detail[-1] if detail else f"rc={proc.returncode}")


def run_zakura_batch(oracle_bin: Path, cases: list[TestCase]) -> list[Verdict]:
    payload = "".join(f"{tc.height}\t{tc.path}\n" for tc in cases)
    proc = subprocess.run(
        [str(oracle_bin)],
        input=payload,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"FAIL: zakura-diff-oracle crashed (exit {proc.returncode}):\n{proc.stderr}"
        )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != len(cases):
        raise SystemExit(
            f"FAIL: zakura-diff-oracle returned {len(lines)} lines for {len(cases)} cases"
        )
    verdicts: list[Verdict] = []
    for ln in lines:
        status, h, txc, reason = ln.split("\t", 3)
        verdicts.append(Verdict(status == "OK", h, int(txc), reason))
    return verdicts


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Differential consensus fuzzer: Ziggura vs Rust Zakura.")
    p.add_argument("--seed", type=lambda s: int(s, 0), default=0x5A16_602A, help="PRNG seed (dec or 0x hex)")
    p.add_argument("--mutations", type=int, default=600, help="Number of seeded random mutations")
    p.add_argument("--jobs", type=int, default=4, help="Parallel worker threads for ziggura inspect")
    p.add_argument("--bin", type=Path, default=None, help="Path to ReleaseSafe ziggura binary")
    p.add_argument("--zakura", type=Path, default=None, help="Path to read-only Rust zakura repo")
    p.add_argument("--require-zakura", action="store_true", help="Fail instead of skipping if zakura is absent")
    p.add_argument("--ziggura-only", action="store_true", help="Run zero-panic mutation fuzzing on ziggura only")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    started = time.monotonic()

    zakura_repo: Path | None = None
    cargo: str | None = None
    if not args.ziggura_only:
        zakura_repo = find_zakura_repo(args.zakura)
        if zakura_repo is None:
            msg = "SKIP: Rust zakura repo not found (pass --zakura PATH or --ziggura-only)"
            if args.require_zakura:
                raise SystemExit(f"FAIL: {msg}")
            print(msg, flush=True)
            return 0
        cargo = find_cargo()
        if cargo is None:
            msg = "SKIP: cargo toolchain not found in PATH or ~/.cargo/bin"
            if args.require_zakura:
                raise SystemExit(f"FAIL: {msg}")
            print(msg, flush=True)
            return 0

    ziggura_bin = ensure_ziggura_bin(args.bin, args.jobs)
    oracle_bin = build_zakura_oracle(zakura_repo, cargo) if zakura_repo and cargo else None

    rng = random.Random(args.seed)
    corpus: list[CorpusBlock] = []
    corpus.extend(load_testdata_mainnet())
    corpus.extend(load_main_400(rng, sample_count=20))
    corpus.extend(load_nu7_zref(rng, sample_count=16))
    # Deduplicate by height while keeping deterministic order.
    seen_h: set[int] = set()
    unique_corpus: list[CorpusBlock] = []
    for blk in corpus:
        if blk.height not in seen_h:
            seen_h.add(blk.height)
            unique_corpus.append(blk)

    with tempfile.TemporaryDirectory(prefix="ziggura-diff-") as td:
        cases = generate_cases(unique_corpus, rng, args.mutations, Path(td))

        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            zig_verdicts = list(pool.map(lambda tc: run_ziggura_one(ziggura_bin, tc), cases))

        zak_verdicts = run_zakura_batch(oracle_bin, cases) if oracle_bin else None

    crashes = 0
    discrepancies = 0
    accepted = 0
    rejected = 0
    by_cat: dict[str, int] = {}

    for i, tc in enumerate(cases):
        by_cat[tc.category] = by_cat.get(tc.category, 0) + 1
        zv = zig_verdicts[i]
        if zv.crashed:
            crashes += 1
            print(f"CRASH [{tc.category}] {tc.label}: {zv.detail}", file=sys.stderr)
        if zv.accepted:
            accepted += 1
        else:
            rejected += 1
        if tc.category == "baseline_valid" and not zv.accepted:
            discrepancies += 1
            print(f"DISCREPANCY baseline rejected by ziggura: {tc.label} ({zv.detail})", file=sys.stderr)

        if zak_verdicts is not None:
            rv = zak_verdicts[i]
            if zv.accepted != rv.accepted:
                discrepancies += 1
                print(
                    f"DISCREPANCY [{tc.category}] {tc.label} (h={tc.height}): "
                    f"ziggura={zv.accepted}({zv.detail}) vs zakura={rv.accepted}({rv.detail})",
                    file=sys.stderr,
                )
            elif zv.accepted and (zv.block_hash != rv.block_hash or zv.tx_count != rv.tx_count):
                discrepancies += 1
                print(
                    f"HASH/TX MISMATCH [{tc.category}] {tc.label}: "
                    f"ziggura=({zv.block_hash},{zv.tx_count}) vs zakura=({rv.block_hash},{rv.tx_count})",
                    file=sys.stderr,
                )

    elapsed = time.monotonic() - started
    total = len(cases)
    agreed = total - discrepancies
    print(f"\n=== Differential Consensus Summary (seed={args.seed:#x}, {elapsed:.2f}s) ===", flush=True)
    print(f"Corpus blocks: {len(unique_corpus)} (Mainnet Genesis..NU7)", flush=True)
    print(f"Total cases:   {total} (accepted={accepted}, rejected={rejected})", flush=True)
    for cat in sorted(by_cat):
        print(f"  - {cat}: {by_cat[cat]}", flush=True)
    if zak_verdicts is not None:
        print(f"Oracle:        Rust Zakura ({zakura_repo}, read-only)", flush=True)
        print(f"Agreement:     {agreed}/{total} (discrepancies={discrepancies}, ziggura_crashes={crashes})", flush=True)
    else:
        print(f"Mode:          ziggura-only (ziggura_crashes={crashes}, baseline_failures={discrepancies})", flush=True)

    if crashes > 0 or discrepancies > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
