#!/usr/bin/env python3
"""Seeded Zig <-> Rust differential fuzzer for NU9 v7 Ironwood delivery bundles.

Generates deterministic, seeded test cases spanning:
  - Valid v7 Variant 0 (no delivery) and Variant 2 (Ironwood delivery) bundles across
    boundary deliveryLen values {1, 252, 253, 499, 500, 501, 1088, 1120, 1188, 2048} and varied
    action counts (with Ironwood-only and Transparent/PQ+Ironwood shapes), including:
      * Valid ZKR1 registration payloads (1,188 B, FIPS 203 ML-KEM-768 modulus < 3,329)
      * Prefix-free Payment Discovery payloads (1,120 B)
      * Invalid ZKR1 headers/lengths and invalid FIPS 203 moduli (>= 3,329) inside valid
        wire delivery bundles
      * Arbitrary opaque payloads
  - Negative / mutated cases:
      * deliveryLen == 0, deliveryLen == 2049, non-canonical compactSize deliveryLen
      * Truncated delivery slices, trailing bytes (bundle-level and tx-level)
      * Mismatched vDelivery entry counts (too few / too many / zero actions)
      * Flipped bits in delivery bytes (asserting digest & txid sensitivity + agreement)
      * Variant/branch/coinbase/auth/proof/sighash/flag/balance mutations
      * Random single-bit flips and structural splices anywhere in the raw wire bytes

Feeds the exact same wire bytes into BOTH:
  - Ziggura Zig oracle (`tools/fuzz/nu9_zig_oracle.zig` via `tools/zig build nu9-diff-oracle`)
  - Rust oracle (`crates/regtest/src/bin/nu9_diff_oracle.rs` in `ironwood-pki-pir`)

Asserts 100% agreement on:
  (decode_ok, bundle_variant, delivery_len, ironwood_delivery_digest, txid,
   zip317_rev4_logical_actions, conventional_fee)
and asserts deterministic PKI (`ZKR1`) and Discovery (`1,120 B`) extraction counts.
"""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / ".lab"
ZIG = ROOT / "tools/zig"

HEADER_WORD = 0x8000_0007
VERSION_GROUP_ID = 0x8787_A320
NU8_BRANCH_ID = 0x42E1_3092
NU9_BRANCH_ID = 0x3D9F_4C21
MAX_DELIVERY_LEN = 2048
HALO2_PROOF_BASE = 2720
HALO2_PROOF_PER_ACTION = 2272
ML_KEM_MODULUS_Q = 3329
REGISTRATION_MAGIC = b"ZKR1"
REGISTRATION_ACTION_BYTES = 1188
DISCOVERY_ACTION_BYTES = 1120

BOUNDARY_DELIVERY_LENS = (1, 252, 253, 499, 500, 501, 1088, 1120, 1188, 2048)
REQUIRED_BOUNDARY_LENS = (1, 499, 500, 501, 1088, 1120, 1188, 2048)

PANIC_MARKERS = (
    "panic:",
    "reached unreachable code",
    "integer overflow",
    "index out of bounds",
    "Segmentation fault",
    "Aborted",
    "panicked at",
)


@dataclass(frozen=True)
class CaseSpec:
    case_id: int
    category: str
    label: str
    path: Path
    raw_len: int
    expected_ok: bool | None
    expected_counts: tuple[int, int, int, int, int] | None
    sensitivity_base_id: int | None = None


@dataclass(frozen=True)
class ZigVerdict:
    decode_ok: bool
    bundle_variant: str
    delivery_len: int
    delivery_digest: str
    txid: str
    logical_actions: int
    conventional_fee: int
    reason: str


@dataclass(frozen=True)
class RustVerdict:
    decode_ok: bool
    bundle_variant: str
    delivery_len: int
    delivery_digest: str
    txid: str
    logical_actions: int
    conventional_fee: int
    pki_valid: int
    pki_malformed: int
    pki_ignored: int
    disc_valid: int
    disc_ignored: int
    reason: str


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"negative compact_size: {n}")
    if n <= 252:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFF_FFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def bundle_entry(bundle_type: int, variant: int, body: bytes) -> bytes:
    return compact_size(bundle_type) + compact_size(variant) + compact_size(len(body)) + body


def pack_ml_kem_coeffs(coeffs: list[int], rho: bytes) -> bytes:
    assert len(coeffs) == 768
    assert len(rho) == 32
    out = bytearray(1184)
    for i in range(384):
        c0 = coeffs[2 * i]
        c1 = coeffs[2 * i + 1]
        out[3 * i] = c0 & 0xFF
        out[3 * i + 1] = ((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)
        out[3 * i + 2] = (c1 >> 4) & 0xFF
    out[1152:1184] = rho
    return bytes(out)


def is_valid_fips203_ek(key_bytes: bytes) -> bool:
    if len(key_bytes) != 1184:
        return False
    for i in range(384):
        b0 = key_bytes[3 * i]
        b1 = key_bytes[3 * i + 1]
        b2 = key_bytes[3 * i + 2]
        c0 = b0 | ((b1 & 0x0F) << 8)
        c1 = (b1 >> 4) | (b2 << 4)
        if c0 >= ML_KEM_MODULUS_Q or c1 >= ML_KEM_MODULUS_Q:
            return False
    return True


def expected_payload_counts(entries: list[bytes]) -> tuple[int, int, int, int, int]:
    pki_valid = 0
    pki_malformed = 0
    pki_ignored = 0
    disc_valid = 0
    disc_ignored = 0
    for entry in entries:
        if len(entry) < 4 or entry[:4] != REGISTRATION_MAGIC:
            pki_ignored += 1
        elif len(entry) != REGISTRATION_ACTION_BYTES:
            pki_malformed += 1
        elif is_valid_fips203_ek(entry[4:]):
            pki_valid += 1
        else:
            pki_malformed += 1

        if len(entry) == DISCOVERY_ACTION_BYTES:
            disc_valid += 1
        else:
            disc_ignored += 1
    return (pki_valid, pki_malformed, pki_ignored, disc_valid, disc_ignored)


def make_valid_zkr1(rng: random.Random, edge_coeffs: bool = False) -> bytes:
    if edge_coeffs:
        coeffs = [0 if i % 2 == 0 else ML_KEM_MODULUS_Q - 1 for i in range(768)]
        coeffs[rng.randrange(768)] = rng.randrange(ML_KEM_MODULUS_Q)
    else:
        coeffs = [rng.randrange(ML_KEM_MODULUS_Q) for _ in range(768)]
    rho = rng.randbytes(32)
    return REGISTRATION_MAGIC + pack_ml_kem_coeffs(coeffs, rho)


def make_bad_modulus_zkr1(
    rng: random.Random,
    coeff_idx: int | None = None,
    bad_val: int | None = None,
) -> bytes:
    coeffs = [rng.randrange(ML_KEM_MODULUS_Q) for _ in range(768)]
    idx = rng.randrange(768) if coeff_idx is None else coeff_idx
    val = rng.randint(ML_KEM_MODULUS_Q, 4095) if bad_val is None else bad_val
    coeffs[idx] = val
    rho = rng.randbytes(32)
    return REGISTRATION_MAGIC + pack_ml_kem_coeffs(coeffs, rho)


def make_discovery_payload(rng: random.Random, allow_zkr1_prefix: bool = False) -> bytes:
    raw = bytearray(rng.randbytes(DISCOVERY_ACTION_BYTES))
    if not allow_zkr1_prefix and bytes(raw[:4]) == REGISTRATION_MAGIC:
        raw[0] ^= 0x01
    return bytes(raw)


def make_opaque_payload(rng: random.Random, length: int, prefix: bytes = b"") -> bytes:
    if length == 0:
        return b""
    raw = bytearray(rng.randbytes(length))
    if prefix:
        take = min(len(prefix), length)
        raw[:take] = prefix[:take]
    elif length >= 4 and bytes(raw[:4]) == REGISTRATION_MAGIC:
        raw[0] ^= 0x01
    return bytes(raw)


def build_transparent_bundles(
    rng: random.Random,
    leg_in: int,
    leg_out: int,
    pq_in: int,
    pq_out: int,
    out_value_each: int = 500,
) -> tuple[bytes, bytes | None, int]:
    """Builds transparent (0, 0) effects and optional auth payloads."""
    eff = bytearray()
    eff.extend(compact_size(leg_in))
    for i in range(leg_in):
        h = rng.randbytes(32)
        if h == b"\x00" * 32:
            h = b"\x01" + h[1:]
        eff.extend(h)
        eff.extend(struct.pack("<II", i, 0xFFFF_FFFF))

    eff.extend(compact_size(leg_out))
    total_out = 0
    for _ in range(leg_out):
        eff.extend(struct.pack("<q", out_value_each))
        script = b"\x51"
        eff.extend(compact_size(len(script)))
        eff.extend(script)
        total_out += out_value_each

    eff.extend(compact_size(pq_in))
    for i in range(pq_in):
        h = rng.randbytes(32)
        if h == b"\x00" * 32:
            h = b"\x02" + h[1:]
        eff.extend(h)
        eff.extend(struct.pack("<II", 1000 + i, 0xFFFF_FFFF))

    eff.extend(compact_size(pq_out))
    for _ in range(pq_out):
        eff.extend(struct.pack("<QBB", out_value_each, 0, 1))
        eff.extend(rng.randbytes(32))
        total_out += out_value_each

    auth: bytes | None = None
    if leg_in + pq_in > 0:
        eff.extend(struct.pack("<I", 0))  # lock_time
        auth_buf = bytearray()
        for _ in range(leg_in):
            script_sig = rng.randbytes(rng.randint(1, 32))
            auth_buf.extend(b"\x01\x00")
            auth_buf.extend(compact_size(len(script_sig)))
            auth_buf.extend(script_sig)
        for _ in range(pq_in):
            script_sig = rng.randbytes(rng.randint(1, 64))
            auth_buf.extend(b"\x01\x00")
            auth_buf.extend(compact_size(len(script_sig)))
            auth_buf.extend(script_sig)
        auth = bytes(auth_buf)

    return bytes(eff), auth, total_out


def build_v7_tx(
    rng: random.Random,
    *,
    branch: int = NU9_BRANCH_ID,
    expiry: int = 200,
    variant: int = 2,
    action_count: int = 1,
    flags: int = 0x03,
    entries: list[bytes] | None = None,
    delivery_len_override: int | None = None,
    delivery_len_raw: bytes | None = None,
    fee: int = 10_000,
    leg_in: int = 0,
    leg_out: int = 0,
    pq_in: int = 0,
    pq_out: int = 0,
    delta_variant_override: int | None = None,
    auth_variant_override: int | None = None,
    omit_auth: bool = False,
    proof_len_delta: int = 0,
    bad_sighash: bool = False,
    unbalanced_delta: int = 0,
    effect_tail_extra: bytes = b"",
    tx_tail_extra: bytes = b"",
    truncate_delivery: int = 0,
    is_coinbase: bool = False,
) -> tuple[bytes, int | None, int]:
    """Builds a v7 transaction and returns (raw_bytes, delivery_bytes_offset, delivery_bytes_len)."""
    out = bytearray()
    out.extend(struct.pack("<IIII", HEADER_WORD, VERSION_GROUP_ID, branch, expiry))

    has_transparent = (leg_in + leg_out + pq_in + pq_out) > 0
    tr_eff = b""
    tr_auth: bytes | None = None
    tr_out_total = 0
    if has_transparent:
        tr_eff, tr_auth, tr_out_total = build_transparent_bundles(rng, leg_in, leg_out, pq_in, pq_out)

    # Deltas map (strictly ascending bundle_type)
    deltas: list[tuple[int, int, int]] = []
    delta_var = variant if delta_variant_override is None else delta_variant_override
    if is_coinbase:
        subsidy = 100_000
        deltas.append((1, 0, subsidy))
        deltas.append((4, delta_var, -subsidy))
    else:
        tr_delta = 0
        if has_transparent:
            if leg_in + pq_in > 0:
                tr_delta = fee + 50_000
            else:
                tr_delta = -tr_out_total
        iw_delta = fee - tr_delta + unbalanced_delta
        if tr_delta != 0:
            deltas.append((0, 0, tr_delta))
        if iw_delta != 0:
            deltas.append((4, delta_var, iw_delta))
        if fee != 0:
            deltas.append((5, 0, -fee))

    out.extend(compact_size(len(deltas)))
    for btype, bvar, val in deltas:
        out.extend(compact_size(btype))
        out.extend(compact_size(bvar))
        out.extend(struct.pack("<q", val))

    # Build Ironwood effects payload
    iw_body = bytearray()
    iw_body.extend(compact_size(action_count))
    iw_body.extend(rng.randbytes(action_count * 820))
    iw_body.append(flags)

    delivery_rel_offset: int | None = None
    delivery_raw_bytes = b""
    if entries is not None or delivery_len_override is not None or delivery_len_raw is not None:
        if delivery_len_raw is not None:
            iw_body.extend(delivery_len_raw)
        elif delivery_len_override is not None:
            iw_body.extend(compact_size(delivery_len_override))
        else:
            dlen = len(entries[0]) if entries else 0
            iw_body.extend(compact_size(dlen))
        delivery_rel_offset = len(iw_body)
        if entries:
            delivery_raw_bytes = b"".join(entries)
            if truncate_delivery > 0:
                delivery_raw_bytes = delivery_raw_bytes[: max(0, len(delivery_raw_bytes) - truncate_delivery)]
            iw_body.extend(delivery_raw_bytes)
    iw_body.extend(effect_tail_extra)

    effects: list[tuple[int, int, bytes]] = []
    if has_transparent:
        effects.append((0, 0, tr_eff))
    if is_coinbase:
        cb_body = bytearray()
        cb_body.extend(struct.pack("<IQ", expiry, 100_000))
        cb_body.extend(b"\x00\x00\x00")  # 0 lockboxes, 0 data, 0 signals
        effects.append((1, 0, bytes(cb_body)))
    effects.append((4, variant, bytes(iw_body)))

    out.extend(compact_size(len(effects)))
    delivery_abs_offset: int | None = None
    for btype, bvar, body in effects:
        out.extend(compact_size(btype))
        out.extend(compact_size(bvar))
        out.extend(compact_size(len(body)))
        body_start = len(out)
        out.extend(body)
        if btype == 4 and delivery_rel_offset is not None:
            delivery_abs_offset = body_start + delivery_rel_offset

    # Build auths map
    auths: list[tuple[int, int, bytes]] = []
    if tr_auth is not None:
        auths.append((0, 0, tr_auth))
    if not omit_auth:
        auth_var = variant if auth_variant_override is None else auth_variant_override
        proof_len = max(0, HALO2_PROOF_BASE + HALO2_PROOF_PER_ACTION * max(1, action_count) + proof_len_delta)
        iw_auth = bytearray()
        iw_auth.extend(rng.randbytes(32))  # anchor
        iw_auth.extend(compact_size(proof_len))
        iw_auth.extend(rng.randbytes(proof_len))
        for sig_idx in range(action_count + 1):
            if bad_sighash and sig_idx == 0:
                iw_auth.extend(b"\x02\x00\x00")
            else:
                iw_auth.extend(b"\x01\x00")
            iw_auth.extend(rng.randbytes(64))
        auths.append((4, auth_var, bytes(iw_auth)))

    out.extend(compact_size(len(auths)))
    for btype, bvar, body in auths:
        out.extend(bundle_entry(btype, bvar, body))

    out.extend(tx_tail_extra)
    return bytes(out), delivery_abs_offset, len(delivery_raw_bytes)


def find_rust_repo(explicit: Path | None) -> Path:
    candidates = []
    if explicit is not None:
        candidates.append(explicit)
    else:
        candidates.extend([
            ROOT.parent / "ironwood-pki-pir",
            Path("/home/ryqford/dev/zcash/ironwood-pki-pir"),
        ])
    for cand in candidates:
        resolved = cand.resolve()
        if (resolved / "crates/regtest/src/bin/nu9_diff_oracle.rs").is_file():
            return resolved
    raise SystemExit("FAIL: ironwood-pki-pir repo with nu9_diff_oracle.rs not found (pass --rust-repo)")


def find_cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    home_cargo = Path.home() / ".cargo/bin/cargo"
    if home_cargo.is_file() and os.access(home_cargo, os.X_OK):
        return str(home_cargo)
    raise SystemExit("FAIL: cargo not found in PATH or ~/.cargo/bin")


def ensure_zig_oracle(explicit: Path | None, jobs: int) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        if not resolved.is_file():
            raise SystemExit(f"FAIL: --zig-oracle not found: {resolved}")
        return resolved
    out_prefix = LAB / "nu9-zig-oracle"
    cmd = [
        str(ZIG),
        "build",
        "nu9-diff-oracle",
        "-p",
        str(out_prefix),
        "-Doptimize=ReleaseSafe",
        f"-j{jobs}",
    ]
    print(f"$ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: building Zig nu9-diff-oracle failed (exit {proc.returncode})")
    built = out_prefix / "bin/nu9-diff-oracle"
    if not built.is_file():
        raise SystemExit(f"FAIL: built Zig oracle missing at {built}")
    return built


def ensure_rust_oracle(explicit: Path | None, rust_repo: Path) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        if not resolved.is_file():
            raise SystemExit(f"FAIL: --rust-oracle not found: {resolved}")
        return resolved
    cargo = find_cargo()
    env = os.environ.copy()
    cargo_dir = str(Path(cargo).parent)
    if cargo_dir not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = cargo_dir + os.pathsep + env.get("PATH", "")
    cmd = [cargo, "build", "-p", "ironwood-regtest", "--bin", "nu9_diff_oracle", "--release"]
    print(f"$ (cd {rust_repo} && {' '.join(cmd)})", flush=True)
    proc = subprocess.run(cmd, cwd=rust_repo, env=env, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: building Rust nu9_diff_oracle failed (exit {proc.returncode})")
    built = rust_repo / "target/release/nu9_diff_oracle"
    if not built.is_file():
        raise SystemExit(f"FAIL: built Rust oracle missing at {built}")
    return built


def generate_cases(seed: int, target_cases: int, tmpdir: Path) -> list[CaseSpec]:
    rng = random.Random(seed)
    cases: list[CaseSpec] = []

    def add(
        category: str,
        label: str,
        raw: bytes,
        expected_ok: bool | None,
        expected_counts: tuple[int, int, int, int, int] | None = None,
        sensitivity_base_id: int | None = None,
    ) -> int:
        cid = len(cases)
        path = tmpdir / f"case_{cid:05d}.bin"
        path.write_bytes(raw)
        cases.append(
            CaseSpec(cid, category, label, path, len(raw), expected_ok, expected_counts, sensitivity_base_id)
        )
        return cid

    valid_pool: list[tuple[str, bytes, int | None, int]] = []

    # ------------------------------------------------------------------
    # 1. Valid Variant 0 (no delivery) across action counts and branches
    # ------------------------------------------------------------------
    for count in (1, 2, 3, 4, 8):
        raw, _, _ = build_v7_tx(rng, variant=0, action_count=count, fee=count * 1000)
        add("valid_v0", f"v0:n={count}", raw, True, (0, 0, 0, 0, 0))
        valid_pool.append((f"v0:n={count}", raw, None, 0))
    raw_nu8, _, _ = build_v7_tx(rng, branch=NU8_BRANCH_ID, variant=0, action_count=2, fee=2000)
    add("valid_v0", "v0:nu8_branch:n=2", raw_nu8, True, (0, 0, 0, 0, 0))
    raw_v0_tr, _, _ = build_v7_tx(
        rng, variant=0, action_count=2, leg_in=1, leg_out=1, pq_out=1, fee=5000
    )
    add("valid_v0_transparent", "v0:tr+pq:n=2", raw_v0_tr, True, (0, 0, 0, 0, 0))

    # ------------------------------------------------------------------
    # 2. Valid Variant 2 across ALL boundary deliveryLen values
    # ------------------------------------------------------------------
    for dlen in BOUNDARY_DELIVERY_LENS:
        for count in (1, 2, 4):
            entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
            raw, d_off, d_tot = build_v7_tx(
                rng, variant=2, action_count=count, entries=entries, fee=20_000
            )
            counts = expected_payload_counts(entries)
            cid = add("valid_v2_boundary", f"v2:len={dlen}:n={count}", raw, True, counts)
            valid_pool.append((f"v2:len={dlen}:n={count}", raw, d_off, d_tot))
            # Paired delivery bit-flip sensitivity case on every required boundary length (count=2)
            if count == 2 and dlen in REQUIRED_BOUNDARY_LENS:
                assert d_off is not None and d_tot == count * dlen
                mut = bytearray(raw)
                flip_rel = rng.randrange(d_tot)
                bit = 1 << rng.randrange(8)
                mut[d_off + flip_rel] ^= bit
                mut_entries = [
                    bytes(mut[d_off + i * dlen : d_off + (i + 1) * dlen]) for i in range(count)
                ]
                add(
                    "delivery_bitflip",
                    f"flip:len={dlen}:n={count}@{flip_rel}^{bit:#x}",
                    bytes(mut),
                    True,
                    expected_payload_counts(mut_entries),
                    sensitivity_base_id=cid,
                )

    # ------------------------------------------------------------------
    # 3. Valid ZKR1 registration payloads (1,188 B) & edge coefficients
    # ------------------------------------------------------------------
    for count in (1, 2, 4, 8):
        entries = [make_valid_zkr1(rng, edge_coeffs=(i == 0)) for i in range(count)]
        raw, d_off, d_tot = build_v7_tx(
            rng, variant=2, action_count=count, entries=entries, fee=count * 6000
        )
        cid = add("valid_zkr1", f"zkr1:n={count}", raw, True, (count, 0, 0, 0, count))
        valid_pool.append((f"zkr1:n={count}", raw, d_off, d_tot))
        if count == 2:
            assert d_off is not None
            # Flip header byte -> Ignored by PKI, wire still valid & digest changes
            mut_hdr = bytearray(raw)
            mut_hdr[d_off] ^= 0x01
            add(
                "zkr1_bitflip_header",
                "zkr1:flip_magic",
                bytes(mut_hdr),
                True,
                (1, 0, 1, 0, 2),
                sensitivity_base_id=cid,
            )

    # ------------------------------------------------------------------
    # 4. Valid prefix-free Discovery payloads (1,120 B)
    # ------------------------------------------------------------------
    for count in (1, 2, 4, 8):
        entries = [make_discovery_payload(rng) for _ in range(count)]
        raw, d_off, d_tot = build_v7_tx(
            rng, variant=2, action_count=count, entries=entries, fee=count * 6000
        )
        add("valid_discovery", f"disc:n={count}", raw, True, (0, 0, count, count, 0))
        valid_pool.append((f"disc:n={count}", raw, d_off, d_tot))

    # Discovery 1,120 B payload whose random tag starts with "ZKR1": valid discovery, malformed PKI
    zkr1_disc = [make_opaque_payload(rng, DISCOVERY_ACTION_BYTES, prefix=REGISTRATION_MAGIC)]
    raw_zd, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=zkr1_disc, fee=6000)
    add("valid_disc_zkr1_prefix", "disc:1120_zkr1_tag", raw_zd, True, (0, 1, 0, 1, 0))

    # ------------------------------------------------------------------
    # 5. Valid wire Variant 2 carrying invalid ZKR1 headers / moduli
    # ------------------------------------------------------------------
    for coeff_idx, bad_val in ((0, 3329), (1, 3330), (383, 4000), (766, 3329), (767, 4095)):
        entries = [make_bad_modulus_zkr1(rng, coeff_idx=coeff_idx, bad_val=bad_val)]
        raw, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries, fee=6000)
        add("invalid_zkr1_modulus", f"zkr1:badmod@{coeff_idx}={bad_val}", raw, True, (0, 1, 0, 0, 1))

    for bad_len in (4, 272, 1187, 1189, 2048):
        entries = [make_opaque_payload(rng, bad_len, prefix=REGISTRATION_MAGIC)]
        raw, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries, fee=10_000)
        add("invalid_zkr1_len", f"zkr1:badlen={bad_len}", raw, True, (0, 1, 0, 0, 1))

    for bad_magic in (b"ZKR0", b"ZKR2", b"ZKD1", b"zkr1"):
        entries = [bad_magic + make_valid_zkr1(rng)[4:]]
        raw, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries, fee=6000)
        add(
            "invalid_zkr1_header",
            f"zkr1:badhdr={bad_magic.decode()}",
            raw,
            True,
            (0, 0, 1, 0, 1),
        )

    mixed_entries = [
        make_valid_zkr1(rng),
        make_bad_modulus_zkr1(rng, coeff_idx=12, bad_val=3329),
        b"ZKR9" + make_valid_zkr1(rng)[4:],
        make_valid_zkr1(rng, edge_coeffs=True),
    ]
    raw_mix, _, _ = build_v7_tx(rng, variant=2, action_count=4, entries=mixed_entries, fee=24_000)
    add("valid_zkr1_mixed", "zkr1:mixed_4", raw_mix, True, (2, 1, 1, 0, 4))

    # ------------------------------------------------------------------
    # 6. Valid Transparent (legacy + PQ) + Ironwood Variant 2 (ZIP 317 Rev 4 mix)
    # ------------------------------------------------------------------
    for dlen in (1, 499, 500, 501, 1088, 1120, 1188, 2048):
        entries = [make_opaque_payload(rng, dlen) for _ in range(2)]
        raw, _, _ = build_v7_tx(
            rng,
            variant=2,
            action_count=2,
            entries=entries,
            leg_in=2,
            leg_out=1,
            pq_in=1,
            pq_out=2,
            fee=30_000,
        )
        add(
            "valid_v2_transparent",
            f"v2+tr+pq:len={dlen}",
            raw,
            True,
            expected_payload_counts(entries),
        )

    # ------------------------------------------------------------------
    # 7. Structured Negative / Mutated Wire Cases (must all be rejected)
    # ------------------------------------------------------------------
    # deliveryLen == 0
    for count in (1, 2, 4):
        raw, _, _ = build_v7_tx(rng, variant=2, action_count=count, entries=[], delivery_len_override=0)
        add("neg_delivery_len_0", f"dlen=0:n={count}", raw, False)

    # deliveryLen == 2049
    for count in (1, 2):
        entries = [rng.randbytes(2049) for _ in range(count)]
        raw, _, _ = build_v7_tx(
            rng, variant=2, action_count=count, entries=entries, delivery_len_override=2049
        )
        add("neg_delivery_len_2049", f"dlen=2049:n={count}", raw, False)

    # Non-canonical compactSize for deliveryLen
    for label, raw_cs, dlen in (
        ("noncanon_1", b"\xfd\x01\x00", 1),
        ("noncanon_252", b"\xfd\xfc\x00", 252),
        ("noncanon_272", b"\xfe\x10\x01\x00\x00", 272),
    ):
        entries = [rng.randbytes(dlen)]
        raw, _, _ = build_v7_tx(
            rng, variant=2, action_count=1, entries=entries, delivery_len_raw=raw_cs
        )
        add("neg_noncanonical_dlen", label, raw, False)

    # Truncated delivery slices (inside bundle length AND raw tx truncation)
    for dlen in (1, 272, 1120, 1188, 2048):
        entries = [make_opaque_payload(rng, dlen) for _ in range(2)]
        for cut in (1, max(1, dlen // 2), dlen):
            raw, _, _ = build_v7_tx(
                rng, variant=2, action_count=2, entries=entries, truncate_delivery=cut
            )
            add("neg_trunc_delivery", f"trunc_inner:len={dlen}:cut={cut}", raw, False)
        raw_full, d_off, _ = build_v7_tx(rng, variant=2, action_count=2, entries=entries)
        assert d_off is not None
        add("neg_trunc_tx", f"trunc_tx:len={dlen}", raw_full[: d_off + dlen - 1], False)

    # Trailing bytes (inside Ironwood effects payload AND after full tx)
    for extra_len in (1, 16):
        entries = [make_opaque_payload(rng, 272)]
        raw_eff, _, _ = build_v7_tx(
            rng, variant=2, action_count=1, entries=entries, effect_tail_extra=b"\xab" * extra_len
        )
        add("neg_trailing_bundle", f"bundle_trail+{extra_len}B", raw_eff, False)
        raw_tx, _, _ = build_v7_tx(
            rng, variant=2, action_count=1, entries=entries, tx_tail_extra=b"\xcd" * extra_len
        )
        add("neg_trailing_tx", f"tx_trail+{extra_len}B", raw_tx, False)

    # Mismatched vDelivery entry counts (fewer / more entries than actions, or 0 actions)
    for act_n, deliv_n, dlen in ((2, 1, 272), (2, 3, 272), (3, 2, 1120), (1, 2, 1188), (0, 1, 16)):
        entries = [make_opaque_payload(rng, dlen) for _ in range(deliv_n)]
        raw, _, _ = build_v7_tx(
            rng, variant=2, action_count=act_n, entries=entries, delivery_len_override=dlen
        )
        add("neg_mismatched_vdelivery", f"act={act_n}:deliv={deliv_n}:len={dlen}", raw, False)

    # Consensus / envelope / variant / auth negative cases
    entries_1 = [make_opaque_payload(rng, 272)]
    raw_nu8_v2, _, _ = build_v7_tx(rng, branch=NU8_BRANCH_ID, variant=2, action_count=1, entries=entries_1)
    add("neg_nu8_delivery", "nu8_with_v2", raw_nu8_v2, False)

    raw_cb_v2, _, _ = build_v7_tx(
        rng, variant=2, action_count=1, flags=0x02, entries=entries_1, is_coinbase=True
    )
    add("neg_coinbase_delivery", "coinbase_with_v2", raw_cb_v2, False)

    for bad_var in (1, 3):
        raw_bv, _, _ = build_v7_tx(rng, variant=bad_var, action_count=1, entries=None)
        add("neg_bad_variant", f"variant={bad_var}", raw_bv, False)

    raw_inc_d, _, _ = build_v7_tx(
        rng, variant=2, action_count=1, entries=entries_1, delta_variant_override=0
    )
    add("neg_inconsistent_variant", "delta_v0_eff_v2", raw_inc_d, False)

    raw_inc_a, _, _ = build_v7_tx(
        rng, variant=2, action_count=1, entries=entries_1, auth_variant_override=0
    )
    add("neg_inconsistent_variant", "eff_v2_auth_v0", raw_inc_a, False)

    raw_noauth, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries_1, omit_auth=True)
    add("neg_missing_auth", "omit_ironwood_auth", raw_noauth, False)

    for delta in (-1, 1):
        raw_pl, _, _ = build_v7_tx(
            rng, variant=2, action_count=1, entries=entries_1, proof_len_delta=delta
        )
        add("neg_proof_len", f"proof_len{delta:+d}", raw_pl, False)

    raw_sh, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries_1, bad_sighash=True)
    add("neg_sighash_info", "nonempty_v0_sighash_ad", raw_sh, False)

    raw_unbal, _, _ = build_v7_tx(
        rng, variant=2, action_count=1, entries=entries_1, unbalanced_delta=1
    )
    add("neg_unbalanced", "delta_sum_nonzero", raw_unbal, False)

    for bad_flags in (0x00, 0x04, 0x08, 0xFF):
        raw_fl, _, _ = build_v7_tx(rng, variant=2, action_count=1, entries=entries_1, flags=bad_flags)
        add("neg_flags", f"flags={bad_flags:#x}", raw_fl, False)

    # If user asked for fewer cases than the structured set, slice deterministically.
    if target_cases <= len(cases):
        return cases[:target_cases]

    # ------------------------------------------------------------------
    # 8. Seeded random valid + delivery-bitflip + mutation fuzzing
    # ------------------------------------------------------------------
    while len(cases) < target_cases:
        roll = rng.randrange(100)
        if roll < 18:
            # Random valid Variant 0
            count = rng.randint(1, 6)
            use_tr = rng.randrange(3) == 0
            raw, _, _ = build_v7_tx(
                rng,
                branch=NU9_BRANCH_ID if rng.randrange(5) != 0 else NU8_BRANCH_ID,
                expiry=rng.randint(0, 499_999_999),
                variant=0,
                action_count=count,
                flags=rng.choice((0x03, 0x07)),
                fee=rng.choice((0, 1000, 2000, rng.randint(1, 50_000))),
                leg_in=rng.randint(1, 3) if use_tr else 0,
                leg_out=rng.randint(0, 2) if use_tr else 0,
                pq_in=rng.randint(0, 2) if use_tr else 0,
                pq_out=rng.randint(0, 2) if use_tr else 0,
            )
            add("rand_valid_v0", f"rv0:n={count}", raw, True, (0, 0, 0, 0, 0))

        elif roll < 56:
            # Random valid Variant 2 (boundary-biased deliveryLen & payload kinds)
            count = rng.randint(1, 6)
            kind = rng.randrange(6)
            if kind == 0:
                entries = [make_valid_zkr1(rng) for _ in range(count)]
                tag = "zkr1"
            elif kind == 1:
                entries = [make_discovery_payload(rng, allow_zkr1_prefix=True) for _ in range(count)]
                tag = "disc"
            elif kind == 2:
                entries = [
                    make_valid_zkr1(rng)
                    if rng.randrange(2) == 0
                    else (
                        make_bad_modulus_zkr1(rng)
                        if rng.randrange(2) == 0
                        else make_opaque_payload(rng, REGISTRATION_ACTION_BYTES)
                    )
                    for _ in range(count)
                ]
                tag = "mixed1188"
            elif kind == 3:
                dlen = rng.choice(BOUNDARY_DELIVERY_LENS)
                entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
                tag = f"bnd{dlen}"
            else:
                dlen = rng.randint(1, MAX_DELIVERY_LEN)
                entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
                tag = f"len{dlen}"

            use_tr = rng.randrange(4) == 0
            raw, d_off, d_tot = build_v7_tx(
                rng,
                expiry=rng.randint(0, 499_999_999),
                variant=2,
                action_count=count,
                flags=rng.choice((0x03, 0x07)),
                entries=entries,
                fee=rng.choice((0, 2000, rng.randint(1, 100_000))),
                leg_in=rng.randint(1, 2) if use_tr else 0,
                leg_out=rng.randint(0, 2) if use_tr else 0,
                pq_in=rng.randint(0, 1) if use_tr else 0,
                pq_out=rng.randint(0, 2) if use_tr else 0,
            )
            cid = add(
                "rand_valid_v2",
                f"rv2:{tag}:n={count}",
                raw,
                True,
                expected_payload_counts(entries),
            )
            # Optionally emit a paired bit-flip in delivery bytes if room remains
            if len(cases) < target_cases and rng.randrange(3) == 0 and d_off is not None and d_tot > 0:
                dlen = len(entries[0])
                mut = bytearray(raw)
                flip_pos = rng.randrange(d_tot)
                bit = 1 << rng.randrange(8)
                mut[d_off + flip_pos] ^= bit
                mut_entries = [
                    bytes(mut[d_off + i * dlen : d_off + (i + 1) * dlen]) for i in range(count)
                ]
                add(
                    "rand_delivery_bitflip",
                    f"rflip:{tag}@{flip_pos}^{bit:#x}",
                    bytes(mut),
                    True,
                    expected_payload_counts(mut_entries),
                    sensitivity_base_id=cid,
                )

        elif roll < 76:
            # Random negative delivery mutation
            sub = rng.randrange(5)
            count = rng.randint(1, 4)
            if sub == 0:
                bad_len = 0 if rng.randrange(2) == 0 else rng.randint(2049, 4096)
                entries = [rng.randbytes(bad_len) for _ in range(count)] if bad_len <= 2100 else []
                raw, _, _ = build_v7_tx(
                    rng, variant=2, action_count=count, entries=entries, delivery_len_override=bad_len
                )
                add("rand_neg_dlen", f"rdlen={bad_len}:n={count}", raw, False)
            elif sub == 1:
                dlen = rng.choice(BOUNDARY_DELIVERY_LENS)
                entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
                cut = rng.randint(1, count * dlen)
                raw, _, _ = build_v7_tx(
                    rng, variant=2, action_count=count, entries=entries, truncate_delivery=cut
                )
                add("rand_neg_trunc", f"rtrunc:len={dlen}:cut={cut}", raw, False)
            elif sub == 2:
                dlen = rng.choice(BOUNDARY_DELIVERY_LENS)
                wrong_n = count + 1 if rng.randrange(2) == 0 else max(0, count - 1)
                entries = [make_opaque_payload(rng, dlen) for _ in range(wrong_n)]
                raw, _, _ = build_v7_tx(
                    rng, variant=2, action_count=count, entries=entries, delivery_len_override=dlen
                )
                add("rand_neg_count", f"rcount:{count}vs{wrong_n}:len={dlen}", raw, False)
            elif sub == 3:
                dlen = rng.choice(BOUNDARY_DELIVERY_LENS)
                entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
                extra = rng.randbytes(rng.randint(1, 8))
                if rng.randrange(2) == 0:
                    raw, _, _ = build_v7_tx(
                        rng, variant=2, action_count=count, entries=entries, effect_tail_extra=extra
                    )
                    add("rand_neg_trail", f"rtrail_eff+{len(extra)}", raw, False)
                else:
                    raw, _, _ = build_v7_tx(
                        rng, variant=2, action_count=count, entries=entries, tx_tail_extra=extra
                    )
                    add("rand_neg_trail", f"rtrail_tx+{len(extra)}", raw, False)
            else:
                dlen = rng.choice(BOUNDARY_DELIVERY_LENS)
                entries = [make_opaque_payload(rng, dlen) for _ in range(count)]
                raw, _, _ = build_v7_tx(
                    rng,
                    variant=2,
                    action_count=count,
                    entries=entries,
                    auth_variant_override=0 if rng.randrange(2) == 0 else 1,
                )
                add("rand_neg_variant", f"rbad_auth_var:len={dlen}", raw, False)

        else:
            # Random raw-byte differential fuzzing (single-bit flip, truncation, or splice anywhere)
            lbl, base_raw, _, _ = valid_pool[rng.randrange(len(valid_pool))]
            mode = rng.randrange(3)
            if mode == 0:
                pos = rng.randrange(len(base_raw))
                bit = 1 << rng.randrange(8)
                mut = bytearray(base_raw)
                mut[pos] ^= bit
                add("rand_raw_bitflip", f"{lbl}@raw[{pos}]^{bit:#x}", bytes(mut), None)
            elif mode == 1:
                cut = rng.randrange(0, len(base_raw))
                add("rand_raw_trunc", f"{lbl}:cut={cut}", base_raw[:cut], False)
            else:
                mut = bytearray(base_raw)
                span = rng.randint(1, min(16, len(mut)))
                pos = rng.randrange(len(mut) - span + 1)
                mut[pos : pos + span] = rng.randbytes(span)
                add("rand_raw_splice", f"{lbl}:splice@{pos}+{span}", bytes(mut), None)

    return cases


def run_zig_batch(zig_oracle: Path, cases: list[CaseSpec]) -> list[ZigVerdict]:
    payload = "".join(f"{tc.path}\n" for tc in cases)
    proc = subprocess.run(
        [str(zig_oracle)],
        input=payload,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0 or any(m in combined for m in PANIC_MARKERS):
        raise SystemExit(
            f"FAIL: Zig oracle crashed (rc={proc.returncode}):\n{proc.stderr[:1000]}"
        )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != len(cases):
        raise SystemExit(
            f"FAIL: Zig oracle returned {len(lines)} lines for {len(cases)} cases"
        )
    out: list[ZigVerdict] = []
    for ln in lines:
        ok, bvar, dlen, ddig, txid, logical, conv_fee, reason = ln.split("\t", 7)
        out.append(
            ZigVerdict(
                decode_ok=(ok == "1"),
                bundle_variant=bvar,
                delivery_len=int(dlen),
                delivery_digest=ddig,
                txid=txid,
                logical_actions=int(logical),
                conventional_fee=int(conv_fee),
                reason=reason,
            )
        )
    return out


def run_rust_batch(rust_oracle: Path, cases: list[CaseSpec]) -> list[RustVerdict]:
    payload = "".join(f"{tc.path}\n" for tc in cases)
    proc = subprocess.run(
        [str(rust_oracle)],
        input=payload,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0 or any(m in combined for m in PANIC_MARKERS):
        raise SystemExit(
            f"FAIL: Rust oracle crashed (rc={proc.returncode}):\n{proc.stderr[:1000]}"
        )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != len(cases):
        raise SystemExit(
            f"FAIL: Rust oracle returned {len(lines)} lines for {len(cases)} cases"
        )
    out: list[RustVerdict] = []
    for ln in lines:
        parts = ln.split("\t", 12)
        out.append(
            RustVerdict(
                decode_ok=(parts[0] == "1"),
                bundle_variant=parts[1],
                delivery_len=int(parts[2]),
                delivery_digest=parts[3],
                txid=parts[4],
                logical_actions=int(parts[5]),
                conventional_fee=int(parts[6]),
                pki_valid=int(parts[7]),
                pki_malformed=int(parts[8]),
                pki_ignored=int(parts[9]),
                disc_valid=int(parts[10]),
                disc_ignored=int(parts[11]),
                reason=parts[12],
            )
        )
    return out


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Seeded Zig <-> Rust differential fuzzer for NU9 v7 Ironwood delivery."
    )
    p.add_argument(
        "--seed",
        type=lambda s: int(s, 0),
        default=1,
        help="Deterministic PRNG seed (decimal or 0x hex, default: 1)",
    )
    p.add_argument(
        "--cases",
        type=int,
        default=1000,
        help="Total test cases to generate and compare (default: 1000)",
    )
    p.add_argument("--jobs", type=int, default=4, help="Parallel jobs for Zig build")
    p.add_argument("--zig-oracle", type=Path, default=None, help="Prebuilt Zig oracle binary")
    p.add_argument("--rust-repo", type=Path, default=None, help="Path to ironwood-pki-pir repo")
    p.add_argument("--rust-oracle", type=Path, default=None, help="Prebuilt Rust oracle binary")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.cases < 1:
        raise SystemExit("FAIL: --cases must be >= 1")
    started = time.monotonic()

    rust_repo = find_rust_repo(args.rust_repo) if args.rust_oracle is None else None
    zig_oracle = ensure_zig_oracle(args.zig_oracle, args.jobs)
    rust_oracle = ensure_rust_oracle(args.rust_oracle, rust_repo)  # type: ignore[arg-type]

    with tempfile.TemporaryDirectory(prefix="nu9-diff-") as td:
        cases = generate_cases(args.seed, args.cases, Path(td))
        zig_verdicts = run_zig_batch(zig_oracle, cases)
        rust_verdicts = run_rust_batch(rust_oracle, cases)

        mismatches = 0
        accepted = 0
        rejected = 0
        by_cat: dict[str, int] = {}
        total_pki_valid = 0
        total_pki_malformed = 0
        total_disc_valid = 0
        sensitivity_checked = 0

        for tc, zv, rv in zip(cases, zig_verdicts, rust_verdicts):
            by_cat[tc.category] = by_cat.get(tc.category, 0) + 1
            if zv.decode_ok:
                accepted += 1
            else:
                rejected += 1
            total_pki_valid += rv.pki_valid
            total_pki_malformed += rv.pki_malformed
            total_disc_valid += rv.disc_valid

            err_msgs: list[str] = []
            zig_tuple = (
                zv.decode_ok,
                zv.bundle_variant,
                zv.delivery_len,
                zv.delivery_digest,
                zv.txid,
                zv.logical_actions,
                zv.conventional_fee,
            )
            rust_tuple = (
                rv.decode_ok,
                rv.bundle_variant,
                rv.delivery_len,
                rv.delivery_digest,
                rv.txid,
                rv.logical_actions,
                rv.conventional_fee,
            )
            if zig_tuple != rust_tuple:
                err_msgs.append(
                    f"Zig vs Rust divergence:\n  zig ={zig_tuple} ({zv.reason})\n  rust={rust_tuple} ({rv.reason})"
                )
            if tc.expected_ok is not None and zv.decode_ok != tc.expected_ok:
                err_msgs.append(
                    f"Expected decode_ok={tc.expected_ok}, got zig={zv.decode_ok}({zv.reason}), rust={rv.decode_ok}({rv.reason})"
                )
            if zv.decode_ok and tc.expected_counts is not None:
                got_counts = (
                    rv.pki_valid,
                    rv.pki_malformed,
                    rv.pki_ignored,
                    rv.disc_valid,
                    rv.disc_ignored,
                )
                if got_counts != tc.expected_counts:
                    err_msgs.append(
                        f"PKI/Discovery count mismatch: expected={tc.expected_counts}, got={got_counts}"
                    )
            if tc.sensitivity_base_id is not None and zv.decode_ok:
                base_zv = zig_verdicts[tc.sensitivity_base_id]
                sensitivity_checked += 1
                if zv.delivery_digest == base_zv.delivery_digest:
                    err_msgs.append("Delivery bitflip did NOT change ironwood_delivery_digest!")
                if zv.txid == base_zv.txid:
                    err_msgs.append("Delivery bitflip did NOT change txid!")

            if err_msgs:
                mismatches += 1
                if mismatches <= 10:
                    prefix = tc.path.read_bytes()[:48].hex()
                    print(
                        f"\nMISMATCH case={tc.case_id} [{tc.category}] {tc.label} "
                        f"(len={tc.raw_len}, hex[:48]={prefix}):",
                        file=sys.stderr,
                    )
                    for m in err_msgs:
                        print(f"  {m}", file=sys.stderr)

    elapsed = time.monotonic() - started
    total = len(cases)
    agreed = total - mismatches
    print(
        f"\n=== NU9 Delivery Differential Fuzz Summary "
        f"(seed={args.seed}, cases={total}, {elapsed:.2f}s) ===",
        flush=True,
    )
    print(f"Accepted:    {accepted} | Rejected: {rejected}", flush=True)
    print(
        f"Parsers:     pki_valid={total_pki_valid}, pki_malformed={total_pki_malformed}, "
        f"disc_valid={total_disc_valid}, bitflip_sensitivity_checked={sensitivity_checked}",
        flush=True,
    )
    print(f"Agreement:   {agreed}/{total} (mismatches={mismatches})", flush=True)
    for cat in sorted(by_cat):
        print(f"  - {cat}: {by_cat[cat]}", flush=True)

    if mismatches > 0:
        print(
            f"\nREPRODUCE: python3 -B tools/fuzz/diff_nu9_delivery.py "
            f"--seed {args.seed} --cases {args.cases}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
