#!/usr/bin/env python3
"""Offline reproducible extractor and verifier for Orchard/Halo 2 verifying keys and SRS.

Reads public protocol data from `../common/crates/` (licensed MIT OR Apache-2.0,
https://github.com/zakura-core/common; upstream Halo 2 / Orchard / Pasta Curves by
Electric Coin Company and Zcash contributors, MIT OR Apache-2.0), validates every
point and representative mathematically from first principles, and emits compact
canonical binary fixtures under `src/params/halo2/halo-key-*.bin`.

No Rust runtime or third-party Python packages are required.
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import sys

# Pasta curve primes (Zcash Protocol Specification §5.4.9.6).
# Fp is Pallas base / Vesta scalar; Fq is Pallas scalar / Vesta base.
P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
Q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001
VESTA_B = 5

DOMAIN_K = 11
DOMAIN_N = 1 << DOMAIN_K  # 2048
FIXED_COUNT = 29
SIGMA_COUNT = 15
VK_COUNT = FIXED_COUNT + SIGMA_COUNT  # 44
INSTANCE_COUNT = 10

# Pinned auxiliary Vesta generators from sensei-artifacts/src/points/generators.rs
# (derived from Halo 2 Params::<vesta::Affine>::new(11), MIT OR Apache-2.0).
BLIND_GENERATOR = (
    0x2BBC94EF7B22AEBEF24F9A4B0CC1831882548B605171366017D45C3E6FD92075,
    0x082B801A6E176239943BFB759FB02138F47A5C8CC4AA7FA0AF559FDE4E3ABD97,
)
IPA_GENERATOR = (
    0x17A8B1830AD3BA49F240C0D0244F6911F6AC5997BBA0D5C7CC61BFFDDCC49D37,
    0x2DF4DD8B1BE11F9DB0176CF4CD0E52FF5528F693211CB7212BF6ACD3327782CF,
)

# Pinned Halo 2 verifying-key transcript representatives (Fp, big-endian hex) from
# sensei/src/types.rs and sensei/src/native/protocol/mod.rs (MIT OR Apache-2.0).
REPRESENTATIVES = {
    "insecure": 0x1530570202D7575B7D4DA2E5F524DA02DFCAD69185BACC99CDFA1EC1706D0819,
    "fixed": 0x0BF7D48F59BE0BBEF33C558826DFFEE0032DECCB9A6D2EA23DAF3812D32D5271,
    "post-nu6-3": 0x0522F7B7ED9FB95B2D017363CCD287622001E220169CBABB721FBF2954FAB499,
}

# --- Vesta curve arithmetic over Fq (y^2 = x^3 + 5, a = 0) ---


def is_on_vesta(x: int, y: int) -> bool:
    return 0 <= x < Q and 0 <= y < Q and (y * y - (x * x * x + VESTA_B)) % Q == 0


def fq_sqrt(a: int) -> int | None:
    """Tonelli-Shanks square root modulo Q (2-adicity 32, generator 5)."""
    a %= Q
    if a == 0:
        return 0
    if pow(a, (Q - 1) // 2, Q) != 1:
        return None
    s = 32
    t = (Q - 1) >> s
    c = pow(5, t, Q)
    r = pow(a, (t + 1) // 2, Q)
    b = pow(a, t, Q)
    m = s
    while b != 1:
        i = 1
        b2 = (b * b) % Q
        while b2 != 1:
            b2 = (b2 * b2) % Q
            i += 1
        gs = pow(c, 1 << (m - i - 1), Q)
        r = (r * gs) % Q
        c = (gs * gs) % Q
        b = (b * c) % Q
        m = i
    assert (r * r) % Q == a
    return r


def compress_vesta(pt: tuple[int, int]) -> bytes:
    x, y = pt
    assert is_on_vesta(x, y), "point not on Vesta"
    assert x != 0, "unexpected x=0 on Vesta (5 is non-square mod q)"
    raw = bytearray(x.to_bytes(32, "little"))
    assert (raw[31] & 0x80) == 0
    if y & 1:
        raw[31] |= 0x80
    return bytes(raw)


def decompress_vesta(data: bytes) -> tuple[int, int]:
    assert len(data) == 32
    sign = (data[31] >> 7) & 1
    x_bytes = bytearray(data)
    x_bytes[31] &= 0x7F
    x = int.from_bytes(x_bytes, "little")
    assert 0 < x < Q
    y = fq_sqrt((x * x * x + VESTA_B) % Q)
    assert y is not None
    if (y & 1) != sign:
        y = Q - y
    assert is_on_vesta(x, y)
    return (x, y)


# Jacobian coordinates (X, Y, Z) representing (X/Z^2, Y/Z^3); Z == 0 is identity.
JAC_ID = (0, 1, 0)


def jac_from_affine(pt: tuple[int, int]) -> tuple[int, int, int]:
    return (pt[0], pt[1], 1)


def jac_to_affine(pt: tuple[int, int, int]) -> tuple[int, int]:
    x, y, z = pt
    assert z != 0, "unexpected identity point"
    z_inv = pow(z, Q - 2, Q)
    z_inv2 = (z_inv * z_inv) % Q
    z_inv3 = (z_inv2 * z_inv) % Q
    ax = (x * z_inv2) % Q
    ay = (y * z_inv3) % Q
    assert is_on_vesta(ax, ay)
    return (ax, ay)


def jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return JAC_ID
    a = (x1 * x1) % Q
    b = (y1 * y1) % Q
    c = (b * b) % Q
    d = (2 * (((x1 + b) * (x1 + b) - a - c) % Q)) % Q
    e = (3 * a) % Q
    f = (e * e) % Q
    x3 = (f - 2 * d) % Q
    y3 = (e * (d - x3) - 8 * c) % Q
    z3 = (2 * y1 * z1) % Q
    return (x3, y3, z3)


def jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % Q
    z2z2 = (z2 * z2) % Q
    u1 = (x1 * z2z2) % Q
    u2 = (x2 * z1z1) % Q
    s1 = (y1 * z2 * z2z2) % Q
    s2 = (y2 * z1 * z1z1) % Q
    h = (u2 - u1) % Q
    if h == 0:
        if s1 == s2:
            return jac_double(p1)
        return JAC_ID
    i = ((2 * h) * (2 * h)) % Q
    j = (h * i) % Q
    r = (2 * (s2 - s1)) % Q
    v = (u1 * i) % Q
    x3 = (r * r - j - 2 * v) % Q
    y3 = (r * (v - x3) - 2 * s1 * j) % Q
    z3 = ((((z1 + z2) * (z1 + z2) - z1z1 - z2z2) % Q) * h) % Q
    return (x3, y3, z3)


def jac_add_mixed(p1: tuple[int, int, int], aff: tuple[int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2 = aff
    if z1 == 0:
        return (x2, y2, 1)
    z1z1 = (z1 * z1) % Q
    u2 = (x2 * z1z1) % Q
    s2 = (y2 * z1 * z1z1) % Q
    h = (u2 - x1) % Q
    if h == 0:
        if y1 == s2:
            return jac_double(p1)
        return JAC_ID
    hh = (h * h) % Q
    i = (4 * hh) % Q
    j = (h * i) % Q
    r = (2 * (s2 - y1)) % Q
    v = (x1 * i) % Q
    x3 = (r * r - j - 2 * v) % Q
    y3 = (r * (v - x3) - 2 * y1 * j) % Q
    z3 = (((z1 + h) * (z1 + h) - z1z1 - hh) % Q)
    return (x3, y3, z3)


def jac_mul(pt: tuple[int, int, int], scalar: int) -> tuple[int, int, int]:
    scalar %= P
    acc = JAC_ID
    base = pt
    while scalar > 0:
        if scalar & 1:
            acc = jac_add(acc, base)
        base = jac_double(base)
        scalar >>= 1
    return acc


def msm_pippenger(points: list[tuple[int, int]], scalars: list[int], c: int = 8) -> tuple[int, int, int]:
    """Simple exact Pippenger bucket MSM over affine Vesta points."""
    assert len(points) == len(scalars)
    num_buckets = (1 << c) - 1
    mask = num_buckets
    total = JAC_ID
    num_windows = (255 + c - 1) // c
    for w in range(num_windows - 1, -1, -1):
        for _ in range(c):
            total = jac_double(total)
        buckets = [JAC_ID] * num_buckets
        shift = w * c
        for pt, sc in zip(points, scalars):
            digit = (sc >> shift) & mask
            if digit != 0:
                buckets[digit - 1] = jac_add_mixed(buckets[digit - 1], pt)
        running = JAC_ID
        win_sum = JAC_ID
        for b in range(num_buckets - 1, -1, -1):
            if buckets[b][2] != 0:
                running = jac_add(running, buckets[b])
            if running[2] != 0:
                win_sum = jac_add(win_sum, running)
        total = jac_add(total, win_sum)
    return total


# --- Raw input parsers and Halo 2 transcript_repr verifier ---


def read_raw_points(path: pathlib.Path, expected_count: int) -> list[tuple[int, int]]:
    data = path.read_bytes()
    assert len(data) == expected_count * 64, f"{path}: expected {expected_count * 64}, got {len(data)}"
    pts: list[tuple[int, int]] = []
    for i in range(expected_count):
        chunk = data[i * 64 : (i + 1) * 64]
        x = int.from_bytes(chunk[:32], "little")
        y = int.from_bytes(chunk[32:], "little")
        assert is_on_vesta(x, y), f"{path}[{i}] not on Vesta"
        pts.append((x, y))
    return pts


def parse_circuit_description(path: pathlib.Path) -> tuple[str, list[tuple[int, int]], list[tuple[int, int]]]:
    text = path.read_text(encoding="utf-8")
    prefix, rest = text.split("    fixed_commitments: [\n", 1)
    fixed_block, perm_block = rest.split("    ],\n    permutation: VerifyingKey {\n", 1)
    pt_re = re.compile(r"\(0x([0-9a-f]{64}), 0x([0-9a-f]{64})\)")
    fixed_pts = [(int(m.group(1), 16), int(m.group(2), 16)) for m in pt_re.finditer(fixed_block)]
    sigma_pts = [(int(m.group(1), 16), int(m.group(2), 16)) for m in pt_re.finditer(perm_block)]
    assert len(fixed_pts) == FIXED_COUNT, f"{path}: fixed count {len(fixed_pts)}"
    assert len(sigma_pts) == SIGMA_COUNT, f"{path}: sigma count {len(sigma_pts)}"
    for i, (x, y) in enumerate(fixed_pts + sigma_pts):
        assert is_on_vesta(x, y), f"{path}: vk point {i} not on Vesta"
    return prefix, fixed_pts, sigma_pts


def collapse_pretty_debug(text: str) -> str:
    """Converts Rust `{:#?}` output of PinnedVerificationKey back to `{:?}` format."""
    # Remove trailing commas before closing delimiters and collapse indentation/newlines.
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if ch == '"':
            in_str = not in_str
            out.append(ch)
            i += 1
            continue
        if in_str:
            out.append(ch)
            i += 1
            continue
        if ch == "\n":
            # Skip newline and following indentation spaces.
            j = i + 1
            while j < n and text[j] == " ":
                j += 1
            nxt = text[j] if j < n else ""
            # Drop trailing comma before closing bracket/brace/paren.
            if nxt in ")]}":
                if out and out[-1] == ",":
                    out.pop()
                if nxt == "}" and out and out[-1] not in "{ ":
                    out.append(" ")
            elif out and out[-1] == "{":
                out.append(" ")
            elif out and out[-1] in "([":
                pass
            else:
                out.append(" ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out).strip()


def verify_transcript_representative(desc_path: pathlib.Path, expected_rep: int) -> None:
    text = desc_path.read_text(encoding="utf-8")
    compact = collapse_pretty_debug(text).encode("utf-8")
    h = hashlib.blake2b(digest_size=64, person=b"Halo2-Verify-Key")
    h.update(len(compact).to_bytes(8, "little"))
    h.update(compact)
    digest = int.from_bytes(h.digest(), "little") % P
    assert digest == expected_rep, (
        f"{desc_path.name}: representative mismatch:\n"
        f"  computed = 0x{digest:064x}\n"
        f"  expected = 0x{expected_rep:064x}"
    )


def compute_first_lagrange_bases(
    coefficients: list[tuple[int, int]], count: int
) -> list[tuple[int, int]]:
    """Derives the first `count` Lagrange-basis SRS points from `coefficients`.

    Over the size-N subgroup generated by omega, L_j(X) = N^-1 * sum_i omega^(-i*j) X^i,
    so g_lagrange[j] = N^-1 * sum_{i=0}^{N-1} omega^(-i*j) * g[i].
    """
    assert len(coefficients) == DOMAIN_N
    root_32 = pow(5, (P - 1) >> 32, P)
    omega = pow(root_32, 1 << (32 - DOMAIN_K), P)
    assert pow(omega, DOMAIN_N, P) == 1
    assert pow(omega, DOMAIN_N // 2, P) == P - 1
    omega_inv = pow(omega, P - 2, P)
    n_inv = pow(DOMAIN_N, P - 2, P)

    bases: list[tuple[int, int]] = []
    for j in range(count):
        step = pow(omega_inv, j, P)
        cur = n_inv
        scalars: list[int] = []
        for _ in range(DOMAIN_N):
            scalars.append(cur)
            cur = (cur * step) % P
        pt_jac = msm_pippenger(coefficients, scalars, c=8)
        pt_aff = jac_to_affine(pt_jac)
        bases.append(pt_aff)

    # Independent cross-check for j=0: 2048 * g_lagrange[0] == sum(coefficients).
    coeff_sum = JAC_ID
    for pt in coefficients:
        coeff_sum = jac_add_mixed(coeff_sum, pt)
    lhs = jac_to_affine(jac_mul(jac_from_affine(bases[0]), DOMAIN_N))
    rhs = jac_to_affine(coeff_sum)
    assert lhs == rhs, "g_lagrange[0] failed 2048 * L_0 == sum(g) check"

    # Cross-check j=1..count-1: 2048 * g_lagrange[j] == sum_i omega^(-i*j) * g[i].
    for j in range(1, count):
        step = pow(omega_inv, j, P)
        cur = 1
        raw_scalars: list[int] = []
        for _ in range(DOMAIN_N):
            raw_scalars.append(cur)
            cur = (cur * step) % P
        lhs_j = jac_to_affine(jac_mul(jac_from_affine(bases[j]), DOMAIN_N))
        rhs_j = jac_to_affine(msm_pippenger(coefficients, raw_scalars, c=8))
        assert lhs_j == rhs_j, f"g_lagrange[{j}] failed unscaled check"

    assert len(set(bases)) == count
    return bases


def pack_points(points: list[tuple[int, int]]) -> bytes:
    buf = bytearray()
    for pt in points:
        enc = compress_vesta(pt)
        assert decompress_vesta(enc) == pt, "compress/decompress round-trip failed"
        buf.extend(enc)
    return bytes(buf)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    common_root = repo_root.parent / "common" / "crates"
    raw_dir = common_root / "sensei" / "data" / "raw"
    orchard_dir = common_root / "orchard" / "src" / "circuit_data"
    out_dir = repo_root / "src" / "params" / "halo2"

    # 1. Load and validate SRS coefficient bases and auxiliary generators.
    coefficients = read_raw_points(raw_dir / "srs-coefficient-bases.points", DOMAIN_N)
    assert len(set(coefficients)) == DOMAIN_N
    assert is_on_vesta(*BLIND_GENERATOR)
    assert is_on_vesta(*IPA_GENERATOR)
    assert BLIND_GENERATOR != IPA_GENERATOR

    # 2. Derive and cross-check first 10 Lagrange instance bases.
    instances = compute_first_lagrange_bases(coefficients, INSTANCE_COUNT)

    # 3. Parse all three Orchard circuit descriptions and cross-check raw verifier point files.
    desc_files = {
        "insecure": orchard_dir / "circuit_description_insecure",
        "fixed": orchard_dir / "circuit_description_fixed",
        "post-nu6-3": orchard_dir / "circuit_description_post_nu6_3",
    }
    prefixes: dict[str, str] = {}
    vk_points: dict[str, tuple[list[tuple[int, int]], list[tuple[int, int]]]] = {}
    for name, path in desc_files.items():
        prefix, fixed_pts, sigma_pts = parse_circuit_description(path)
        prefixes[name] = prefix
        vk_points[name] = (fixed_pts, sigma_pts)
        verify_transcript_representative(path, REPRESENTATIVES[name])

    assert prefixes["insecure"] == prefixes["fixed"] == prefixes["post-nu6-3"]

    raw_fixed = read_raw_points(raw_dir / "verifier-fixed.points", VK_COUNT)
    raw_insecure = read_raw_points(raw_dir / "verifier-insecure.points", VK_COUNT)
    assert vk_points["fixed"][0] + vk_points["fixed"][1] == raw_fixed
    assert vk_points["insecure"][0] + vk_points["insecure"][1] == raw_insecure

    # 4. Verify closed-world deduplication counts matching sensei_shared (77 distinct points).
    sets = {k: set(v[0] + v[1]) for k, v in vk_points.items()}
    assert len(sets["post-nu6-3"]) == 44
    assert len(sets["fixed"]) == 44
    assert len(sets["insecure"]) == 44
    assert len(sets["post-nu6-3"] | sets["fixed"]) == 74
    assert len(sets["post-nu6-3"] | sets["insecure"]) == 74
    assert len(sets["fixed"] | sets["insecure"]) == 47
    assert len(sets["post-nu6-3"] | sets["fixed"] | sets["insecure"]) == 77
    assert len(set(REPRESENTATIVES.values())) == 3

    # 5. Write canonical compact binary fixtures under src/params/halo2/halo-key-*.bin.
    srs_bytes = pack_points(coefficients + instances + [BLIND_GENERATOR, IPA_GENERATOR])
    assert len(srs_bytes) == (DOMAIN_N + INSTANCE_COUNT + 2) * 32
    srs_path = out_dir / "halo-key-srs.bin"
    srs_path.write_bytes(srs_bytes)
    print(f"{srs_path.name}: {len(srs_bytes)} bytes sha256={hashlib.sha256(srs_bytes).hexdigest()}")

    for name in ("insecure", "fixed", "post-nu6-3"):
        fixed_pts, sigma_pts = vk_points[name]
        rep = REPRESENTATIVES[name]
        assert 0 < rep < P
        payload = pack_points(fixed_pts + sigma_pts) + rep.to_bytes(32, "little")
        assert len(payload) == (VK_COUNT + 1) * 32
        vk_path = out_dir / f"halo-key-{name}.bin"
        vk_path.write_bytes(payload)
        print(f"{vk_path.name}: {len(payload)} bytes sha256={hashlib.sha256(payload).hexdigest()}")

    print("All mathematical, curve, Lagrange, deduplication, and transcript-repr checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
