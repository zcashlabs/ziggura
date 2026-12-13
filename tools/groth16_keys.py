#!/usr/bin/env python3
"""Offline reproducible extractor and validator for Zcash Groth16 verifying keys.

Reads public Zcash Groth16 verifying keys (no proving parameters, no secrets):
  - Sapling Spend & Output VKs from `../common/crates/sapling-crypto/src/circuit/bundled/`
    (dual-licensed MIT OR Apache-2.0, Copyright The Zakura Contributors; upstream Zcash
    Sapling parameters by Electric Coin Company and Zcash contributors, MIT OR Apache-2.0).
  - Sprout Groth16 VK from `../zakura/crates/zakura-consensus/src/primitives/groth16/`
    (dual-licensed MIT OR Apache-2.0, Copyright The Zakura Contributors / Zcash Foundation;
    upstream Zcash Sprout Groth16 ceremony parameters, MIT OR Apache-2.0).

Validates SHA-256 digests, Bellman VerifyingKey binary structure, canonical Fp/Fp2
coordinates, BLS12-381 E1/E2 curve equations, non-identity invariants, and exact prime-order
G1/G2 subgroup membership before writing canonical fixtures under `src/testdata/groth16-*.bin`.
"""

from __future__ import annotations

import hashlib
import pathlib
import struct
import sys

# BLS12-381 curve parameters (Zcash Protocol Specification §5.4.9.1).
X = -0xD201000000010000
X_ABS = -X
P = ((X - 1) ** 2 * (X**4 - X**2 + 1)) // 3 + X
R = X**4 - X**2 + 1

# Primitive cube root of unity beta2 in Fp such that phi2(x, y) = (beta2 * x, y)
# satisfies deg(1 + x^2 * phi2) = 1 - x^2 + x^4 = r (exact G1 kernel).
BETA2 = (
    0x1A0111EA397FE699EC02408663D4DE85AA0D857D89759AD4897D29650FB85F9B409427EB4F49FFFD8BFD00000000AAAC
)

FLAG_COMPRESSED = 0x80
FLAG_INFINITY = 0x40
FLAG_SIGN = 0x20
FLAG_MASK = 0xE0

KEYS = (
    (
        "sapling-spend",
        "../common/crates/sapling-crypto/src/circuit/bundled/spend.vk",
        "src/testdata/groth16-sapling-spend.bin",
        8,
        "e0e847a3937ce78989e3416e908439a1d853287863645095d5e2bbadeeec9869",
    ),
    (
        "sapling-output",
        "../common/crates/sapling-crypto/src/circuit/bundled/output.vk",
        "src/testdata/groth16-sapling-output.bin",
        6,
        "d7a655f6f58745f17bf5344682d25d15967e39b575d072335e14ace0a871bd0c",
    ),
    (
        "sprout",
        "../zakura/crates/zakura-consensus/src/primitives/groth16/sprout-groth16.vk",
        "src/testdata/groth16-sprout.bin",
        10,
        "4f8894d5456596e912d8a55c138c155f338131ea4ec747847b5dd6dba5efabdc",
    ),
)


class Fp2:
    __slots__ = ("c0", "c1")

    def __init__(self, c0: int, c1: int = 0) -> None:
        self.c0 = c0 % P
        self.c1 = c1 % P

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Fp2) and self.c0 == o.c0 and self.c1 == o.c1

    def is_zero(self) -> bool:
        return self.c0 == 0 and self.c1 == 0

    def __add__(self, o: Fp2) -> Fp2:
        return Fp2(self.c0 + o.c0, self.c1 + o.c1)

    def __sub__(self, o: Fp2) -> Fp2:
        return Fp2(self.c0 - o.c0, self.c1 - o.c1)

    def __neg__(self) -> Fp2:
        return Fp2(-self.c0, -self.c1)

    def __mul__(self, o: Fp2) -> Fp2:
        return Fp2(self.c0 * o.c0 - self.c1 * o.c1, self.c0 * o.c1 + self.c1 * o.c0)

    def sq(self) -> Fp2:
        return self * self

    def conj(self) -> Fp2:
        return Fp2(self.c0, -self.c1)

    def inv(self) -> Fp2:
        ni = pow((self.c0 * self.c0 + self.c1 * self.c1) % P, -1, P)
        return Fp2(self.c0 * ni, -self.c1 * ni)

    def pow(self, e: int) -> Fp2:
        res = Fp2(1, 0)
        base = self
        while e > 0:
            if e & 1:
                res = res * base
            base = base.sq()
            e >>= 1
        return res


XI = Fp2(1, 1)
B2 = Fp2(4, 4)
PSI_CX = XI.pow((P - 1) // 3).inv()
PSI_CY = XI.pow((P - 1) // 2).inv()


def e1_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def e1_mul(pt: tuple[int, int] | None, k: int) -> tuple[int, int] | None:
    res = None
    acc = pt
    while k > 0:
        if k & 1:
            res = e1_add(res, acc)
        acc = e1_add(acc, acc)
        k >>= 1
    return res


def e2_add(p1: tuple[Fp2, Fp2] | None, p2: tuple[Fp2, Fp2] | None) -> tuple[Fp2, Fp2] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2).is_zero():
            return None
        lam = (x1.sq() + x1.sq() + x1.sq()) * (y1 + y1).inv()
    else:
        lam = (y2 - y1) * (x2 - x1).inv()
    x3 = lam.sq() - x1 - x2
    return (x3, lam * (x1 - x3) - y1)


def e2_mul(pt: tuple[Fp2, Fp2] | None, k: int) -> tuple[Fp2, Fp2] | None:
    res = None
    acc = pt
    while k > 0:
        if k & 1:
            res = e2_add(res, acc)
        acc = e2_add(acc, acc)
        k >>= 1
    return res


def check_g1_uncompressed(raw: bytes, label: str) -> None:
    assert len(raw) == 96, f"{label}: bad G1 length {len(raw)}"
    flags = raw[0] & FLAG_MASK
    assert flags == 0, f"{label}: expected uncompressed non-infinity G1, flags=0x{flags:02x}"
    x = int.from_bytes(raw[0:48], "big")
    y = int.from_bytes(raw[48:96], "big")
    assert x < P and y < P, f"{label}: non-canonical Fp coordinate"
    assert (y * y) % P == (pow(x, 3, P) + 4) % P, f"{label}: point not on E1"
    phi_p = ((BETA2 * x) % P, y)
    chk = e1_add(e1_mul(e1_mul(phi_p, X_ABS), X_ABS), (x, y))
    assert chk is None, f"{label}: point not in prime-order G1"


def check_g2_uncompressed(raw: bytes, label: str) -> None:
    assert len(raw) == 192, f"{label}: bad G2 length {len(raw)}"
    flags = raw[0] & FLAG_MASK
    assert flags == 0, f"{label}: expected uncompressed non-infinity G2, flags=0x{flags:02x}"
    xc1 = int.from_bytes(raw[0:48], "big")
    xc0 = int.from_bytes(raw[48:96], "big")
    yc1 = int.from_bytes(raw[96:144], "big")
    yc0 = int.from_bytes(raw[144:192], "big")
    assert xc0 < P and xc1 < P and yc0 < P and yc1 < P, f"{label}: non-canonical Fp2 coordinate"
    x = Fp2(xc0, xc1)
    y = Fp2(yc0, yc1)
    assert y.sq() == x * x * x + B2, f"{label}: point not on E2"
    psi_p = (x.conj() * PSI_CX, y.conj() * PSI_CY)
    chk = e2_add(e2_mul((x, y), X_ABS), psi_p)
    assert chk is None, f"{label}: point not in prime-order G2"


def validate_vk(name: str, data: bytes, expected_ic: int, expected_sha256: str) -> None:
    digest = hashlib.sha256(data).hexdigest()
    assert digest == expected_sha256, f"{name}: sha256 mismatch {digest} != {expected_sha256}"
    expected_len = 868 + 96 * expected_ic
    assert len(data) == expected_len, f"{name}: length {len(data)} != {expected_len}"
    check_g1_uncompressed(data[0:96], f"{name}.alpha_g1")
    check_g1_uncompressed(data[96:192], f"{name}.beta_g1")
    check_g2_uncompressed(data[192:384], f"{name}.beta_g2")
    check_g2_uncompressed(data[384:576], f"{name}.gamma_g2")
    check_g1_uncompressed(data[576:672], f"{name}.delta_g1")
    check_g2_uncompressed(data[672:864], f"{name}.delta_g2")
    (ic_len,) = struct.unpack_from(">I", data, 864)
    assert ic_len == expected_ic, f"{name}: ic_len {ic_len} != {expected_ic}"
    for i in range(ic_len):
        off = 868 + 96 * i
        check_g1_uncompressed(data[off : off + 96], f"{name}.ic[{i}]")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    for name, src_rel, dst_rel, ic_len, sha_hex in KEYS:
        src = (root / src_rel).resolve()
        dst = root / dst_rel
        data = src.read_bytes()
        validate_vk(name, data, ic_len, sha_hex)
        dst.write_bytes(data)
        print(f"verified {name}: {len(data)} bytes, ic={ic_len}, sha256={sha_hex} -> {dst_rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
