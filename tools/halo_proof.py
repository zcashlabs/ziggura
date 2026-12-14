"""Extract deterministic Halo 2 Orchard/Ironwood proof test fixtures.

Produces compact self-describing binary fixtures (`HALO0001`) from local Zcash
mainnet block data (`src/testdata/mainnet/main-*.bin`, `fixtures/nu7.zref`) and optionally
from Orchard `circuit_proof_test_case_*.bin` files.

Fixture layout:
  [0..8]   magic b"HALO0001"
  [8]      version (0 = insecure, 1 = fixed, 2 = post_nu6_3)
  [9]      reserved (0)
  [10..12] action_count (u16 LE, 1..=330)
  [...]    action_count * 10 * 32-byte LE Fp statement fields
  [...]    raw Halo 2 proof bytes (2720 + 2272 * action_count)
"""

import argparse
import hashlib
from pathlib import Path
import struct

PALLAS_P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
PALLAS_TWO_ADICITY = 32
PALLAS_T = (PALLAS_P - 1) >> PALLAS_TWO_ADICITY
PALLAS_ROOT = pow(5, PALLAS_T, PALLAS_P)

VERSION_INSECURE = 0
VERSION_FIXED = 1
VERSION_POST_NU6_3 = 2


def fp_sqrt(a: int) -> int:
    """Tonelli-Shanks square root modulo Pallas base prime p."""
    if a == 0:
        return 0
    w = pow(a, (PALLAS_T - 1) // 2, PALLAS_P)
    r = (a * w) % PALLAS_P
    b = (r * w) % PALLAS_P
    c = PALLAS_ROOT
    m = PALLAS_TWO_ADICITY
    while b != 1:
        i = 1
        b_pow = (b * b) % PALLAS_P
        while b_pow != 1 and i < m:
            b_pow = (b_pow * b_pow) % PALLAS_P
            i += 1
        if i >= m:
            raise ValueError("value is not a quadratic residue mod p")
        t_val = pow(c, 1 << (m - i - 1), PALLAS_P)
        c = (t_val * t_val) % PALLAS_P
        r = (r * t_val) % PALLAS_P
        b = (b * c) % PALLAS_P
        m = i
    assert (r * r) % PALLAS_P == a
    return r


def decode_pallas_point(raw: bytes, allow_identity: bool) -> tuple[int, int]:
    """Decompress a canonical 32-byte Pallas point to affine (x, y)."""
    assert len(raw) == 32
    sign = (raw[31] >> 7) & 1
    x_bytes = bytearray(raw)
    x_bytes[31] &= 0x7F
    x = int.from_bytes(x_bytes, "little")
    if x == 0:
        if sign != 0 or not allow_identity:
            raise ValueError("invalid identity Pallas point")
        return (0, 0)
    if x >= PALLAS_P:
        raise ValueError("non-canonical Pallas x coordinate")
    rhs = (pow(x, 3, PALLAS_P) + 5) % PALLAS_P
    y = fp_sqrt(rhs)
    if (y & 1) != sign:
        y = PALLAS_P - y
    assert (y * y) % PALLAS_P == rhs
    assert (y & 1) == sign
    return (x, y)


def read_compact_size(buf: bytes, pos: int) -> tuple[int, int]:
    b = buf[pos]
    pos += 1
    if b < 253:
        return b, pos
    if b == 253:
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if b == 254:
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    return struct.unpack_from("<Q", buf, pos)[0], pos + 8


def parse_block_bundle(block: bytes, tx_index: int, pool: str) -> dict:
    """Extract an Orchard or Ironwood bundle from a raw serialized Zcash block."""
    pos = 1487
    ntx, pos = read_compact_size(block, pos)
    if tx_index >= ntx:
        raise ValueError(f"tx_index {tx_index} out of range ({ntx})")
    for ti in range(ntx):
        enc, = struct.unpack_from("<I", block, pos)
        pos += 4
        ver = enc & 0x7FFFFFFF
        if enc >> 31:
            pos += 4  # versionGroupId
        if ver >= 5:
            pos += 12  # branchId, lockTime, expiryHeight
        nin, pos = read_compact_size(block, pos)
        for _ in range(nin):
            pos += 36
            sl, pos = read_compact_size(block, pos)
            pos += sl + 4
        nout, pos = read_compact_size(block, pos)
        for _ in range(nout):
            pos += 8
            sl, pos = read_compact_size(block, pos)
            pos += sl
        if ver < 5:
            pos += 4
            if ver >= 3:
                pos += 4
            if ver == 4:
                pos += 8
                ns, pos = read_compact_size(block, pos)
                pos += ns * 384
                no, pos = read_compact_size(block, pos)
                pos += no * 948
                nj, pos = read_compact_size(block, pos)
                pos += nj * 1698
                if nj > 0:
                    pos += 96
                if ns + no > 0:
                    pos += 64
            continue
        ns, pos = read_compact_size(block, pos)
        pos += ns * 96
        no, pos = read_compact_size(block, pos)
        pos += no * 756
        if ns + no > 0:
            pos += 8 + (32 if ns > 0 else 0) + 256 * ns + 192 * no + 64
        bundles = {}
        for name in ("orchard", "ironwood") if ver == 6 else ("orchard",):
            count, pos = read_compact_size(block, pos)
            if count > 0:
                items = block[pos : pos + count * 820]
                pos += count * 820
                flags = block[pos]
                pos += 1 + 8
                anchor = block[pos : pos + 32]
                pos += 32
                plen, pos = read_compact_size(block, pos)
                proof = block[pos : pos + plen]
                pos += plen + 64 * (count + 1)
                bundles[name] = {
                    "count": count,
                    "items": items,
                    "flags": flags,
                    "anchor": anchor,
                    "proof": proof,
                }
        if ti == tx_index:
            if pool not in bundles:
                raise ValueError(f"tx {tx_index} has no {pool} bundle")
            return bundles[pool]
    raise ValueError("transaction not found")


def find_zref_block(zref_path: Path, target_height: int) -> bytes:
    """Locate a raw block by height inside fixtures/nu7.zref."""
    data = zref_path.read_bytes()
    assert data[:8] == b"ZREF0001"
    pos = 8
    _, nrec, ncoins, nanchors = struct.unpack_from("<IIII", data, pos)
    pos += 16
    for _ in range(ncoins):
        pos += 32
        _, _, _, _, sl = struct.unpack_from("<IqIBI", data, pos)
        pos += 21 + sl
    pos += nanchors * 37
    for _ in range(3):
        tlen, = struct.unpack_from("<I", data, pos)
        pos += 4 + tlen
    for _ in range(nrec):
        height, blen = struct.unpack_from("<II", data, pos)
        pos += 8 + 32 * 6 + 8 * 6
        blk = data[pos : pos + blen]
        pos += blen
        if height == target_height:
            return blk
    raise ValueError(f"height {target_height} not found in {zref_path}")


def encode_fixture(version: int, bundle: dict) -> bytes:
    """Encode statements and proof into HALO0001 binary test fixture format."""
    count = bundle["count"]
    flags = bundle["flags"]
    anchor = int.from_bytes(bundle["anchor"], "little")
    assert anchor < PALLAS_P
    enable_spend = flags & 1
    enable_output = (flags >> 1) & 1
    cross_address_enabled = (flags >> 2) & 1
    if version == VERSION_POST_NU6_3:
        disable_cross_address = 1 - cross_address_enabled
    else:
        disable_cross_address = 0

    proof = bundle["proof"]
    expected_len = 2720 + 2272 * count
    assert len(proof) == expected_len, f"unexpected proof len {len(proof)} != {expected_len}"

    out = bytearray()
    out.extend(b"HALO0001")
    out.extend(struct.pack("<BBH", version, 0, count))
    items = bundle["items"]
    for i in range(count):
        action = items[i * 820 : (i + 1) * 820]
        cv_x, cv_y = decode_pallas_point(action[0:32], allow_identity=True)
        nf_old = int.from_bytes(action[32:64], "little")
        rk_x, rk_y = decode_pallas_point(action[64:96], allow_identity=False)
        cmx = int.from_bytes(action[96:128], "little")
        assert nf_old < PALLAS_P
        assert cmx < PALLAS_P
        row = [
            anchor,
            cv_x,
            cv_y,
            nf_old,
            rk_x,
            rk_y,
            cmx,
            enable_spend,
            enable_output,
            disable_cross_address,
        ]
        for field in row:
            out.extend(field.to_bytes(32, "little"))
    out.extend(proof)
    return bytes(out)


def pack_all(root: Path) -> None:
    """Generate the repository's committed src/testdata/halo2/halo-proof-*.bin fixtures."""
    testdata = root / "src" / "testdata"
    specs = [
        (
            "halo-proof-insecure-2.bin",
            VERSION_INSECURE,
            (testdata / "mainnet" / "main-1687121.bin").read_bytes(),
            3,
            "orchard",
        ),
        (
            "halo-proof-post-nu6-3-1.bin",
            VERSION_POST_NU6_3,
            (testdata / "mainnet" / "main-3543338.bin").read_bytes(),
            1,
            "ironwood",
        ),
        (
            "halo-proof-post-nu6-3-2.bin",
            VERSION_POST_NU6_3,
            (testdata / "mainnet" / "main-3543338.bin").read_bytes(),
            2,
            "ironwood",
        ),
        (
            "halo-proof-post-nu6-3-restricted-2.bin",
            VERSION_POST_NU6_3,
            find_zref_block(root / "fixtures" / "nu7.zref", 3543368),
            15,
            "orchard",
        ),
        (
            "halo-proof-post-nu6-3-4.bin",
            VERSION_POST_NU6_3,
            (testdata / "mainnet" / "main-3543405.bin").read_bytes(),
            1,
            "ironwood",
        ),
    ]
    for name, version, block, tx_index, pool in specs:
        bundle = parse_block_bundle(block, tx_index, pool)
        blob = encode_fixture(version, bundle)
        dest = testdata / "halo2" / name
        dest.write_bytes(blob)
        digest = hashlib.sha256(blob).hexdigest()[:16]
        print(f"{dest.name}: {len(blob)} bytes, version={version}, actions={bundle['count']}, sha256={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    pack_all(args.root)
