//! Native Zcash Ed25519 signature verification for Sprout `joinSplitSig`.
//!
//! Implements both post-Canopy ZIP 215 cofactored verification and pre-Canopy Zcash Protocol
//! Specification §5.4.5 (`PreCanopyExcludedPointEncodings` + cofactorless equation) directly
//! over `std.crypto.ecc.Edwards25519` complete twisted Edwards group operations, avoiding
//! `std.crypto.sign.Ed25519`'s non-ZIP-215 canonical-point and weak-key rejections.
//!
//! Provenance and license attribution:
//! - Validation rules and `pre_canopy_excluded_point_encodings`:
//!   Zcash Protocol Specification §5.4.5 (`protocol.tex`, MIT license; libsodium 1.0.15
//!   historical exclusion list, ISC license) and ZIP 215 (BSD-2-Clause license).
//! - Underlying prime-field and extended Edwards25519 arithmetic:
//!   Zig standard library `std.crypto.ecc.Edwards25519` (MIT license).
//! - Ed25519 edge-case consensus test vectors (vectors 0..11):
//!   Chalkias, Garillot, Nikolaenko, "Taming the Many EdDSAs" (2020) via Zig standard library
//!   `std/crypto/25519/ed25519.zig` (MIT license) and `ed25519-zebra` / ZIP 215.
//!
//! Design boundaries and limits:
//! - Verification only; no Ed25519 signing in core.
//! - Point decoding (`decode_point`) follows Zcash Protocol Spec §5.4.5 `abst_Ed25519`:
//!   unreduced `y` in `[2^255 - 19, 2^255 - 1]` is reduced mod `p`, and `(x = 0, sign = 1)`
//!   encodings (`01..80`, `ee..ff`, `ec..ff`) are accepted as `(0, 1)` or `(0, -1)`.
//! - Scalar `S` MUST satisfy `S < l` strictly under both rules.
//! - `.zip215` (Canopy+, also retroactively compatible with all valid Zcash blocks per §5.4.5)
//!   accepts identity/small-order `A` and `R` and checks `[8]([S]B - R - [k]A) == (0, 1)`.
//! - `.pre_zip215` rejects `R` in `pre_canopy_excluded_point_encodings` (11 entries) and checks
//!   cofactorless `[S]B - R - [k]A == (0, 1)` with exact identity check distinguishing `(0, 1)`
//!   from `(0, -1)`. Note: libsodium 1.0.15 additionally compared encoded bytes for `R`; our
//!   `.pre_zip215` follows Protocol Spec §5.4.5 group equality (`[S]B = R + [c]A`).

const std = @import("std");
const assert = std.debug.assert;
const rules = @import("rules.zig");

const Curve = std.crypto.ecc.Edwards25519;
const Fe = Curve.Fe;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// Consensus validation rule selector for Zcash Sprout `joinSplitSig`.
pub const Rule = enum(u8) {
    /// Pre-Canopy Zcash Protocol Spec §5.4.5 (`PreCanopyExcludedPointEncodings` + cofactorless).
    pre_zip215,
    /// Canopy onward ZIP 215 (cofactored `[8]([S]B - R - [k]A) == O`, no point exclusion list).
    zip215,
};

/// Explicit fail-closed error set for Sprout Ed25519 verification.
pub const Error = error{
    InvalidPublicKeyEncoding,
    InvalidSignatureEncoding,
    ExcludedSignaturePoint,
    InvalidSignatureScalar,
    InvalidSignature,
};

/// Exact 11-entry `PreCanopyExcludedPointEncodings` set for `R` from Zcash Protocol Spec §5.4.5
/// (MIT; originally from libsodium 1.0.15 without `ED25519_COMPAT`, ISC).
pub const pre_canopy_excluded_point_encodings: [11][32]u8 = .{
    hex32("0000000000000000000000000000000000000000000000000000000000000000"),
    hex32("0100000000000000000000000000000000000000000000000000000000000000"),
    hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex32("13e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    hex32("b4176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex32("daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
};

const base_table: [16]Curve = build_table_comptime(Curve.basePoint);

comptime {
    assert(pre_canopy_excluded_point_encodings.len == 11);
    assert(Sha512.digest_length == 64);
    assert(is_exact_identity(Curve.identityElement));
    assert(!is_exact_identity(Curve.basePoint));
    assert(is_on_curve(Curve.identityElement));
    assert(is_on_curve(Curve.basePoint));
    assert(is_exact_identity(base_table[0]));
    assert(is_on_curve(base_table[15]));
}

fn hex32(comptime s: *const [64]u8) [32]u8 {
    @setEvalBranchQuota(20_000);
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn build_table_comptime(comptime base: Curve) [16]Curve {
    @setEvalBranchQuota(200_000);
    return precompute_table(base);
}

/// Selects the historical consensus rule for `active` (`.zip215` from Canopy onward).
pub fn rule_for_epoch(active: rules.Epoch) Rule {
    const rule: Rule = if (active.at_least(.canopy)) .zip215 else .pre_zip215;
    assert((rule == .zip215) == active.at_least(.canopy));
    assert((rule == .pre_zip215) == !active.at_least(.canopy));
    return rule;
}

/// Returns true iff `s` encodes a canonical Ed25519 scalar strictly less than subgroup order `l`.
pub fn is_canonical_scalar(s: [32]u8) bool {
    comptime assert(s.len == 32);
    const val = std.mem.readInt(u256, &s, .little);
    const ok = val < Curve.scalar.field_order;
    const std_ok = if (Curve.scalar.rejectNonCanonical(s)) true else |_| false;
    assert(ok == std_ok);
    return ok;
}

/// Returns true iff `bytes` is in `PreCanopyExcludedPointEncodings` (§5.4.5).
pub fn is_excluded_pre_canopy(bytes: [32]u8) bool {
    comptime assert(pre_canopy_excluded_point_encodings.len == 11);
    var idx: u8 = 0;
    while (idx < pre_canopy_excluded_point_encodings.len) : (idx += 1) {
        if (std.mem.eql(u8, &bytes, &pre_canopy_excluded_point_encodings[idx])) {
            return true;
        }
    }
    assert(idx == pre_canopy_excluded_point_encodings.len);
    return false;
}

/// Decodes a 32-byte Ed25519 point encoding per Zcash Protocol Spec §5.4.5 `abst_Ed25519`.
/// Accepts unreduced `y` mod `2^255 - 19`, `(x = 0, sign = 1)`, identity, and small-order points.
pub fn decode_point(bytes: [32]u8) ?Curve {
    comptime assert(bytes.len == 32);
    const point = Curve.fromBytes(bytes) catch return null;
    assert(is_on_curve(point));
    return point;
}

/// Verifies an Ed25519 `signature` (`R || S`) on `message` under `public_key` (`A`)
/// using the specified Zcash consensus `rule` (`.zip215` or `.pre_zip215`).
pub fn verify(
    rule: Rule,
    public_key: [32]u8,
    signature: [64]u8,
    message: []const u8,
) Error!void {
    const r_bytes: [32]u8 = signature[0..32].*;
    const s_bytes: [32]u8 = signature[32..64].*;

    if (!is_canonical_scalar(s_bytes)) return error.InvalidSignatureScalar;
    if (rule == .pre_zip215 and is_excluded_pre_canopy(r_bytes)) {
        return error.ExcludedSignaturePoint;
    }

    const a_point = decode_point(public_key) orelse return error.InvalidPublicKeyEncoding;
    const r_point = decode_point(r_bytes) orelse return error.InvalidSignatureEncoding;
    assert(is_on_curve(a_point));
    assert(is_on_curve(r_point));

    const k_scalar = challenge_scalar(r_bytes, public_key, message);
    assert(is_canonical_scalar(k_scalar));

    // Compute diff = [S]B - [k]A - R via exception-free complete twisted Edwards arithmetic.
    const diff = mul_double_base(s_bytes, a_point.neg(), k_scalar).sub(r_point);
    assert(is_on_curve(diff));

    const valid = switch (rule) {
        .zip215 => is_exact_identity(diff.clearCofactor()),
        .pre_zip215 => is_exact_identity(diff),
    };
    if (!valid) return error.InvalidSignature;
}

fn challenge_scalar(r_bytes: [32]u8, a_bytes: [32]u8, message: []const u8) [32]u8 {
    comptime assert(Sha512.digest_length == 64);
    var h = Sha512.init(.{});
    h.update(&r_bytes);
    h.update(&a_bytes);
    h.update(message);
    var digest64: [64]u8 = undefined;
    h.final(&digest64);
    const scalar = Curve.scalar.reduce64(digest64);
    assert(is_canonical_scalar(scalar));
    return scalar;
}

/// Complete, exception-free `[0..15] * p` table (never rejects identity or small-order points).
fn precompute_table(p: Curve) [16]Curve {
    assert(is_on_curve(p));
    var table: [16]Curve = undefined;
    table[0] = Curve.identityElement;
    table[1] = p;
    var i: u8 = 2;
    while (i < 16) : (i += 1) {
        table[i] = if ((i & 1) == 0) table[i >> 1].dbl() else table[i - 1].add(p);
    }
    assert(is_exact_identity(table[0]));
    return table;
}

/// Computes `[s_base]B + [s_p]p` using 4-bit windowed Straus multiplication without
/// rejecting identity or small-order inputs or outputs.
fn mul_double_base(s_base: [32]u8, p: Curve, s_p: [32]u8) Curve {
    assert(is_on_curve(p));
    const p_table = precompute_table(p);
    var acc = Curve.identityElement;

    var step: u8 = 0;
    while (step < 64) : (step += 1) {
        if (step > 0) {
            acc = acc.dbl().dbl().dbl().dbl();
        }
        const nibble_index: u8 = 63 - step;
        const byte_index: u8 = nibble_index >> 1;
        const shift: u3 = @as(u3, @intCast((nibble_index & 1) * 4));
        const nib_b: u4 = @truncate(s_base[byte_index] >> shift);
        const nib_p: u4 = @truncate(s_p[byte_index] >> shift);
        if (nib_b != 0) acc = acc.add(base_table[nib_b]);
        if (nib_p != 0) acc = acc.add(p_table[nib_p]);
    }
    assert(step == 64);
    assert(is_on_curve(acc));
    return acc;
}

/// Exact Ed25519 identity test `(X:Y:Z) == (0:1:1)` distinguishing `(0, 1)` from `(0, -1)`.
fn is_exact_identity(p: Curve) bool {
    assert(!p.z.isZero());
    const is_id = p.x.isZero() and p.y.equivalent(p.z);
    if (is_id) assert(p.t.isZero());
    return is_id;
}

/// Verifies extended twisted Edwards coordinates satisfy `-x^2 + y^2 = 1 + d*x^2*y^2`
/// and `x*y = z*t` with `z != 0`.
fn is_on_curve(p: Curve) bool {
    if (p.z.isZero()) return false;
    const x2 = p.x.sq();
    const y2 = p.y.sq();
    const z2 = p.z.sq();
    const lhs = y2.sub(x2).mul(z2);
    const rhs = z2.sq().add(Fe.edwards25519d.mul(x2).mul(y2));
    const xy_eq_zt = p.x.mul(p.y).equivalent(p.z.mul(p.t));
    return lhs.equivalent(rhs) and xy_eq_zt;
}

// -----------------------------------------------------------------------------
// Unit, RFC 8032, ZIP 215 / Taming-the-Many-EdDSAs, and Property Tests
// -----------------------------------------------------------------------------

fn hex64(comptime s: *const [128]u8) [64]u8 {
    @setEvalBranchQuota(20_000);
    var out: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "RFC 8032 section 7.1 known-answer vectors pass under both rules" {
    // Official IETF RFC 8032 §7.1 Test Vectors 1, 2, 3.
    const pk1 = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const sig1 = hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" ++
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    try verify(.pre_zip215, pk1, sig1, "");
    try verify(.zip215, pk1, sig1, "");
    try std.testing.expectError(error.InvalidSignature, verify(.zip215, pk1, sig1, "x"));

    const pk2 = hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const sig2 = hex64(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" ++
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    try verify(.pre_zip215, pk2, sig2, &.{0x72});
    try verify(.zip215, pk2, sig2, &.{0x72});

    const pk3 = hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const sig3 = hex64(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" ++
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    try verify(.pre_zip215, pk3, sig3, &.{ 0xaf, 0x82 });
    try verify(.zip215, pk3, sig3, &.{ 0xaf, 0x82 });
}

test "Taming the Many EdDSAs 12 consensus edge vectors under ZIP 215 vs pre-ZIP-215" {
    // Vectors 0..11 from Chalkias, Garillot, Nikolaenko (2020) / Zig stdlib ed25519.zig (MIT).
    const Vec = struct {
        msg: [32]u8,
        pk: [32]u8,
        sig: [64]u8,
        zip215_err: ?Error,
        pre_err: ?Error,
    };
    const vectors = [_]Vec{
        // 0: small-order A, small-order R (in PreCanopyExcludedPointEncodings), S = 0.
        .{
            .msg = hex32("8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6"),
            .pk = hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
            .sig = hex64(
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a" ++
                    "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            .zip215_err = null,
            .pre_err = error.ExcludedSignaturePoint,
        },
        // 1: small-order A, mixed-order R (not in excluded list); satisfies [S]B = R + [k mod l]A.
        .{
            .msg = hex32("9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79"),
            .pk = hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
            .sig = hex64(
                "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43" ++
                    "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
            ),
            .zip215_err = null,
            .pre_err = null,
        },
        // 2: mixed-order A, small-order R (not in excluded list), valid cofactorlessly too.
        .{
            .msg = hex32("aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab"),
            .pk = hex32("f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43"),
            .sig = hex64(
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa" ++
                    "8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
            ),
            .zip215_err = null,
            .pre_err = null,
        },
        // 3: mixed-order A & R, valid cofactorlessly and cofactored.
        .{
            .msg = hex32("9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79"),
            .pk = hex32("cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d"),
            .sig = hex64(
                "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f" ++
                    "87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
            ),
            .zip215_err = null,
            .pre_err = null,
        },
        // 4: mixed-order A, cofactored valid only (torsion mismatch fails pre-ZIP-215).
        .{
            .msg = hex32("e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c"),
            .pk = hex32("cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d"),
            .sig = hex64(
                "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed512" ++
                    "5ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09",
            ),
            .zip215_err = null,
            .pre_err = error.InvalidSignature,
        },
        // 5: mixed-order A, cofactored valid only.
        .{
            .msg = hex32("e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c"),
            .pk = hex32("cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d"),
            .sig = hex64(
                "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7" ++
                    "e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405",
            ),
            .zip215_err = null,
            .pre_err = error.InvalidSignature,
        },
        // 6: S >= l (non-canonical scalar), rejected under both.
        .{
            .msg = hex32("85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40"),
            .pk = hex32("442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623"),
            .sig = hex64(
                "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e" ++
                    "547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514",
            ),
            .zip215_err = error.InvalidSignatureScalar,
            .pre_err = error.InvalidSignatureScalar,
        },
        // 7: S >> l (non-canonical scalar), rejected under both.
        .{
            .msg = hex32("85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40"),
            .pk = hex32("442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623"),
            .sig = hex64(
                "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa1942" ++
                    "7e71f98a4734e74f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c2",
            ),
            .zip215_err = error.InvalidSignatureScalar,
            .pre_err = error.InvalidSignatureScalar,
        },
        // 8: non-canonical R = ec..ff signed over canonical R (ec..7f); MUST fail raw-byte hash.
        .{
            .msg = hex32("9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41"),
            .pk = hex32("f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43"),
            .sig = hex64(
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
                    "03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f",
            ),
            .zip215_err = error.InvalidSignature,
            .pre_err = error.InvalidSignature,
        },
        // 9: non-canonical R = (0, -1) with sign=1 (ec..ff), valid cofactorlessly too.
        .{
            .msg = hex32("9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41"),
            .pk = hex32("f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43"),
            .sig = hex64(
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
                    "ca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
            ),
            .zip215_err = null,
            .pre_err = null,
        },
        // 10: non-canonical small-order A = (0, -1) with sign=1 (ec..ff), cofactored valid only.
        .{
            .msg = hex32("e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b"),
            .pk = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            .sig = hex64(
                "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc" ++
                    "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
            ),
            .zip215_err = null,
            .pre_err = error.InvalidSignature,
        },
        // 11: non-canonical small-order A = (0, -1) with sign=1 (ec..ff), cofactorless valid too.
        .{
            .msg = hex32("39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f"),
            .pk = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            .sig = hex64(
                "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc" ++
                    "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
            ),
            .zip215_err = null,
            .pre_err = null,
        },
    };

    for (vectors) |v| {
        if (v.zip215_err) |err| {
            try std.testing.expectError(err, verify(.zip215, v.pk, v.sig, &v.msg));
        } else {
            try verify(.zip215, v.pk, v.sig, &v.msg);
        }
        if (v.pre_err) |err| {
            try std.testing.expectError(err, verify(.pre_zip215, v.pk, v.sig, &v.msg));
        } else {
            try verify(.pre_zip215, v.pk, v.sig, &v.msg);
        }
    }
}

test "non-canonical point encodings, order-2 identity distinction, and excluded R list" {
    // Protocol Spec §5.4.5 pnote: these three (x = 0, sign = 1) encodings MUST decode cleanly.
    const id_sign1 = hex32("0100000000000000000000000000000000000000000000000000000000000080");
    const id_unred = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const ord2_sign1 = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    const p_id1 = decode_point(id_sign1) orelse return error.TestUnexpectedResult;
    const p_id2 = decode_point(id_unred) orelse return error.TestUnexpectedResult;
    const p_ord2 = decode_point(ord2_sign1) orelse return error.TestUnexpectedResult;
    try std.testing.expect(is_exact_identity(p_id1));
    try std.testing.expect(is_exact_identity(p_id2));
    // Order-2 point (0, -1) has x == 0 but is NOT the identity element!
    try std.testing.expect(p_ord2.x.isZero());
    try std.testing.expect(!is_exact_identity(p_ord2));
    try std.testing.expect(is_exact_identity(p_ord2.dbl()));

    // A = (0, 1) (id_unred), R = (0, -1) (ord2_sign1), S = 0:
    // diff = [0]B - (0, -1) - [k](0, 1) = (0, -1) != (0, 1), while [8]diff = (0, 1).
    var sig_ord2: [64]u8 = @splat(0);
    @memcpy(sig_ord2[0..32], &ord2_sign1);
    try verify(.zip215, id_unred, sig_ord2, "order-2 torsion");
    try std.testing.expectError(
        error.InvalidSignature,
        verify(.pre_zip215, id_unred, sig_ord2, "order-2 torsion"),
    );

    // Every entry in PreCanopyExcludedPointEncodings is rejected as R under .pre_zip215.
    const valid_pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    for (pre_canopy_excluded_point_encodings) |excluded| {
        var sig: [64]u8 = @splat(0);
        @memcpy(sig[0..32], &excluded);
        try std.testing.expectError(
            error.ExcludedSignaturePoint,
            verify(.pre_zip215, valid_pk, sig, "excluded"),
        );
    }

    // Scalar boundary S = l - 1 vs S = l; non-curve encodings rejected.
    var s_l: [32]u8 = undefined;
    std.mem.writeInt(u256, &s_l, Curve.scalar.field_order, .little);
    var s_l_minus_1: [32]u8 = undefined;
    std.mem.writeInt(u256, &s_l_minus_1, Curve.scalar.field_order - 1, .little);
    try std.testing.expect(is_canonical_scalar(s_l_minus_1));
    try std.testing.expect(!is_canonical_scalar(s_l));
    // y = 2 has (2^2 - 1)/(d*2^2 + 1) non-square mod 2^255 - 19 -> not on curve.
    const non_curve = hex32("0200000000000000000000000000000000000000000000000000000000000000");
    try std.testing.expect(decode_point(non_curve) == null);
    var bad_r_sig: [64]u8 = @splat(0);
    @memcpy(bad_r_sig[0..32], &non_curve);
    try std.testing.expectError(
        error.InvalidPublicKeyEncoding,
        verify(.zip215, non_curve, sig_ord2, ""),
    );
    try std.testing.expectError(
        error.InvalidSignatureEncoding,
        verify(.zip215, valid_pk, bad_r_sig, ""),
    );
    try std.testing.expectEqual(Rule.pre_zip215, rule_for_epoch(.heartwood));
    try std.testing.expectEqual(Rule.zip215, rule_for_epoch(.canopy));
}

test "seeded deterministic property test against std Ed25519 signing" {
    const StdEd25519 = std.crypto.sign.Ed25519;
    var prng = std.Random.DefaultPrng.init(0x4544_3235_3531_395a);
    const rand = prng.random();

    var i: u32 = 0;
    while (i < 16) : (i += 1) {
        var seed: [32]u8 = undefined;
        var msg: [48]u8 = undefined;
        rand.bytes(&seed);
        rand.bytes(&msg);
        const msg_len: u32 = rand.intRangeAtMost(u32, 0, 48);
        const kp = try StdEd25519.KeyPair.generateDeterministic(seed);
        const sig = try kp.sign(msg[0..msg_len], null);
        const pk_bytes = kp.public_key.toBytes();
        const sig_bytes = sig.toBytes();

        try verify(.pre_zip215, pk_bytes, sig_bytes, msg[0..msg_len]);
        try verify(.zip215, pk_bytes, sig_bytes, msg[0..msg_len]);

        // Mutating any byte in S or message must fail under both rules.
        var bad_sig = sig_bytes;
        bad_sig[32 + (i % 31)] ^= 0x01;
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.zip215, pk_bytes, bad_sig, msg[0..msg_len]),
        );
        if (msg_len > 0) {
            var bad_msg = msg;
            bad_msg[i % msg_len] ^= 0x80;
            try std.testing.expectError(
                error.InvalidSignature,
                verify(.zip215, pk_bytes, sig_bytes, bad_msg[0..msg_len]),
            );
        }
    }
}
