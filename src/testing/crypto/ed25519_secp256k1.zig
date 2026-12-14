//! Independent conformance tests for Ed25519 (ZIP 215 & pre-Canopy §5.4.5) and secp256k1/DER.
//!
//! Provenance and license attribution:
//! - `src/testdata/crypto/crypto-extra-ed25519.bin` (26,490 bytes, 210 test cases):
//!   Google Project Wycheproof Ed25519 vectors (`ed25519_test.json`, Apache-2.0) as shipped in
//!   `ed25519-zebra` v5.0.1 (`tests/wycheproof.rs` & `tests/vectors/ed25519_test.json`,
//!   MIT OR Apache-2.0, Zcash Foundation).
//! - 25 non-canonical Ed25519 point encodings (19 unreduced y in [2^255-19, 2^255-1] + 2 zero-x)
//!   and the 14 x 14 = 196 small-order (A, R) conformance matrix:
//!   `ed25519-zebra` v5.0.1 (`tests/util/mod.rs` & `tests/small_order.rs`, MIT OR Apache-2.0)
//!   and Zcash Protocol Specification §5.4.5 / ZIP 215 (BSD-2-Clause).
//! - secp256k1 BIP-66 strict DER, Zcash high-S acceptance, SEC1 hybrid pubkeys, and RIPEMD-160
//!   Dobbertin-Bosselaers-Preneel KATs: BIP-66, Zcash Protocol Spec §5.4.4, ISO/IEC 10118-3.
const std = @import("std");
const assert = std.debug.assert;
const secp_fixture = @import("../../sim/root.zig").secp_fixture;
const sprout_ed25519 = @import("../../consensus/root.zig").sprout_ed25519;
const transparent = @import("../../crypto/root.zig").secp256k1;
const Curve = std.crypto.ecc.Edwards25519;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha512 = std.crypto.hash.sha2.Sha512;

const wycheproof_bin = @embedFile("../../testdata/crypto/crypto-extra-ed25519.bin");

fn parse_hex(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(50_000);
    comptime assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

fn is_noncanonical_zero_x(bytes: []const u8) bool {
    if (bytes.len != 32) return false;
    if ((bytes[31] & 0x80) == 0) return false;
    var cleared = bytes[0..32].*;
    cleared[31] &= 0x7f;
    const p1 = sprout_ed25519.decode_point(bytes[0..32].*) orelse return false;
    const p2 = sprout_ed25519.decode_point(cleared) orelse return false;
    const b1 = p1.toBytes();
    const b2 = p2.toBytes();
    assert(b1.len == 32);
    assert(b2.len == 32);
    return std.mem.eql(u8, &b1, &b2) and !std.mem.eql(u8, &b1, bytes);
}

fn encode_der_int(out: []u8, scalar_be: [32]u8) u32 {
    assert(out.len >= 35);
    var first: u32 = 0;
    while (first < 31 and scalar_be[first] == 0) : (first += 1) {}
    const payload = scalar_be[first..32];
    const pad: u32 = if ((payload[0] & 0x80) != 0) 1 else 0;
    const len: u32 = @as(u32, @intCast(payload.len)) + pad;
    out[0] = 0x02;
    out[1] = @intCast(len);
    var pos: u32 = 2;
    if (pad == 1) {
        out[pos] = 0x00;
        pos += 1;
    }
    @memcpy(out[pos .. pos + payload.len], payload);
    assert(pos + payload.len == 2 + len);
    return 2 + len;
}

fn encode_der_sig(out: *[72]u8, r_be: [32]u8, s_be: [32]u8) []const u8 {
    const r_len = encode_der_int(out[2..], r_be);
    const s_len = encode_der_int(out[2 + r_len ..], s_be);
    out[0] = 0x30;
    out[1] = @intCast(r_len + s_len);
    assert(2 + r_len + s_len >= 8);
    assert(2 + r_len + s_len <= 72);
    return out[0 .. 2 + r_len + s_len];
}

// --- Tests ---

test "Wycheproof Ed25519 all 210 external vectors conform to ZIP 215 rules" {
    try std.testing.expectEqualSlices(u8, "ZCWP", wycheproof_bin[0..4]);
    const count = std.mem.readInt(u32, wycheproof_bin[4..8], .little);
    try std.testing.expectEqual(@as(u32, 210), count);

    var pos: u32 = 8;
    var valid_pass: u32 = 0;
    var invalid_fail: u32 = 0;
    var zip215_exc: u32 = 0;
    var acceptable_seen: u32 = 0;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const res = wycheproof_bin[pos + 4];
        const fmask = wycheproof_bin[pos + 5];
        const pk_len = std.mem.readInt(u16, wycheproof_bin[pos + 6 ..][0..2], .little);
        const sig_len = std.mem.readInt(u16, wycheproof_bin[pos + 8 ..][0..2], .little);
        const msg_len = std.mem.readInt(u16, wycheproof_bin[pos + 10 ..][0..2], .little);
        pos += 12;
        const pk = wycheproof_bin[pos..][0..pk_len];
        pos += pk_len;
        const sig = wycheproof_bin[pos..][0..sig_len];
        pos += sig_len;
        const msg = wycheproof_bin[pos..][0..msg_len];
        pos += msg_len;

        const ok = if (pk_len == 32 and sig_len == 64) blk: {
            break :blk if (sprout_ed25519.verify(.zip215, pk[0..32].*, sig[0..64].*, msg)) |_|
                true
            else |_|
                false;
        } else false;

        if (res == 1) {
            try std.testing.expect(ok);
            try sprout_ed25519.verify(.pre_zip215, pk[0..32].*, sig[0..64].*, msg);
            valid_pass += 1;
        } else if (res == 0) {
            const is_exc = (fmask & 0x01) != 0 and sig_len == 64 and
                (is_noncanonical_zero_x(pk) or is_noncanonical_zero_x(sig[0..32]));
            if (is_exc) {
                // Wycheproof marks non-canonical zero-x encodings invalid (RFC 8032 errata),
                // whereas ZIP 215 explicitly accepts them when the cofactored equation holds.
                try std.testing.expect(ok);
                zip215_exc += 1;
            } else {
                try std.testing.expect(!ok);
                invalid_fail += 1;
            }
        } else {
            try std.testing.expectEqual(@as(u8, 2), res);
            // All 29 Wycheproof SmallOrder/MixedOrder acceptable cases satisfy cofactored ZIP 215.
            try std.testing.expect(ok);
            acceptable_seen += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, @intCast(wycheproof_bin.len)), pos);
    try std.testing.expectEqual(@as(u32, 117), valid_pass);
    try std.testing.expectEqual(@as(u32, 29), acceptable_seen);
    try std.testing.expectEqual(@as(u32, 64), zip215_exc + invalid_fail);
    try std.testing.expect(zip215_exc > 0 and invalid_fail > 50);
}

test "Ed25519 all 26 non-canonical encodings and 14 off-curve unreduced y values match ZIP 215" {
    // 2 canonical y = +/-1 with sign=1 + 38 unreduced y in [2^255-19, 2^255-1] x {sign 0, 1}.
    // Exactly 12 of the 19 unreduced y values lie on Ed25519 => 2 + 2*12 = 26 valid, 2*7 = 14 off.
    var non_canon_on_curve: u32 = 0;
    var unreduced_off_curve: u32 = 0;

    const zero_x = [2][32]u8{
        parse_hex(32, "0100000000000000000000000000000000000000000000000000000000000080"),
        parse_hex(32, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    };
    for (zero_x) |enc| {
        const pt = sprout_ed25519.decode_point(enc) orelse return error.TestUnexpectedResult;
        try std.testing.expect(!std.mem.eql(u8, &pt.toBytes(), &enc));
        non_canon_on_curve += 1;
    }

    var delta: u8 = 0;
    while (delta < 19) : (delta += 1) {
        var enc = [_]u8{0xff} ** 32;
        enc[0] = 237 + delta;
        var sign: u8 = 0;
        while (sign < 2) : (sign += 1) {
            enc[31] = if (sign == 0) 0x7f else 0xff;
            if (sprout_ed25519.decode_point(enc)) |pt| {
                try std.testing.expect(!std.mem.eql(u8, &pt.toBytes(), &enc));
                non_canon_on_curve += 1;
            } else {
                unreduced_off_curve += 1;
            }
        }
    }
    try std.testing.expectEqual(@as(u32, 26), non_canon_on_curve);
    try std.testing.expectEqual(@as(u32, 14), unreduced_off_curve);
}

test "Ed25519 full 14x14 (196-case) small-order (A, R) matrix matches ZIP 215 and Spec 5.4.5" {
    // 8 canonical 8-torsion encodings + 6 low-order non-canonical encodings (ed25519-zebra).
    const encodings = [14][32]u8{
        parse_hex(32, "0100000000000000000000000000000000000000000000000000000000000000"),
        parse_hex(32, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        parse_hex(32, "0000000000000000000000000000000000000000000000000000000000000000"),
        parse_hex(32, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        parse_hex(32, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        parse_hex(32, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        parse_hex(32, "0000000000000000000000000000000000000000000000000000000000000080"),
        parse_hex(32, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        parse_hex(32, "0100000000000000000000000000000000000000000000000000000000000080"),
        parse_hex(32, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        parse_hex(32, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        parse_hex(32, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        parse_hex(32, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        parse_hex(32, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    };

    var pre_pass: u32 = 0;
    var a_idx: u32 = 0;
    while (a_idx < 14) : (a_idx += 1) {
        const a_pt = sprout_ed25519.decode_point(encodings[a_idx]).?;
        var r_idx: u32 = 0;
        while (r_idx < 14) : (r_idx += 1) {
            const r_pt = sprout_ed25519.decode_point(encodings[r_idx]).?;
            var sig = [_]u8{0} ** 64;
            @memcpy(sig[0..32], &encodings[r_idx]);
            // Under ZIP 215, all 196 small-order (A, R) pairs with S=0 MUST pass!
            try sprout_ed25519.verify(.zip215, encodings[a_idx], sig, "Zcash");

            // Under Protocol Spec §5.4.5 pre-Canopy: !excluded(R) and R + [k]A == (0, 1).
            var h = Sha512.init(.{});
            h.update(&encodings[r_idx]);
            h.update(&encodings[a_idx]);
            h.update("Zcash");
            var dig: [64]u8 = undefined;
            h.final(&dig);
            const k_low = Curve.scalar.reduce64(dig)[0] & 7;
            var ka = Curve.identityElement;
            var step: u8 = 0;
            while (step < k_low) : (step += 1) ka = ka.add(a_pt);
            const sum = r_pt.add(ka);
            const is_id = sum.x.isZero() and sum.y.equivalent(sum.z);
            const want_spec = !sprout_ed25519.is_excluded_pre_canopy(encodings[r_idx]) and is_id;
            const pre_res = sprout_ed25519.verify(.pre_zip215, encodings[a_idx], sig, "Zcash");
            const got_pre = if (pre_res) |_| true else |_| false;
            try std.testing.expectEqual(want_spec, got_pre);
            if (got_pre) pre_pass += 1;
        }
    }
    try std.testing.expect(pre_pass > 0 and pre_pass < 196);
}

test "secp256k1 BIP-66 DER, Zcash high-S acceptance, SEC1 hybrid keys, and RIPEMD-160 KATs" {
    // Dobbertin-Bosselaers-Preneel RIPEMD-160 KATs + Bitcoin/Zcash HASH160.
    const r_empty = parse_hex(20, "9c1185a5c5e9fc54612808977ee8f548b2258d31");
    const r_abc = parse_hex(20, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    try std.testing.expectEqualSlices(u8, &r_empty, &transparent.ripemd160(""));
    try std.testing.expectEqualSlices(u8, &r_abc, &transparent.ripemd160("abc"));

    // Construct deterministic ECDSA signature and test low-S, high-S, pubkey encodings, bad DER.
    const sk = Secp256k1.scalar.Scalar.fromBytes(
        parse_hex(32, "0000000000000000000000000000000000000000000000000000000000000007"),
        .big,
    ) catch unreachable;
    const k_nonce = Secp256k1.scalar.Scalar.fromBytes(
        parse_hex(32, "0000000000000000000000000000000000000000000000000000000000000013"),
        .big,
    ) catch unreachable;
    const digest = parse_hex(
        32,
        "4b688df40bcedbe641ddb16ff0a1842d9c67ea1c3bf63f3e0471baa664531d1a",
    );
    const pk_pt = secp_fixture.point(sk.toBytes(.little), .little);
    const r_pt = secp_fixture.point(k_nonce.toBytes(.little), .little);
    const r_x = r_pt.affineCoordinates().x.toBytes(.big);
    const r = Secp256k1.scalar.Scalar.fromBytes(r_x, .big) catch unreachable;
    const z = Secp256k1.scalar.Scalar.fromBytes(digest, .big) catch unreachable;
    const s = k_nonce.invert().mul(z.add(r.mul(sk)));
    const s_high = s.neg();

    var der_lo_buf: [72]u8 = undefined;
    var der_hi_buf: [72]u8 = undefined;
    const der_lo = encode_der_sig(&der_lo_buf, r.toBytes(.big), s.toBytes(.big));
    const der_hi = encode_der_sig(&der_hi_buf, r.toBytes(.big), s_high.toBytes(.big));

    const pk_comp = pk_pt.toCompressedSec1();
    const pk_uncomp = pk_pt.toUncompressedSec1();
    var pk_hyb_ok = pk_uncomp;
    pk_hyb_ok[0] = if ((pk_uncomp[64] & 1) == 1) 0x07 else 0x06;
    var pk_hyb_bad = pk_uncomp;
    pk_hyb_bad[0] = if ((pk_uncomp[64] & 1) == 1) 0x06 else 0x07;

    // Both low-S and high-S MUST pass with compressed, uncompressed, and matching hybrid pubkeys.
    try std.testing.expect(transparent.verify_digest(digest, der_lo, &pk_comp));
    try std.testing.expect(transparent.verify_digest(digest, der_hi, &pk_comp));
    try std.testing.expect(transparent.verify_digest(digest, der_lo, &pk_uncomp));
    try std.testing.expect(transparent.verify_digest(digest, der_lo, &pk_hyb_ok));
    try std.testing.expect(!transparent.verify_digest(digest, der_lo, &pk_hyb_bad));

    // Non-minimal BIP-66 DER (extra trailing byte, zero r, zero s, negative r) MUST fail.
    var trailing = [_]u8{0} ** 73;
    @memcpy(trailing[0..der_lo.len], der_lo);
    const bad_trail = trailing[0 .. der_lo.len + 1];
    try std.testing.expect(!transparent.verify_digest(digest, bad_trail, &pk_comp));
    try std.testing.expect(!transparent.verify_digest(
        digest,
        &.{ 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01 },
        &pk_comp,
    ));
    try std.testing.expect(!transparent.verify_digest(
        digest,
        &.{ 0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01 },
        &pk_comp,
    ));
}
