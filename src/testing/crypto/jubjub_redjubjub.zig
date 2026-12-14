//! Independent conformance tests for Jubjub, ZIP 216, GroupHash, PedersenHash, and RedJubjub.
//!
//! Provenance and license attribution:
//! - `src/testdata/crypto/crypto-extra-redjubjub.bin` (10,768 bytes):
//!   - 32 RedJubjub SpendAuth + 32 RedJubjub Binding signatures from `librustzcash` / `reddsa`
//!     (`../common/crates/reddsa/tests/librustzcash_vectors.rs`, MIT OR Apache-2.0).
//!   - 10 randomized Sapling SpendAuth signature vectors `(sk, vk, alpha, rsk, rvk, m, sig)` from
//!     `sapling-crypto` (`../common/crates/sapling-crypto/src/test_vectors/signatures.rs`,
//!     MIT OR Apache-2.0).
//! - 16 serialization consistency vectors (`k * 8 * FULL_GENERATOR`), 8-torsion subgroup points,
//!   and ZIP 216 non-canonical `(0, +/-1)` encodings: `zcash/jubjub`
//!   (`../common/crates/jubjub/src/lib.rs`, MIT OR Apache-2.0).
//! - Sapling PedersenHash known-answer vectors: `sapling-crypto`
//!   (`../common/crates/sapling-crypto/src/pedersen_hash/test_vectors.rs`, MIT OR Apache-2.0,
//!   from `zcash-test-vectors/sapling_pedersen.py`).
const std = @import("std");
const assert = std.debug.assert;
const jubjub = @import("../../crypto/root.zig").jubjub;

const Fq = jubjub.Fq;
const Fr = jubjub.Fr;
const AffinePoint = jubjub.AffinePoint;
const Point = jubjub.Point;

const redjubjub_bin = @embedFile("../../testdata/crypto/crypto-extra-redjubjub.bin");

fn parse_hex(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(50_000);
    comptime assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

fn parse_fq_be(comptime hex: *const [64]u8) Fq {
    comptime assert(hex.len == 64);
    var raw = parse_hex(32, hex);
    std.mem.reverse(u8, &raw);
    const out = Fq.from_bytes(raw) catch unreachable;
    assert(std.mem.eql(u8, &out.to_bytes(), &raw));
    return out;
}

/// Sapling PedersenHash computed strictly from `jubjub.find_group_hash` + `Point` (§5.4.1.7).
fn pedersen_hash_bits(bits: []const u8) !Point {
    assert(bits.len > 0 and bits.len <= 63 * 3 * 6);
    var result = Point.identity;
    var seg: u32 = 0;
    var pos: u32 = 0;
    while (pos < bits.len) : (seg += 1) {
        var acc = Fr.zero;
        var cur = Fr.one;
        var chunk: u32 = 0;
        while (chunk < 63 and pos < bits.len) : (chunk += 1) {
            const b0 = bits[pos] == '1';
            pos += 1;
            const b1 = if (pos < bits.len) blk: {
                const v = bits[pos] == '1';
                pos += 1;
                break :blk v;
            } else false;
            const b2 = if (pos < bits.len) blk: {
                const v = bits[pos] == '1';
                pos += 1;
                break :blk v;
            } else false;
            var term = cur;
            if (b0) term = term.add(cur);
            cur = cur.double();
            if (b1) term = term.add(cur);
            if (b2) term = term.neg();
            acc = acc.add(term);
            if (chunk + 1 < 63) cur = cur.double().double().double();
        }
        var seg_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &seg_le, seg, .little);
        const gen = jubjub.find_group_hash("Zcash_PH".*, &seg_le) orelse return error.InvalidPoint;
        result = result.add(gen.mul(acc));
    }
    assert(result.is_on_curve());
    return result;
}

// --- Tests ---

test "RedJubjub all 32 SpendAuth + 32 Binding librustzcash vectors and negative mutations" {
    try std.testing.expectEqualSlices(u8, "ZCRJ", redjubjub_bin[0..4]);
    const spend_cnt = std.mem.readInt(u32, redjubjub_bin[4..8], .little);
    const bind_cnt = std.mem.readInt(u32, redjubjub_bin[8..12], .little);
    try std.testing.expectEqual(@as(u32, 32), spend_cnt);
    try std.testing.expectEqual(@as(u32, 32), bind_cnt);

    var i: u32 = 0;
    while (i < spend_cnt) : (i += 1) {
        const base = 16 + i * 128;
        const msg = redjubjub_bin[base..][0..32];
        const sig: [64]u8 = redjubjub_bin[base + 32 ..][0..64].*;
        const pk: [32]u8 = redjubjub_bin[base + 96 ..][0..32].*;
        try jubjub.verify(.spend, pk, sig, msg);
        // Cross-domain rejection: SpendAuth signature MUST fail under Binding basepoint.
        try std.testing.expectError(error.InvalidSignature, jubjub.verify(.binding, pk, sig, msg));
        if (i < 4) {
            var bad_msg = msg.*;
            bad_msg[0] ^= 0x01;
            try std.testing.expectError(
                error.InvalidSignature,
                jubjub.verify(.spend, pk, sig, &bad_msg),
            );
            var bad_s = sig;
            bad_s[32] ^= 0x01;
            try std.testing.expectError(
                error.InvalidSignature,
                jubjub.verify(.spend, pk, bad_s, msg),
            );
        }
    }

    const bind_base = 16 + spend_cnt * 128;
    i = 0;
    while (i < bind_cnt) : (i += 1) {
        const base = bind_base + i * 128;
        const msg = redjubjub_bin[base..][0..32];
        const sig: [64]u8 = redjubjub_bin[base + 32 ..][0..64].*;
        const pk: [32]u8 = redjubjub_bin[base + 96 ..][0..32].*;
        try jubjub.verify(.binding, pk, sig, msg);
        try std.testing.expectError(error.InvalidSignature, jubjub.verify(.spend, pk, sig, msg));
    }
}

test "Sapling all 10 randomized SpendAuth vectors verify key rerandomization and signature" {
    const rand_cnt = std.mem.readInt(u32, redjubjub_bin[12..16], .little);
    try std.testing.expectEqual(@as(u32, 10), rand_cnt);
    const rand_base = 16 + 64 * 128;
    const g_spend = jubjub.spend_auth_base();

    var i: u32 = 0;
    while (i < rand_cnt) : (i += 1) {
        const base = rand_base + i * 320;
        const sk = try Fr.from_bytes(redjubjub_bin[base..][0..32].*);
        const vk_exp: [32]u8 = redjubjub_bin[base + 32 ..][0..32].*;
        const alpha = try Fr.from_bytes(redjubjub_bin[base + 64 ..][0..32].*);
        const rsk_exp = try Fr.from_bytes(redjubjub_bin[base + 96 ..][0..32].*);
        const rvk_exp: [32]u8 = redjubjub_bin[base + 128 ..][0..32].*;
        const msg = redjubjub_bin[base + 160 ..][0..32];
        const sig: [64]u8 = redjubjub_bin[base + 192 ..][0..64].*;
        const rsig: [64]u8 = redjubjub_bin[base + 256 ..][0..64].*;

        // Check sk -> vk, rsk == sk + alpha mod r_J, and rvk == vk + [alpha]G_spend.
        const vk_pt = g_spend.mul(sk);
        try std.testing.expectEqualSlices(u8, &vk_exp, &vk_pt.to_bytes());
        try std.testing.expect(sk.add(alpha).eql(rsk_exp));
        const rvk_pt = vk_pt.add(g_spend.mul(alpha));
        try std.testing.expectEqualSlices(u8, &rvk_exp, &rvk_pt.to_bytes());
        try std.testing.expect(g_spend.mul(rsk_exp).eql(rvk_pt));

        // sig verifies under vk (fails under rvk); rsig verifies under rvk (fails under vk)!
        try jubjub.verify(.spend, vk_exp, sig, msg);
        try jubjub.verify(.spend, rvk_exp, rsig, msg);
        try std.testing.expectError(
            error.InvalidSignature,
            jubjub.verify(.spend, rvk_exp, sig, msg),
        );
        try std.testing.expectError(
            error.InvalidSignature,
            jubjub.verify(.spend, vk_exp, rsig, msg),
        );
    }
}

test "Jubjub 6 upstream serialization vectors, ZIP 216, and mixed-torsion RedJubjub rules" {
    // First 6 published vectors of k * (8 * FULL_GENERATOR) from zcash/jubjub/src/lib.rs.
    const full_gen_v = Fq.from_u64(11);
    const full_gen_u = parse_fq_be(
        "62edcbb8bf3787c88b0f03ddd60a8187caf55d1b29bf81afe4b3d35df1a7adfe",
    );
    const full_gen = try AffinePoint.from_coords(full_gen_u, full_gen_v);
    const gen = full_gen.to_extended().mul_by_cofactor();
    const expected_bytes = [6][32]u8{
        parse_hex(32, "cb550cd538ea0cc1138480408e6eaab9b36c613f0dd3f7784fdb6eea837b13d7"),
        parse_hex(32, "719af0e6e0c6d0aa680f3b7e97dee9c3cbc3a7815979f08e33a640fab8ca9ab1"),
        parse_hex(32, "c5295dd1cb37a4ae58005ac7019c958df01d0e5256e17e81ba9d94a2db339cc7"),
        parse_hex(32, "b675faf151c4c7e3974af311dd61c88bc053e723d60e5f4582c90474b113b300"),
        parse_hex(32, "76291dc83cbd77fc4e28e612d0dd26d6b0fa040a4d651ad8c1c6e25419b1e6b9"),
        parse_hex(32, "e2bde3d0707588624826d3a7fe52ae7170a68aaba67134fb81c58a2dc3073d8c"),
    };
    var p = gen;
    var i: u32 = 0;
    while (i < expected_bytes.len) : (i += 1) {
        try std.testing.expectEqualSlices(u8, &expected_bytes[i], &p.to_bytes());
        try std.testing.expect((try Point.from_bytes(expected_bytes[i])).eql(p));
        p = p.add(gen);
    }

    // Cofactor verification edge behavior across all 8 torsion points:
    // - Small-order vk: rejected by .spend (SmallOrderKey), accepted by .binding with R=T, S=0!
    // - Mixed-order vk = [sk]G + T8 and R = [r]G + T8: ACCEPTED by .spend & .binding!
    const t8 = try Point.from_bytes(
        parse_hex(32, "dd96f4ef68200dffa1a484f390ee069166724dad3530a1162e986619b2bd58c9"),
    );
    var cur = Point.identity;
    var k: u32 = 0;
    while (k < 8) : (k += 1) {
        try std.testing.expect(cur.is_small_order());
        const tb = cur.to_bytes();
        var sig0 = [_]u8{0} ** 64;
        @memcpy(sig0[0..32], &tb);
        try std.testing.expectError(error.SmallOrderKey, jubjub.verify(.spend, tb, sig0, "msg"));
        try jubjub.verify(.binding, tb, sig0, "msg");

        const sk = Fr.from_u64(42 + k);
        const nonce = Fr.from_u64(99 + k);
        const vk_mix = jubjub.spend_auth_base().mul(sk).add(cur).to_bytes();
        const r_mix = jubjub.spend_auth_base().mul(nonce).add(cur).to_bytes();
        const c = jubjub.hash_to_scalar(r_mix, vk_mix, "mixed");
        var sig_mix: [64]u8 = undefined;
        @memcpy(sig_mix[0..32], &r_mix);
        @memcpy(sig_mix[32..64], &nonce.add(c.mul(sk)).to_bytes());
        try jubjub.verify(.spend, vk_mix, sig_mix, "mixed");
        cur = cur.add(t8);
    }

    // ZIP 216 non-canonical (0, +/-1) rejected in both vk and R; non-canonical S == r_J rejected.
    const nc1 = parse_hex(32, "0100000000000000000000000000000000000000000000000000000000000080");
    var sig_nc = [_]u8{0} ** 64;
    @memcpy(sig_nc[0..32], &nc1);
    try std.testing.expectError(
        error.InvalidSignatureEncoding,
        jubjub.verify(.binding, Point.identity.to_bytes(), sig_nc, "x"),
    );
    var sig_s_mod = [_]u8{0} ** 64;
    sig_s_mod[0] = 1;
    std.mem.writeInt(u256, sig_s_mod[32..64], jubjub.fr_modulus, .little);
    try std.testing.expectError(
        error.InvalidSignatureScalar,
        jubjub.verify(.binding, Point.identity.to_bytes(), sig_s_mod, "x"),
    );
}

test "Sapling PedersenHash matches published sapling-crypto test vectors" {
    const cases = [_]struct { bits: []const u8, u: *const [64]u8, v: *const [64]u8 }{
        .{
            .bits = "111111",
            .u = "06b1187c11ca4fb4383b2e0d0dbbde3ad3617338b5029187ec65a5eaed5e4d0b",
            .v = "3ce70f536652f0dea496393a1e55c4e08b9d55508e16d11e5db40d4810cbc982",
        },
        .{
            .bits = "1111110",
            .u = "2fc3bc454c337f71d4f04f86304262fcbfc9ecd808716b92fc42cbe6827f7f1a",
            .v = "46d0d25bf1a654eedc6a9b1e5af398925113959feac31b7a2c036ff9b9ec0638",
        },
        .{
            .bits = "1111111",
            .u = "4f8ce0e0a9e674b3ab9606a7d7aefba386e81583d81918127814cde41d209d97",
            .v = "312b5ab93b14c9b9af334fe1fe3c50fffb53fbd074fa40ca600febde7c97e346",
        },
        .{
            // Trailing zero padding in final 3-bit chunk produces identical hash!
            .bits = "111111100",
            .u = "4f8ce0e0a9e674b3ab9606a7d7aefba386e81583d81918127814cde41d209d97",
            .v = "312b5ab93b14c9b9af334fe1fe3c50fffb53fbd074fa40ca600febde7c97e346",
        },
        .{
            .bits = "1111111011010000100000110010000000101110101110101100000101110111" ++
                "0100010011100101101100100000001100000000110111111101001100011110" ++
                "1000110010101101101101111101000001011101011110101000010000",
            .u = "599ab788360ae8c6d5bb7618aec37056d6227408d857fdc394078a3d7afdfe0f",
            .v = "4320c373da670e28d168f4ffd72b43208e8c815f40841682c57a3ee1d005a527",
        },
    };
    inline for (cases) |c| {
        const aff = (try pedersen_hash_bits(c.bits)).to_affine();
        try std.testing.expect(aff.u.eql(parse_fq_be(c.u)));
        try std.testing.expect(aff.v.eql(parse_fq_be(c.v)));
    }
}
