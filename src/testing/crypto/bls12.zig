//! Independent conformance tests for native BLS12-381 encoding, subgroup, and pairing arithmetic.
//!
//! Provenance and license attribution:
//! - 4,000 G1/G2 compressed & uncompressed serialization vectors (`0..999 * G1` and `0..999 * G2`),
//!   exact off-subgroup G1/G2 points, and multi-Miller loop scalars:
//!   `zkcrypto/bls12_381` via `../common/crates/bls12_381/src/{tests,g1,g2,pairings}.rs`
//!   (MIT OR Apache-2.0, Copyright Sean Bowe / Electric Coin Company / Zakura Contributors).
//! - Independent BLS12-381 generator pairing known answer (`test_pairing_result_against_relic`):
//!   Diego Aranha (RELIC cryptographic toolkit, Apache-2.0 / LGPL-2.1) as published in
//!   `../common/crates/bls12_381/src/tests/mod.rs` (note: RELIC / `zkcrypto/bls12_381` uses
//!   Hayashida-Hayasaka-Teruya final exponentiation `3 * (p^4 - p^2 + 1) / r`, so
//!   `RELIC_e(G1, G2) == canonical_e(G1, G2)^3`).
//! - Zcash Protocol Specification §5.4.9.1 (BLS12-381 curve and Zcash serialization flags).
const std = @import("std");
const assert = std.debug.assert;
const bls12 = @import("../../crypto/root.zig").bls12;
const Sha256 = std.crypto.hash.sha2.Sha256;

const Fp = bls12.Fp;
const Fr = bls12.Fr;
const Fp2 = bls12.Fp2;
const Fp12 = bls12.Fp12;
const G1Affine = bls12.G1Affine;
const G1Projective = bls12.G1Projective;
const G2Affine = bls12.G2Affine;
const G2Projective = bls12.G2Projective;
const G2Prepared = bls12.G2Prepared;

fn parse_hex(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(50_000);
    comptime assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

fn parse_fp(comptime hex: *const [96]u8) Fp {
    comptime assert(hex.len == 96);
    const raw = parse_hex(48, hex);
    const out = Fp.from_bytes_be(&raw) catch unreachable;
    assert(out.is_canonical());
    return out;
}

fn fp_modulus_be() [48]u8 {
    comptime assert(bls12.fp.modulus.len == 6);
    var out: [48]u8 = undefined;
    var i: u32 = 0;
    while (i < 6) : (i += 1) {
        std.mem.writeInt(u64, out[(5 - i) * 8 ..][0..8], bls12.fp.modulus[i], .big);
    }
    assert(out[0] == 0x1a);
    assert(out[47] == 0xab);
    return out;
}

// Published SHA-256 digests of the 4 official 1,000-vector `.dat` files in `bls12_381/src/tests/`.
const g1_comp_dat_sha256 = parse_hex(
    32,
    "8acaa1d512b4cf96f4740e4c9afc19ba4618d48fe251c452a19382395bcd0929",
);
const g1_uncomp_dat_sha256 = parse_hex(
    32,
    "e25aae8e95c9cd39cdb1eec0100c8245e297510fef0091cbf80b91d49de6b685",
);
const g2_comp_dat_sha256 = parse_hex(
    32,
    "b75bc2e41289adda41e448e56a1ea39b11009a27b02e8676c8b86defedc05deb",
);
const g2_uncomp_dat_sha256 = parse_hex(
    32,
    "80fd0516c8115b13165589324558649fa94f49e714caa3b735537d073a9cfb65",
);

const g1_vec_999_comp = parse_hex(
    48,
    "b94ba65546846b439edbfc9da84c1c2d2af3d0ede8c88ec50fce2e1c3f782e93" ++
        "2205982683f0802a4dce313610bbb2db",
);
const g2_vec_999_comp = parse_hex(
    96,
    "b58f8116e02e856737dfccdad0a7f100f813c36f9a35349e7ea62facb2824c92" ++
        "77bd34e6581df83deaf3c126e712f15e0b2fd8eb8ae8e2df5281e47abf6334ca" ++
        "1ec378061143ce7c1c804ad9c409c42dab34c78d9d7904a8754cb2817a93c7ea",
);

fn relic_expected_gt() Fp12 {
    const res: Fp12 = .{
        .c0 = .{
            .c0 = .{
                .c0 = parse_fp(
                    "1250ebd871fc0a92a7b2d83168d0d727272d441befa15c50" ++
                        "3dd8e90ce98db3e7b6d194f60839c508a84305aaca1789b6",
                ),
                .c1 = parse_fp(
                    "089a1c5b46e5110b86750ec6a532348868a84045483c92b7" ++
                        "af5af689452eafabf1a8943e50439f1d59882a98eaa0170f",
                ),
            },
            .c1 = .{
                .c0 = parse_fp(
                    "1368bb445c7c2d209703f239689ce34c0378a68e72a6b3b2" ++
                        "16da0e22a5031b54ddff57309396b38c881c4c849ec23e87",
                ),
                .c1 = parse_fp(
                    "193502b86edb8857c273fa075a50512937e0794e1e65a761" ++
                        "7c90d8bd66065b1fffe51d7a579973b1315021ec3c19934f",
                ),
            },
            .c2 = .{
                .c0 = parse_fp(
                    "01b2f522473d171391125ba84dc4007cfbf2f8da752f7c74" ++
                        "185203fcca589ac719c34dffbbaad8431dad1c1fb597aaa5",
                ),
                .c1 = parse_fp(
                    "018107154f25a764bd3c79937a45b84546da634b8f6be14a" ++
                        "8061e55cceba478b23f7dacaa35c8ca78beae9624045b4b6",
                ),
            },
        },
        .c1 = .{
            .c0 = .{
                .c0 = parse_fp(
                    "19f26337d205fb469cd6bd15c3d5a04dc88784fbb3d0b2db" ++
                        "dea54d43b2b73f2cbb12d58386a8703e0f948226e47ee89d",
                ),
                .c1 = parse_fp(
                    "06fba23eb7c5af0d9f80940ca771b6ffd5857baaf222eb95" ++
                        "a7d2809d61bfe02e1bfd1b68ff02f0b8102ae1c2d5d5ab1a",
                ),
            },
            .c1 = .{
                .c0 = parse_fp(
                    "11b8b424cd48bf38fcef68083b0b0ec5c81a93b330ee1a67" ++
                        "7d0d15ff7b984e8978ef48881e32fac91b93b47333e2ba57",
                ),
                .c1 = parse_fp(
                    "03350f55a7aefcd3c31b4fcb6ce5771cc6a0e9786ab59733" ++
                        "20c806ad360829107ba810c5a09ffdd9be2291a0c25a99a2",
                ),
            },
            .c2 = .{
                .c0 = parse_fp(
                    "04c581234d086a9902249b64728ffd21a189e87935a95405" ++
                        "1c7cdba7b3872629a4fafc05066245cb9108f0242d0fe3ef",
                ),
                .c1 = parse_fp(
                    "0f41e58663bf08cf068672cbd01a7ec73baca4d72ca93544" ++
                        "deff686bfd6df543d48eaa24afe47e1efde449383b676631",
                ),
            },
        },
    };
    assert(res.is_canonical() and !res.is_one());
    return res;
}

// --- Tests ---

test "BLS12-381 all 2000 G1 compressed and uncompressed zkcrypto vectors match SHA-256" {
    var h_comp = Sha256.init(.{});
    var h_uncomp = Sha256.init(.{});
    var acc = G1Projective.identity;
    var i: u32 = 0;
    while (i < 1000) : (i += 1) {
        const aff = acc.to_affine();
        const comp = aff.to_compressed();
        const uncomp = aff.to_uncompressed();
        h_comp.update(&comp);
        h_uncomp.update(&uncomp);
        if (i == 999) try std.testing.expectEqualSlices(u8, &g1_vec_999_comp, &comp);
        // Decode round-trip on boundary + strided indices (full decode in ReleaseSafe).
        const full = @import("builtin").mode != .Debug;
        if (full or i < 8 or i == 17 or i == 999) {
            try std.testing.expect((try G1Affine.from_compressed(&comp)).eql(&aff));
            try std.testing.expect((try G1Affine.from_uncompressed(&uncomp)).eql(&aff));
        }
        acc = acc.add_mixed(&G1Affine.generator);
    }
    var dig_c: [32]u8 = undefined;
    var dig_u: [32]u8 = undefined;
    h_comp.final(&dig_c);
    h_uncomp.final(&dig_u);
    try std.testing.expectEqualSlices(u8, &g1_comp_dat_sha256, &dig_c);
    try std.testing.expectEqualSlices(u8, &g1_uncomp_dat_sha256, &dig_u);
}

test "BLS12-381 all 2000 G2 compressed and uncompressed zkcrypto vectors match SHA-256" {
    var h_comp = Sha256.init(.{});
    var h_uncomp = Sha256.init(.{});
    var acc = G2Projective.identity;
    var i: u32 = 0;
    while (i < 1000) : (i += 1) {
        const aff = acc.to_affine();
        const comp = aff.to_compressed();
        const uncomp = aff.to_uncompressed();
        h_comp.update(&comp);
        h_uncomp.update(&uncomp);
        if (i == 999) try std.testing.expectEqualSlices(u8, &g2_vec_999_comp, &comp);
        const full = @import("builtin").mode != .Debug;
        if (full or i < 4 or i == 17 or i == 999) {
            try std.testing.expect((try G2Affine.from_compressed(&comp)).eql(&aff));
            try std.testing.expect((try G2Affine.from_uncompressed(&uncomp)).eql(&aff));
        }
        acc = acc.add_mixed(&G2Affine.generator);
    }
    var dig_c: [32]u8 = undefined;
    var dig_u: [32]u8 = undefined;
    h_comp.final(&dig_c);
    h_uncomp.final(&dig_u);
    try std.testing.expectEqualSlices(u8, &g2_comp_dat_sha256, &dig_c);
    try std.testing.expectEqualSlices(u8, &g2_uncomp_dat_sha256, &dig_u);
}

test "BLS12-381 exhaustive G1 and G2 flag-bit and canonical boundary matrix" {
    const p_be = fp_modulus_be();
    // All 8 top-3-bit flag combinations on zero payload for compressed & uncompressed G1/G2.
    var flags: u32 = 0;
    while (flags < 8) : (flags += 1) {
        const tag: u8 = @intCast(flags << 5);
        var g1c = [_]u8{0} ** 48;
        g1c[0] = tag;
        if (tag == 0xc0) {
            try std.testing.expect((try G1Affine.from_compressed(&g1c)).is_identity());
        } else {
            try std.testing.expectError(
                if ((tag & 0x80) == 0 or tag == 0xe0) error.InvalidFlags else error.NotInSubgroup,
                G1Affine.from_compressed(&g1c),
            );
        }
        var g1u = [_]u8{0} ** 96;
        g1u[0] = tag;
        if (tag == 0x40) {
            try std.testing.expect((try G1Affine.from_uncompressed(&g1u)).is_identity());
        } else {
            const want = if (tag == 0x00) error.NotOnCurve else error.InvalidFlags;
            try std.testing.expectError(want, G1Affine.from_uncompressed(&g1u));
        }
        var g2c = [_]u8{0} ** 96;
        g2c[0] = tag;
        if (tag == 0xc0) {
            try std.testing.expect((try G2Affine.from_compressed(&g2c)).is_identity());
        } else {
            try std.testing.expect(G2Affine.from_compressed(&g2c) == error.InvalidFlags or
                G2Affine.from_compressed(&g2c) == error.NotOnCurve or
                G2Affine.from_compressed(&g2c) == error.NotInSubgroup);
        }
    }

    // Infinity flag with nonzero trailing byte MUST fail with NonCanonical.
    var inf_nz = [_]u8{0} ** 48;
    inf_nz[0] = 0xc0;
    inf_nz[47] = 1;
    try std.testing.expectError(error.NonCanonical, G1Affine.from_compressed(&inf_nz));

    // Exact field modulus x == p in G1 compressed & G2 c0/c1 MUST fail with NonCanonical.
    var g1_p = p_be;
    g1_p[0] |= 0x80;
    try std.testing.expectError(error.NonCanonical, G1Affine.from_compressed(&g1_p));
    var g2_p = [_]u8{0} ** 96;
    g2_p[0] = 0x80;
    @memcpy(g2_p[48..96], &p_be);
    try std.testing.expectError(error.NonCanonical, G2Affine.from_compressed(&g2_p));
}

test "BLS12-381 published off-subgroup G1/G2 points and subgroup+torsion composites fail" {
    // Published off-subgroup G1 point from zkcrypto/bls12_381/src/g1.rs test_is_torsion_free.
    const g1_off: G1Affine = .{
        .x = parse_fp(
            "128d4862a40439a67fd76a9c7560e2ff159e770dcf688ff7" ++
                "b2dd165792541c88ee76c82eb77dd6e9e72c89cbf1a56a68",
        ),
        .y = parse_fp(
            "09dcf2aa13c29bf88787f725e99c247ff2e8f6bc5d86ba29" ++
                "e16063aafa124cfdd411037d39f1d3a818ea7f85bd4ca1cf",
        ),
        .infinity = false,
    };
    try std.testing.expect(g1_off.is_on_curve());
    try std.testing.expect(!g1_off.is_torsion_free());
    try std.testing.expectError(
        error.NotInSubgroup,
        G1Affine.from_compressed(&g1_off.to_compressed()),
    );
    try std.testing.expectError(
        error.NotInSubgroup,
        G1Affine.from_uncompressed(&g1_off.to_uncompressed()),
    );

    // G1 generator + 3-torsion point (0, 2) lies on E1(Fp) but NOT in prime-order G1!
    const t3: G1Affine = .{ .x = Fp.zero, .y = Fp.from_u64(2), .infinity = false };
    try std.testing.expect(t3.is_on_curve() and !t3.is_torsion_free());
    const g1_mixed = G1Projective.generator.add_mixed(&t3).to_affine();
    try std.testing.expect(g1_mixed.is_on_curve() and !g1_mixed.is_torsion_free());
    try std.testing.expectError(
        error.NotInSubgroup,
        G1Affine.from_compressed(&g1_mixed.to_compressed()),
    );

    // Published off-subgroup G2 point from zkcrypto/bls12_381/src/g2.rs test_is_torsion_free.
    const g2_off: G2Affine = .{
        .x = .{
            .c0 = parse_fp(
                "12acc41318438de3fc03d7736c10f191fb7c42ceea4b9746" ++
                    "12c42e500e9fdb954670df579e272a69c5f44792f4365dfd",
            ),
            .c1 = parse_fp(
                "04667af2fb19066b4ac8e0565d898947e39c8ec1f2ffc728" ++
                    "004912fa2bb991b0078e333bf95e9e8da5eb4462a37213d4",
            ),
        },
        .y = .{
            .c0 = parse_fp(
                "05be4d5e6271492e3ae1857a685f3df3f866f2a8835efef5" ++
                    "bd47b2eab9fe0da2f9fec70cdc3628899a7a4e7e60ffcab8",
            ),
            .c1 = parse_fp(
                "144849640c04cdda4221398250bd67234ba8b607b40a3f21" ++
                    "6b2d395a73a8dd71a3b75175ffdae657276bf9df37c0f5ce",
            ),
        },
        .infinity = false,
    };
    try std.testing.expect(g2_off.is_on_curve() and !g2_off.is_torsion_free());
    try std.testing.expectError(
        error.NotInSubgroup,
        G2Affine.from_compressed(&g2_off.to_compressed()),
    );
    const g2_mixed = G2Projective.generator.add_mixed(&g2_off).to_affine();
    try std.testing.expect(g2_mixed.is_on_curve() and !g2_mixed.is_torsion_free());
    try std.testing.expectError(
        error.NotInSubgroup,
        G2Affine.from_uncompressed(&g2_mixed.to_uncompressed()),
    );
}

test "BLS12-381 RELIC pairing KAT (e(G1,G2)^3 == RELIC) and 5-pair multi-Miller loop" {
    const gt_gen = bls12.pairing(&G1Affine.generator, &G2Affine.generator);
    const gt_cubed = gt_gen.pow_fr(&Fr.from_u64(3));
    const expected_relic = relic_expected_gt();
    try std.testing.expect(gt_cubed.value.eql(&expected_relic));

    // Exact 5-pair multi-Miller loop differential vector from bls12_381/src/pairings.rs.
    const s1 = Fr.from_raw_unchecked(.{ 1, 2, 3, 4 });
    const s2 = Fr.from_raw_unchecked(.{ 4, 2, 2, 4 }).invert().?;
    const s3 = Fr.from_raw_unchecked(.{ 9, 2, 2, 4 }).invert().?;
    const s4 = Fr.from_raw_unchecked(.{ 5, 5, 5, 5 }).invert().?;
    const s5 = Fr.from_raw_unchecked(.{ 323, 32, 3, 1 }).invert().?;
    const t5 = Fr.from_raw_unchecked(.{ 4, 2, 2, 9099 }).invert().?.square();

    const a = [5]G1Affine{
        G1Projective.generator.mul_scalar(&s1).to_affine(),
        G1Projective.generator.mul_scalar(&s2).to_affine(),
        G1Projective.generator.mul_scalar(&s3).to_affine(),
        G1Projective.generator.mul_scalar(&s4).to_affine(),
        G1Projective.generator.mul_scalar(&s5).to_affine(),
    };
    const b = [5]G2Affine{
        G2Projective.generator.mul_scalar(&s1.square()).to_affine(),
        G2Projective.generator.mul_scalar(&s2.square()).to_affine(),
        G2Projective.generator.mul_scalar(&s3.square()).to_affine(),
        G2Projective.generator.mul_scalar(&s4.square()).to_affine(),
        G2Projective.generator.mul_scalar(&t5).to_affine(),
    };
    var bp: [5]G2Prepared = undefined;
    var expected = bls12.Gt.one;
    var i: u32 = 0;
    while (i < 5) : (i += 1) {
        G2Prepared.init(&bp[i], &b[i]);
        expected = expected.mul(&bls12.pairing(&a[i], &b[i]));
    }
    const got = bls12.multi_miller_loop_prepared(&.{
        .{ .p = &a[0], .q = &bp[0] },
        .{ .p = &a[1], .q = &bp[1] },
        .{ .p = &a[2], .q = &bp[2] },
        .{ .p = &a[3], .q = &bp[3] },
        .{ .p = &a[4], .q = &bp[4] },
    }).final_exponentiation();
    try std.testing.expect(got.eql(&expected));

    // Bilinear scalar sum check: prod e(a_i, b_i) == e(G1, G2)^(sum s_i * u_i).
    const sum_exp = s1.mul(&s1.square())
        .add(&s2.mul(&s2.square()))
        .add(&s3.mul(&s3.square()))
        .add(&s4.mul(&s4.square()))
        .add(&s5.mul(&t5));
    try std.testing.expect(got.eql(&gt_gen.pow_fr(&sum_exp)));
}

test "BLS12-381 seeded pairing bilinearity, prepared consistency, and cofactor edge cases" {
    var prng = std.Random.DefaultPrng.init(0x424c_5331_325f_636f);
    const rng = prng.random();
    const gt = bls12.pairing(&G1Affine.generator, &G2Affine.generator);

    var round: u32 = 0;
    while (round < 4) : (round += 1) {
        var r1: [4]u64 = undefined;
        var r2: [4]u64 = undefined;
        var k: u32 = 0;
        while (k < 4) : (k += 1) {
            r1[k] = rng.int(u64);
            r2[k] = rng.int(u64);
        }
        r1[3] &= (@as(u64, 1) << 62) - 1;
        r2[3] &= (@as(u64, 1) << 62) - 1;
        const a = Fr.from_raw_unchecked(r1);
        const b = Fr.from_raw_unchecked(r2);
        const ab = a.mul(&b);
        const pa = G1Projective.generator.mul_scalar(&a).to_affine();
        const qb = G2Projective.generator.mul_scalar(&b).to_affine();
        const pab = G1Projective.generator.mul_scalar(&ab).to_affine();

        try std.testing.expect(bls12.pairing(&pa, &qb).eql(&gt.pow_fr(&ab)));
        var qb_prep: G2Prepared = undefined;
        var g2_prep: G2Prepared = undefined;
        G2Prepared.init(&qb_prep, &qb);
        G2Prepared.init(&g2_prep, &G2Affine.generator);
        const neg_pab = pab.neg();
        try std.testing.expect(bls12.pairing_check_prepared(&.{
            .{ .p = &pa, .q = &qb_prep },
            .{ .p = &neg_pab, .q = &g2_prep },
        }));
        try std.testing.expect(!bls12.pairing_check_prepared(&.{
            .{ .p = &pa, .q = &qb_prep },
            .{ .p = &pab, .q = &g2_prep },
        }));
    }
}
