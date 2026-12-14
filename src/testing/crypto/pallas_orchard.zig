//! Independent conformance tests for Pallas, Vesta, Sinsemilla, RedPallas, and Orchard/Ironwood.
//!
//! Provenance and license attribution:
//! - Pallas `hash_to_curve("z.cash:test", "Trans rights now!")` vector: `zcash/pasta_curves`
//!   (`../common/crates/pasta_curves/src/pallas.rs`, MIT OR Apache-2.0).
//! - Orchard key derivation (`ask -> ak = [ask]G_spend`) 10 vectors and all 33 Orchard empty
//!   Sinsemilla Merkle commitment tree roots: `zcash/orchard`
//!   (`../common/crates/orchard/src/test_vectors/{keys,commitment_tree}.rs`, MIT OR Apache-2.0,
//!   from `zcash-test-vectors/orchard/{key_components,empty_roots}.py`).
//! - RedPallas, Pallas/Vesta canonical encodings, and Orchard/Ironwood ZIP 224/225/229 flags:
//!   Zcash Protocol Specification §4.6, §5.4.1.3, §5.4.1.9, §5.4.7, §5.4.9.6–§5.4.9.8.
const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../../crypto/root.zig").pallas;
const vesta = @import("../../crypto/root.zig").vesta;
const sinsemilla = @import("../../crypto/root.zig").sinsemilla;
const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
const transaction = @import("../../chain/root.zig").transaction;

fn parse_hex(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(50_000);
    comptime assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

fn parse_pallas_fp_be(comptime hex: *const [64]u8) pallas.Fp {
    comptime assert(hex.len == 64);
    var raw = parse_hex(32, hex);
    std.mem.reverse(u8, &raw);
    const out = pallas.Fp.from_bytes(raw) catch unreachable;
    assert(std.mem.eql(u8, &out.to_bytes(), &raw));
    return out;
}

// --- Tests ---

test "Pallas hash_to_curve matches published pasta_curves vector and Vesta encoding edges" {
    // Exact Jacobian coordinates from pasta_curves/src/pallas.rs test_hash_to_curve:
    // hash_to_curve("z.cash:test")("Trans rights now!")
    const got = try pallas.hash_to_curve("z.cash:test", "Trans rights now!");
    const x_j = parse_pallas_fp_be(
        "36a6e3a9c50b7b6540cb002c977c82f37f8a875fb51eb35327ee1452e6ce7947",
    );
    const y_j = parse_pallas_fp_be(
        "01da3b4403d73252f2d7e9c19bc23dc6a080f2d02f8262fca4f7e3d756ac6a7c",
    );
    const z_j = parse_pallas_fp_be(
        "1d48103df8fcbb70d1809c1806c95651dd884a559fec0549658537ce9d94bed9",
    );
    const z_inv = z_j.invert().?;
    const expected_aff: pallas.Affine = .{
        .x = x_j.mul(z_inv.square()),
        .y = y_j.mul(z_inv.square().mul(z_inv)),
        .infinity = false,
    };
    try std.testing.expect(got.to_affine().eql(expected_aff));

    // Pallas & Vesta canonical encoding boundaries:
    // [0;32] = identity, [0..0, 0x80] = non-canonical identity (rejected!), x = modulus rejected!
    const id_bytes = [_]u8{0} ** 32;
    try std.testing.expect((try pallas.Affine.from_bytes(id_bytes)).is_identity());
    try std.testing.expect((try vesta.Point.from_bytes(id_bytes)).is_identity());
    var bad_id = id_bytes;
    bad_id[31] = 0x80;
    try std.testing.expectError(error.NonCanonicalPoint, pallas.Affine.from_bytes(bad_id));
    try std.testing.expectError(error.NonCanonicalPoint, vesta.Point.from_bytes(bad_id));

    var p_mod: [32]u8 = undefined;
    std.mem.writeInt(u256, &p_mod, pallas.fp_modulus, .little);
    try std.testing.expectError(error.NonCanonicalPoint, pallas.Affine.from_bytes(p_mod));
    var q_mod: [32]u8 = undefined;
    std.mem.writeInt(u256, &q_mod, pallas.fq_modulus, .little);
    try std.testing.expectError(error.NonCanonicalPoint, vesta.Point.from_bytes(q_mod));
}

test "Orchard all 10 published key_components ask -> ak derivations match exactly" {
    const pairs = [_][2]*const [64]u8{
        .{
            "8eb8c401c287a6c13a2c345ad82172d86be4a8853525db602d14f630f4e61c17",
            "740bbe5d0580b2cad430180d02cc128b9a140d5e07c151721dc16d25d4e20f15",
        },
        .{
            "41d47cc96313b4821dfc129651c3137f44d9cad16b3dc08133c3d2df0d0c5320",
            "6de1349830d66d7b97fe231fc7b02ad64323629cfed1e3aa24ef052f56e4002a",
        },
        .{
            "ce8b65a7236511b2eaf19f72a3d6db7d062b66f516307d198706e5f6928e1615",
            "efa5f1debeead0940a619ce0017bedb426657b2d07406664d895312ea1c3b334",
        },
        .{
            "426a7844f305b9d4e07ea52a39001c9b336cfc0d6fa15ef3d11c3d7b74f08c2d",
            "b1e0acbc69bf377b85abf0f5a10be72c3b640006ff08505280e4f00fadf76328",
        },
        .{
            "118073285164e6557358fbc41a8135cb062f8676cb61f9aa52d19a09fac55802",
            "0d262de3609433fe5b7c862bc48ef56d832009f7242e1f7c770a12241dfa2807",
        },
        .{
            "f6ef328d24761d6d3ccd25d47196e8109c038fe17c59a7f05b98d66bebc64124",
            "d11787ca582f948e450718b36998df28bb0f1021ea843f867f8a170f5c33901f",
        },
        .{
            "757d158d07356b3bc2c9e51c558a9b316bddbc360b8beb6e2ae3b0618f062d2e",
            "449a90d2e8d1a037642a97096c916543462a137ffea37baf41ef286bb732be2c",
        },
        .{
            "b4ded90d62117f18f3dd5fdb22238a35ca37c40feec845ce5fc27fe8bca5ef0f",
            "4efd5a2ef1ffa99a0ff62b767d44b3651ffa1c696915ac00a25ea3ac7dff9901",
        },
        .{
            "2d6e973e1754d41787934c34558cfe993844199972d9a6348b7a3dadfcb6772a",
            "762159a414f574b539750f22c8863b02d25cc10c9071fc0219e97f9392d0670c",
        },
        .{
            "28dc45f11544425c1bef8661da11155fdbb7e3bcfc0f0d49e6f131e7c09d352f",
            "0d211a9060fbaa664e41a734ad1d8d4b025f8cc160e1f4e95f0a853ebc416a2b",
        },
    };
    inline for (pairs) |pair| {
        const ask = try pallas.Fq.from_bytes(parse_hex(32, pair[0]));
        const ak_exp = parse_hex(32, pair[1]);
        const ak_got = pallas.Point.spend_auth_base.mul(ask).to_bytes();
        try std.testing.expectEqualSlices(u8, &ak_exp, &ak_got);
    }
}

test "Sinsemilla MerkleCRH reproduces all 33 published Orchard empty commitment tree roots" {
    const checkpoints = [_]struct { level: u8, hex: *const [64]u8 }{
        .{ .level = 0, .hex = "0200000000000000000000000000000000000000000000000000000000000000" },
        .{ .level = 1, .hex = "d1ab2507c809c2713c000f525e9fbdcb06c958384e51b9cc7f792dde6c97f411" },
        .{ .level = 2, .hex = "c7413f4614cd64043abbab7cc1095c9bb104231cea89e2c3e0df83769556d030" },
        .{ .level = 8, .hex = "b3bbe4f993d18a0f4eb7f4174b1d8555ce3396855d04676f1ce4f06dda07371f" },
        .{ .level = 16, .hex = "2182163eac4061885a313568148dfae564e478066dcbe389a0ddb1ecb7f5dc34" },
        .{ .level = 24, .hex = "1f91982912012669f74d0cfa1030ff37b152324e5b8346b3335a0aaeb63a0a2d" },
        .{ .level = 31, .hex = "87d063cd07ee4944222b7762840eb94c688bec743fa8bdf7715c8fe29f104c2a" },
        .{ .level = 32, .hex = "ae2935f1dfd8a24aed7c70df7de3a668eb7a49b1319880dde2bbd9031ae5d82f" },
    };
    var roots: [33]pallas.Fp = undefined;
    roots[0] = pallas.Fp.from_u64(2);
    var lvl: u8 = 0;
    while (lvl < 32) : (lvl += 1) {
        roots[lvl + 1] = sinsemilla.merkle_crh(lvl, roots[lvl], roots[lvl]);
    }
    inline for (checkpoints) |cp| {
        const exp = parse_hex(32, cp.hex);
        try std.testing.expectEqualSlices(u8, &exp, &roots[cp.level].to_bytes());
    }
}

test "RedPallas identity key/R rules and non-canonical boundaries" {
    // Raw RedPallas accepts canonical identity vk = [0;32] with R = [0;32], S = 0.
    const id_vk = [_]u8{0} ** 32;
    const id_sig = [_]u8{0} ** 64;
    try pallas.verify(.binding, id_vk, id_sig, "orchard-binding");
    try pallas.verify(.spend, id_vk, id_sig, "orchard-spend");

    // Non-canonical identity [0..0, 0x80] MUST fail in key and in R; S == q_P MUST fail.
    var nc_id = id_vk;
    nc_id[31] = 0x80;
    try std.testing.expectError(
        error.MalformedVerificationKey,
        pallas.verify(.binding, nc_id, id_sig, "m"),
    );
    var nc_sig = id_sig;
    nc_sig[31] = 0x80;
    try std.testing.expectError(
        error.InvalidSignature,
        pallas.verify(.binding, id_vk, nc_sig, "m"),
    );
    var mod_s_sig = id_sig;
    std.mem.writeInt(u256, mod_s_sig[32..64], pallas.fq_modulus, .little);
    try std.testing.expectError(
        error.InvalidSignature,
        pallas.verify(.binding, id_vk, mod_s_sig, "m"),
    );
}

test "Orchard vs Ironwood identity rk/epk rejections and ZIP 225/229 flag bit 2" {
    var item = [_]u8{0} ** 820;
    const g_bytes = pallas.Point.generator.to_bytes();
    @memcpy(item[0..32], &g_bytes); // cv_net
    @memcpy(item[128..160], &g_bytes); // epk valid, rk = [0;32] (identity!)
    const anchor = [_]u8{0} ** 32;
    const auth = [_]u8{0} ** 128;
    const b_id_rk: transaction.Actions = .{
        .items = &item,
        .count = 1,
        .flags = 0x03,
        .balance = 0,
        .anchor = &anchor,
        .proof = &.{},
        .auth = &auth,
    };
    try std.testing.expectError(
        error.IdentityVerificationKey,
        orchard_auth.verify(&b_id_rk, [_]u8{0} ** 32),
    );
    @memcpy(item[64..96], &g_bytes); // rk valid
    @memset(item[128..160], 0); // epk = identity!
    try std.testing.expectError(
        error.InvalidEphemeralKey,
        orchard_auth.verify(&b_id_rk, [_]u8{0} ** 32),
    );
    @memcpy(item[128..160], &g_bytes);
    const b_flag2: transaction.Actions = .{
        .items = &item,
        .count = 1,
        .flags = 0x07,
        .balance = 0,
        .anchor = &anchor,
        .proof = &.{},
        .auth = &auth,
    };
    try std.testing.expectError(
        error.InvalidFlags,
        orchard_auth.statement(&b_flag2, 0, .orchard, true),
    );
    try std.testing.expectError(
        error.InvalidPoolVersion,
        orchard_auth.statement(&b_flag2, 0, .ironwood, false),
    );
    const stmt_iw = try orchard_auth.statement(&b_flag2, 0, .ironwood, true);
    try std.testing.expect(stmt_iw[9].is_zero()); // enableCrossAddress=1 => disable=0
}
