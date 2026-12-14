//! Differential tests against the independent variable-base Vesta implementation.

const std = @import("std");
const test_pages = @import("../../testing/root.zig").pages.allocator;
const assert = std.debug.assert;
const testing = std.testing;
const pallas = @import("pallas.zig");
const vesta = @import("vesta.zig");
const halo = @import("../halo2/root.zig");
const halo_keys = @import("../halo2/keys.zig");
const vf = @import("vesta_fixed.zig");
const seed_rng = @import("../../common/root.zig").seed;

const fixture_insecure_2 = @embedFile("../../testdata/halo2/halo-proof-insecure-2.bin");
const fixture_post_1 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-1.bin");
const fixture_post_2 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-2.bin");
const fixture_post_4 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-4.bin");

const Fp = vf.Fp;
const Fq = vf.Fq;
const Point = vf.Point;
const page_alloc = test_pages;

fn random_fp(rng: *seed_rng.Random) Fp {
    var wide: [64]u8 = undefined;
    rng.fill(&wide);
    const s = Fp.from_bytes_wide(wide);
    assert(s.to_limbs()[3] < (@as(u64, 1) << 63));
    assert(std.mem.eql(u64, &vf.fp_to_limbs(s), &s.to_limbs()));
    return s;
}

fn eval_pm1_scalar(code: [4]u64) Fp {
    assert(code[3] < (@as(u64, 1) << 63));
    var acc = Fp.zero;
    var j: u32 = vf.scalar_bits;
    while (j > 0) {
        j -= 1;
        acc = acc.double();
        const bit: u1 = @truncate(code[j >> 6] >> @intCast(j & 63));
        if (bit == 1) {
            acc = acc.add(Fp.one);
        } else {
            acc = acc.sub(Fp.one);
        }
    }
    assert(acc.to_limbs()[3] < (@as(u64, 1) << 63));
    return acc;
}

fn fill_random_scalars(rng: *seed_rng.Random, out: []Fp) void {
    assert(out.len > 0);
    for (out) |*slot| slot.* = random_fp(rng);
    assert(out.len >= 1);
}

fn fill_edge_scalars(out: *[vf.coeff_count]Fp) void {
    const p_minus_1 = Fp.zero.sub(Fp.one);
    const p_minus_2 = p_minus_1.sub(Fp.one);
    for (out, 0..) |*slot, i| {
        slot.* = switch (i % 8) {
            0 => Fp.zero,
            1 => Fp.one,
            2 => Fp.from_u64(2),
            3 => p_minus_1,
            4 => p_minus_2,
            5 => Fp.from_u64(1 << 32),
            6 => Fp.from_u64(0xdead_beef_cafe_babe),
            else => Fp.zero,
        };
    }
    assert(out[0].is_zero());
    assert(out[1].eql(Fp.one));
}

fn random_fq(rng: *seed_rng.Random) Fq {
    var wide: [64]u8 = undefined;
    rng.fill(&wide);
    const s = Fq.from_bytes_wide(wide);
    assert(s.to_limbs()[3] < (@as(u64, 1) << 63));
    assert(vf.fq_add(s, Fq.zero).eql(s));
    return s;
}

const ParsedFixture = struct {
    version: halo.Version,
    action_count: u32,
    proof: []const u8,
};

fn parse_proof_fixture(blob: []const u8, out: *[4]halo.Statement) ParsedFixture {
    assert(blob.len > 12);
    assert(std.mem.eql(u8, blob[0..8], "HALO0001"));
    const version: halo.Version = switch (blob[8]) {
        0 => .insecure,
        1 => .fixed,
        2 => .post_nu6_3,
        else => unreachable,
    };
    const action_count: u32 = std.mem.readInt(u16, blob[10..12], .little);
    assert(action_count >= 1 and action_count <= out.len);
    const proof_start: u32 = 12 + action_count * vf.instance_count * 32;
    assert(blob.len > proof_start);
    for (0..action_count) |a| {
        for (0..vf.instance_count) |slot| {
            const off: usize = 12 + (a * vf.instance_count + slot) * 32;
            out[a][slot] = Fp.from_bytes(blob[off..][0..32].*) catch unreachable;
        }
    }
    return .{
        .version = version,
        .action_count = action_count,
        .proof = blob[proof_start..],
    };
}

test "specialized Pasta Fq primitives match pallas.Fq bit-for-bit on edge and random values" {
    const q_minus_1 = Fq.zero.sub(Fq.one);
    const edges = [_]Fq{ Fq.zero, Fq.one, Fq.from_u64(2), Fq.from_u64(5), q_minus_1 };
    for (edges) |a| {
        try testing.expect(vf.fq_neg(a).eql(a.neg()));
        try testing.expect(vf.fq_sq(a).eql(a.square()));
        if (a.is_zero()) {
            try testing.expect(vf.fq_invert(a) == null);
        } else {
            try testing.expect(vf.fq_invert(a).?.eql(a.invert().?));
        }
        for (edges) |b| {
            try testing.expect(vf.fq_add(a, b).eql(a.add(b)));
            try testing.expect(vf.fq_sub(a, b).eql(a.sub(b)));
            try testing.expect(vf.fq_mul(a, b).eql(a.mul(b)));
        }
    }
    var rng = seed_rng.Random{ .state = 0x7a6b_5646_0009 };
    for (0..1000) |_| {
        const a = random_fq(&rng);
        const b = random_fq(&rng);
        try testing.expect(vf.fq_add(a, b).eql(a.add(b)));
        try testing.expect(vf.fq_sub(a, b).eql(a.sub(b)));
        try testing.expect(vf.fq_neg(a).eql(a.neg()));
        try testing.expect(vf.fq_mul(a, b).eql(a.mul(b)));
        try testing.expect(vf.fq_sq(a).eql(a.square()));
    }
    for (0..32) |_| {
        const a = random_fq(&rng);
        if (!a.is_zero()) {
            try testing.expect(vf.fq_invert(a).?.eql(a.invert().?));
        }
    }
}

test "recode_pm1 is exact mod p across all boundary and random scalars" {
    const p_minus_1 = Fp.zero.sub(Fp.one);
    const p_minus_2 = p_minus_1.sub(Fp.one);
    const edges = [_]Fp{
        Fp.zero,
        Fp.one,
        Fp.from_u64(2),
        Fp.from_u64(3),
        Fp.from_u64(255),
        Fp.from_u64(256),
        p_minus_2,
        p_minus_1,
    };
    for (edges) |s| {
        try testing.expect(eval_pm1_scalar(vf.recode_pm1(s)).eql(s));
    }
    var rng = seed_rng.Random{ .state = 0x7a6b_5646_0001 };
    for (0..256) |_| {
        const s = random_fp(&rng);
        try testing.expect(eval_pm1_scalar(vf.recode_pm1(s)).eql(s));
    }
}

test "batch_add_affine and batch_double_affine match vesta.Point on all edge cases" {
    const g = vf.Affine.from_point(Point.generator);
    const g2 = vf.Affine.from_point(Point.generator.double());
    const g3 = vf.Affine.from_point(Point.generator.double().add(Point.generator));
    const neg_g = g.neg();

    var acc = [_]vf.Affine{
        vf.Affine.identity, // O + O
        vf.Affine.identity, // O + G
        g, // G + O
        g, // G + G (doubling)
        g, // G + (-G) (cancellation)
        g2, // 2G + G
        g3, // 3G + (-G)
    };
    const rhs = [_]vf.Affine{
        vf.Affine.identity,
        g,
        vf.Affine.identity,
        g,
        neg_g,
        g,
        neg_g,
    };
    var expected: [acc.len]Point = undefined;
    for (0..acc.len) |i| expected[i] = acc[i].to_point().add(rhs[i].to_point());

    vf.batch_add_affine(acc.len, &acc, &rhs);
    for (0..acc.len) |i| {
        try testing.expect(acc[i].is_valid());
        try testing.expect(acc[i].to_point().eql(expected[i]));
    }

    var dbl_pts = acc;
    for (0..dbl_pts.len) |i| expected[i] = dbl_pts[i].to_point().double();
    vf.batch_double_affine(dbl_pts.len, &dbl_pts);
    for (0..dbl_pts.len) |i| {
        try testing.expect(dbl_pts[i].is_valid());
        try testing.expect(dbl_pts[i].to_point().eql(expected[i]));
    }
}

test "InstanceTable matches vesta.msm on real keys.instances across edge and random vectors" {
    const keys = try page_alloc.create(halo_keys.Keys);
    defer page_alloc.destroy(keys);
    try keys.init(.post_nu6_3);

    const inst_tbl = try page_alloc.create(vf.InstanceTable);
    defer page_alloc.destroy(inst_tbl);
    inst_tbl.init_from_points(&keys.instances);

    // Reject oversized slice fail-closed; empty returns identity.
    var eleven: [11]Fp = @splat(Fp.one);
    try testing.expectError(error.TooManyTerms, inst_tbl.msm(&eleven));
    try testing.expect((try inst_tbl.msm(&.{})).is_identity());

    // All-zero, single non-zero, 9-slot pre-NU6.3, 10-slot post-NU6.3, p-1 edges.
    var zeros: [10]Fp = @splat(Fp.zero);
    try testing.expect((try inst_tbl.msm(&zeros)).is_identity());

    var one_hot: [10]Fp = @splat(Fp.zero);
    one_hot[7] = Fp.zero.sub(Fp.one);
    const ref_oh = try vesta.msm(&keys.instances, &one_hot);
    try testing.expect((try inst_tbl.msm(&one_hot)).eql(ref_oh));

    var rng = seed_rng.Random{ .state = 0x7a6b_5646_0002 };
    for ([_]usize{ 1, 4, 9, 10 }) |len| {
        var scs: [10]Fp = undefined;
        fill_random_scalars(&rng, scs[0..len]);
        const expected = try vesta.msm(keys.instances[0..len], scs[0..len]);
        const actual = try inst_tbl.msm(scs[0..len]);
        try testing.expect(actual.eql(expected));
    }
}

test "CombTable, msm_dynamic, and SrsTable match vesta.msm exactly on real keys" {
    const keys = try page_alloc.create(halo_keys.Keys);
    defer page_alloc.destroy(keys);
    try keys.init(.post_nu6_3);

    const srs = try page_alloc.create(vf.SrsTable);
    defer page_alloc.destroy(srs);
    srs.init(keys);

    // 1. All-zero scalars -> exact identity.
    var scs: [vf.coeff_count]Fp = @splat(Fp.zero);
    try testing.expect(srs.msm_coefficients(&scs).is_identity());

    // 2. Single non-zero term at first and last coefficient indices.
    scs[0] = Fp.one;
    try testing.expect(srs.msm_coefficients(&scs).eql(keys.coefficients[0]));
    scs[0] = Fp.zero;
    scs[vf.coeff_count - 1] = Fp.zero.sub(Fp.one);
    const last_neg = keys.coefficients[vf.coeff_count - 1].neg();
    try testing.expect(srs.msm_coefficients(&scs).eql(last_neg));

    // 3. Edge scalars (0, 1, 2, p-1, p-2, sparse) across all 2048 bases.
    fill_edge_scalars(&scs);
    const ref_edge = try vesta.msm(&keys.coefficients, &scs);
    try testing.expect(srs.msm_coefficients(&scs).eql(ref_edge));

    // 4. Random 2048 scalars + dynamic points (including non-unit z and cancellations).
    var rng = seed_rng.Random{ .state = 0x7a6b_5646_0003 };
    fill_random_scalars(&rng, &scs);
    const ref_rand = try vesta.msm(&keys.coefficients, &scs);
    try testing.expect(srs.msm_coefficients(&scs).eql(ref_rand));

    // 5. Combined msm_halo (2048 fixed + 126 dynamic, incl non-unit z + identity + cancel pair).
    const dyn_len: usize = 126;
    var dyn_pts: [dyn_len]Point = undefined;
    var dyn_scs: [dyn_len]Fp = undefined;
    for (0..dyn_len) |i| {
        const base = keys.coefficients[i * 13 % vf.coeff_count];
        dyn_pts[i] = if (i % 7 == 0) base.double() else base; // non-unit Z projective points!
        dyn_scs[i] = random_fp(&rng);
    }
    dyn_pts[10] = Point.identity;
    dyn_pts[11] = dyn_pts[12];
    dyn_scs[11] = dyn_scs[12].neg(); // exact cancellation pair

    const all_pts = try page_alloc.alloc(Point, vf.coeff_count + dyn_len);
    defer page_alloc.free(all_pts);
    const all_scs = try page_alloc.alloc(Fp, vf.coeff_count + dyn_len);
    defer page_alloc.free(all_scs);
    @memcpy(all_pts[0..vf.coeff_count], &keys.coefficients);
    @memcpy(all_pts[vf.coeff_count..], &dyn_pts);
    @memcpy(all_scs[0..vf.coeff_count], &scs);
    @memcpy(all_scs[vf.coeff_count..], &dyn_scs);

    const ref_halo = try vesta.msm(all_pts, all_scs);
    const fast_halo = try srs.msm_halo(&scs, &dyn_pts, &dyn_scs);
    try testing.expect(fast_halo.eql(ref_halo));
    try testing.expectError(
        error.LengthMismatch,
        vf.msm_dynamic(dyn_pts[0..10], dyn_scs[0..9]),
    );

    // Verify dynamic MSM across all window tiers (8, 32, 65, 513, 2049).
    for ([_]usize{ 8, 32, 65, 513, 2049 }) |n| {
        const ref_d = try vesta.msm(all_pts[0..n], all_scs[0..n]);
        const act_d = try vf.msm_dynamic(all_pts[0..n], all_scs[0..n]);
        try testing.expect(act_d.eql(ref_d));
    }
}

test "single shared SrsTable verifies real mainnet and NU6.3/NU7 Halo 2 proof equations" {
    const keys = try page_alloc.create(halo_keys.Keys);
    defer page_alloc.destroy(keys);
    try keys.init(.post_nu6_3);

    // Build ONE SrsTable from post_nu6_3 and reuse it across insecure, fixed, and post_nu6_3.
    const srs = try page_alloc.create(vf.SrsTable);
    defer page_alloc.destroy(srs);
    srs.init(keys);

    // Confirm SRS bases are identical across all three circuit versions.
    const alt_keys = try page_alloc.create(halo_keys.Keys);
    defer page_alloc.destroy(alt_keys);
    for ([_]halo.Version{ .insecure, .fixed }) |ver| {
        try alt_keys.init(ver);
        for (0..vf.coeff_count) |i| {
            try testing.expect(alt_keys.coefficients[i].eql(keys.coefficients[i]));
        }
        for (0..vf.instance_count) |i| {
            try testing.expect(alt_keys.instances[i].eql(keys.instances[i]));
        }
    }

    const verifier = try page_alloc.create(halo.Verifier);
    defer page_alloc.destroy(verifier);
    verifier.init();
    const ws = try page_alloc.create(halo.Workspace);
    defer page_alloc.destroy(ws);
    var stmts: [4]halo.Statement = undefined;
    const blobs = [_][]const u8{
        fixture_insecure_2,
        fixture_post_1,
        fixture_post_2,
        fixture_post_4,
    };

    for (blobs) |blob| {
        const parsed = parse_proof_fixture(blob, &stmts);
        try keys.init(parsed.version);
        const active = stmts[0..parsed.action_count];
        try halo.verify(ws, keys, parsed.version, active, parsed.proof);
        try verifier.check(parsed.version, active, parsed.proof);
        const invalid = try testing.allocator.dupe(u8, parsed.proof);
        defer testing.allocator.free(invalid);
        invalid[invalid.len - 1] ^= 0x80;
        try testing.expectError(
            error.InvalidProof,
            verifier.check(parsed.version, active, invalid),
        );
        try verifier.check(parsed.version, active, parsed.proof);

        // 1. Instance commitments match vesta.msm bit-for-bit on every Action.
        const inst_len = parsed.version.instance_len();
        for (active) |stmt| {
            const ref_inst = try vesta.msm(keys.instances[0..inst_len], stmt[0..inst_len]);
            const fast_inst = try srs.msm_instances(stmt[0..inst_len]);
            try testing.expect(fast_inst.eql(ref_inst));
        }

        // 2. Final Halo 2 verification MSM equals exact Point.identity.
        const len: usize = ws.msm_len;
        const coeff_scs = ws.msm_scalars[0..vf.coeff_count];
        const dyn_pts = ws.msm_points[vf.coeff_count..len];
        const dyn_scs = ws.msm_scalars[vf.coeff_count..len];
        const exact_res = try srs.msm_halo(coeff_scs, dyn_pts, dyn_scs);
        try testing.expect(exact_res.is_identity());

        // 3. Mutating a fixed or dynamic scalar reproduces vesta.msm's exact non-identity point.
        ws.msm_scalars[17] = ws.msm_scalars[17].add(Fp.one);
        const bad_ref = try vesta.msm(ws.msm_points[0..len], ws.msm_scalars[0..len]);
        const bad_fast = try srs.msm_halo(coeff_scs, dyn_pts, dyn_scs);
        try testing.expect(!bad_fast.is_identity());
        try testing.expect(bad_fast.eql(bad_ref));
        ws.msm_scalars[17] = ws.msm_scalars[17].sub(Fp.one);
    }
}
