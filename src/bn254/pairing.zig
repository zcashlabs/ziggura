//! BN254 (alt_bn128) optimal Ate pairing e: G1 x G2 -> Gt <= Fp12* (D-type twist).
//! Implements Jacobian Miller loop (prepared and bounded-stack multi-Miller loop) for
//! loop count 6u + 2 plus two Frobenius additions, and exact canonical final exponentiation
//! f^((q^12 - 1) / r) using 3 cyclotomic u-exponentiations with zero heap allocation.
//!
//! Provenance and references:
//! - Zcash Protocol Specification §5.4.9.1 (BN254 curve, tower Fq -> Fq2 -> Fq6 -> Fq12).
//! - Vercauteren (2010), "Optimal Pairings", IEEE Trans. Inf. Theory (BN optimal Ate loop).
//! - Fuentes-Castaneda, Knapp, Rodriguez-Henriquez (2011) / Devegili et al. (BN hard part).
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fr = @import("fr.zig");
const fp2 = @import("fp2.zig");
const fp12 = @import("fp12.zig");
const g1 = @import("g1.zig");
const g2 = @import("g2.zig");
const Fp = fp.Fp;
const Fr = fr.Fr;
const Fp2 = fp2.Fp2;
const Fp12 = fp12.Fp12;
const G1Affine = g1.G1Affine;
const G1Projective = g1.G1Projective;
const G2Affine = g2.G2Affine;
const G2Projective = g2.G2Projective;

/// Optimal Ate loop count 6u + 2 = 29793968203157093288 = 0x1_9d797039be763ba8 (65 bits).
/// Bit 64 is 1 (initial accumulator T = Q); low 64 bits drive 64 doublings + 36 additions.
pub const ate_loop_low64: u64 = 0x9d797039be763ba8;

/// 64 doublings + 36 additions + 2 Frobenius additions (Q1 = psi(Q), Q2 = -psi^2(Q)).
pub const line_coeff_count: u32 = 102;

/// Stack chunk bound for multi_miller_loop without heap allocation.
const miller_chunk_max: u32 = 16;

pub const LineCoeffs = struct {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
};

pub const G2Prepared = struct {
    infinity: bool,
    coeffs: [line_coeff_count]LineCoeffs,

    /// Initialize in-place to avoid moving ~19.6 KiB on the stack.
    pub fn init(out: *G2Prepared, q: *const G2Affine) void {
        assert(q.is_valid_repr());
        assert(q.is_on_curve());
        if (q.infinity) {
            out.infinity = true;
            const zero_line: LineCoeffs = .{ .c0 = Fp2.zero, .c1 = Fp2.zero, .c2 = Fp2.zero };
            @memset(&out.coeffs, zero_line);
            return;
        }
        out.infinity = false;
        var curr: G2Jacobian = .{ .x = q.x, .y = q.y, .z = Fp2.one };
        var idx: u32 = 0;
        var bit: u32 = 64;
        while (bit > 0) {
            bit -= 1;
            out.coeffs[idx] = curr.doubling_step();
            idx += 1;
            if (((ate_loop_low64 >> @intCast(bit)) & 1) == 1) {
                out.coeffs[idx] = curr.addition_step(q);
                idx += 1;
            }
        }
        const q1 = q.frobenius_psi();
        const q2 = q1.frobenius_psi().neg();
        out.coeffs[idx] = curr.addition_step(&q1);
        idx += 1;
        out.coeffs[idx] = curr.addition_step(&q2);
        idx += 1;
        assert(idx == line_coeff_count);
    }
};

pub const Pair = struct {
    p: *const G1Affine,
    q: *const G2Affine,
};

pub const PreparedPair = struct {
    p: *const G1Affine,
    q: *const G2Prepared,
};

pub const Gt = struct {
    value: Fp12,

    pub const one: Gt = .{ .value = Fp12.one };

    pub fn is_canonical(self: *const Gt) bool {
        comptime assert(@sizeOf(Gt) == @sizeOf(Fp12));
        return self.value.is_canonical();
    }

    pub fn is_one(self: *const Gt) bool {
        assert(self.is_canonical());
        const res = self.value.is_one();
        assert(res == self.eql(&one));
        return res;
    }

    pub fn eql(self: *const Gt, other: *const Gt) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return self.value.eql(&other.value);
    }

    pub fn mul(self: *const Gt, other: *const Gt) Gt {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Gt = .{ .value = self.value.mul(&other.value) };
        assert(res.is_canonical());
        return res;
    }

    /// Elements in Gt lie in the cyclotomic subgroup, so inverse equals conjugate.
    pub fn invert(self: *const Gt) Gt {
        assert(self.is_canonical());
        const res: Gt = .{ .value = self.value.conjugate() };
        assert(self.value.mul(&res.value).is_one());
        return res;
    }

    pub fn pow_fr(self: *const Gt, scalar: *const Fr) Gt {
        assert(self.is_canonical());
        assert(scalar.is_canonical());
        const raw = scalar.to_raw();
        var res = Fp12.one;
        var started = false;
        var limb_index: u32 = 4;
        while (limb_index > 0) {
            limb_index -= 1;
            const word = raw[limb_index];
            var bit_index: u32 = 64;
            while (bit_index > 0) {
                bit_index -= 1;
                if (started) res = res.cyclotomic_square();
                if (((word >> @intCast(bit_index)) & 1) == 1) {
                    res = if (started) res.mul(&self.value) else self.value;
                    started = true;
                }
            }
        }
        const out: Gt = .{ .value = res };
        assert(out.is_canonical());
        return out;
    }
};

pub const MillerLoopResult = struct {
    value: Fp12,

    pub const one: MillerLoopResult = .{ .value = Fp12.one };

    pub fn mul(self: *const MillerLoopResult, other: *const MillerLoopResult) MillerLoopResult {
        assert(self.value.is_canonical());
        assert(other.value.is_canonical());
        const res: MillerLoopResult = .{ .value = self.value.mul(&other.value) };
        assert(res.value.is_canonical());
        return res;
    }

    /// Exact canonical BN254 final exponentiation f^((q^12 - 1) / r).
    pub fn final_exponentiation(self: *const MillerLoopResult) Gt {
        assert(self.value.is_canonical());
        assert(!self.value.is_zero());
        // Easy part: f1 = f^((q^6 - 1)(q^2 + 1)) in cyclotomic subgroup G_{Phi_6}.
        const f_inv = self.value.invert() orelse unreachable;
        const t0 = self.value.conjugate().mul(&f_inv);
        const f1 = t0.frobenius_map_2().mul(&t0);
        assert(f1.conjugate().mul(&f1).is_one());

        // Exact hard part: (q^4 - q^2 + 1) / r =
        //   (-36u^3 - 30u^2 - 18u - 2) + (-36u^3 - 18u^2 - 12u + 1)*q + (6u^2 + 1)*q^2 + q^3.
        const fu = cyclotomic_exp_u(&f1);
        const f2u = fu.cyclotomic_square();
        const f4u = f2u.cyclotomic_square();
        const f6u = f4u.mul(&f2u);
        const f6u2 = cyclotomic_exp_u(&f6u);
        const f12u2 = f6u2.cyclotomic_square();
        const f12u3 = cyclotomic_exp_u(&f12u2);
        const f36u3 = f12u3.cyclotomic_square().mul(&f12u3);
        const f18u2 = f12u2.mul(&f6u2);
        const f30u2 = f18u2.mul(&f12u2);
        const f12u = f6u.cyclotomic_square();
        const f18u = f12u.mul(&f6u);
        const f2 = f1.cyclotomic_square();

        const term0 = f36u3.mul(&f30u2).mul(&f18u).mul(&f2).conjugate();
        const term1 = f36u3.mul(&f18u2).mul(&f12u).conjugate().mul(&f1);
        const term2 = f6u2.mul(&f1);
        const res = term0
            .mul(&term1.frobenius_map_1())
            .mul(&term2.frobenius_map_2())
            .mul(&f1.frobenius_map_3());
        assert(res.is_canonical());
        assert(res.conjugate().mul(&res).is_one());
        return .{ .value = res };
    }
};

pub fn miller_loop(p: *const G1Affine, q: *const G2Affine) MillerLoopResult {
    assert(p.is_valid_repr());
    assert(q.is_valid_repr());
    const pairs = [1]Pair{.{ .p = p, .q = q }};
    return multi_miller_loop(&pairs);
}

pub fn miller_loop_prepared(p: *const G1Affine, q: *const G2Prepared) MillerLoopResult {
    assert(p.is_valid_repr());
    const pairs = [1]PreparedPair{.{ .p = p, .q = q }};
    const res = multi_miller_loop_prepared(&pairs);
    assert(res.value.is_canonical());
    return res;
}

/// Multi-Miller loop over precomputed G2Prepared points sharing all Fp12 squarings.
pub fn multi_miller_loop_prepared(pairs: []const PreparedPair) MillerLoopResult {
    var f = Fp12.one;
    var idx: u32 = 0;
    var bit: u32 = 64;
    while (bit > 0) {
        bit -= 1;
        f = f.square();
        eval_prepared_step(&f, pairs, idx);
        idx += 1;
        if (((ate_loop_low64 >> @intCast(bit)) & 1) == 1) {
            eval_prepared_step(&f, pairs, idx);
            idx += 1;
        }
    }
    eval_prepared_step(&f, pairs, idx);
    idx += 1;
    eval_prepared_step(&f, pairs, idx);
    idx += 1;
    assert(idx == line_coeff_count);
    assert(f.is_canonical());
    return .{ .value = f };
}

/// Multi-Miller loop over affine G1/G2 pairs in bounded stack chunks (zero heap allocation).
pub fn multi_miller_loop(pairs: []const Pair) MillerLoopResult {
    assert(pairs.len <= std.math.maxInt(u32));
    var total = MillerLoopResult.one;
    var offset: u32 = 0;
    const len: u32 = @intCast(pairs.len);
    while (offset < len) {
        const remaining = len - offset;
        const count: u32 = if (remaining > miller_chunk_max) miller_chunk_max else remaining;
        const chunk_res = miller_loop_chunk(pairs[offset .. offset + count]);
        total = total.mul(&chunk_res);
        offset += count;
    }
    assert(offset == len);
    assert(total.value.is_canonical());
    return total;
}

pub fn pairing(p: *const G1Affine, q: *const G2Affine) Gt {
    assert(p.is_valid_repr());
    assert(q.is_valid_repr());
    const ml = miller_loop(p, q);
    return ml.final_exponentiation();
}

pub fn pairing_check(pairs: []const Pair) bool {
    const ml = multi_miller_loop(pairs);
    assert(ml.value.is_canonical());
    const gt = ml.final_exponentiation();
    assert(gt.is_canonical());
    return gt.is_one();
}

pub fn pairing_check_prepared(pairs: []const PreparedPair) bool {
    const ml = multi_miller_loop_prepared(pairs);
    assert(ml.value.is_canonical());
    const gt = ml.final_exponentiation();
    assert(gt.is_canonical());
    return gt.is_one();
}

// --- Internal Jacobian Miller Loop & Cyclotomic Helpers ---

const G2Jacobian = struct {
    x: Fp2,
    y: Fp2,
    z: Fp2,

    /// Jacobian doubling step producing D-type twist line coefficients (c0*y_P, c1*x_P, c2).
    fn doubling_step(self: *G2Jacobian) LineCoeffs {
        assert(self.x.is_canonical());
        assert(self.y.is_canonical());
        assert(self.z.is_canonical());
        const tmp0 = self.x.square();
        const tmp1 = self.y.square();
        const tmp2 = tmp1.square();
        const tmp3 = tmp1.add(&self.x).square().sub(&tmp0).sub(&tmp2).double();
        const tmp4 = tmp0.double().add(&tmp0);
        const tmp6 = self.x.add(&tmp4);
        const tmp5 = tmp4.square();
        const z_sq = self.z.square();

        const new_x = tmp5.sub(&tmp3.double());
        const new_z = self.z.add(&self.y).square().sub(&tmp1).sub(&z_sq);
        const new_y = tmp3.sub(&new_x).mul(&tmp4).sub(&tmp2.double().double().double());

        const ell_0 = new_z.mul(&z_sq).double();
        const ell_1 = tmp4.mul(&z_sq).double().neg();
        const ell_2 = tmp6.square().sub(&tmp0).sub(&tmp5).sub(&tmp1.double().double());

        self.* = .{ .x = new_x, .y = new_y, .z = new_z };
        assert(!self.z.is_zero());
        return .{ .c0 = ell_0, .c1 = ell_1, .c2 = ell_2 };
    }

    /// Jacobian-affine addition step producing D-type twist line coefficients (c0*y_P, c1*x_P, c2).
    fn addition_step(self: *G2Jacobian, q: *const G2Affine) LineCoeffs {
        assert(self.x.is_canonical());
        assert(q.is_valid_repr());
        assert(!q.infinity);
        const z1_sq = self.z.square();
        const x2_z1_sq = q.x.mul(&z1_sq);
        const y2_z1_cu = q.y.mul(&z1_sq).mul(&self.z);
        const h = x2_z1_sq.sub(&self.x);
        const r = y2_z1_cu.sub(&self.y);
        const h2 = h.square();
        const h3 = h.mul(&h2);
        const v = self.x.mul(&h2);

        const new_z = self.z.mul(&h);
        const new_x = r.square().sub(&h3).sub(&v.double());
        const new_y = r.mul(&v.sub(&new_x)).sub(&self.y.mul(&h3));

        const ell_0 = new_z;
        const ell_1 = r.neg();
        const ell_2 = r.mul(&q.x).sub(&new_z.mul(&q.y));

        self.* = .{ .x = new_x, .y = new_y, .z = new_z };
        assert(!self.z.is_zero());
        return .{ .c0 = ell_0, .c1 = ell_1, .c2 = ell_2 };
    }
};

fn eval_prepared_step(f: *Fp12, pairs: []const PreparedPair, idx: u32) void {
    assert(f.is_canonical());
    assert(idx < line_coeff_count);
    for (pairs) |pair| {
        assert(pair.p.is_valid_repr());
        if (!pair.p.infinity and !pair.q.infinity) {
            f.* = eval_line(f, &pair.q.coeffs[idx], pair.p);
        }
    }
}

fn miller_loop_chunk(pairs: []const Pair) MillerLoopResult {
    assert(pairs.len <= miller_chunk_max);
    var accs: [miller_chunk_max]G2Jacobian = undefined;
    var active: [miller_chunk_max]bool = undefined;
    const count: u32 = @intCast(pairs.len);
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const pair = pairs[i];
        assert(pair.p.is_valid_repr() and pair.p.is_on_curve());
        assert(pair.q.is_valid_repr() and pair.q.is_on_curve());
        active[i] = !pair.p.infinity and !pair.q.infinity;
        if (active[i]) accs[i] = .{ .x = pair.q.x, .y = pair.q.y, .z = Fp2.one };
    }
    var f = Fp12.one;
    var bit: u32 = 64;
    while (bit > 0) {
        bit -= 1;
        f = f.square();
        i = 0;
        while (i < count) : (i += 1) {
            if (active[i]) f = eval_line(&f, &accs[i].doubling_step(), pairs[i].p);
        }
        if (((ate_loop_low64 >> @intCast(bit)) & 1) == 1) {
            i = 0;
            while (i < count) : (i += 1) {
                if (active[i]) f = eval_line(&f, &accs[i].addition_step(pairs[i].q), pairs[i].p);
            }
        }
    }
    i = 0;
    while (i < count) : (i += 1) {
        if (active[i]) {
            const q1 = pairs[i].q.frobenius_psi();
            const q2 = q1.frobenius_psi().neg();
            f = eval_line(&f, &accs[i].addition_step(&q1), pairs[i].p);
            f = eval_line(&f, &accs[i].addition_step(&q2), pairs[i].p);
        }
    }
    assert(f.is_canonical());
    return .{ .value = f };
}

fn eval_line(f: *const Fp12, line: *const LineCoeffs, p: *const G1Affine) Fp12 {
    assert(f.is_canonical());
    assert(p.is_valid_repr());
    assert(!p.infinity);
    const c0 = line.c0.mul_fp(&p.y);
    const c3 = line.c1.mul_fp(&p.x);
    const res = f.mul_by_034(&c0, &c3, &line.c2);
    assert(res.is_canonical());
    return res;
}

/// Raise a cyclotomic element f in G_{Phi_6} to positive BN254 seed u = 4965661367192848881.
fn cyclotomic_exp_u(f: *const Fp12) Fp12 {
    assert(f.is_canonical());
    var res = Fp12.one;
    var started = false;
    var bit: u32 = 63;
    while (bit > 0) {
        bit -= 1;
        if (started) res = res.cyclotomic_square();
        if (((g2.seed_u >> @intCast(bit)) & 1) == 1) {
            res = if (started) res.mul(f) else f.*;
            started = true;
        }
    }
    assert(started);
    assert(res.is_canonical());
    return res;
}

comptime {
    assert(@as(u128, 6) * g2.seed_u + 2 == (@as(u128, 1) << 64) | ate_loop_low64);
    assert(@popCount(ate_loop_low64) == 36);
    assert(line_coeff_count == 64 + @popCount(ate_loop_low64) + 2);
    assert(Gt.one.is_canonical());
    assert(miller_chunk_max >= 4);
}

// --- Tests ---

fn parse_fp_hex(hex: *const [64]u8) !Fp {
    var bytes: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, hex);
    return Fp.from_bytes_be(&bytes);
}

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    var i: u32 = 0;
    while (i < 4) : (i += 1) raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 61) - 1;
    return Fr.from_raw_unchecked(raw);
}

fn expected_generator_pairing() !Fp12 {
    return .{
        .c0 = .{
            .c0 = .{
                .c0 = try parse_fp_hex(
                    "12c70e90e12b7874510cd1707e8856f71bf7f61d72631e268fca81000db9a1f5",
                ),
                .c1 = try parse_fp_hex(
                    "084f330485b09e866bc2f2ea2b897394deaf3f12aa31f28cb0552990967d4704",
                ),
            },
            .c1 = .{
                .c0 = try parse_fp_hex(
                    "0e841c2ac18a4003ac9326b9558380e0bc27fdd375e3605f96b819a358d34bde",
                ),
                .c1 = try parse_fp_hex(
                    "2067586885c3318eeffa1938c754fe3c60224ee5ae15e66af6b5104c47c8c5d8",
                ),
            },
            .c2 = .{
                .c0 = try parse_fp_hex(
                    "01676555de427abc409c4a394bc5426886302996919d4bf4bdd02236e14b3636",
                ),
                .c1 = try parse_fp_hex(
                    "2b03614464f04dd772d86df88674c270ffc8747ea13e72da95e3594468f222c4",
                ),
            },
        },
        .c1 = .{
            .c0 = .{
                .c0 = try parse_fp_hex(
                    "2c53748bcd21a7c038fb30ddc8ac3bf0af25d7859cfbc12c30c866276c565909",
                ),
                .c1 = try parse_fp_hex(
                    "27ed208e7a0b55ae6e710bbfbd2fd922669c026360e37cc5b2ab862411536104",
                ),
            },
            .c1 = .{
                .c0 = try parse_fp_hex(
                    "1ad9db1937fd72f4ac462173d31d3d6117411fa48dba8d499d762b47edb3b54a",
                ),
                .c1 = try parse_fp_hex(
                    "279db296f9d479292532c7c493d8e0722b6efae42158387564889c79fc038ee3",
                ),
            },
            .c2 = .{
                .c0 = try parse_fp_hex(
                    "0dc26f240656bbe2029bd441d77c221f0ba4c70c94b29b5f17f0f6d08745a069",
                ),
                .c1 = try parse_fp_hex(
                    "108c19d15f9446f744d0f110405d3856d6cc3bda6c4d537663729f5257628417",
                ),
            },
        },
    };
}

test "BN254 pairing known answer e(G1, G2), non-degeneracy, order r, and identity" {
    const gt = pairing(&G1Affine.generator, &G2Affine.generator);
    try std.testing.expect(!gt.is_one());
    const expected = try expected_generator_pairing();
    try std.testing.expect(gt.value.eql(&expected));

    // Order r: e(G1, G2)^(r - 1) * e(G1, G2) == 1.
    const rm1 = Fr.one.neg();
    try std.testing.expect(gt.pow_fr(&rm1).mul(&gt).is_one());

    // Identity pairs always map to 1.
    try std.testing.expect(pairing(&G1Affine.identity, &G2Affine.generator).is_one());
    try std.testing.expect(pairing(&G1Affine.generator, &G2Affine.identity).is_one());
    try std.testing.expect(pairing(&G1Affine.identity, &G2Affine.identity).is_one());
    try std.testing.expect(pairing_check(&.{}));

    // Prepared G2 matches affine G2 bit-for-bit.
    var prep_g2: G2Prepared = undefined;
    G2Prepared.init(&prep_g2, &G2Affine.generator);
    const gt_prep = miller_loop_prepared(&G1Affine.generator, &prep_g2).final_exponentiation();
    try std.testing.expect(gt_prep.eql(&gt));
    var prep_id: G2Prepared = undefined;
    G2Prepared.init(&prep_id, &G2Affine.identity);
    try std.testing.expect(
        miller_loop_prepared(&G1Affine.generator, &prep_id).final_exponentiation().is_one(),
    );
}

test "BN254 pairing bilinearity, negation, and multi-pairing chunk boundaries" {
    const gt = pairing(&G1Affine.generator, &G2Affine.generator);
    const s7 = Fr.from_u64(7);
    const s13 = Fr.from_u64(13);
    const s91 = Fr.from_u64(91);

    const g1_7 = G1Projective.generator.mul_scalar(&s7).to_affine();
    const g2_13 = G2Projective.generator.mul_scalar(&s13).to_affine();
    const g1_91 = G1Projective.generator.mul_scalar(&s91).to_affine();
    const g2_91 = G2Projective.generator.mul_scalar(&s91).to_affine();

    const p1 = pairing(&g1_7, &g2_13);
    try std.testing.expect(p1.eql(&pairing(&g1_91, &G2Affine.generator)));
    try std.testing.expect(p1.eql(&pairing(&G1Affine.generator, &g2_91)));
    try std.testing.expect(p1.eql(&gt.pow_fr(&s91)));

    const neg_g1 = G1Affine.generator.neg();
    const neg_g2 = G2Affine.generator.neg();
    try std.testing.expect(pairing(&neg_g1, &G2Affine.generator).eql(&gt.invert()));
    try std.testing.expect(pairing(&G1Affine.generator, &neg_g2).eql(&gt.invert()));
    try std.testing.expect(pairing_check(&.{
        .{ .p = &g1_7, .q = &g2_13 },
        .{ .p = &g1_91.neg(), .q = &G2Affine.generator },
    }));
    try std.testing.expect(!pairing_check(&.{
        .{ .p = &g1_7, .q = &g2_13 },
        .{ .p = &g1_91, .q = &G2Affine.generator },
    }));

    // Chunk boundary test: 18 pairs (> miller_chunk_max = 16) cancelling pairwise.
    var many_pairs: [18]Pair = undefined;
    var i: u32 = 0;
    while (i < 9) : (i += 1) {
        many_pairs[2 * i] = .{ .p = &G1Affine.generator, .q = &G2Affine.generator };
        many_pairs[2 * i + 1] = .{ .p = &neg_g1, .q = &G2Affine.generator };
    }
    try std.testing.expect(pairing_check(&many_pairs));

    // Seeded random bilinearity check.
    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_7072);
    const rng = prng.random();
    const a = random_fr(rng);
    const b = random_fr(rng);
    const pa = G1Projective.generator.mul_scalar(&a).to_affine();
    const qb = G2Projective.generator.mul_scalar(&b).to_affine();
    const pab = G1Projective.generator.mul_scalar(&a.mul(&b)).to_affine().neg();
    try std.testing.expect(pairing_check(&.{
        .{ .p = &pa, .q = &qb },
        .{ .p = &pab, .q = &G2Affine.generator },
    }));
}
