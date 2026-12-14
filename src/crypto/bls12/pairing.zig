//! BLS12-381 optimal Ate pairing e: G1 x G2 -> Gt <= Fp12*.
//! Implements Jacobian Miller loop (prepared and streaming multi-Miller loop) and
//! exact canonical final exponentiation f^((p^12 - 1) / r) with zero heap allocation.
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

/// |x| = 0xd201000000010000 (64 bits, popcount 6, negative seed x = -|x|).
pub const x_abs: u64 = 0xd201000000010000;

/// E1 cofactor h1 = (x - 1)^2 / 3 (126 bits), used for exact hard-part exponentiation.
const h1_cofactor: u128 = 0x396c8c005555e1568c00aaab0000aaab;

/// 63 doubling steps + 5 addition steps for |x|.
pub const line_coeff_count: u32 = 68;

/// Stack chunk bound for multi_miller_loop without heap allocation.
const miller_chunk_max: u32 = 64;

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
        var bit: u32 = 63;
        while (bit > 0) {
            bit -= 1;
            out.coeffs[idx] = curr.doubling_step();
            idx += 1;
            if (((x_abs >> @intCast(bit)) & 1) == 1) {
                out.coeffs[idx] = curr.addition_step(q);
                idx += 1;
            }
        }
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

    /// Exact canonical final exponentiation f^((p^12 - 1) / r).
    pub fn final_exponentiation(self: *const MillerLoopResult) Gt {
        assert(self.value.is_canonical());
        assert(!self.value.is_zero());
        // Easy part: f1 = f^((p^6 - 1)(p^2 + 1)) in cyclotomic subgroup G_{Phi_6}.
        const f_inv = self.value.invert() orelse unreachable;
        const t0 = self.value.conjugate().mul(&f_inv);
        const f1 = t0.frobenius_map_2().mul(&t0);
        assert(f1.conjugate().mul(&f1).is_one());

        // Hard part: (p^4 - p^2 + 1) / r = h1 * (p + x) * (p^2 + x^2 - 1) + 1.
        const a = cyclotomic_exp_x(&f1).mul(&f1.frobenius_map_1());
        const a_x = cyclotomic_exp_x(&a);
        const a_x2 = cyclotomic_exp_x(&a_x);
        const b = a_x2.mul(&a.frobenius_map_2()).mul(&a.conjugate());
        const c = cyclotomic_exp_u128(&b, h1_cofactor);
        const res = c.mul(&f1);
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
    var bit: u32 = 63;
    while (bit > 0) {
        bit -= 1;
        f = f.square();
        for (pairs) |pair| {
            assert(pair.p.is_valid_repr());
            if (!pair.p.infinity and !pair.q.infinity) {
                f = eval_line(&f, &pair.q.coeffs[idx], pair.p);
            }
        }
        idx += 1;
        if (((x_abs >> @intCast(bit)) & 1) == 1) {
            for (pairs) |pair| {
                if (!pair.p.infinity and !pair.q.infinity) {
                    f = eval_line(&f, &pair.q.coeffs[idx], pair.p);
                }
            }
            idx += 1;
        }
    }
    assert(idx == line_coeff_count);
    // Negative seed x = -|x| requires conjugation of the Miller loop accumulator.
    const res: MillerLoopResult = .{ .value = f.conjugate() };
    assert(res.value.is_canonical());
    return res;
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

        const ell_0 = tmp6.square().sub(&tmp0).sub(&tmp5).sub(&tmp1.double().double());
        const ell_1 = tmp4.mul(&z_sq).double().neg();
        const ell_2 = new_z.mul(&z_sq).double();

        self.* = .{ .x = new_x, .y = new_y, .z = new_z };
        assert(!self.z.is_zero());
        return .{ .c0 = ell_0, .c1 = ell_1, .c2 = ell_2 };
    }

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

        const ell_0 = r.mul(&q.x).sub(&new_z.mul(&q.y));
        const ell_1 = r.neg();
        const ell_2 = new_z;

        self.* = .{ .x = new_x, .y = new_y, .z = new_z };
        assert(!self.z.is_zero());
        return .{ .c0 = ell_0, .c1 = ell_1, .c2 = ell_2 };
    }
};

fn miller_loop_chunk(pairs: []const Pair) MillerLoopResult {
    assert(pairs.len <= miller_chunk_max);
    var accs: [miller_chunk_max]G2Jacobian = undefined;
    var active: [miller_chunk_max]bool = undefined;
    const count: u32 = @intCast(pairs.len);
    for (0..count) |i| {
        const pair = pairs[i];
        assert(pair.p.is_valid_repr());
        assert(pair.q.is_valid_repr());
        assert(pair.p.is_on_curve());
        assert(pair.q.is_on_curve());
        active[i] = !pair.p.infinity and !pair.q.infinity;
        if (active[i]) {
            accs[i] = .{ .x = pair.q.x, .y = pair.q.y, .z = Fp2.one };
        }
    }
    var f = Fp12.one;
    var bit: u32 = 63;
    while (bit > 0) {
        bit -= 1;
        f = f.square();
        for (0..count) |i| {
            if (active[i]) {
                const line = accs[i].doubling_step();
                f = eval_line(&f, &line, pairs[i].p);
            }
        }
        if (((x_abs >> @intCast(bit)) & 1) == 1) {
            for (0..count) |i| {
                if (active[i]) {
                    const line = accs[i].addition_step(pairs[i].q);
                    f = eval_line(&f, &line, pairs[i].p);
                }
            }
        }
    }
    const res: MillerLoopResult = .{ .value = f.conjugate() };
    assert(res.value.is_canonical());
    return res;
}

fn eval_line(f: *const Fp12, line: *const LineCoeffs, p: *const G1Affine) Fp12 {
    assert(f.is_canonical());
    assert(p.is_valid_repr());
    assert(!p.infinity);
    const c1 = line.c1.mul_fp(&p.x);
    const c4 = line.c2.mul_fp(&p.y);
    const res = f.mul_by_014(&line.c0, &c1, &c4);
    assert(res.is_canonical());
    return res;
}

/// Raise a cyclotomic element f in G_{Phi_6} to x = -0xd201000000010000.
fn cyclotomic_exp_x(f: *const Fp12) Fp12 {
    assert(f.is_canonical());
    var res = Fp12.one;
    var started = false;
    var bit: u32 = 64;
    while (bit > 0) {
        bit -= 1;
        if (started) res = res.cyclotomic_square();
        if (((x_abs >> @intCast(bit)) & 1) == 1) {
            res = if (started) res.mul(f) else f.*;
            started = true;
        }
    }
    // Negative seed x < 0 => invert by conjugating in G_{Phi_6}.
    const out = res.conjugate();
    assert(out.is_canonical());
    return out;
}

fn cyclotomic_exp_u128(f: *const Fp12, exp: u128) Fp12 {
    assert(f.is_canonical());
    assert(exp > 0);
    var res = Fp12.one;
    var started = false;
    var bit: u32 = 128;
    while (bit > 0) {
        bit -= 1;
        if (started) res = res.cyclotomic_square();
        if (((exp >> @intCast(bit)) & 1) == 1) {
            res = if (started) res.mul(f) else f.*;
            started = true;
        }
    }
    assert(res.is_canonical());
    return res;
}

comptime {
    assert(@popCount(x_abs) == 6);
    assert(line_coeff_count == 63 + (@popCount(x_abs) - 1));
    assert((x_abs >> 63) == 1);
    assert(Gt.one.is_canonical());
    assert(miller_chunk_max >= 4);
}

// --- Tests ---

fn parse_fp_hex(hex: *const [96]u8) !Fp {
    var bytes: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, hex);
    return Fp.from_bytes_be(&bytes);
}

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 62) - 1;
    return Fr.from_raw_unchecked(raw);
}

fn expected_generator_pairing() !Fp12 {
    return .{
        .c0 = .{
            .c0 = .{
                .c0 = try parse_fp_hex(
                    "11619b45f61edfe3b47a15fac19442526ff489dcda25e591" ++
                        "21d9931438907dfd448299a87dde3a649bdba96e84d54558",
                ),
                .c1 = try parse_fp_hex(
                    "153ce14a76a53e205ba8f275ef1137c56a566f638b52d34b" ++
                        "a3bf3bf22f277d70f76316218c0dfd583a394b8448d2be7f",
                ),
            },
            .c1 = .{
                .c0 = try parse_fp_hex(
                    "095668fb4a02fe930ed44767834c915b283b1c6ca98c047b" ++
                        "d4c272e9ac3f3ba6ff0b05a93e59c71fba77bce995f04692",
                ),
                .c1 = try parse_fp_hex(
                    "16deedaa683124fe7260085184d88f7d036b86f53bb5b7f1" ++
                        "fc5e248814782065413e7d958d17960109ea006b2afdeb5f",
                ),
            },
            .c2 = .{
                .c0 = try parse_fp_hex(
                    "09c92cf02f3cd3d2f9d34bc44eee0dd50314ed44ca5d30ce" ++
                        "6a9ec0539be7a86b121edc61839ccc908c4bdde256cd6048",
                ),
                .c1 = try parse_fp_hex(
                    "111061f398efc2a97ff825b04d21089e24fd8b93a47e41e6" ++
                        "0eae7e9b2a38d54fa4dedced0811c34ce528781ab9e929c7",
                ),
            },
        },
        .c1 = .{
            .c0 = .{
                .c0 = try parse_fp_hex(
                    "01ecfcf31c86257ab00b4709c33f1c9c4e007659dd5ffc4a" ++
                        "735192167ce197058cfb4c94225e7f1b6c26ad9ba68f63bc",
                ),
                .c1 = try parse_fp_hex(
                    "08890726743a1f94a8193a166800b7787744a8ad8e2f9365" ++
                        "db76863e894b7a11d83f90d873567e9d645ccf725b32d26f",
                ),
            },
            .c1 = .{
                .c0 = try parse_fp_hex(
                    "0e61c752414ca5dfd258e9606bac08daec29b3e2c5706266" ++
                        "9556954fb227d3f1260eedf25446a086b0844bcd43646c10",
                ),
                .c1 = try parse_fp_hex(
                    "0fe63f185f56dd29150fc498bbeea78969e7e783043620db" ++
                        "33f75a05a0a2ce5c442beaff9da195ff15164c00ab66bdde",
                ),
            },
            .c2 = .{
                .c0 = try parse_fp_hex(
                    "10900338a92ed0b47af211636f7cfdec717b7ee43900eee9" ++
                        "b5fc24f0000c5874d4801372db478987691c566a8c474978",
                ),
                .c1 = try parse_fp_hex(
                    "1454814f3085f0e6602247671bc408bbce2007201536818c" ++
                        "901dbd4d2095dd86c1ec8b888e59611f60a301af7776be3d",
                ),
            },
        },
    };
}

test "Pairing known answer e(G1, G2), non-degeneracy, order r, and identity" {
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

    // Prepared G2 matches affine G2 exactly.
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

test "Pairing bilinearity, negation, and multi-pairing chunk boundaries" {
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

    // Chunk boundary test: 66 pairs (> miller_chunk_max = 64) cancelling pairwise.
    var many_pairs: [miller_chunk_max + 2]Pair = undefined;
    for (0..(miller_chunk_max + 2) / 2) |i| {
        many_pairs[2 * i] = .{ .p = &G1Affine.generator, .q = &G2Affine.generator };
        many_pairs[2 * i + 1] = .{ .p = &neg_g1, .q = &G2Affine.generator };
    }
    try std.testing.expect(pairing_check(&many_pairs));
}

test "Pairing simulated Groth16 3-pairing and 4-pairing verification" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_6731);
    const rng = prng.random();
    const alpha = random_fr(rng);
    const beta = random_fr(rng);
    const gamma = random_fr(rng);
    const delta = random_fr(rng);
    const a_s = random_fr(rng);
    const b_s = random_fr(rng);
    const l_s = random_fr(rng);
    const c_s = a_s.mul(&b_s)
        .sub(&alpha.mul(&beta))
        .sub(&l_s.mul(&gamma))
        .mul(&delta.invert().?);

    const proof_a = G1Projective.generator.mul_scalar(&a_s).to_affine();
    const proof_b = G2Projective.generator.mul_scalar(&b_s).to_affine();
    const proof_c = G1Projective.generator.mul_scalar(&c_s).to_affine();
    const pub_l = G1Projective.generator.mul_scalar(&l_s).to_affine();
    const alpha_g1 = G1Projective.generator.mul_scalar(&alpha).to_affine();
    const beta_g2 = G2Projective.generator.mul_scalar(&beta).to_affine();
    const gamma_g2 = G2Projective.generator.mul_scalar(&gamma).to_affine();
    const delta_g2 = G2Projective.generator.mul_scalar(&delta).to_affine();

    var prep_b: G2Prepared = undefined;
    var prep_beta: G2Prepared = undefined;
    var prep_gamma: G2Prepared = undefined;
    var prep_delta: G2Prepared = undefined;
    G2Prepared.init(&prep_b, &proof_b);
    G2Prepared.init(&prep_beta, &beta_g2);
    G2Prepared.init(&prep_gamma, &gamma_g2);
    G2Prepared.init(&prep_delta, &delta_g2);

    const neg_alpha_g1 = alpha_g1.neg();
    const neg_pub_l = pub_l.neg();
    const neg_proof_c = proof_c.neg();

    try std.testing.expect(pairing_check_prepared(&.{
        .{ .p = &proof_a, .q = &prep_b },
        .{ .p = &neg_alpha_g1, .q = &prep_beta },
        .{ .p = &neg_pub_l, .q = &prep_gamma },
        .{ .p = &neg_proof_c, .q = &prep_delta },
    }));

    const alpha_beta = pairing(&alpha_g1, &beta_g2);
    const lhs = multi_miller_loop_prepared(&.{
        .{ .p = &proof_a, .q = &prep_b },
        .{ .p = &neg_pub_l, .q = &prep_gamma },
        .{ .p = &neg_proof_c, .q = &prep_delta },
    }).final_exponentiation();
    try std.testing.expect(lhs.eql(&alpha_beta));

    const bad_l = pub_l.to_projective().add_mixed(&G1Affine.generator).to_affine().neg();
    try std.testing.expect(!pairing_check_prepared(&.{
        .{ .p = &proof_a, .q = &prep_b },
        .{ .p = &neg_alpha_g1, .q = &prep_beta },
        .{ .p = &bad_l, .q = &prep_gamma },
        .{ .p = &neg_proof_c, .q = &prep_delta },
    }));
}
