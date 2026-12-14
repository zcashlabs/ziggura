//! Fused single-pass Orchard Halo 2 gate and lookup constraint evaluator.
//!
//! Precomputes all fixed-column selectors, `y` powers, and lookup table terms once per proof
//! (instead of recomputing them across every gate and every Action), deduplicates shared advice
//! subexpressions within each gate group, and evaluates the identical old/new note range bodies
//! once per Action. Verified bit-for-bit identical to `gates.evaluate` and `gates.lookup`.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const gates = @import("gates.zig");

const Fp = pallas.Fp;
const fixed_count: usize = gates.fixed_query_count;
const advice_count: usize = gates.advice_query_count;

const c_two = Fp.from_u256_comptime(2);
const c_three = Fp.from_u256_comptime(3);
const c_four = Fp.from_u256_comptime(4);
const c_five = Fp.from_u256_comptime(5);
const c_small_roots = [8]Fp{
    Fp.zero,
    Fp.one,
    c_two,
    c_three,
    c_four,
    c_five,
    Fp.from_u256_comptime(6),
    Fp.from_u256_comptime(7),
};
const c_inv_two = Fp.from_u256_comptime(
    0x2000000000000000000000000000000011234c7e04a67c8dcc96987680000001,
);

const c_pow2_3 = Fp.from_u256_comptime(@as(u256, 1) << 3);
const c_pow2_4 = Fp.from_u256_comptime(@as(u256, 1) << 4);
const c_pow2_5 = Fp.from_u256_comptime(@as(u256, 1) << 5);
const c_pow2_6 = Fp.from_u256_comptime(@as(u256, 1) << 6);
const c_pow2_8 = Fp.from_u256_comptime(@as(u256, 1) << 8);
const c_pow2_9 = Fp.from_u256_comptime(@as(u256, 1) << 9);
const c_pow2_10 = Fp.from_u256_comptime(@as(u256, 1) << 10);
const c_pow2_58 = Fp.from_u256_comptime(@as(u256, 1) << 58);
const c_pow2_120 = Fp.from_u256_comptime(@as(u256, 1) << 120);
const c_pow2_124 = Fp.from_u256_comptime(@as(u256, 1) << 124);
const c_pow2_130 = Fp.from_u256_comptime(@as(u256, 1) << 130);
const c_pow2_140 = Fp.from_u256_comptime(@as(u256, 1) << 140);
const c_pow2_240 = Fp.from_u256_comptime(@as(u256, 1) << 240);
const c_pow2_245 = Fp.from_u256_comptime(@as(u256, 1) << 245);
const c_pow2_249 = Fp.from_u256_comptime(@as(u256, 1) << 249);
const c_pow2_250 = Fp.from_u256_comptime(@as(u256, 1) << 250);
const c_pow2_252 = Fp.from_u256_comptime(@as(u256, 1) << 252);
const c_pow2_254 = Fp.from_u256_comptime(@as(u256, 1) << 254);

const c_t_p = Fp.from_u256_comptime(
    0x00000000000000000000000000000000224698fc094cf91b992d30ed00000001,
);
const c_t_q = Fp.from_u256_comptime(
    0x00000000000000000000000000000000224698fc0994a8dd8c46eb2100000001,
);
const c_s0_x = Fp.from_u256_comptime(
    0x0db5218be6881f0f1431d4ea7d4afc7b29a05bafbede62b55a91eb912044ea5f,
);
const c_s0_y = Fp.from_u256_comptime(
    0x2f0f40c2f152a01c9caf66298493d5d0944a041c2e65ba0117c24f76bf8e6483,
);
const c_130_m_tp = c_pow2_130.sub(c_t_p);
const c_140_m_tp = c_pow2_140.sub(c_t_p);

const mds = [3][3]Fp{
    .{
        Fp.from_u256_comptime(0x0ab5e5b874a68de7b3d59fbdc8c9ead497d7a0ab23850b56323f2486d7e11b63),
        Fp.from_u256_comptime(0x31916628e58a5abb293f0f0d886c7954240d4a7cbf7357368eca5596e996ab5e),
        Fp.from_u256_comptime(0x07c045d5f5e9e5a6d803952bbb364fdfa0a3b71a5fb1573519d1cf25d8e8345d),
    },
    .{
        Fp.from_u256_comptime(0x233162630ebf9ed7f8e24f66822c2d9f3a0a464048bd770ad049cdc8d085167c),
        Fp.from_u256_comptime(0x25cae2599892a8b0b36664548d60957d78f8365c85bbab07402270113e047a2e),
        Fp.from_u256_comptime(0x22f5b5e1e6081c9774938717989a19579aad3d8262efd83ff84d806f685f747a),
    },
    .{
        Fp.from_u256_comptime(0x2e29dd59c64b1037f333aa91c383346421680eabc56bc15dfee7a9944f84dbe4),
        Fp.from_u256_comptime(0x1d1aab4ec1cd678892d15e7dceef1665cbeaf48b3a0624c3c771effa43263664),
        Fp.from_u256_comptime(0x3bf763086a18936451e0cbead65516b975872c39b59a31f615639415f6e85ef1),
    },
};

const mds_inv = [3][3]Fp{
    .{
        Fp.from_u256_comptime(0x2cc057f3fa14687acc59ffd00de864434543705f35e98ab5c6de463cd1404e6b),
        Fp.from_u256_comptime(0x32e7c439f2f967e55fd72b55df208385fadbf8ae7ae24796171840417cab7576),
        Fp.from_u256_comptime(0x2eae5df8c3115969f461778abf6c91fa1403db6f50302040942645bd7d4464e0),
    },
    .{
        Fp.from_u256_comptime(0x07bf368481067199db18b4aefe68d26d13f074fde9a18b29a1ca1516a4a1a6a0),
        Fp.from_u256_comptime(0x2aec6906c63f3cf1018a918b9dac5dadbb1d65040c85c1bfe82425bc1b23a059),
        Fp.from_u256_comptime(0x0952e0243aec2af01215944a64a246b276b2a7139db71b36e0541adf238e0781),
    },
    .{
        Fp.from_u256_comptime(0x2fcbba6f9159a219723a63a0c09dab26aef9112e952fdbb52a418d8d73a7c908),
        Fp.from_u256_comptime(0x1ec7372574f3851bb4ddd4b4d6452256c5e4960d7424cd3776efab42d4fba90b),
        Fp.from_u256_comptime(0x0d0c2efd6472f12a3c26fa4b7d25b1e487a7435d30f8be81adc8933c6f3c72ee),
    },
};

fn compute_selector(q: Fp, active: u8, count: u8) Fp {
    assert(active >= 1 and active <= count);
    assert(count <= 7);
    var acc = q;
    var root: u8 = 1;
    while (root <= count) : (root += 1) {
        if (root != active) acc = acc.mul(c_small_roots[root].sub(q));
    }
    return acc;
}

inline fn pow5(x: Fp) Fp {
    const x2 = x.square();
    return x2.square().mul(x);
}

inline fn boolean(x: Fp) Fp {
    return x.mul(Fp.one.sub(x));
}

inline fn select_fp(bit: Fp, yes: Fp, no: Fp) Fp {
    return no.add(bit.mul(yes.sub(no)));
}

inline fn range_vanishing(x: Fp, comptime max_root: u8) Fp {
    comptime assert(max_root >= 1 and max_root <= 7);
    var acc = x;
    inline for (1..max_root + 1) |r| acc = acc.mul(c_small_roots[r].sub(x));
    return acc;
}

inline fn mix_row(v: [3]Fp, c: [3]Fp) Fp {
    return v[0].mul(c[0]).add(v[1].mul(c[1])).add(v[2].mul(c[2]));
}

fn fold_grp(fold: Fp, y_pow: Fp, sel: Fp, grp: Fp) Fp {
    assert(y_pow.limbs[3] < (@as(u64, 1) << 63));
    assert(sel.limbs[3] < (@as(u64, 1) << 63));
    return fold.mul(y_pow).add(sel.mul(grp));
}

fn eval_poly_horner(y: Fp, vals: []const Fp) Fp {
    assert(vals.len >= 1);
    assert(y.limbs[3] < (@as(u64, 1) << 63));
    var acc: Fp = vals[0];
    for (vals[1..]) |v| acc = acc.mul(y).add(v);
    return acc;
}

fn interpolate_x(f: *const [fixed_count]Fp, x: Fp, a0: Fp) Fp {
    assert(x.limbs[3] < (@as(u64, 1) << 63));
    assert(a0.limbs[3] < (@as(u64, 1) << 63));
    var total = f[9];
    var slot: usize = 9;
    while (slot > 3) {
        slot -= 1;
        total = total.mul(x).add(f[slot]);
    }
    return total.mul(x).add(f[0]).sub(a0);
}

fn incomplete_add_grp(
    y: Fp,
    a: *const [advice_count]Fp,
    s: u8,
    t: u8,
    x: u8,
    nx: u8,
    bit: Fp,
    next_y: Fp,
) Fp {
    assert(s < advice_count and t < advice_count);
    assert(x < advice_count and nx < advice_count);
    const a_s = a[s];
    const a_t = a[t];
    const a_x = a[x];
    const a_nx = a[nx];
    const sec_x = a_s.square().sub(a_x).sub(a[0]);
    const y_val = a_s.add(a_t).mul(a_x.sub(sec_x)).mul(c_inv_two);
    const sign = bit.double().sub(Fp.one);
    const g0 = boolean(bit);
    const g1 = a_s.mul(a_x.sub(a[0])).sub(y_val).add(sign.mul(a[1]));
    const g2 = a_t.square().sub(a_nx).sub(sec_x).sub(a_x);
    const g3 = a_t.mul(a_x.sub(a_nx)).sub(y_val).sub(next_y);
    return eval_poly_horner(y, &.{ g0, g1, g2, g3 });
}

const SinsemillaLanePre = struct {
    init_sel: Fp,
    init_2y: Fp,
    step_q: Fp,
    two_m_ctrl: Fp,
    two_ctrl: Fp,
    swap_sel: Fp,
    decomp_sel: Fp,
    // Lookup precomputations:
    ctrl_factor_p10: Fp,
    not_q_s0_x: Fp,
    not_q_s0_y: Fp,
};

const SinsemillaIdx = struct {
    x: u8,
    y: u8,
    c: u8,
    s: u8,
    t: u8,
    x_next: u8,
    y_next: u8,
    w: u8,
    s_next: u8,
    t_next: u8,
};

const lane_idx = [2]SinsemillaIdx{
    .{
        .x = 0,
        .y = 1,
        .c = 2,
        .s = 3,
        .t = 4,
        .x_next = 16,
        .y_next = 17,
        .w = 12,
        .s_next = 13,
        .t_next = 14,
    },
    .{
        .x = 5,
        .y = 6,
        .c = 7,
        .s = 8,
        .t = 9,
        .x_next = 15,
        .y_next = 22,
        .w = 18,
        .s_next = 19,
        .t_next = 10,
    },
};

const note_group_lens = [11]u8{ 3, 3, 1, 2, 2, 5, 4, 1, 4, 5, 7 };

/// Proof-wide precomputed fixed selectors, `y` powers, and lookup constants.
pub const Precomputed = struct {
    fixed: *const [fixed_count]Fp,
    y: Fp,
    theta: Fp,
    y_pow: [15]Fp,

    // Selectors in gate order:
    s18: [6]Fp,
    s19: [4]Fp,
    s20: [5]Fp,
    s21: [4]Fp,
    s24_1: Fp,
    s24_2: Fp,
    s25_3: Fp,
    lanes: [2]SinsemillaLanePre,
    old_sel: [11]Fp,
    new_sel: [11]Fp,
    sinsemilla_tbl: Fp,

    pub fn init(fixed: *const [fixed_count]Fp, y: Fp, theta: Fp) Precomputed {
        var pre: Precomputed = undefined;
        pre.fixed = fixed;
        pre.y = y;
        pre.theta = theta;

        pre.y_pow[0] = Fp.one;
        for (1..pre.y_pow.len) |i| pre.y_pow[i] = pre.y_pow[i - 1].mul(y);

        for (0..6) |i| pre.s18[i] = compute_selector(fixed[18], @intCast(i + 1), 6);
        for (0..4) |i| pre.s19[i] = compute_selector(fixed[19], @intCast(i + 1), 4);
        for (0..5) |i| pre.s20[i] = compute_selector(fixed[20], @intCast(i + 1), 5);
        for (0..4) |i| pre.s21[i] = compute_selector(fixed[21], @intCast(i + 1), 4);
        pre.s24_1 = compute_selector(fixed[24], 1, 4);
        pre.s24_2 = compute_selector(fixed[24], 2, 4);
        pre.s25_3 = compute_selector(fixed[25], 3, 6);

        pre.lanes[0] = init_lane(fixed, 24, 3, 4, 0, 16, 10, 24, 4, 4, 25, 1, 6);
        pre.lanes[1] = init_lane(fixed, 25, 2, 6, 3, 17, 13, 26, 1, 7, 26, 2, 7);

        pre.old_sel = .{
            compute_selector(fixed[25], 4, 6),
            compute_selector(fixed[25], 5, 6),
            compute_selector(fixed[25], 6, 6),
            compute_selector(fixed[26], 3, 7),
            compute_selector(fixed[26], 4, 7),
            compute_selector(fixed[26], 5, 7),
            compute_selector(fixed[26], 6, 7),
            compute_selector(fixed[26], 7, 7),
            compute_selector(fixed[27], 1, 7),
            compute_selector(fixed[27], 2, 7),
            compute_selector(fixed[27], 3, 7),
        };
        pre.new_sel = .{
            compute_selector(fixed[27], 4, 7),
            compute_selector(fixed[27], 5, 7),
            compute_selector(fixed[27], 6, 7),
            compute_selector(fixed[27], 7, 7),
            compute_selector(fixed[28], 1, 7),
            compute_selector(fixed[28], 2, 7),
            compute_selector(fixed[28], 3, 7),
            compute_selector(fixed[28], 4, 7),
            compute_selector(fixed[28], 5, 7),
            compute_selector(fixed[28], 6, 7),
            compute_selector(fixed[28], 7, 7),
        };
        pre.sinsemilla_tbl = fixed[1].mul(theta).add(fixed[11]).mul(theta).add(fixed[12]);
        assert(pre.y_pow[1].eql(y));
        assert(pre.old_sel.len == 11);
        return pre;
    }

    fn init_lane(
        f: *const [fixed_count]Fp,
        init_s: u8,
        init_a: u8,
        init_c: u8,
        init_y: u8,
        step_q_slot: u8,
        ctrl_slot: u8,
        swap_s: u8,
        swap_a: u8,
        swap_c: u8,
        dec_s: u8,
        dec_a: u8,
        dec_c: u8,
    ) SinsemillaLanePre {
        assert(step_q_slot < fixed_count and ctrl_slot < fixed_count);
        const q = f[step_q_slot];
        const ctrl = f[ctrl_slot];
        const ctrl_term = ctrl.mul(ctrl.sub(Fp.one));
        const not_q = Fp.one.sub(q);
        assert(init_y < fixed_count);
        return .{
            .init_sel = compute_selector(f[init_s], init_a, init_c),
            .init_2y = f[init_y].double(),
            .step_q = q,
            .two_m_ctrl = c_two.sub(ctrl_term),
            .two_ctrl = ctrl_term.double(),
            .swap_sel = compute_selector(f[swap_s], swap_a, swap_c),
            .decomp_sel = compute_selector(f[dec_s], dec_a, dec_c),
            .ctrl_factor_p10 = ctrl.sub(ctrl_term).mul(c_pow2_10),
            .not_q_s0_x = not_q.mul(c_s0_x),
            .not_q_s0_y = not_q.mul(c_s0_y),
        };
    }

    /// Folds all 193 Orchard gate constraints for one Action into `initial_fold`.
    pub fn fold_gates(self: *const Precomputed, a: *const [advice_count]Fp, initial_fold: Fp) Fp {
        assert(self.y_pow[0].eql(Fp.one));
        var fold = self.fold_stmt_and_add(a, initial_fold);
        fold = self.fold_var_base(a, fold);
        fold = self.fold_fixed_and_canon(a, fold);
        fold = self.fold_poseidon(a, fold);
        fold = self.fold_sinsemilla(a, fold);
        fold = self.fold_commit_ivk(a, fold);
        fold = self.fold_note_ranges(a, fold);
        assert(self.y_pow[1].eql(self.y));
        return fold;
    }

    fn fold_stmt_and_add(self: *const Precomputed, a: *const [advice_count]Fp, f0: Fp) Fp {
        const y = self.y;
        const yp = &self.y_pow;
        var fold = f0;

        // Gates 0..3 (s18[0]), 4 (s18[1]), 5 (s18[2]).
        const g0_3 = eval_poly_horner(y, &.{
            a[0].sub(a[1]).sub(a[2].mul(a[3])),
            a[0].mul(a[4].sub(a[5])),
            a[0].mul(Fp.one.sub(a[6])),
            a[1].mul(Fp.one.sub(a[7])),
        });
        fold = fold_grp(fold, yp[4], self.s18[0], g0_3);
        fold = fold_grp(fold, y, self.s18[1], a[7].add(a[8]).sub(a[6]));
        fold = fold_grp(fold, y, self.s18[2], a[11].mul(c_pow2_10).mul(a[10]).sub(a[9]));

        // Gates 6..7 (s19[0]), 8 (s19[1]), 9..10 (s19[2]).
        const oc01 = a[1].square().sub(a[0].square().mul(a[0])).sub(c_five);
        fold = fold_grp(fold, yp[2], self.s19[0], a[0].mul(oc01).mul(y).add(a[1].mul(oc01)));
        fold = fold_grp(fold, y, self.s19[1], oc01);
        const dx02 = a[0].sub(a[2]);
        const dy13 = a[1].sub(a[3]);
        const g9 = a[12].add(a[2]).add(a[0]).mul(dx02.square()).sub(dy13.square());
        const g10 = a[13].add(a[3]).mul(dx02).sub(dy13.mul(a[2].sub(a[12])));
        fold = fold_grp(fold, yp[2], self.s19[2], g9.mul(y).add(g10));

        // Gates 11..22: complete addition (12 gates sharing s19[3] + shared CSE).
        const x_p = a[0];
        const y_p = a[1];
        const x_q = a[2];
        const y_q = a[3];
        const lam = a[4];
        const x_r = a[12];
        const y_r = a[13];
        const dx = x_q.sub(x_p);
        const sum_y = y_q.add(y_p);
        const x_eq = lam.square().sub(x_p).sub(x_q).sub(x_r);
        const y_eq = lam.mul(x_p.sub(x_r)).sub(y_p).sub(y_r);
        const xp_xq = x_p.mul(x_q);
        const xp_xq_dx = xp_xq.mul(dx);
        const xp_xq_sy = xp_xq.mul(sum_y);
        const one_m_dx_a5 = Fp.one.sub(dx.mul(a[5]));
        const one_m_xp_a6 = Fp.one.sub(x_p.mul(a[6]));
        const one_m_xq_a7 = Fp.one.sub(x_q.mul(a[7]));
        const zero_case = one_m_dx_a5.sub(sum_y.mul(a[8]));
        const ca = eval_poly_horner(y, &.{
            dx.mul(dx.mul(lam).sub(y_q.sub(y_p))),
            one_m_dx_a5.mul(y_p.double().mul(lam).sub(c_three.mul(x_p.square()))),
            xp_xq_dx.mul(x_eq),
            xp_xq_dx.mul(y_eq),
            xp_xq_sy.mul(x_eq),
            xp_xq_sy.mul(y_eq),
            one_m_xp_a6.mul(x_r.sub(x_q)),
            one_m_xp_a6.mul(y_r.sub(y_q)),
            one_m_xq_a7.mul(x_r.sub(x_p)),
            one_m_xq_a7.mul(y_r.sub(y_p)),
            zero_case.mul(x_r),
            zero_case.mul(y_r),
        });
        assert(self.y_pow[12].eql(yp[12]));
        assert(self.y_pow[4].eql(yp[4]));
        return fold_grp(fold, yp[12], self.s19[3], ca);
    }

    fn fold_var_base(self: *const Precomputed, a: *const [advice_count]Fp, f0: Fp) Fp {
        const y = self.y;
        const yp = &self.y_pow;
        var fold = f0;

        // Gates 23..33: var_base_high.
        const sec14 = a[14].square().sub(a[13]).sub(a[16]);
        const y_next_h = a[14].add(a[15]).mul(a[13].sub(sec14)).mul(c_inv_two);
        fold = fold_grp(fold, y, self.s18[3], a[4].sub(y_next_h));
        const bit_h = a[9].sub(a[11].double());
        const ia_h1 = incomplete_add_grp(y, a, 4, 5, 3, 13, bit_h, y_next_h);
        const g24_29 = a[0].sub(a[16]).mul(y).add(a[1].sub(a[17])).mul(yp[4]).add(ia_h1);
        fold = fold_grp(fold, yp[6], self.s18[4], g24_29);
        const ia_h2 = incomplete_add_grp(y, a, 4, 5, 3, 13, bit_h, a[14]);
        fold = fold_grp(fold, yp[4], self.s18[5], ia_h2);

        // Gates 34..44: var_base_low_chain.
        const sec19 = a[19].square().sub(a[18]).sub(a[16]);
        const y_next_l = a[19].add(a[12]).mul(a[18].sub(sec19)).mul(c_inv_two);
        fold = fold_grp(fold, y, self.s20[0], a[8].sub(y_next_l));
        const bit_l = a[6].sub(a[20].double());
        const ia_l1 = incomplete_add_grp(y, a, 8, 2, 7, 18, bit_l, y_next_l);
        const g35_40 = a[0].sub(a[16]).mul(y).add(a[1].sub(a[17])).mul(yp[4]).add(ia_l1);
        fold = fold_grp(fold, yp[6], self.s20[1], g35_40);
        const ia_l2 = incomplete_add_grp(y, a, 8, 2, 7, 18, bit_l, a[19]);
        fold = fold_grp(fold, yp[4], self.s20[2], ia_l2);

        // Gates 45..54: var_base_overflow_tail.
        const bit_ov = a[10].sub(a[11].double());
        const g45_46 = boolean(bit_ov).mul(y).add(
            select_fp(bit_ov, a[9].sub(a[21]), a[9].add(a[21])),
        );
        fold = fold_grp(fold, yp[2], self.s20[3], g45_46);
        const g47_51 = eval_poly_horner(y, &.{
            a[8].sub(a[7].add(a[23].mul(c_pow2_130))),
            a[20].sub(a[7]).sub(c_t_q),
            a[23].mul(a[6].sub(c_pow2_124)),
            a[23].mul(a[18]),
            Fp.one.sub(a[23]).mul(Fp.one.sub(a[6].mul(a[22]))).mul(a[18]),
        });
        fold = fold_grp(fold, yp[5], self.s20[4], g47_51);
        const bit_t = a[10].sub(a[9].double());
        const g52_54 = eval_poly_horner(y, &.{
            boolean(bit_t),
            select_fp(bit_t, a[0], a[0].sub(a[16])),
            select_fp(bit_t, a[1], a[1].add(a[17])),
        });
        assert(self.y_pow[6].eql(yp[6]));
        assert(self.y_pow[3].eql(yp[3]));
        return fold_grp(fold, yp[3], self.s21[0], g52_54);
    }

    fn fold_fixed_and_canon(
        self: *const Precomputed,
        a: *const [advice_count]Fp,
        f0: Fp,
    ) Fp {
        const f = self.fixed;
        const y = self.y;
        const yp = &self.y_pow;
        var fold = f0;

        // Gates 55..66: fixed_base_windows (share y_check and on_curve(0, 1)).
        const y_chk = a[5].square().sub(a[1]).sub(f[2]);
        const oc01 = a[1].square().sub(a[0].square().mul(a[0])).sub(c_five);
        const d55 = a[4].sub(a[14].mul(c_pow2_3));
        const g55_58 = eval_poly_horner(y, &.{
            range_vanishing(d55, 7),
            interpolate_x(f, d55, a[0]),
            y_chk,
            oc01,
        });
        fold = fold_grp(fold, yp[4], f[22], g55_58);
        const g59_62 = eval_poly_horner(y, &.{
            interpolate_x(f, a[4], a[0]),
            y_chk,
            oc01,
            range_vanishing(a[4], 7),
        });
        fold = fold_grp(fold, yp[4], f[23], g59_62);
        const g63_66 = eval_poly_horner(y, &.{
            boolean(a[5]),
            a[4].square().sub(Fp.one),
            a[1].sub(a[3]).mul(a[1].add(a[3])),
            a[4].mul(a[1]).sub(a[3]),
        });
        fold = fold_grp(fold, yp[4], self.s21[1], g63_66);

        // Gates 67..74: base_field_canonicity (8 gates).
        const g67_74 = eval_poly_horner(y, &.{
            a[8].mul(a[7]),
            a[8].mul(a[18].sub(a[24].mul(c_pow2_120))),
            a[8].mul(boolean(a[19].sub(a[18].mul(c_pow2_3)))),
            a[8].mul(a[22]),
            range_vanishing(a[7], 3),
            boolean(a[8]),
            a[24].sub(a[7].add(a[8].mul(c_four))),
            a[6].sub(a[20].sub(a[24].mul(c_pow2_252)).add(c_130_m_tp)),
        });
        assert(self.y_pow[4].eql(yp[4]));
        assert(self.y_pow[8].eql(yp[8]));
        return fold_grp(fold, yp[8], self.s21[2], g67_74);
    }

    fn fold_poseidon(
        self: *const Precomputed,
        a: *const [advice_count]Fp,
        f0: Fp,
    ) Fp {
        const f = self.fixed;
        const y = self.y;
        const yp = &self.y_pow;
        var fold = f0;

        // Gates 75..84: poseidon (share s6_p5, s7, s8, next_state).
        const s6_p5 = pow5(a[6].add(f[4]));
        const s7 = a[7].add(f[5]);
        const s8 = a[8].add(f[6]);
        const full_st = [3]Fp{ s6_p5, pow5(s7), pow5(s8) };
        const g75_77 = eval_poly_horner(y, &.{
            mix_row(full_st, mds[0]).sub(a[22]),
            mix_row(full_st, mds[1]).sub(a[18]),
            mix_row(full_st, mds[2]).sub(a[19]),
        });
        fold = fold_grp(fold, yp[3], self.s21[3], g75_77);

        const part_in = [3]Fp{ a[5], s7, s8 };
        const next_st = [3]Fp{ a[22], a[18], a[19] };
        const g78_81 = eval_poly_horner(y, &.{
            s6_p5.sub(a[5]),
            pow5(mix_row(part_in, mds[0]).add(f[7])).sub(mix_row(next_st, mds_inv[0])),
            mix_row(part_in, mds[1]).add(f[8]).sub(mix_row(next_st, mds_inv[1])),
            mix_row(part_in, mds[2]).add(f[9]).sub(mix_row(next_st, mds_inv[2])),
        });
        fold = fold_grp(fold, yp[4], self.s24_1, g78_81);
        const g82_84 = eval_poly_horner(y, &.{
            a[20].add(a[6]).sub(a[22]),
            a[23].add(a[7]).sub(a[18]),
            a[24].sub(a[19]),
        });
        assert(self.y_pow[4].eql(yp[4]));
        assert(self.y_pow[3].eql(yp[3]));
        return fold_grp(fold, yp[3], self.s24_2, g82_84);
    }

    fn fold_sinsemilla(self: *const Precomputed, a: *const [advice_count]Fp, f0: Fp) Fp {
        const y = self.y;
        const yp = &self.y_pow;
        var fold = f0;
        inline for (0..2) |li| {
            const lp = &self.lanes[li];
            const id = lane_idx[li];
            const ax = a[id.x];
            const ay = a[id.y];
            const as = a[id.s];
            const at = a[id.t];
            const axn = a[id.x_next];
            const ayn = a[id.y_next];
            const asn = a[id.s_next];
            const atn = a[id.t_next];

            const sec_cur = as.square().sub(ax).sub(ay);
            const sp_cur = as.add(at).mul(ax.sub(sec_cur));
            fold = fold_grp(fold, y, lp.init_sel, lp.init_2y.sub(sp_cur));

            const sec_nxt = asn.square().sub(axn).sub(ayn);
            const sp_nxt = asn.add(atn).mul(axn.sub(sec_nxt));
            const s0 = at.square().sub(axn.add(sec_cur).add(ax));
            const s1 = at.mul(c_four).mul(ax.sub(axn)).sub(
                sp_cur.double().add(lp.two_m_ctrl.mul(sp_nxt)).add(lp.two_ctrl.mul(asn)),
            );
            fold = fold_grp(fold, yp[2], lp.step_q, s0.mul(y).add(s1));

            const sw = eval_poly_horner(y, &.{
                a[id.c].sub(select_fp(at, ay, ax)),
                as.sub(select_fp(at, ax, ay)),
                boolean(at),
            });
            fold = fold_grp(fold, yp[3], lp.swap_sel, sw);

            const dec = eval_poly_horner(y, &.{
                ax.sub(axn.mul(c_pow2_10)).sub(atn),
                axn.add(
                    ay.sub(ayn.mul(c_pow2_10)).add(a[id.w].mul(c_pow2_10)).mul(c_pow2_240),
                ).sub(as),
                asn.add(a[id.c].mul(c_pow2_5)).sub(at),
                ayn.sub(a[id.w].add(asn.mul(c_pow2_5))),
            });
            fold = fold_grp(fold, yp[4], lp.decomp_sel, dec);
        }
        assert(self.y_pow[4].eql(yp[4]));
        assert(self.y_pow[2].eql(yp[2]));
        return fold;
    }

    fn fold_commit_ivk(self: *const Precomputed, a: *const [advice_count]Fp, f0: Fp) Fp {
        const a5_p_17 = a[5].add(a[17].mul(c_pow2_5));
        const grp = eval_poly_horner(self.y, &.{
            boolean(a[4]),
            boolean(a[14]),
            a[2].sub(a[3].add(a[4].mul(c_pow2_4)).add(a[5].mul(c_pow2_5))),
            a[12].sub(a[13].add(a[14].mul(c_pow2_9))),
            a[1].add(a[3].mul(c_pow2_250)).add(a[4].mul(c_pow2_254)).sub(a[0]),
            a5_p_17.add(a[13].mul(c_pow2_245)).add(a[14].mul(c_pow2_254)).sub(a[16]),
            a[4].mul(a[3]),
            a[4].mul(a[6]),
            a[1].add(c_130_m_tp).sub(a[7]),
            a[4].mul(a[8]),
            a[14].mul(a[13]),
            a[14].mul(a[22]),
            a5_p_17.add(c_140_m_tp).sub(a[18]),
            a[14].mul(a[19]),
        });
        assert(self.y_pow[14].eql(self.y_pow[13].mul(self.y)));
        assert(self.y_pow[1].eql(self.y));
        return fold_grp(f0, self.y_pow[14], self.s25_3, grp);
    }

    fn fold_note_ranges(self: *const Precomputed, a: *const [advice_count]Fp, f0: Fp) Fp {
        const y = self.y;
        const b7 = boolean(a[7]);
        const b8 = boolean(a[8]);
        const a18_m_9 = a[18].mul(a[9]);
        const a18_m_10 = a[18].mul(a[10]);
        const a7_p_8x16 = a[7].add(a[8].mul(c_pow2_4));
        const a18_p254 = a[18].mul(c_pow2_254);
        const g_16_17_21_22_a = a7_p_8x16.add(a18_p254).sub(a[6]);
        const g_16_17_21_22_b = a7_p_8x16.add(c_140_m_tp).sub(a[19]);
        const a7_p_8x512 = a[7].add(a[8].mul(c_pow2_9));

        const g6 = eval_poly_horner(y, &.{ g_16_17_21_22_a, g_16_17_21_22_b, a18_m_9, a18_m_10 });
        const grps = [11]Fp{
            eval_poly_horner(y, &.{
                b8,
                boolean(a[18]),
                a[6].sub(
                    a[7].add(a[8].mul(c_pow2_4)).add(a[18].mul(c_pow2_5)).add(a[19].mul(c_pow2_6)),
                ),
            }),
            eval_poly_horner(y, &.{
                b7,
                b8,
                a[6].sub(
                    a[7].add(a[8].double()).add(a[18].mul(c_four)).add(a[19].mul(c_pow2_10)),
                ),
            }),
            a[6].sub(a[7].add(a[8].mul(c_pow2_6))),
            b7.mul(y).add(a[6].sub(a[7].add(a[22].double()).add(a[18].mul(c_pow2_10)))),
            b8.mul(y).add(a[6].sub(a[7].add(a[8].mul(c_pow2_5)))),
            eval_poly_horner(y, &.{
                a[8].add(a[7].mul(c_pow2_250)).add(a18_p254).sub(a[6]),
                a[8].add(c_130_m_tp).sub(a[19]),
                a[18].mul(a[7]),
                a18_m_9,
                a18_m_10,
            }),
            g6,
            a[7].add(a[8].mul(c_pow2_8)).add(a[9].mul(c_pow2_58)).sub(a[6]),
            g6,
            eval_poly_horner(y, &.{
                a7_p_8x512.add(a[22].mul(c_pow2_249)).add(a18_p254).sub(a[6]),
                a7_p_8x512.add(c_130_m_tp).sub(a[19]),
                a[18].mul(a[22]),
                a18_m_9,
                a18_m_10,
            }),
            eval_poly_horner(y, &.{
                boolean(a[9]),
                a[15].sub(a[6].add(a[7].double()).add(a[22].mul(c_pow2_10))),
                a[5].sub(a[15].add(a[8].mul(c_pow2_250)).add(a[9].mul(c_pow2_254))),
                a[15].add(c_130_m_tp).sub(a[19]),
                a[9].mul(a[8]),
                a[9].mul(a[18]),
                a[9].mul(a[10]),
            }),
        };

        var fold = f0;
        inline for (0..11) |i| {
            fold = fold_grp(fold, self.y_pow[note_group_lens[i]], self.old_sel[i], grps[i]);
        }
        inline for (0..11) |i| {
            fold = fold_grp(fold, self.y_pow[note_group_lens[i]], self.new_sel[i], grps[i]);
        }
        assert(self.old_sel.len == 11 and self.new_sel.len == 11);
        return fold;
    }

    /// Evaluates lookup `index` (`0..3`) using precomputed fixed lookup terms.
    pub fn lookup(self: *const Precomputed, a: *const [advice_count]Fp, index: u32) [2]Fp {
        assert(index < gates.lookup_count);
        assert(self.y_pow[0].eql(Fp.one));
        if (index == 0) {
            const word = select_fp(self.fixed[15], a[9].sub(a[10].mul(c_pow2_10)), a[9]);
            return .{ self.fixed[14].mul(word), self.fixed[1] };
        }
        const li: usize = index - 1;
        const lp = &self.lanes[li];
        const id = lane_idx[li];
        const ax = a[id.x];
        const ay = a[id.y];
        const as = a[id.s];
        const at = a[id.t];
        const q = lp.step_q;
        const in0 = q.mul(a[id.c].sub(lp.ctrl_factor_p10.mul(a[id.w])));
        const in1 = q.mul(ay).add(lp.not_q_s0_x);
        const sec = as.square().sub(ax).sub(ay);
        const y_part = as.add(at).mul(ax.sub(sec)).mul(c_inv_two).sub(as.mul(ax.sub(ay)));
        const in2 = q.mul(y_part).add(lp.not_q_s0_y);
        return .{ in0.mul(self.theta).add(in1).mul(self.theta).add(in2), self.sinsemilla_tbl };
    }
};

const testing = std.testing;

test "fused fast_gates matches reference gates.evaluate and gates.lookup" {
    var prng = std.Random.DefaultPrng.init(0x4661_7374_4761_7465);
    const rng = prng.random();
    for (0..64) |_| {
        var fixed: [fixed_count]Fp = undefined;
        var advice: [advice_count]Fp = undefined;
        var wide: [64]u8 = undefined;
        for (&fixed) |*slot| {
            rng.bytes(&wide);
            slot.* = Fp.from_bytes_wide(wide);
        }
        for (&advice) |*slot| {
            rng.bytes(&wide);
            slot.* = Fp.from_bytes_wide(wide);
        }
        rng.bytes(&wide);
        const y = Fp.from_bytes_wide(wide);
        rng.bytes(&wide);
        const theta = Fp.from_bytes_wide(wide);
        rng.bytes(&wide);
        const init_fold = Fp.from_bytes_wide(wide);

        var ref_fold = init_fold;
        for (0..gates.gate_count) |g| {
            ref_fold = ref_fold.mul(y).add(gates.evaluate(&fixed, &advice, @intCast(g)));
        }

        const pre = Precomputed.init(&fixed, y, theta);
        const fast_fold = pre.fold_gates(&advice, init_fold);
        try testing.expect(fast_fold.eql(ref_fold));

        for (0..gates.lookup_count) |l| {
            const ref_lk = gates.lookup(&fixed, &advice, @intCast(l), theta);
            const fast_lk = pre.lookup(&advice, @intCast(l));
            try testing.expect(fast_lk[0].eql(ref_lk[0]));
            try testing.expect(fast_lk[1].eql(ref_lk[1]));
        }
    }
}
