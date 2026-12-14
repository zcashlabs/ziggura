// Orchard Halo 2 gate and lookup constraint evaluator in query order.
//
// License & attribution:
//   The pinned Orchard circuit constraint equations, query order, and field
//   constants are adapted from the public Zcash Orchard / Halo 2 circuit
//   specification and `zakura-sensei-shared` / `orchard` (dual-licensed under
//   MIT OR Apache-2.0):
//     - https://github.com/zcash/orchard
//     - https://github.com/zakura-core/common
//       * crates/sensei-shared/src/{constants.rs,programs.rs,
//         programs/algebra.rs,queries/mod.rs}
//       * crates/sensei/src/native/{expression_layout.rs,verifier/mod.rs}
//       * crates/orchard/src/circuit_data/circuit_description_{insecure,fixed,
//         post_nu6_3}
//
// All three pinned Orchard circuit versions (`insecure`, `fixed`,
// `post_nu6_3`) share the exact same 193 gate constraints, 3 lookup
// arguments, 29 fixed queries, and 25 advice queries.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const Fp = pallas.Fp;

/// Number of gate constraint polynomials in the pinned Orchard circuit.
pub const gate_count: u32 = 193;

/// Number of lookup arguments in the pinned Orchard circuit.
pub const lookup_count: u32 = 3;

/// Number of advice polynomial queries in protocol query order.
pub const advice_query_count: u32 = 25;

/// Number of fixed polynomial queries in protocol query order.
pub const fixed_query_count: u32 = 29;

// Small field constants and selector roots 0..=7.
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

// Inverse of 2 in Fp: (p + 1) / 2.
const c_inv_two = Fp.from_u256_comptime(
    0x2000000000000000000000000000000011234c7e04a67c8dcc96987680000001,
);

// Power-of-two radix and recomposition constants.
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

// Pallas modulus offsets: t_P = p - 2^254 and t_Q = q - 2^254.
const t_p_raw: u256 =
    0x00000000000000000000000000000000224698fc094cf91b992d30ed00000001;
const t_q_raw: u256 =
    0x00000000000000000000000000000000224698fc0994a8dd8c46eb2100000001;
const c_t_p = Fp.from_u256_comptime(t_p_raw);
const c_t_q = Fp.from_u256_comptime(t_q_raw);

// Sinsemilla S[0] fallback affine coordinates for inactive lookup rows.
const c_sinsemilla_s0_x = Fp.from_u256_comptime(
    0x0db5218be6881f0f1431d4ea7d4afc7b29a05bafbede62b55a91eb912044ea5f,
);
const c_sinsemilla_s0_y = Fp.from_u256_comptime(
    0x2f0f40c2f152a01c9caf66298493d5d0944a041c2e65ba0117c24f76bf8e6483,
);

// Poseidon P128Pow5T3 MDS matrix and inverse (row-major).
const poseidon_mds = [3][3]Fp{
    .{
        Fp.from_u256_comptime(
            0x0ab5e5b874a68de7b3d59fbdc8c9ead497d7a0ab23850b56323f2486d7e11b63,
        ),
        Fp.from_u256_comptime(
            0x31916628e58a5abb293f0f0d886c7954240d4a7cbf7357368eca5596e996ab5e,
        ),
        Fp.from_u256_comptime(
            0x07c045d5f5e9e5a6d803952bbb364fdfa0a3b71a5fb1573519d1cf25d8e8345d,
        ),
    },
    .{
        Fp.from_u256_comptime(
            0x233162630ebf9ed7f8e24f66822c2d9f3a0a464048bd770ad049cdc8d085167c,
        ),
        Fp.from_u256_comptime(
            0x25cae2599892a8b0b36664548d60957d78f8365c85bbab07402270113e047a2e,
        ),
        Fp.from_u256_comptime(
            0x22f5b5e1e6081c9774938717989a19579aad3d8262efd83ff84d806f685f747a,
        ),
    },
    .{
        Fp.from_u256_comptime(
            0x2e29dd59c64b1037f333aa91c383346421680eabc56bc15dfee7a9944f84dbe4,
        ),
        Fp.from_u256_comptime(
            0x1d1aab4ec1cd678892d15e7dceef1665cbeaf48b3a0624c3c771effa43263664,
        ),
        Fp.from_u256_comptime(
            0x3bf763086a18936451e0cbead65516b975872c39b59a31f615639415f6e85ef1,
        ),
    },
};

const poseidon_mds_inv = [3][3]Fp{
    .{
        Fp.from_u256_comptime(
            0x2cc057f3fa14687acc59ffd00de864434543705f35e98ab5c6de463cd1404e6b,
        ),
        Fp.from_u256_comptime(
            0x32e7c439f2f967e55fd72b55df208385fadbf8ae7ae24796171840417cab7576,
        ),
        Fp.from_u256_comptime(
            0x2eae5df8c3115969f461778abf6c91fa1403db6f50302040942645bd7d4464e0,
        ),
    },
    .{
        Fp.from_u256_comptime(
            0x07bf368481067199db18b4aefe68d26d13f074fde9a18b29a1ca1516a4a1a6a0,
        ),
        Fp.from_u256_comptime(
            0x2aec6906c63f3cf1018a918b9dac5dadbb1d65040c85c1bfe82425bc1b23a059,
        ),
        Fp.from_u256_comptime(
            0x0952e0243aec2af01215944a64a246b276b2a7139db71b36e0541adf238e0781,
        ),
    },
    .{
        Fp.from_u256_comptime(
            0x2fcbba6f9159a219723a63a0c09dab26aef9112e952fdbb52a418d8d73a7c908,
        ),
        Fp.from_u256_comptime(
            0x1ec7372574f3851bb4ddd4b4d6452256c5e4960d7424cd3776efab42d4fba90b,
        ),
        Fp.from_u256_comptime(
            0x0d0c2efd6472f12a3c26fa4b7d25b1e487a7435d30f8be81adc8933c6f3c72ee,
        ),
    },
};

comptime {
    @setEvalBranchQuota(20_000);
    assert(gate_count == 193);
    assert(lookup_count == 3);
    assert(fixed_query_count == 29);
    assert(advice_query_count == 25);
    assert(c_two.mul(c_inv_two).eql(Fp.one));
    assert(((@as(u256, 1) << 254) + t_p_raw) == pallas.fp_modulus);
    assert(((@as(u256, 1) << 254) + t_q_raw) == pallas.fq_modulus);
    assert(c_pow2_254.add(c_t_p).is_zero());
    assert(c_pow2_124.mul(c_pow2_6).eql(c_pow2_130));
    const s0_lhs = c_sinsemilla_s0_y.square();
    const s0_rhs = c_sinsemilla_s0_x.square().mul(c_sinsemilla_s0_x).add(c_five);
    assert(s0_lhs.eql(s0_rhs));
    for (0..3) |r| {
        for (0..3) |c| {
            var dot = Fp.zero;
            for (0..3) |k| {
                dot = dot.add(poseidon_mds[r][k].mul(poseidon_mds_inv[k][c]));
            }
            const expected = if (r == c) Fp.one else Fp.zero;
            assert(dot.eql(expected));
        }
    }
}

const EvalCtx = struct {
    fixed: *const [fixed_query_count]Fp,
    advice: *const [advice_query_count]Fp,

    fn init(fixed: []const Fp, advice: []const Fp) EvalCtx {
        assert(fixed.len >= fixed_query_count);
        assert(advice.len >= advice_query_count);
        return .{
            .fixed = fixed[0..fixed_query_count],
            .advice = advice[0..advice_query_count],
        };
    }

    inline fn f(self: EvalCtx, slot: u8) Fp {
        assert(slot < fixed_query_count);
        return self.fixed[slot];
    }

    inline fn a(self: EvalCtx, slot: u8) Fp {
        assert(slot < advice_query_count);
        return self.advice[slot];
    }

    fn selector(self: EvalCtx, slot: u8, active: u8, count: u8) Fp {
        assert(slot < fixed_query_count);
        assert(active >= 1);
        assert(active <= count);
        assert(count <= 7);
        const q = self.fixed[slot];
        var acc = q;
        var root: u8 = 1;
        while (root <= count) : (root += 1) {
            if (root != active) {
                acc = acc.mul(c_small_roots[root].sub(q));
            }
        }
        return acc;
    }

    fn digit(self: EvalCtx, current: u8, next: u8, radix: Fp) Fp {
        assert(current < advice_query_count);
        assert(next < advice_query_count);
        return self.advice[current].sub(self.advice[next].mul(radix));
    }

    fn on_curve(self: EvalCtx, x_slot: u8, y_slot: u8) Fp {
        assert(x_slot < advice_query_count);
        assert(y_slot < advice_query_count);
        const x = self.advice[x_slot];
        const y = self.advice[y_slot];
        return y.square().sub(x.square().mul(x)).sub(c_five);
    }

    fn secant_x(self: EvalCtx, slope_slot: u8, x_slot: u8, other_x_slot: u8) Fp {
        assert(slope_slot < advice_query_count);
        assert(x_slot < advice_query_count);
        assert(other_x_slot < advice_query_count);
        return self.advice[slope_slot]
            .square()
            .sub(self.advice[x_slot])
            .sub(self.advice[other_x_slot]);
    }

    fn slope_product(
        self: EvalCtx,
        s_slot: u8,
        t_slot: u8,
        x_slot: u8,
        other_x_slot: u8,
    ) Fp {
        assert(s_slot < advice_query_count);
        assert(t_slot < advice_query_count);
        const x = self.a(x_slot);
        const sum_slopes = self.advice[s_slot].add(self.advice[t_slot]);
        return sum_slopes.mul(x.sub(self.secant_x(s_slot, x_slot, other_x_slot)));
    }

    fn interpolate_x(self: EvalCtx, x: Fp) Fp {
        assert(fixed_query_count >= 10);
        assert(advice_query_count >= 1);
        var power = Fp.one;
        var total = self.fixed[0];
        var slot: u8 = 3;
        while (slot <= 9) : (slot += 1) {
            power = power.mul(x);
            total = total.add(power.mul(self.fixed[slot]));
        }
        return total.sub(self.advice[0]);
    }

    fn incomplete_add(
        self: EvalCtx,
        sub_index: u32,
        slots: [4]u8,
        bit: Fp,
        next_y: Fp,
    ) Fp {
        assert(sub_index < 4);
        assert(slots[0] < advice_query_count);
        assert(slots[1] < advice_query_count);
        assert(slots[2] < advice_query_count);
        assert(slots[3] < advice_query_count);
        const s = slots[0];
        const t = slots[1];
        const x = slots[2];
        const next_x = slots[3];
        if (sub_index == 0) {
            return boolean(bit);
        }
        if (sub_index == 2) {
            return self.advice[t]
                .square()
                .sub(self.advice[next_x])
                .sub(self.secant_x(s, x, 0))
                .sub(self.advice[x]);
        }
        const y = self.slope_product(s, t, x, 0).mul(c_inv_two);
        if (sub_index == 1) {
            const sign = bit.double().sub(Fp.one);
            const lhs = self.advice[s].mul(self.advice[x].sub(self.advice[0])).sub(y);
            return lhs.add(sign.mul(self.advice[1]));
        }
        return self.advice[t]
            .mul(self.advice[x].sub(self.advice[next_x]))
            .sub(y)
            .sub(next_y);
    }
};

fn pow5(x: Fp) Fp {
    const x2 = x.square();
    const x4 = x2.square();
    const x5 = x4.mul(x);
    assert(!x.is_zero() or x5.is_zero());
    assert(!x.eql(Fp.one) or x5.eql(Fp.one));
    return x5;
}

fn boolean(x: Fp) Fp {
    const result = x.mul(Fp.one.sub(x));
    assert(!x.is_zero() or result.is_zero());
    assert(!x.eql(Fp.one) or result.is_zero());
    return result;
}

fn range_vanishing(x: Fp, max_root: u8) Fp {
    assert(max_root >= 1);
    assert(max_root <= 7);
    var acc = x;
    var root: u8 = 1;
    while (root <= max_root) : (root += 1) {
        acc = acc.mul(c_small_roots[root].sub(x));
    }
    return acc;
}

fn select_fp(bit: Fp, yes: Fp, no: Fp) Fp {
    const chosen = bit.mul(yes).add(Fp.one.sub(bit).mul(no));
    assert(!bit.is_zero() or chosen.eql(no));
    assert(!bit.eql(Fp.one) or chosen.eql(yes));
    return chosen;
}

fn mix_row(values: [3]Fp, coeffs: [3]Fp) Fp {
    assert(values.len == 3);
    assert(coeffs.len == 3);
    return values[0]
        .mul(coeffs[0])
        .add(values[1].mul(coeffs[1]))
        .add(values[2].mul(coeffs[2]));
}

fn eval_statement_and_points(ctx: EvalCtx, index: u32) Fp {
    assert(index < 11);
    assert(index < gate_count);
    return switch (index) {
        0 => ctx.selector(18, 1, 6).mul(
            ctx.a(0).sub(ctx.a(1)).sub(ctx.a(2).mul(ctx.a(3))),
        ),
        1 => ctx.selector(18, 1, 6).mul(ctx.a(0).mul(ctx.a(4).sub(ctx.a(5)))),
        2 => ctx.selector(18, 1, 6).mul(ctx.a(0).mul(Fp.one.sub(ctx.a(6)))),
        3 => ctx.selector(18, 1, 6).mul(ctx.a(1).mul(Fp.one.sub(ctx.a(7)))),
        4 => ctx.selector(18, 2, 6).mul(ctx.a(7).add(ctx.a(8)).sub(ctx.a(6))),
        5 => ctx.selector(18, 3, 6).mul(
            ctx.a(11).mul(c_pow2_10).mul(ctx.a(10)).sub(ctx.a(9)),
        ),
        6 => ctx.selector(19, 1, 4).mul(ctx.a(0).mul(ctx.on_curve(0, 1))),
        7 => ctx.selector(19, 1, 4).mul(ctx.a(1).mul(ctx.on_curve(0, 1))),
        8 => ctx.selector(19, 2, 4).mul(ctx.on_curve(0, 1)),
        9 => blk: {
            const dx = ctx.a(0).sub(ctx.a(2));
            const dy = ctx.a(1).sub(ctx.a(3));
            const sum_x = ctx.a(12).add(ctx.a(2)).add(ctx.a(0));
            const body = sum_x.mul(dx).mul(dx).sub(dy.square());
            break :blk ctx.selector(19, 3, 4).mul(body);
        },
        10 => blk: {
            const lhs = ctx.a(13).add(ctx.a(3)).mul(ctx.a(0).sub(ctx.a(2)));
            const rhs = ctx.a(1).sub(ctx.a(3)).mul(ctx.a(2).sub(ctx.a(12)));
            break :blk ctx.selector(19, 3, 4).mul(lhs.sub(rhs));
        },
        else => unreachable,
    };
}

fn eval_complete_addition(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 11);
    assert(index < 23);
    const sel = ctx.selector(19, 4, 4);
    const x_p = ctx.a(0);
    const y_p = ctx.a(1);
    const x_q = ctx.a(2);
    const y_q = ctx.a(3);
    const lambda = ctx.a(4);
    const x_r = ctx.a(12);
    const y_r = ctx.a(13);
    const dx = x_q.sub(x_p);
    const sum_y = y_q.add(y_p);
    const x_eq = lambda.square().sub(x_p).sub(x_q).sub(x_r);
    const y_eq = lambda.mul(x_p.sub(x_r)).sub(y_p).sub(y_r);
    const body = switch (index - 11) {
        0 => dx.mul(dx.mul(lambda).sub(y_q.sub(y_p))),
        1 => Fp.one.sub(dx.mul(ctx.a(5))).mul(
            y_p.double().mul(lambda).sub(c_three.mul(x_p.square())),
        ),
        2 => x_p.mul(x_q).mul(dx).mul(x_eq),
        3 => x_p.mul(x_q).mul(dx).mul(y_eq),
        4 => x_p.mul(x_q).mul(sum_y).mul(x_eq),
        5 => x_p.mul(x_q).mul(sum_y).mul(y_eq),
        6 => Fp.one.sub(x_p.mul(ctx.a(6))).mul(x_r.sub(x_q)),
        7 => Fp.one.sub(x_p.mul(ctx.a(6))).mul(y_r.sub(y_q)),
        8 => Fp.one.sub(x_q.mul(ctx.a(7))).mul(x_r.sub(x_p)),
        9 => Fp.one.sub(x_q.mul(ctx.a(7))).mul(y_r.sub(y_p)),
        10 => Fp.one.sub(dx.mul(ctx.a(5))).sub(sum_y.mul(ctx.a(8))).mul(x_r),
        11 => Fp.one.sub(dx.mul(ctx.a(5))).sub(sum_y.mul(ctx.a(8))).mul(y_r),
        else => unreachable,
    };
    return sel.mul(body);
}

fn eval_var_base_high(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 23);
    assert(index < 34);
    if (index == 23) {
        const y_next = ctx.slope_product(14, 15, 13, 16).mul(c_inv_two);
        return ctx.selector(18, 4, 6).mul(ctx.a(4).sub(y_next));
    }
    if (index < 30) {
        const sel = ctx.selector(18, 5, 6);
        const sub = index - 24;
        if (sub == 0) {
            return sel.mul(ctx.a(0).sub(ctx.a(16)));
        }
        if (sub == 1) {
            return sel.mul(ctx.a(1).sub(ctx.a(17)));
        }
        const bit = ctx.digit(9, 11, c_two);
        const next_y = ctx.slope_product(14, 15, 13, 16).mul(c_inv_two);
        return sel.mul(ctx.incomplete_add(sub - 2, .{ 4, 5, 3, 13 }, bit, next_y));
    }
    const sel = ctx.selector(18, 6, 6);
    const bit = ctx.digit(9, 11, c_two);
    return sel.mul(ctx.incomplete_add(index - 30, .{ 4, 5, 3, 13 }, bit, ctx.a(14)));
}

fn eval_var_base_low_chain(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 34);
    assert(index < 45);
    if (index == 34) {
        const y_next = ctx.slope_product(19, 12, 18, 16).mul(c_inv_two);
        return ctx.selector(20, 1, 5).mul(ctx.a(8).sub(y_next));
    }
    if (index < 41) {
        const sel = ctx.selector(20, 2, 5);
        const sub = index - 35;
        if (sub == 0) {
            return sel.mul(ctx.a(0).sub(ctx.a(16)));
        }
        if (sub == 1) {
            return sel.mul(ctx.a(1).sub(ctx.a(17)));
        }
        const bit = ctx.digit(6, 20, c_two);
        const next_y = ctx.slope_product(19, 12, 18, 16).mul(c_inv_two);
        return sel.mul(ctx.incomplete_add(sub - 2, .{ 8, 2, 7, 18 }, bit, next_y));
    }
    const sel = ctx.selector(20, 3, 5);
    const bit = ctx.digit(6, 20, c_two);
    return sel.mul(ctx.incomplete_add(index - 41, .{ 8, 2, 7, 18 }, bit, ctx.a(19)));
}

fn eval_var_base_overflow_tail(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 45);
    assert(index < 55);
    if (index < 47) {
        const sel = ctx.selector(20, 4, 5);
        const bit = ctx.a(10).sub(ctx.a(11).double());
        const body = if (index == 45)
            boolean(bit)
        else
            select_fp(bit, ctx.a(9).sub(ctx.a(21)), ctx.a(9).add(ctx.a(21)));
        return sel.mul(body);
    }
    if (index < 52) {
        const sel = ctx.selector(20, 5, 5);
        const body = switch (index - 47) {
            0 => ctx.a(8).sub(ctx.a(7).add(ctx.a(23).mul(c_pow2_130))),
            1 => ctx.a(20).sub(ctx.a(7)).sub(c_t_q),
            2 => ctx.a(23).mul(ctx.a(6).sub(c_pow2_124)),
            3 => ctx.a(23).mul(ctx.a(18)),
            4 => Fp.one
                .sub(ctx.a(23))
                .mul(Fp.one.sub(ctx.a(6).mul(ctx.a(22))))
                .mul(ctx.a(18)),
            else => unreachable,
        };
        return sel.mul(body);
    }
    const sel = ctx.selector(21, 1, 4);
    const bit = ctx.digit(10, 9, c_two);
    const body = switch (index - 52) {
        0 => boolean(bit),
        1 => select_fp(bit, ctx.a(0), ctx.a(0).sub(ctx.a(16))),
        2 => select_fp(bit, ctx.a(1), ctx.a(1).add(ctx.a(17))),
        else => unreachable,
    };
    return sel.mul(body);
}

fn eval_fixed_base_windows(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 55);
    assert(index < 67);
    if (index < 59) {
        const d = ctx.digit(4, 14, c_pow2_3);
        const body = switch (index - 55) {
            0 => range_vanishing(d, 7),
            1 => ctx.interpolate_x(d),
            2 => ctx.a(5).square().sub(ctx.a(1)).sub(ctx.f(2)),
            3 => ctx.on_curve(0, 1),
            else => unreachable,
        };
        return ctx.f(22).mul(body);
    }
    if (index < 63) {
        const body = switch (index - 59) {
            0 => ctx.interpolate_x(ctx.a(4)),
            1 => ctx.a(5).square().sub(ctx.a(1)).sub(ctx.f(2)),
            2 => ctx.on_curve(0, 1),
            3 => range_vanishing(ctx.a(4), 7),
            else => unreachable,
        };
        return ctx.f(23).mul(body);
    }
    const body = switch (index - 63) {
        0 => boolean(ctx.a(5)),
        1 => ctx.a(4).square().sub(Fp.one),
        2 => ctx.a(1).sub(ctx.a(3)).mul(ctx.a(1).add(ctx.a(3))),
        3 => ctx.a(4).mul(ctx.a(1)).sub(ctx.a(3)),
        else => unreachable,
    };
    return ctx.selector(21, 2, 4).mul(body);
}

fn eval_base_field_canonicity(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 67);
    assert(index < 75);
    const body = switch (index - 67) {
        0 => ctx.a(8).mul(ctx.a(7)),
        1 => ctx.a(8).mul(ctx.a(18).sub(ctx.a(24).mul(c_pow2_120))),
        2 => ctx.a(8).mul(boolean(ctx.digit(19, 18, c_pow2_3))),
        3 => ctx.a(8).mul(ctx.a(22)),
        4 => range_vanishing(ctx.a(7), 3),
        5 => boolean(ctx.a(8)),
        6 => ctx.a(24).sub(ctx.a(7).add(ctx.a(8).mul(c_four))),
        7 => ctx.a(6).sub(ctx.digit(20, 24, c_pow2_252).add(c_pow2_130).sub(c_t_p)),
        else => unreachable,
    };
    return ctx.selector(21, 3, 4).mul(body);
}

fn eval_poseidon(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 75);
    assert(index < 85);
    const out_slots = [3]u8{ 22, 18, 19 };
    if (index < 78) {
        const row = index - 75;
        const state = [3]Fp{
            pow5(ctx.a(6).add(ctx.f(4))),
            pow5(ctx.a(7).add(ctx.f(5))),
            pow5(ctx.a(8).add(ctx.f(6))),
        };
        const body = mix_row(state, poseidon_mds[row]).sub(ctx.a(out_slots[row]));
        return ctx.selector(21, 4, 4).mul(body);
    }
    if (index < 82) {
        const sel = ctx.selector(24, 1, 4);
        if (index == 78) {
            return sel.mul(pow5(ctx.a(6).add(ctx.f(4))).sub(ctx.a(5)));
        }
        const row: u8 = @intCast(index - 79);
        const partial_in = [3]Fp{
            ctx.a(5),
            ctx.a(7).add(ctx.f(5)),
            ctx.a(8).add(ctx.f(6)),
        };
        const mixed = mix_row(partial_in, poseidon_mds[row]).add(ctx.f(7 + row));
        const lhs = if (row == 0) pow5(mixed) else mixed;
        const next_state = [3]Fp{ ctx.a(22), ctx.a(18), ctx.a(19) };
        const rhs = mix_row(next_state, poseidon_mds_inv[row]);
        return sel.mul(lhs.sub(rhs));
    }
    const body = switch (index - 82) {
        0 => ctx.a(20).add(ctx.a(6)).sub(ctx.a(22)),
        1 => ctx.a(23).add(ctx.a(7)).sub(ctx.a(18)),
        2 => ctx.a(24).sub(ctx.a(19)),
        else => unreachable,
    };
    return ctx.selector(24, 2, 4).mul(body);
}

const SelectorSpec = struct {
    slot: u8,
    active: u8,
    count: u8,
};

const SinsemillaLane = struct {
    init_sel: SelectorSpec,
    init_fixed_y: u8,
    step_fixed_q: u8,
    step_fixed_ctrl: u8,
    swap_sel: SelectorSpec,
    decomp_sel: SelectorSpec,
    // Current-row and next-row advice slots.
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

const sinsemilla_lanes = [2]SinsemillaLane{
    .{
        .init_sel = .{ .slot = 24, .active = 3, .count = 4 },
        .init_fixed_y = 0,
        .step_fixed_q = 16,
        .step_fixed_ctrl = 10,
        .swap_sel = .{ .slot = 24, .active = 4, .count = 4 },
        .decomp_sel = .{ .slot = 25, .active = 1, .count = 6 },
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
        .init_sel = .{ .slot = 25, .active = 2, .count = 6 },
        .init_fixed_y = 3,
        .step_fixed_q = 17,
        .step_fixed_ctrl = 13,
        .swap_sel = .{ .slot = 26, .active = 1, .count = 7 },
        .decomp_sel = .{ .slot = 26, .active = 2, .count = 7 },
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

fn eval_sinsemilla_step(ctx: EvalCtx, lane: SinsemillaLane, sub: u32) Fp {
    assert(sub < 2);
    assert(lane.step_fixed_q < fixed_query_count);
    const q = ctx.f(lane.step_fixed_q);
    if (sub == 0) {
        const rhs = ctx.a(lane.x_next)
            .add(ctx.secant_x(lane.s, lane.x, lane.y))
            .add(ctx.a(lane.x));
        return q.mul(ctx.a(lane.t).square().sub(rhs));
    }
    const ctrl = ctx.f(lane.step_fixed_ctrl);
    const ctrl_term = ctrl.mul(ctrl.sub(Fp.one));
    const lhs = ctx.a(lane.t).mul(c_four).mul(ctx.a(lane.x).sub(ctx.a(lane.x_next)));
    const sp_cur = ctx.slope_product(lane.s, lane.t, lane.x, lane.y).double();
    const sp_nxt = ctx.slope_product(
        lane.s_next,
        lane.t_next,
        lane.x_next,
        lane.y_next,
    );
    const rhs = sp_cur
        .add(c_two.sub(ctrl_term).mul(sp_nxt))
        .add(ctrl_term.double().mul(ctx.a(lane.s_next)));
    return q.mul(lhs.sub(rhs));
}

fn eval_sinsemilla_and_merkle(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 85);
    assert(index < 105);
    const lane_idx: u32 = if (index < 95) 0 else 1;
    const lane = sinsemilla_lanes[lane_idx];
    const sub = index - (85 + lane_idx * 10);
    if (sub == 0) {
        const sel = ctx.selector(lane.init_sel.slot, lane.init_sel.active, lane.init_sel.count);
        const body = ctx.f(lane.init_fixed_y).double().sub(
            ctx.slope_product(lane.s, lane.t, lane.x, lane.y),
        );
        return sel.mul(body);
    }
    if (sub < 3) {
        return eval_sinsemilla_step(ctx, lane, sub - 1);
    }
    if (sub < 6) {
        const sel = ctx.selector(lane.swap_sel.slot, lane.swap_sel.active, lane.swap_sel.count);
        const body = switch (sub - 3) {
            0 => ctx.a(lane.c).sub(select_fp(ctx.a(lane.t), ctx.a(lane.y), ctx.a(lane.x))),
            1 => ctx.a(lane.s).sub(select_fp(ctx.a(lane.t), ctx.a(lane.x), ctx.a(lane.y))),
            2 => boolean(ctx.a(lane.t)),
            else => unreachable,
        };
        return sel.mul(body);
    }
    const sel = ctx.selector(lane.decomp_sel.slot, lane.decomp_sel.active, lane.decomp_sel.count);
    const body = switch (sub - 6) {
        0 => ctx.digit(lane.x, lane.x_next, c_pow2_10).sub(ctx.a(lane.t_next)),
        1 => ctx.a(lane.x_next)
            .add(
                ctx.digit(lane.y, lane.y_next, c_pow2_10)
                    .add(ctx.a(lane.w).mul(c_pow2_10))
                    .mul(c_pow2_240),
            )
            .sub(ctx.a(lane.s)),
        2 => ctx.a(lane.s_next).add(ctx.a(lane.c).mul(c_pow2_5)).sub(ctx.a(lane.t)),
        3 => ctx.a(lane.y_next).sub(ctx.a(lane.w).add(ctx.a(lane.s_next).mul(c_pow2_5))),
        else => unreachable,
    };
    return sel.mul(body);
}

fn eval_commit_ivk(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 105);
    assert(index < 119);
    const body = switch (index - 105) {
        0 => boolean(ctx.a(4)),
        1 => boolean(ctx.a(14)),
        2 => ctx.a(2).sub(
            ctx.a(3).add(ctx.a(4).mul(c_pow2_4)).add(ctx.a(5).mul(c_pow2_5)),
        ),
        3 => ctx.a(12).sub(ctx.a(13).add(ctx.a(14).mul(c_pow2_9))),
        4 => ctx.a(1).add(ctx.a(3).mul(c_pow2_250)).add(ctx.a(4).mul(c_pow2_254)).sub(ctx.a(0)),
        5 => ctx.a(5)
            .add(ctx.a(17).mul(c_pow2_5))
            .add(ctx.a(13).mul(c_pow2_245))
            .add(ctx.a(14).mul(c_pow2_254))
            .sub(ctx.a(16)),
        6 => ctx.a(4).mul(ctx.a(3)),
        7 => ctx.a(4).mul(ctx.a(6)),
        8 => ctx.a(1).add(c_pow2_130).sub(c_t_p).sub(ctx.a(7)),
        9 => ctx.a(4).mul(ctx.a(8)),
        10 => ctx.a(14).mul(ctx.a(13)),
        11 => ctx.a(14).mul(ctx.a(22)),
        12 => ctx.a(5)
            .add(ctx.a(17).mul(c_pow2_5))
            .add(c_pow2_140)
            .sub(c_t_p)
            .sub(ctx.a(18)),
        13 => ctx.a(14).mul(ctx.a(19)),
        else => unreachable,
    };
    return ctx.selector(25, 3, 6).mul(body);
}

const note_range_group_ends = [11]u8{ 3, 6, 7, 9, 11, 16, 20, 21, 25, 30, 37 };

const old_note_selectors = [11]SelectorSpec{
    .{ .slot = 25, .active = 4, .count = 6 },
    .{ .slot = 25, .active = 5, .count = 6 },
    .{ .slot = 25, .active = 6, .count = 6 },
    .{ .slot = 26, .active = 3, .count = 7 },
    .{ .slot = 26, .active = 4, .count = 7 },
    .{ .slot = 26, .active = 5, .count = 7 },
    .{ .slot = 26, .active = 6, .count = 7 },
    .{ .slot = 26, .active = 7, .count = 7 },
    .{ .slot = 27, .active = 1, .count = 7 },
    .{ .slot = 27, .active = 2, .count = 7 },
    .{ .slot = 27, .active = 3, .count = 7 },
};

const new_note_selectors = [11]SelectorSpec{
    .{ .slot = 27, .active = 4, .count = 7 },
    .{ .slot = 27, .active = 5, .count = 7 },
    .{ .slot = 27, .active = 6, .count = 7 },
    .{ .slot = 27, .active = 7, .count = 7 },
    .{ .slot = 28, .active = 1, .count = 7 },
    .{ .slot = 28, .active = 2, .count = 7 },
    .{ .slot = 28, .active = 3, .count = 7 },
    .{ .slot = 28, .active = 4, .count = 7 },
    .{ .slot = 28, .active = 5, .count = 7 },
    .{ .slot = 28, .active = 6, .count = 7 },
    .{ .slot = 28, .active = 7, .count = 7 },
};

fn eval_range_body_low(ctx: EvalCtx, body_idx: u32) Fp {
    assert(body_idx < 18);
    assert(ctx.advice.len == advice_query_count);
    return switch (body_idx) {
        0 => boolean(ctx.a(8)),
        1 => boolean(ctx.a(18)),
        2 => ctx.a(6).sub(
            ctx.a(7)
                .add(ctx.a(8).mul(c_pow2_4))
                .add(ctx.a(18).mul(c_pow2_5))
                .add(ctx.a(19).mul(c_pow2_6)),
        ),
        3 => boolean(ctx.a(7)),
        4 => boolean(ctx.a(8)),
        5 => ctx.a(6).sub(
            ctx.a(7)
                .add(ctx.a(8).double())
                .add(ctx.a(18).mul(c_four))
                .add(ctx.a(19).mul(c_pow2_10)),
        ),
        6 => ctx.a(6).sub(ctx.a(7).add(ctx.a(8).mul(c_pow2_6))),
        7 => boolean(ctx.a(7)),
        8 => ctx.a(6).sub(ctx.a(7).add(ctx.a(22).double()).add(ctx.a(18).mul(c_pow2_10))),
        9 => boolean(ctx.a(8)),
        10 => ctx.a(6).sub(ctx.a(7).add(ctx.a(8).mul(c_pow2_5))),
        11 => ctx.a(8).add(ctx.a(7).mul(c_pow2_250)).add(ctx.a(18).mul(c_pow2_254)).sub(ctx.a(6)),
        12 => ctx.a(8).add(c_pow2_130).sub(c_t_p).sub(ctx.a(19)),
        13 => ctx.a(18).mul(ctx.a(7)),
        14 => ctx.a(18).mul(ctx.a(9)),
        15 => ctx.a(18).mul(ctx.a(10)),
        16 => ctx.a(7).add(ctx.a(8).mul(c_pow2_4)).add(ctx.a(18).mul(c_pow2_254)).sub(ctx.a(6)),
        17 => ctx.a(7).add(ctx.a(8).mul(c_pow2_4)).add(c_pow2_140).sub(c_t_p).sub(ctx.a(19)),
        else => unreachable,
    };
}

fn eval_range_body_high(ctx: EvalCtx, body_idx: u32) Fp {
    assert(body_idx >= 18);
    assert(body_idx < 37);
    return switch (body_idx) {
        18 => ctx.a(18).mul(ctx.a(9)),
        19 => ctx.a(18).mul(ctx.a(10)),
        20 => ctx.a(7).add(ctx.a(8).mul(c_pow2_8)).add(ctx.a(9).mul(c_pow2_58)).sub(ctx.a(6)),
        21 => ctx.a(7).add(ctx.a(8).mul(c_pow2_4)).add(ctx.a(18).mul(c_pow2_254)).sub(ctx.a(6)),
        22 => ctx.a(7).add(ctx.a(8).mul(c_pow2_4)).add(c_pow2_140).sub(c_t_p).sub(ctx.a(19)),
        23 => ctx.a(18).mul(ctx.a(9)),
        24 => ctx.a(18).mul(ctx.a(10)),
        25 => ctx.a(7)
            .add(ctx.a(8).mul(c_pow2_9))
            .add(ctx.a(22).mul(c_pow2_249))
            .add(ctx.a(18).mul(c_pow2_254))
            .sub(ctx.a(6)),
        26 => ctx.a(7).add(ctx.a(8).mul(c_pow2_9)).add(c_pow2_130).sub(c_t_p).sub(ctx.a(19)),
        27 => ctx.a(18).mul(ctx.a(22)),
        28 => ctx.a(18).mul(ctx.a(9)),
        29 => ctx.a(18).mul(ctx.a(10)),
        30 => boolean(ctx.a(9)),
        31 => ctx.a(15).sub(ctx.a(6).add(ctx.a(7).double()).add(ctx.a(22).mul(c_pow2_10))),
        32 => ctx.a(5).sub(ctx.a(15).add(ctx.a(8).mul(c_pow2_250)).add(ctx.a(9).mul(c_pow2_254))),
        33 => ctx.a(15).add(c_pow2_130).sub(c_t_p).sub(ctx.a(19)),
        34 => ctx.a(9).mul(ctx.a(8)),
        35 => ctx.a(9).mul(ctx.a(18)),
        36 => ctx.a(9).mul(ctx.a(10)),
        else => unreachable,
    };
}

fn eval_note_range(ctx: EvalCtx, index: u32) Fp {
    assert(index >= 119);
    assert(index < gate_count);
    const is_new = index >= 156;
    const body_idx = if (is_new) index - 156 else index - 119;
    assert(body_idx < 37);
    const table = if (is_new) &new_note_selectors else &old_note_selectors;
    var group: u32 = 0;
    while (group < note_range_group_ends.len) : (group += 1) {
        if (body_idx < note_range_group_ends[group]) {
            const spec = table[group];
            const sel = ctx.selector(spec.slot, spec.active, spec.count);
            const body = if (body_idx < 18)
                eval_range_body_low(ctx, body_idx)
            else
                eval_range_body_high(ctx, body_idx);
            return sel.mul(body);
        }
    }
    unreachable;
}

/// Evaluates the pinned Orchard gate constraint at `index` (`0..gate_count`)
/// using `fixed` and `advice` evaluations in protocol query order.
pub fn evaluate(fixed: []const Fp, advice: []const Fp, index: u32) Fp {
    assert(fixed.len >= fixed_query_count);
    assert(advice.len >= advice_query_count);
    assert(index < gate_count);
    const ctx = EvalCtx.init(fixed, advice);
    if (index < 11) return eval_statement_and_points(ctx, index);
    if (index < 23) return eval_complete_addition(ctx, index);
    if (index < 34) return eval_var_base_high(ctx, index);
    if (index < 45) return eval_var_base_low_chain(ctx, index);
    if (index < 55) return eval_var_base_overflow_tail(ctx, index);
    if (index < 67) return eval_fixed_base_windows(ctx, index);
    if (index < 75) return eval_base_field_canonicity(ctx, index);
    if (index < 85) return eval_poseidon(ctx, index);
    if (index < 105) return eval_sinsemilla_and_merkle(ctx, index);
    if (index < 119) return eval_commit_ivk(ctx, index);
    return eval_note_range(ctx, index);
}

fn eval_sinsemilla_lookup(ctx: EvalCtx, lane: SinsemillaLane, theta: Fp) [2]Fp {
    assert(lane.step_fixed_q < fixed_query_count);
    assert(lane.step_fixed_ctrl < fixed_query_count);
    const q = ctx.f(lane.step_fixed_q);
    const ctrl = ctx.f(lane.step_fixed_ctrl);
    const not_q = Fp.one.sub(q);

    const ctrl_factor = ctrl.sub(ctrl.mul(ctrl.sub(Fp.one)));
    const in0 = q.mul(ctx.a(lane.c).sub(ctrl_factor.mul(ctx.a(lane.w)).mul(c_pow2_10)));
    const in1 = q.mul(ctx.a(lane.y)).add(not_q.mul(c_sinsemilla_s0_x));
    const y_part = ctx.slope_product(lane.s, lane.t, lane.x, lane.y)
        .mul(c_inv_two)
        .sub(ctx.a(lane.s).mul(ctx.a(lane.x).sub(ctx.a(lane.y))));
    const in2 = q.mul(y_part).add(not_q.mul(c_sinsemilla_s0_y));

    const compressed_in = in0.mul(theta).add(in1).mul(theta).add(in2);
    const compressed_tbl = ctx.f(1).mul(theta).add(ctx.f(11)).mul(theta).add(ctx.f(12));
    return .{ compressed_in, compressed_tbl };
}

/// Evaluates lookup argument `index` (`0..lookup_count`) in protocol query
/// order, returning `[compressed_input, compressed_table]` folded with `theta`.
pub fn lookup(fixed: []const Fp, advice: []const Fp, index: u32, theta: Fp) [2]Fp {
    assert(fixed.len >= fixed_query_count);
    assert(advice.len >= advice_query_count);
    assert(index < lookup_count);
    const ctx = EvalCtx.init(fixed, advice);
    return switch (index) {
        0 => blk: {
            const word = select_fp(ctx.f(15), ctx.digit(9, 10, c_pow2_10), ctx.a(9));
            break :blk .{ ctx.f(14).mul(word), ctx.f(1) };
        },
        1 => eval_sinsemilla_lookup(ctx, sinsemilla_lanes[0], theta),
        2 => eval_sinsemilla_lookup(ctx, sinsemilla_lanes[1], theta),
        else => unreachable,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const vector_bytes = @embedFile("../../testdata/halo2/halo-gate-vectors.bin");

fn read_u32_le(bytes: []const u8, offset: u32) u32 {
    assert(offset + 4 <= bytes.len);
    return std.mem.readInt(u32, bytes[offset..][0..4], .little);
}

fn read_fp_le(bytes: []const u8, offset: u32) !Fp {
    assert(offset + 32 <= bytes.len);
    return Fp.from_bytes(bytes[offset..][0..32].*);
}

fn test_prng_fp(state: *u64) Fp {
    assert(state.* != 0);
    var limbs: [4]u64 = undefined;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        var x = state.*;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        state.* = x;
        limbs[i] = x *% 0x2545F4914F6CDD1D;
    }
    limbs[3] &= 0x3fffffffffffffff;
    const raw: u256 = @as(u256, limbs[0]) |
        (@as(u256, limbs[1]) << 64) |
        (@as(u256, limbs[2]) << 128) |
        (@as(u256, limbs[3]) << 192);
    const reduced = raw % pallas.fp_modulus;
    var le_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &le_bytes, reduced, .little);
    return Fp.from_bytes(le_bytes) catch unreachable;
}

test "independent python reference vectors match all 193 gates and 3 lookups" {
    try std.testing.expect(vector_bytes.len >= 32);
    try std.testing.expectEqualSlices(u8, "ZGATES01", vector_bytes[0..8]);
    try std.testing.expectEqual(@as(u32, 1), read_u32_le(vector_bytes, 8));
    const count = read_u32_le(vector_bytes, 12);
    try std.testing.expectEqual(fixed_query_count, read_u32_le(vector_bytes, 16));
    try std.testing.expectEqual(advice_query_count, read_u32_le(vector_bytes, 20));
    try std.testing.expectEqual(gate_count, read_u32_le(vector_bytes, 24));
    try std.testing.expectEqual(lookup_count, read_u32_le(vector_bytes, 28));

    const record_fps: u32 =
        fixed_query_count + advice_query_count + 1 + gate_count + lookup_count * 2;
    const record_bytes: u32 = record_fps * 32;
    try std.testing.expectEqual(@as(usize, 32 + count * record_bytes), vector_bytes.len);
    try std.testing.expect(count >= 5);

    var nonzero_gate_hits: u32 = 0;
    var v: u32 = 0;
    while (v < count) : (v += 1) {
        var pos: u32 = 32 + v * record_bytes;
        var fixed: [fixed_query_count]Fp = undefined;
        var advice: [advice_query_count]Fp = undefined;
        var i: u32 = 0;
        while (i < fixed_query_count) : (i += 1) {
            fixed[i] = try read_fp_le(vector_bytes, pos);
            pos += 32;
        }
        i = 0;
        while (i < advice_query_count) : (i += 1) {
            advice[i] = try read_fp_le(vector_bytes, pos);
            pos += 32;
        }
        const theta = try read_fp_le(vector_bytes, pos);
        pos += 32;

        var g: u32 = 0;
        while (g < gate_count) : (g += 1) {
            const expected = try read_fp_le(vector_bytes, pos);
            pos += 32;
            const actual = evaluate(&fixed, &advice, g);
            try std.testing.expect(actual.eql(expected));
            if (v == 0 and !actual.is_zero()) nonzero_gate_hits += 1;
        }

        var l: u32 = 0;
        while (l < lookup_count) : (l += 1) {
            const exp_in = try read_fp_le(vector_bytes, pos);
            pos += 32;
            const exp_tbl = try read_fp_le(vector_bytes, pos);
            pos += 32;
            const actual = lookup(&fixed, &advice, l, theta);
            try std.testing.expect(actual[0].eql(exp_in));
            try std.testing.expect(actual[1].eql(exp_tbl));
        }
    }
    // On vector 0 (arbitrary full-255-bit inputs), every single gate is nonzero.
    try std.testing.expectEqual(gate_count, nonzero_gate_hits);
}

test "all gates vanish when all fixed selectors are zero" {
    var seed: u64 = 0x517cc1b727220a95;
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice: [advice_query_count]Fp = undefined;
    var i: u32 = 0;
    while (i < advice_query_count) : (i += 1) {
        advice[i] = test_prng_fp(&seed);
    }
    var g: u32 = 0;
    while (g < gate_count) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }
}

test "selector isolation activates only matching gate group" {
    var seed: u64 = 0x9e3779b97f4a7c15;
    var fixed: [fixed_query_count]Fp = undefined;
    var advice: [advice_query_count]Fp = undefined;
    var i: u32 = 0;
    while (i < fixed_query_count) : (i += 1) {
        fixed[i] = test_prng_fp(&seed);
    }
    i = 0;
    while (i < advice_query_count) : (i += 1) {
        advice[i] = test_prng_fp(&seed);
    }

    // Set fixed query 18 = 2: only gate 4 is active among f18-gated constraints.
    fixed[18] = c_two;
    try std.testing.expect(evaluate(&fixed, &advice, 0).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 3).is_zero());
    try std.testing.expect(!evaluate(&fixed, &advice, 4).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 5).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 23).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 24).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 30).is_zero());

    // Set fixed query 28 = 7: only gates 186..=192 are active among f28 gates.
    fixed[28] = c_small_roots[7];
    var g: u32 = 165;
    while (g < 186) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }
    while (g < 193) : (g += 1) {
        try std.testing.expect(!evaluate(&fixed, &advice, g).is_zero());
    }
}

test "valid witnesses satisfy curve, complete addition, and poseidon gates" {
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice = [_]Fp{Fp.zero} ** advice_query_count;

    // Point membership (gates 6..=8) with S[0] on Pallas curve.
    fixed[19] = c_two;
    advice[0] = c_sinsemilla_s0_x;
    advice[1] = c_sinsemilla_s0_y;
    try std.testing.expect(evaluate(&fixed, &advice, 8).is_zero());
    fixed[19] = Fp.one;
    try std.testing.expect(evaluate(&fixed, &advice, 6).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 7).is_zero());

    // Identity point (0, 0) satisfies gates 6..=7 (allow identity) but fails gate 8.
    advice[0] = Fp.zero;
    advice[1] = Fp.zero;
    try std.testing.expect(evaluate(&fixed, &advice, 6).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 7).is_zero());
    fixed[19] = c_two;
    try std.testing.expect(!evaluate(&fixed, &advice, 8).is_zero());

    // Complete addition (gates 11..=22): S[0] + (-S[0]) = O = (0, 0).
    fixed[19] = c_four;
    advice[0] = c_sinsemilla_s0_x;
    advice[1] = c_sinsemilla_s0_y;
    advice[2] = c_sinsemilla_s0_x;
    advice[3] = c_sinsemilla_s0_y.neg();
    advice[4] = Fp.zero;
    advice[5] = Fp.zero;
    advice[6] = c_sinsemilla_s0_x.invert().?;
    advice[7] = c_sinsemilla_s0_x.invert().?;
    advice[8] = Fp.zero;
    advice[12] = Fp.zero;
    advice[13] = Fp.zero;
    // Gate 12 checks (1 - (x_q - x_p)*alpha) * (2*y_p*lambda - 3*x_p^2).
    // When x_q == x_p and y_q == -y_p, lambda must still satisfy tangent slope
    // 3*x_p^2 / (2*y_p) so gate 12 holds while gates 13..=16 vanish via dx=0, sum_y=0.
    const two_y = c_sinsemilla_s0_y.double();
    advice[4] = c_three.mul(c_sinsemilla_s0_x.square()).mul(two_y.invert().?);
    var g: u32 = 11;
    while (g < 23) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }

    // Poseidon full round (gates 75..=77).
    var seed: u64 = 0x123456789abcdef1;
    fixed[21] = c_four;
    fixed[4] = test_prng_fp(&seed);
    fixed[5] = test_prng_fp(&seed);
    fixed[6] = test_prng_fp(&seed);
    advice[6] = test_prng_fp(&seed);
    advice[7] = test_prng_fp(&seed);
    advice[8] = test_prng_fp(&seed);
    const s = [3]Fp{
        pow5(advice[6].add(fixed[4])),
        pow5(advice[7].add(fixed[5])),
        pow5(advice[8].add(fixed[6])),
    };
    advice[22] = mix_row(s, poseidon_mds[0]);
    advice[18] = mix_row(s, poseidon_mds[1]);
    advice[19] = mix_row(s, poseidon_mds[2]);
    try std.testing.expect(evaluate(&fixed, &advice, 75).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 76).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 77).is_zero());
}

test "lookup inactive fallback, active switching, and horner sensitivity" {
    var seed: u64 = 0xfedcba9876543211;
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice: [advice_query_count]Fp = undefined;
    var i: u32 = 0;
    while (i < advice_query_count) : (i += 1) {
        advice[i] = test_prng_fp(&seed);
    }
    const theta = test_prng_fp(&seed);

    // Lookup 0: inactive when f[14] == 0.
    fixed[1] = test_prng_fp(&seed);
    fixed[11] = test_prng_fp(&seed);
    fixed[12] = test_prng_fp(&seed);
    const l0_off = lookup(&fixed, &advice, 0, theta);
    try std.testing.expect(l0_off[0].is_zero());
    try std.testing.expect(l0_off[1].eql(fixed[1]));

    // Lookup 0: active with f[15]=0 -> advice[9], with f[15]=1 -> advice[9] - 1024*advice[10].
    fixed[14] = Fp.one;
    fixed[15] = Fp.zero;
    try std.testing.expect(lookup(&fixed, &advice, 0, theta)[0].eql(advice[9]));
    fixed[15] = Fp.one;
    const expected_word = advice[9].sub(advice[10].mul(c_pow2_10));
    try std.testing.expect(lookup(&fixed, &advice, 0, theta)[0].eql(expected_word));

    // Lookups 1 and 2: inactive when f[16]=0 / f[17]=0 -> compressed (0, S[0].x, S[0].y).
    const exp_fallback_in = c_sinsemilla_s0_x.mul(theta).add(c_sinsemilla_s0_y);
    const exp_tbl = fixed[1].mul(theta).add(fixed[11]).mul(theta).add(fixed[12]);
    const l1_off = lookup(&fixed, &advice, 1, theta);
    const l2_off = lookup(&fixed, &advice, 2, theta);
    try std.testing.expect(l1_off[0].eql(exp_fallback_in));
    try std.testing.expect(l1_off[1].eql(exp_tbl));
    try std.testing.expect(l2_off[0].eql(exp_fallback_in));
    try std.testing.expect(l2_off[1].eql(exp_tbl));

    // When theta == 0, compressed value equals the last expression (S[0].y and f[12]).
    const l1_zero_theta = lookup(&fixed, &advice, 1, Fp.zero);
    try std.testing.expect(l1_zero_theta[0].eql(c_sinsemilla_s0_y));
    try std.testing.expect(l1_zero_theta[1].eql(fixed[12]));
}

fn check_complete_add_case(
    x_p: Fp,
    y_p: Fp,
    x_q: Fp,
    y_q: Fp,
    x_r: Fp,
    y_r: Fp,
    lambda: Fp,
) !void {
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice = [_]Fp{Fp.zero} ** advice_query_count;
    fixed[19] = c_four;
    advice[0] = x_p;
    advice[1] = y_p;
    advice[2] = x_q;
    advice[3] = y_q;
    advice[4] = lambda;
    const dx = x_q.sub(x_p);
    advice[5] = dx.invert() orelse Fp.zero;
    advice[6] = x_p.invert() orelse Fp.zero;
    advice[7] = x_q.invert() orelse Fp.zero;
    advice[8] = if (dx.is_zero()) (y_q.add(y_p).invert() orelse Fp.zero) else Fp.zero;
    advice[12] = x_r;
    advice[13] = y_r;
    var g: u32 = 11;
    while (g < 23) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }
}

test "complete and incomplete addition satisfy all Pallas curve branches" {
    // P = S[0], compute 2P and 3P directly on y^2 = x^3 + 5.
    const x_p = c_sinsemilla_s0_x;
    const y_p = c_sinsemilla_s0_y;
    const lam_2p = c_three.mul(x_p.square()).mul(y_p.double().invert().?);
    const x_2p = lam_2p.square().sub(x_p).sub(x_p);
    const y_2p = lam_2p.mul(x_p.sub(x_2p)).sub(y_p);

    const lam_3p = y_2p.sub(y_p).mul(x_2p.sub(x_p).invert().?);
    const x_3p = lam_3p.square().sub(x_p).sub(x_2p);
    const y_3p = lam_3p.mul(x_p.sub(x_3p)).sub(y_p);

    const lam_id = y_p.mul(x_p.invert().?);

    // Complete addition: distinct P + 2P = 3P, doubling P + P = 2P,
    // inverse P + (-P) = O, O + P = P, P + O = P, O + O = O.
    try check_complete_add_case(x_p, y_p, x_2p, y_2p, x_3p, y_3p, lam_3p);
    try check_complete_add_case(x_p, y_p, x_p, y_p, x_2p, y_2p, lam_2p);
    try check_complete_add_case(x_p, y_p, x_p, y_p.neg(), Fp.zero, Fp.zero, lam_2p);
    try check_complete_add_case(Fp.zero, Fp.zero, x_p, y_p, x_p, y_p, lam_id);
    try check_complete_add_case(x_p, y_p, Fp.zero, Fp.zero, x_p, y_p, lam_id);
    try check_complete_add_case(Fp.zero, Fp.zero, Fp.zero, Fp.zero, Fp.zero, Fp.zero, Fp.zero);

    // Incomplete addition (gates 9..=10): P + 2P = 3P.
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice = [_]Fp{Fp.zero} ** advice_query_count;
    fixed[19] = c_three;
    advice[0] = x_p;
    advice[1] = y_p;
    advice[2] = x_2p;
    advice[3] = y_2p;
    advice[12] = x_3p;
    advice[13] = y_3p;
    try std.testing.expect(evaluate(&fixed, &advice, 9).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 10).is_zero());
}

test "poseidon partial rounds and sinsemilla double-and-add satisfy gates" {
    var seed: u64 = 0x3141592653589793;
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice = [_]Fp{Fp.zero} ** advice_query_count;

    // Poseidon paired partial rounds (gates 78..=81).
    fixed[24] = Fp.one;
    fixed[4] = test_prng_fp(&seed);
    fixed[5] = test_prng_fp(&seed);
    fixed[6] = test_prng_fp(&seed);
    fixed[7] = test_prng_fp(&seed);
    fixed[8] = test_prng_fp(&seed);
    fixed[9] = test_prng_fp(&seed);
    advice[6] = test_prng_fp(&seed);
    advice[7] = test_prng_fp(&seed);
    advice[8] = test_prng_fp(&seed);
    advice[5] = pow5(advice[6].add(fixed[4]));

    const mid_in = [3]Fp{
        advice[5],
        advice[7].add(fixed[5]),
        advice[8].add(fixed[6]),
    };
    const mid = [3]Fp{
        pow5(mix_row(mid_in, poseidon_mds[0]).add(fixed[7])),
        mix_row(mid_in, poseidon_mds[1]).add(fixed[8]),
        mix_row(mid_in, poseidon_mds[2]).add(fixed[9]),
    };
    advice[22] = mix_row(mid, poseidon_mds[0]);
    advice[18] = mix_row(mid, poseidon_mds[1]);
    advice[19] = mix_row(mid, poseidon_mds[2]);
    var g: u32 = 78;
    while (g < 82) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }

    // Sinsemilla step (gates 86..=87) & lookup 1 with real Pallas double-and-add:
    // Acc = P (= S[0]), Q = 2P, Acc + Q = 3P, Acc' = (Acc + Q) + Acc = 4P.
    const x_a = c_sinsemilla_s0_x;
    const y_a = c_sinsemilla_s0_y;
    const lam_2 = c_three.mul(x_a.square()).mul(y_a.double().invert().?);
    const x_q = lam_2.square().sub(x_a).sub(x_a);
    const y_q = lam_2.mul(x_a.sub(x_q)).sub(y_a);

    const lambda1 = y_a.sub(y_q).mul(x_a.sub(x_q).invert().?);
    const x_r = lambda1.square().sub(x_a).sub(x_q);
    const y_r = lambda1.mul(x_a.sub(x_r)).sub(y_a);
    const lambda2 = y_a.sub(y_r).mul(x_a.sub(x_r).invert().?);
    const x_next = lambda2.square().sub(x_a).sub(x_r);
    const y_next = lambda2.mul(x_a.sub(x_next)).sub(y_a);

    fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    advice = [_]Fp{Fp.zero} ** advice_query_count;
    fixed[16] = Fp.one;
    fixed[10] = c_two; // final step: ctrl*(ctrl - 1) == 2, so 2 - ctrl*(ctrl - 1) == 0.
    advice[0] = x_a;
    advice[1] = x_q;
    advice[3] = lambda1;
    advice[4] = lambda2;
    advice[16] = x_next;
    advice[13] = y_next;
    try std.testing.expect(evaluate(&fixed, &advice, 86).is_zero());
    try std.testing.expect(evaluate(&fixed, &advice, 87).is_zero());

    // Lookup 1 active with ctrl=2 (word factor 2 - 2 = 0) recovers (a[2], x_q, y_q).
    const m_word = test_prng_fp(&seed);
    advice[2] = m_word;
    const theta = test_prng_fp(&seed);
    const l1 = lookup(&fixed, &advice, 1, theta);
    const expected_l1_in = m_word.mul(theta).add(x_q).mul(theta).add(y_q);
    try std.testing.expect(l1[0].eql(expected_l1_in));
}

test "fixed-base interpolation window satisfies gates 55..=58" {
    var seed: u64 = 0x2718281828459045;
    var fixed = [_]Fp{Fp.zero} ** fixed_query_count;
    var advice = [_]Fp{Fp.zero} ** advice_query_count;

    // Pick 3-bit digit d = 5, arbitrary degree-7 polynomial matching S[0].x at x = 5.
    const d = c_five;
    advice[14] = test_prng_fp(&seed);
    advice[4] = advice[14].mul(c_pow2_3).add(d);
    fixed[22] = Fp.one;
    var poly_no_const = Fp.zero;
    var pwr = Fp.one;
    var slot: u32 = 3;
    while (slot <= 9) : (slot += 1) {
        fixed[slot] = test_prng_fp(&seed);
        pwr = pwr.mul(d);
        poly_no_const = poly_no_const.add(pwr.mul(fixed[slot]));
    }
    fixed[0] = c_sinsemilla_s0_x.sub(poly_no_const);
    advice[0] = c_sinsemilla_s0_x;
    advice[1] = c_sinsemilla_s0_y;
    advice[5] = test_prng_fp(&seed);
    fixed[2] = advice[5].square().sub(advice[1]);

    var g: u32 = 55;
    while (g < 59) : (g += 1) {
        try std.testing.expect(evaluate(&fixed, &advice, g).is_zero());
    }
}

test "oversized input slices use exact query-order prefix" {
    var seed: u64 = 0x243f6a8885a308d3;
    var fixed_big: [fixed_query_count + 5]Fp = undefined;
    var advice_big: [advice_query_count + 7]Fp = undefined;
    var i: u32 = 0;
    while (i < fixed_big.len) : (i += 1) {
        fixed_big[i] = test_prng_fp(&seed);
    }
    i = 0;
    while (i < advice_big.len) : (i += 1) {
        advice_big[i] = test_prng_fp(&seed);
    }
    const theta = test_prng_fp(&seed);

    var g: u32 = 0;
    while (g < gate_count) : (g += 1) {
        const exact = evaluate(
            fixed_big[0..fixed_query_count],
            advice_big[0..advice_query_count],
            g,
        );
        const wide = evaluate(&fixed_big, &advice_big, g);
        try std.testing.expect(exact.eql(wide));
    }
    var l: u32 = 0;
    while (l < lookup_count) : (l += 1) {
        const exact = lookup(
            fixed_big[0..fixed_query_count],
            advice_big[0..advice_query_count],
            l,
            theta,
        );
        const wide = lookup(&fixed_big, &advice_big, l, theta);
        try std.testing.expect(exact[0].eql(wide[0]));
        try std.testing.expect(exact[1].eql(wide[1]));
    }
}
