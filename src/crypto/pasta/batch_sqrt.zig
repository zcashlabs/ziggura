//! Fast single and 4-way interleaved Tonelli-Shanks square root for Pasta fields.
//!
//! Both Pasta primes satisfy `p - 1 = 2^32 * t` where `(t - 1) / 2` is 222 bits long
//! with a 125-bit run of zeros in bits `96..220`. A comptime width-4 sliding-window
//! addition chain reduces the odd-part exponentiation to ~248 field operations (vs ~367
//! for binary square-and-multiply), and an open-addressed 512-entry lookup table resolves
//! each 8-bit 2-adic correction byte in O(1) probes. Processing 4 inputs in lockstep
//! exploits instruction-level parallelism across independent Montgomery squaring chains.

const std = @import("std");
const assert = std.debug.assert;
const simd_field = @import("simd_field.zig");

const WindowStep = struct {
    sq: u8,
    odd_idx: u8, // 0..7 -> odd multiple 2*odd_idx + 1, or 0xff for pure squaring tail
};

const max_steps: usize = 48;

const Chain = struct {
    steps: [max_steps]WindowStep,
    len: usize,
};

fn build_chain(comptime exp: u256) Chain {
    @setEvalBranchQuota(50_000);
    assert(exp > 0);
    assert(exp < (@as(u256, 1) << 224));
    var out = Chain{ .steps = undefined, .len = 0 };
    var bit: i32 = 223;
    while (bit >= 0 and ((exp >> @intCast(bit)) & 1) == 0) : (bit -= 1) {}
    assert(bit >= 0);

    // Emit the initial top window starting at MSB `bit`.
    var first_len: i32 = @min(4, bit + 1);
    while (first_len > 1 and ((exp >> @intCast(bit - first_len + 1)) & 1) == 0) {
        first_len -= 1;
    }
    const first_val: u32 = @intCast((exp >> @intCast(bit - first_len + 1)) &
        ((@as(u256, 1) << @intCast(first_len)) - 1));
    assert((first_val & 1) == 1 and first_val < 16);
    out.steps[out.len] = .{ .sq = 0, .odd_idx = @intCast(first_val >> 1) };
    out.len += 1;
    bit -= first_len;

    while (bit >= 0) {
        var zeros: u8 = 0;
        while (bit >= 0 and ((exp >> @intCast(bit)) & 1) == 0) : (bit -= 1) {
            zeros += 1;
        }
        if (bit < 0) {
            out.steps[out.len] = .{ .sq = zeros, .odd_idx = 0xff };
            out.len += 1;
            break;
        }
        var wlen: i32 = @min(4, bit + 1);
        while (wlen > 1 and ((exp >> @intCast(bit - wlen + 1)) & 1) == 0) {
            wlen -= 1;
        }
        const wval: u32 = @intCast((exp >> @intCast(bit - wlen + 1)) &
            ((@as(u256, 1) << @intCast(wlen)) - 1));
        assert((wval & 1) == 1 and wval < 16);
        out.steps[out.len] = .{
            .sq = zeros + @as(u8, @intCast(wlen)),
            .odd_idx = @intCast(wval >> 1),
        };
        out.len += 1;
        bit -= wlen;
    }

    // Verify exact exponent reconstruction at comptime.
    var check: u256 = 0;
    for (out.steps[0..out.len]) |st| {
        check <<= @intCast(st.sq);
        if (st.odd_idx != 0xff) check += 2 * @as(u256, st.odd_idx) + 1;
    }
    assert(check == exp);
    return out;
}

pub fn Engine(comptime F: type, comptime omega: F, comptime exp_t_half: u256) type {
    const chain = build_chain(exp_t_half);
    const hash_size: usize = 512;
    const hash_mask: usize = hash_size - 1;
    const empty_slot: u16 = 0xffff;

    return struct {
        const Table = struct {
            factors: [4][256]F,
            top_sq: [256]F,
            slots: [hash_size]u16,
            keys: [hash_size]u64,
        };

        var table: Table = undefined;
        var once = std.once(init_table);

        fn init_table() void {
            var step = omega;
            for (&table.factors, 0..) |*row, i| {
                row[0] = F.one;
                for (1..256) |d| {
                    const last = row[d - 1];
                    row[d] = if (i == 0 and (d & 1) == 1) last else last.mul(step);
                }
                for (0..if (i == 0) @as(u8, 7) else 8) |_| step = step.square();
            }
            assert(!step.eql(F.one));
            assert(step.square().eql(F.one));

            @memset(&table.slots, empty_slot);
            @memset(&table.keys, 0);
            for (0..256) |k| {
                const sq = table.factors[3][k].square();
                table.top_sq[k] = sq;
                const key = sq.limbs[0];
                var idx: usize = @intCast(key & hash_mask);
                var probes: usize = 0;
                while (table.slots[idx] != empty_slot) : (probes += 1) {
                    assert(probes < hash_size);
                    idx = (idx + 1) & hash_mask;
                }
                table.slots[idx] = @intCast(k);
                table.keys[idx] = key;
            }
        }

        inline fn lookup_digit(projected: F) u8 {
            const key = projected.limbs[0];
            const slots = &table.slots;
            const keys = &table.keys;
            const top_sq = &table.top_sq;
            var idx: usize = @intCast(key & hash_mask);
            var probes: usize = 0;
            while (probes < hash_size) : (probes += 1) {
                const slot = slots[idx];
                assert(slot != empty_slot);
                if (keys[idx] == key and projected.eql(top_sq[slot])) {
                    const d: u8 = 0 -% @as(u8, @intCast(slot));
                    assert(@as(u8, @intCast(slot)) +% d == 0);
                    return d;
                }
                idx = (idx + 1) & hash_mask;
            }
            unreachable;
        }

        pub fn correct(r_init: F, b_init: F) ?F {
            assert(!b_init.is_zero());
            once.call();
            const factors = &table.factors;
            var b = b_init;
            var r = r_init;
            for (0..4) |i| {
                var projected = b;
                for (0..24 - 8 * i) |_| projected = projected.square();
                const d = lookup_digit(projected);
                if (i == 0 and (d & 1) != 0) return null;
                const corr = factors[i][d];
                r = r.mul(corr);
                b = b.mul(corr.square());
            }
            assert(b.eql(F.one));
            return r;
        }

        const chain_steps = chain.steps[0..chain.len].*;

        pub fn pow_t_half(x: F) F {
            comptime {
                assert(chain.len >= 2);
                assert(chain.steps[0].sq == 0);
            }
            const x2 = x.square();
            var odd: [8]F = undefined;
            odd[0] = x;
            for (1..8) |i| odd[i] = odd[i - 1].mul(x2);

            var acc = odd[chain_steps[0].odd_idx];
            for (chain_steps[1..]) |st| {
                for (0..st.sq) |_| acc = acc.square();
                if (st.odd_idx != 0xff) acc = acc.mul(odd[st.odd_idx]);
            }
            return acc;
        }

        pub fn pow_t_half_x4(xs: [4]F) [4]F {
            comptime {
                assert(chain.len >= 2);
                assert(chain.steps[0].sq == 0);
            }
            var x2: [4]F = undefined;
            inline for (0..4) |lane| x2[lane] = xs[lane].square();
            var odd: [8][4]F = undefined;
            odd[0] = xs;
            for (1..8) |i| {
                inline for (0..4) |lane| odd[i][lane] = odd[i - 1][lane].mul(x2[lane]);
            }

            var acc = odd[chain_steps[0].odd_idx];
            for (chain_steps[1..]) |st| {
                for (0..st.sq) |_| {
                    inline for (0..4) |lane| acc[lane] = acc[lane].square();
                }
                if (st.odd_idx != 0xff) {
                    inline for (0..4) |lane| acc[lane] = acc[lane].mul(odd[st.odd_idx][lane]);
                }
            }
            return acc;
        }

        pub fn sqrt_single(x: F) ?F {
            if (x.is_zero()) return F.zero;
            const w = pow_t_half(x);
            const r_init = x.mul(w);
            const b_init = r_init.mul(w);
            const root = correct(r_init, b_init) orelse return null;
            assert(root.square().eql(x));
            assert(!root.is_zero());
            return root;
        }

        pub fn sqrt_x4(xs: [4]F) [4]?F {
            once.call();
            const factors = &table.factors;
            const w = pow_t_half_x4(xs);
            var r: [4]F = undefined;
            var b: [4]F = undefined;
            var active: [4]bool = undefined;
            inline for (0..4) |lane| {
                if (xs[lane].is_zero()) {
                    r[lane] = F.zero;
                    b[lane] = F.one;
                    active[lane] = false;
                } else {
                    r[lane] = xs[lane].mul(w[lane]);
                    b[lane] = r[lane].mul(w[lane]);
                    active[lane] = true;
                }
            }
            var ok: [4]bool = .{ true, true, true, true };
            for (0..4) |i| {
                var proj = b;
                for (0..24 - 8 * i) |_| {
                    inline for (0..4) |lane| proj[lane] = proj[lane].square();
                }
                for (0..4) |lane| {
                    if (active[lane] and ok[lane]) {
                        const d = lookup_digit(proj[lane]);
                        if (i == 0 and (d & 1) != 0) {
                            ok[lane] = false;
                        } else {
                            const corr = factors[i][d];
                            r[lane] = r[lane].mul(corr);
                            b[lane] = b[lane].mul(corr.square());
                        }
                    }
                }
            }
            var out: [4]?F = undefined;
            inline for (0..4) |lane| {
                if (ok[lane]) {
                    assert(r[lane].square().eql(xs[lane]));
                    out[lane] = r[lane];
                } else {
                    out[lane] = null;
                }
            }
            assert(chain.len >= 2);
            return out;
        }

        const S = simd_field.SimdField(F);

        fn pow_t_half_x8(x: simd_field.Elem) simd_field.Elem {
            comptime {
                assert(chain.len >= 2);
                assert(chain.steps[0].sq == 0);
            }
            const x2 = S.sq(x);
            var odd: [8]simd_field.Elem = undefined;
            odd[0] = x;
            for (1..8) |i| odd[i] = S.mul(odd[i - 1], x2);

            var acc = odd[chain_steps[0].odd_idx];
            for (chain_steps[1..]) |st| {
                for (0..st.sq) |_| acc = S.sq(acc);
                if (st.odd_idx != 0xff) acc = S.mul(acc, odd[st.odd_idx]);
            }
            return acc;
        }

        /// Eight-wide SIMD Tonelli-Shanks square root using radix-2^29 Montgomery arithmetic.
        pub fn sqrt_x8(xs: [8]F) [8]?F {
            once.call();
            const factors = &table.factors;
            var active: [8]bool = undefined;
            var safe_xs: [8]F = undefined;
            for (0..8) |lane| {
                if (xs[lane].is_zero()) {
                    active[lane] = false;
                    safe_xs[lane] = F.one;
                } else {
                    active[lane] = true;
                    safe_xs[lane] = xs[lane];
                }
            }
            const xv = S.pack_mont256(safe_xs);
            const wv = pow_t_half_x8(xv);
            var rv = S.mul(xv, wv);
            var bv = S.mul(rv, wv);

            var ok: [8]bool = .{ true, true, true, true, true, true, true, true };
            for (0..4) |i| {
                var proj = bv;
                for (0..24 - 8 * i) |_| proj = S.sq(proj);
                const proj_f = S.unpack_mont256(proj);
                var corr_f: [8]F = undefined;
                var corr_sq_f: [8]F = undefined;
                for (0..8) |lane| {
                    if (active[lane] and ok[lane]) {
                        const d = lookup_digit(proj_f[lane]);
                        if (i == 0 and (d & 1) != 0) {
                            ok[lane] = false;
                            corr_f[lane] = F.one;
                            corr_sq_f[lane] = F.one;
                        } else {
                            const cf = factors[i][d];
                            corr_f[lane] = cf;
                            corr_sq_f[lane] = cf.square();
                        }
                    } else {
                        corr_f[lane] = F.one;
                        corr_sq_f[lane] = F.one;
                    }
                }
                rv = S.mul(rv, S.pack_mont256(corr_f));
                bv = S.mul(bv, S.pack_mont256(corr_sq_f));
            }
            const roots = S.unpack_mont256(rv);
            var out: [8]?F = undefined;
            for (0..8) |lane| {
                if (!active[lane]) {
                    out[lane] = F.zero;
                } else if (ok[lane]) {
                    assert(roots[lane].square().eql(xs[lane]));
                    out[lane] = roots[lane];
                } else {
                    out[lane] = null;
                }
            }
            assert(chain.len >= 2);
            return out;
        }
    };
}
