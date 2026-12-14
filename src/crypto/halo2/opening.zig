//! Compile-time Halo 2 multi-opening schedule derivation and evaluation folding.
//!
//! Derives the distinct opening rotations, point-set groups, and polynomial fold orders
//! directly from `halo_queries.zig`, and evaluates the SHPlonk/multi-opening quotient
//! combination using zero-heap batch inversion.
//!
//! Protocol structure follows the Halo 2 multi-opening scheme and `zakura-sensei`
//! (`src/native/protocol/opening.rs`, `src/native/verifier/mod.rs`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const queries = @import("queries.zig");

pub const Fp = pallas.Fp;

pub const Error = error{
    ZeroInversion,
};

pub const ActionPolynomial = union(enum) {
    instance,
    advice: u8,
    permutation: u8,
    lookup_product: u8,
    lookup_input: u8,
    lookup_table: u8,

    pub fn eql(self: ActionPolynomial, other: ActionPolynomial) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .instance => true,
            .advice => |col| blk: {
                assert(col < queries.advice_columns);
                assert(other.advice < queries.advice_columns);
                break :blk col == other.advice;
            },
            .permutation => |set| blk: {
                assert(set < queries.permutation_sets);
                assert(other.permutation < queries.permutation_sets);
                break :blk set == other.permutation;
            },
            .lookup_product => |idx| blk: {
                assert(idx < queries.lookup_count);
                assert(other.lookup_product < queries.lookup_count);
                break :blk idx == other.lookup_product;
            },
            .lookup_input => |idx| blk: {
                assert(idx < queries.lookup_count);
                assert(other.lookup_input < queries.lookup_count);
                break :blk idx == other.lookup_input;
            },
            .lookup_table => |idx| blk: {
                assert(idx < queries.lookup_count);
                assert(other.lookup_table < queries.lookup_count);
                break :blk idx == other.lookup_table;
            },
        };
    }
};

pub const FixedPolynomial = union(enum) {
    fixed: u8,
    sigma: u8,
    quotient,
    vanishing,

    pub fn eql(self: FixedPolynomial, other: FixedPolynomial) bool {
        if (std.meta.activeTag(self) != std.meta.activeTag(other)) return false;
        return switch (self) {
            .quotient, .vanishing => true,
            .fixed => |col| blk: {
                assert(col < queries.fixed_columns);
                assert(other.fixed < queries.fixed_columns);
                break :blk col == other.fixed;
            },
            .sigma => |col| blk: {
                assert(col < queries.permutation_column_count);
                assert(other.sigma < queries.permutation_column_count);
                break :blk col == other.sigma;
            },
        };
    }
};

const ActionOpening = struct {
    polynomial: ActionPolynomial,
    rotation: i32,
};

const FixedOpening = struct {
    polynomial: FixedPolynomial,
    rotation: i32,
};

const action_opening_count: u32 = queries.instance_queries.len +
    queries.advice_queries.len +
    (3 * queries.permutation_sets - 1) +
    5 * queries.lookup_count;
const fixed_opening_count: u32 =
    queries.fixed_queries.len + queries.permutation_column_count + 2;
const max_points: u32 = 8;

fn build_action_openings() [action_opening_count]ActionOpening {
    var out: [action_opening_count]ActionOpening = undefined;
    var cursor: u32 = 0;

    for (queries.instance_queries) |q| {
        assert(q.column == 0);
        out[cursor] = .{ .polynomial = .instance, .rotation = q.rotation };
        cursor += 1;
    }
    for (queries.advice_queries) |q| {
        assert(q.column < queries.advice_columns);
        out[cursor] = .{ .polynomial = .{ .advice = q.column }, .rotation = q.rotation };
        cursor += 1;
    }
    var set: u8 = 0;
    while (set < queries.permutation_sets) : (set += 1) {
        out[cursor] = .{ .polynomial = .{ .permutation = set }, .rotation = 0 };
        out[cursor + 1] = .{ .polynomial = .{ .permutation = set }, .rotation = 1 };
        cursor += 2;
    }
    // Every permutation set except the last opens at `last_rotation`, descending.
    var rev_set: u8 = queries.permutation_sets - 1;
    while (rev_set > 0) {
        rev_set -= 1;
        out[cursor] = .{
            .polynomial = .{ .permutation = rev_set },
            .rotation = queries.last_rotation,
        };
        cursor += 1;
    }
    var l: u8 = 0;
    while (l < queries.lookup_count) : (l += 1) {
        out[cursor] = .{ .polynomial = .{ .lookup_product = l }, .rotation = 0 };
        out[cursor + 1] = .{ .polynomial = .{ .lookup_input = l }, .rotation = 0 };
        out[cursor + 2] = .{ .polynomial = .{ .lookup_table = l }, .rotation = 0 };
        out[cursor + 3] = .{ .polynomial = .{ .lookup_input = l }, .rotation = -1 };
        out[cursor + 4] = .{ .polynomial = .{ .lookup_product = l }, .rotation = 1 };
        cursor += 5;
    }
    assert(cursor == action_opening_count);
    return out;
}

fn build_fixed_openings() [fixed_opening_count]FixedOpening {
    var out: [fixed_opening_count]FixedOpening = undefined;
    var cursor: u32 = 0;

    for (queries.fixed_queries) |q| {
        assert(q.column < queries.fixed_columns);
        out[cursor] = .{ .polynomial = .{ .fixed = q.column }, .rotation = q.rotation };
        cursor += 1;
    }
    var sigma: u8 = 0;
    while (sigma < queries.permutation_column_count) : (sigma += 1) {
        out[cursor] = .{ .polynomial = .{ .sigma = sigma }, .rotation = 0 };
        cursor += 1;
    }
    out[cursor] = .{ .polynomial = .quotient, .rotation = 0 };
    out[cursor + 1] = .{ .polynomial = .vanishing, .rotation = 0 };
    cursor += 2;
    assert(cursor == fixed_opening_count);
    return out;
}

const action_opening_stream = build_action_openings();
const fixed_opening_stream = build_fixed_openings();

const PointTable = struct {
    rotations: [max_points]i32,
    count: u32,

    fn id(self: PointTable, rotation: i32) u3 {
        assert(self.count > 0);
        assert(self.count <= max_points);
        var i: u32 = 0;
        while (i < self.count) : (i += 1) {
            if (self.rotations[i] == rotation) return @intCast(i);
        }
        unreachable;
    }
};

fn build_point_table() PointTable {
    var table = PointTable{ .rotations = [_]i32{0} ** max_points, .count = 0 };
    var idx: u32 = 0;
    while (idx < action_opening_count + fixed_opening_count) : (idx += 1) {
        const rot: i32 = if (idx < action_opening_count)
            action_opening_stream[idx].rotation
        else
            fixed_opening_stream[idx - action_opening_count].rotation;

        var known = false;
        var j: u32 = 0;
        while (j < table.count) : (j += 1) {
            if (table.rotations[j] == rot) known = true;
        }
        if (!known) {
            assert(table.count < max_points);
            table.rotations[table.count] = rot;
            table.count += 1;
        }
    }
    assert(table.count > 0);
    return table;
}

const point_table = build_point_table();

pub const opening_points: u32 = point_table.count;
pub const common_opening_point: u3 = point_table.id(0);
pub const opening_rotations: [opening_points]i32 = blk: {
    var rots: [opening_points]i32 = undefined;
    var i: u32 = 0;
    while (i < opening_points) : (i += 1) {
        rots[i] = point_table.rotations[i];
    }
    break :blk rots;
};

fn Commitment(comptime Poly: type) type {
    return struct {
        polynomial: Poly,
        point_mask: u8,
    };
}

const MergedCommitments = struct {
    action: [action_opening_count]Commitment(ActionPolynomial),
    action_count: u32,
    fixed: [fixed_opening_count]Commitment(FixedPolynomial),
    fixed_count: u32,
};

fn merge_openings(
    comptime Poly: type,
    comptime Opening: type,
    comptime stream_len: u32,
    stream: *const [stream_len]Opening,
    out: *[stream_len]Commitment(Poly),
) u32 {
    var count: u32 = 0;
    var i: u32 = 0;
    while (i < stream_len) : (i += 1) {
        const item = stream[i];
        const bit: u8 = @as(u8, 1) << point_table.id(item.rotation);
        var slot: u32 = 0;
        while (slot < count) : (slot += 1) {
            if (out[slot].polynomial.eql(item.polynomial)) break;
        }
        if (slot == count) {
            out[slot] = .{ .polynomial = item.polynomial, .point_mask = 0 };
            count += 1;
        }
        assert((out[slot].point_mask & bit) == 0);
        out[slot].point_mask |= bit;
    }
    assert(count > 0);
    assert(count <= stream_len);
    return count;
}

const merged_commitments: MergedCommitments = blk: {
    @setEvalBranchQuota(50_000);
    var res: MergedCommitments = undefined;
    res.action_count = merge_openings(
        ActionPolynomial,
        ActionOpening,
        action_opening_count,
        &action_opening_stream,
        &res.action,
    );
    res.fixed_count = merge_openings(
        FixedPolynomial,
        FixedOpening,
        fixed_opening_count,
        &fixed_opening_stream,
        &res.fixed,
    );
    break :blk res;
};

pub const action_commitments: u32 = merged_commitments.action_count;
pub const fixed_commitments: u32 = merged_commitments.fixed_count;

pub const OpeningGroup = struct {
    point_mask: u8,
    point_ids: [opening_points]u8,
    point_len: u8,
    per_action: [action_commitments]ActionPolynomial,
    per_action_len: u8,
    fixed: [fixed_commitments]FixedPolynomial,
    fixed_len: u8,

    pub fn points_slice(self: *const OpeningGroup) []const u8 {
        assert(self.point_len >= 1);
        assert(self.point_len <= opening_points);
        return self.point_ids[0..self.point_len];
    }

    pub fn per_action_slice(self: *const OpeningGroup) []const ActionPolynomial {
        assert(self.per_action_len <= action_commitments);
        assert(self.point_len >= 1);
        return self.per_action[0..self.per_action_len];
    }

    pub fn fixed_slice(self: *const OpeningGroup) []const FixedPolynomial {
        assert(self.fixed_len <= fixed_commitments);
        assert(self.point_len >= 1);
        return self.fixed[0..self.fixed_len];
    }
};

fn init_empty_group() OpeningGroup {
    return .{
        .point_mask = 0,
        .point_ids = [_]u8{0} ** opening_points,
        .point_len = 0,
        .per_action = [_]ActionPolynomial{.instance} ** action_commitments,
        .per_action_len = 0,
        .fixed = [_]FixedPolynomial{.quotient} ** fixed_commitments,
        .fixed_len = 0,
    };
}

fn find_or_add_group(
    groups: *[queries.point_sets]OpeningGroup,
    group_count: *u32,
    mask: u8,
) u32 {
    assert(mask != 0);
    var g: u32 = 0;
    while (g < group_count.*) : (g += 1) {
        if (groups[g].point_mask == mask) return g;
    }
    assert(group_count.* < queries.point_sets);
    const new_id: u32 = group_count.*;
    groups[new_id].point_mask = mask;
    var pt: u32 = 0;
    while (pt < opening_points) : (pt += 1) {
        const bit: u8 = @as(u8, 1) << @intCast(pt);
        if ((mask & bit) != 0) {
            groups[new_id].point_ids[groups[new_id].point_len] = @intCast(pt);
            groups[new_id].point_len += 1;
        }
    }
    assert(groups[new_id].point_len >= 1);
    group_count.* += 1;
    return new_id;
}

pub const opening_groups: [queries.point_sets]OpeningGroup = blk: {
    @setEvalBranchQuota(50_000);
    var groups = [_]OpeningGroup{init_empty_group()} ** queries.point_sets;
    var group_count: u32 = 0;

    var i: u32 = 0;
    while (i < action_commitments) : (i += 1) {
        const entry = merged_commitments.action[i];
        const g = find_or_add_group(&groups, &group_count, entry.point_mask);
        groups[g].per_action[groups[g].per_action_len] = entry.polynomial;
        groups[g].per_action_len += 1;
    }
    i = 0;
    while (i < fixed_commitments) : (i += 1) {
        const entry = merged_commitments.fixed[i];
        const g = find_or_add_group(&groups, &group_count, entry.point_mask);
        groups[g].fixed[groups[g].fixed_len] = entry.polynomial;
        groups[g].fixed_len += 1;
    }
    assert(group_count == queries.point_sets);
    break :blk groups;
};

comptime {
    assert(opening_points == 4);
    assert(opening_rotations[0] == 0);
    assert(opening_rotations[1] == 1);
    assert(opening_rotations[2] == -1);
    assert(opening_rotations[3] == queries.last_rotation);
    assert(action_commitments == 23);
    assert(fixed_commitments == 46);
    var act_total: u32 = 0;
    var fix_total: u32 = 0;
    for (opening_groups) |g| {
        assert((g.point_mask & (@as(u8, 1) << common_opening_point)) != 0);
        act_total += g.per_action_len;
        fix_total += g.fixed_len;
    }
    assert(act_total == action_commitments);
    assert(fix_total == fixed_commitments);
    assert(opening_groups[0].point_mask == 1);
    assert(opening_groups[0].fixed_len == fixed_commitments);
}

/// Evaluates the four distinct rotated opening points `[x, x*w, x*w^-1, x*w^-6]`.
pub fn compute_opening_points(x: Fp) [opening_points]Fp {
    assert(!x.is_zero());
    var points: [opening_points]Fp = undefined;
    var i: u32 = 0;
    while (i < opening_points) : (i += 1) {
        points[i] = queries.rotate_point(x, opening_rotations[i]);
        assert(!points[i].is_zero());
    }
    assert(points[0].eql(x));
    return points;
}

/// Inverts all elements of `values` in place via Montgomery's trick using caller-provided
/// `scratch` (`scratch.len >= values.len`). Fails closed if any input element is zero.
pub fn batch_invert(values: []Fp, scratch: []Fp) Error!void {
    assert(scratch.len >= values.len);
    const count: u32 = @intCast(values.len);
    if (count == 0) return;

    var acc: Fp = Fp.one;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        if (values[i].is_zero()) return error.ZeroInversion;
        scratch[i] = acc;
        acc = acc.mul(values[i]);
    }
    assert(!acc.is_zero());

    var inv_acc: Fp = acc.invert() orelse unreachable;
    var rev: u32 = count;
    while (rev > 0) {
        rev -= 1;
        const original: Fp = values[rev];
        const inv_val: Fp = scratch[rev].mul(inv_acc);
        inv_acc = inv_acc.mul(original);
        values[rev] = inv_val;
    }
    assert(inv_acc.eql(Fp.one));
}

/// Evaluates the combined multi-opening quotient `Q'(x_3)` folded in Horner order with `x_2`.
pub fn multiopen_evaluation(
    points: *const [opening_points]Fp,
    eval_sets: *const [queries.point_sets][opening_points]Fp,
    u: *const [queries.point_sets]Fp,
    x2: Fp,
    x3: Fp,
) Error!Fp {
    const max_denoms: u32 = queries.point_sets * (opening_points + 1);
    var denoms: [max_denoms]Fp = undefined;
    var scratch: [max_denoms]Fp = undefined;
    const denom_len: u32 = collect_denominators(points, x3, &denoms);
    assert(denom_len <= max_denoms);

    try batch_invert(denoms[0..denom_len], scratch[0..denom_len]);

    var cursor: u32 = 0;
    var folded: Fp = Fp.zero;
    var g: u32 = 0;
    while (g < queries.point_sets) : (g += 1) {
        const pt_ids = opening_groups[g].points_slice();
        var r_eval: Fp = Fp.zero;
        for (pt_ids) |j| {
            var numerator: Fp = Fp.one;
            for (pt_ids) |m| {
                if (m != j) numerator = numerator.mul(x3.sub(points[m]));
            }
            const lagrange_term: Fp = eval_sets[g][j].mul(numerator).mul(denoms[cursor]);
            cursor += 1;
            r_eval = r_eval.add(lagrange_term);
        }
        const inv_vanishing: Fp = denoms[cursor];
        cursor += 1;
        const quotient_g: Fp = u[g].sub(r_eval).mul(inv_vanishing);
        folded = folded.mul(x2).add(quotient_g);
    }
    assert(cursor == denom_len);
    return folded;
}

fn collect_denominators(
    points: *const [opening_points]Fp,
    x3: Fp,
    denoms_out: *[queries.point_sets * (opening_points + 1)]Fp,
) u32 {
    var cursor: u32 = 0;
    var g: u32 = 0;
    while (g < queries.point_sets) : (g += 1) {
        const pt_ids = opening_groups[g].points_slice();
        for (pt_ids) |j| {
            var bary: Fp = Fp.one;
            for (pt_ids) |m| {
                if (m != j) bary = bary.mul(points[j].sub(points[m]));
            }
            denoms_out[cursor] = bary;
            cursor += 1;
        }
        var vanishing: Fp = Fp.one;
        for (pt_ids) |j| {
            vanishing = vanishing.mul(x3.sub(points[j]));
        }
        denoms_out[cursor] = vanishing;
        cursor += 1;
    }
    assert(cursor >= queries.point_sets * 2);
    assert(cursor <= queries.point_sets * (opening_points + 1));
    return cursor;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn test_eval_poly(coeffs: []const Fp, x: Fp) Fp {
    assert(coeffs.len > 0);
    var acc: Fp = Fp.zero;
    var i: u32 = @intCast(coeffs.len);
    while (i > 0) {
        i -= 1;
        acc = acc.mul(x).add(coeffs[i]);
    }
    assert(i == 0);
    return acc;
}

test "derived opening groups match pinned protocol point sets" {
    try testing.expectEqual(@as(u8, 0b0001), opening_groups[0].point_mask);
    try testing.expectEqual(@as(u8, 0b0011), opening_groups[1].point_mask);
    try testing.expectEqual(@as(u8, 0b0111), opening_groups[2].point_mask);
    try testing.expectEqual(@as(u8, 0b1011), opening_groups[3].point_mask);
    try testing.expectEqual(@as(u8, 0b0101), opening_groups[4].point_mask);

    try testing.expectEqual(@as(u8, 4), opening_groups[0].per_action_len);
    try testing.expectEqual(@as(u8, 46), opening_groups[0].fixed_len);
    try testing.expectEqual(@as(u8, 9), opening_groups[1].per_action_len);
    try testing.expectEqual(@as(u8, 5), opening_groups[2].per_action_len);
    try testing.expectEqual(@as(u8, 2), opening_groups[3].per_action_len);
    try testing.expectEqual(@as(u8, 3), opening_groups[4].per_action_len);
}

test "batch_invert matches individual inversion and rejects zeros" {
    var prng = std.Random.DefaultPrng.init(0x4261_7463_6849_6e76);
    const random = prng.random();
    const lengths = [_]u32{ 0, 1, 2, 7, 11, 25 };

    for (lengths) |len| {
        var orig: [25]Fp = undefined;
        var vals: [25]Fp = undefined;
        var scratch: [25]Fp = undefined;
        var i: u32 = 0;
        while (i < len) : (i += 1) {
            orig[i] = Fp.from_u64(1 + random.int(u64));
            vals[i] = orig[i];
        }
        try batch_invert(vals[0..len], scratch[0..len]);
        i = 0;
        while (i < len) : (i += 1) {
            try testing.expect(vals[i].mul(orig[i]).eql(Fp.one));
        }
    }

    // Zero at any position fails closed.
    const zero_positions = [_]u32{ 0, 3, 6 };
    for (zero_positions) |zpos| {
        var vals = [_]Fp{Fp.from_u64(9)} ** 7;
        var scratch: [7]Fp = undefined;
        vals[zpos] = Fp.zero;
        try testing.expectError(Error.ZeroInversion, batch_invert(&vals, &scratch));
    }
}

test "multiopen_evaluation matches direct polynomial quotient oracle" {
    var prng = std.Random.DefaultPrng.init(0x4d75_6c74_694f_7065);
    const random = prng.random();

    const x: Fp = Fp.from_u64(0x1122_3344_5566_7788);
    const x2: Fp = Fp.from_u64(0x99aa_bbcc_ddee_ff01);
    const x3: Fp = Fp.from_u64(0x0fed_cba9_8765_4321);
    const points = compute_opening_points(x);

    // Construct five degree-5 polynomials P_g(X) = Q_g(X) * Z_g(X) + R_g(X),
    // where deg(R_g) < |S_g|, so multiopen_evaluation must recover sum x2^(4-g) Q_g(x3).
    var eval_sets = [_][opening_points]Fp{[_]Fp{Fp.zero} ** opening_points} ** queries.point_sets;
    var u: [queries.point_sets]Fp = undefined;
    var expected_folded: Fp = Fp.zero;

    var g: u32 = 0;
    while (g < queries.point_sets) : (g += 1) {
        const pt_ids = opening_groups[g].points_slice();
        var q_coeffs: [3]Fp = undefined;
        var r_coeffs: [3]Fp = [_]Fp{Fp.zero} ** 3;
        var c: u32 = 0;
        while (c < 3) : (c += 1) {
            q_coeffs[c] = Fp.from_u64(1 + random.int(u64));
        }
        c = 0;
        while (c < pt_ids.len) : (c += 1) {
            r_coeffs[c] = Fp.from_u64(1 + random.int(u64));
        }

        // At each point in S_g, Z_g(p) == 0 so P_g(p) == R_g(p).
        for (pt_ids) |j| {
            eval_sets[g][j] = test_eval_poly(r_coeffs[0..pt_ids.len], points[j]);
        }
        var z_x3: Fp = Fp.one;
        for (pt_ids) |j| {
            z_x3 = z_x3.mul(x3.sub(points[j]));
        }
        const q_x3: Fp = test_eval_poly(&q_coeffs, x3);
        const r_x3: Fp = test_eval_poly(r_coeffs[0..pt_ids.len], x3);
        u[g] = q_x3.mul(z_x3).add(r_x3);
        expected_folded = expected_folded.mul(x2).add(q_x3);
    }

    const actual = try multiopen_evaluation(&points, &eval_sets, &u, x2, x3);
    try testing.expect(actual.eql(expected_folded));

    // Degenerate x3 == points[j] fails closed with ZeroInversion.
    for (points) |pt| {
        try testing.expectError(
            Error.ZeroInversion,
            multiopen_evaluation(&points, &eval_sets, &u, x2, pt),
        );
    }
}
