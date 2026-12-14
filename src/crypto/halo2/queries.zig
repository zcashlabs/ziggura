//! Orchard / Ironwood Halo 2 circuit dimensions, query tables, and domain constants.
//!
//! Protocol facts and query registration orders follow the Zcash Protocol Specification
//! and the pinned Orchard/Ironwood circuit description in `zakura-sensei-shared` and
//! `zakura-sensei` (MIT OR Apache-2.0). All constants are verified against first-principles
//! algebraic identities over the Pallas base field `Fp`.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");

pub const Fp = pallas.Fp;

pub const k: u32 = 11;
pub const n: u32 = @as(u32, 1) << k;
pub const constraint_degree: u32 = 9;
pub const quotient_pieces: u32 = constraint_degree - 1;
pub const blinding_factors: u32 = 5;
pub const usable_rows_end: u32 = n - (blinding_factors + 1);
pub const last_rotation: i32 = -(@as(i32, blinding_factors) + 1);

pub const fixed_columns: u32 = 29;
pub const advice_columns: u32 = 10;
pub const instance_columns: u32 = 1;
pub const permutation_column_count: u32 = 15;
pub const permutation_chunk_len: u32 = constraint_degree - 2;
pub const permutation_sets: u32 = 3;
pub const lookup_count: u32 = 3;
pub const instance_value_count: u32 = 10;
pub const legacy_instance_value_count: u32 = 9;
pub const point_sets: u32 = 5;
// Size scratch for historical NU5 and NU6 blocks. Every Action costs 820 bytes
// of effecting data, a 64-byte signature and 2,272 bytes of proof. Omitting all
// other overhead except the fixed proof prefix gives a conservative upper bound.
// The smaller NU7 block budget belongs to the epoch rules, outside the circuit.
pub const max_actions: u32 = 632;

pub const point_bytes: u32 = 32;
pub const scalar_bytes: u32 = 32;
pub const fixed_points: u32 = 1 + quotient_pieces + 1 + 1 + 2 * k;
pub const fixed_scalars: u32 =
    fixed_queries.len + 1 + permutation_column_count + point_sets + 2;
pub const action_points: u32 = advice_columns + 3 * lookup_count + permutation_sets;
pub const action_scalars: u32 =
    instance_queries.len + advice_queries.len + (3 * permutation_sets - 1) + 5 * lookup_count;
pub const base_proof_bytes: u32 =
    fixed_points * point_bytes + fixed_scalars * scalar_bytes;
pub const action_proof_bytes: u32 =
    action_points * point_bytes + action_scalars * scalar_bytes;

/// Primitive 2^11-th root of unity in Fp: `5^((p - 1) / 2048) mod p`.
pub const omega: Fp = Fp.from_u256_comptime(
    0x181b50ad5f32119e31cbd395426d600b7a9b88bcaaa1c24eef28545aada17813,
);
/// Inverse of `omega` in Fp: `omega^(-1) mod p`.
pub const omega_inv: Fp = Fp.from_u256_comptime(
    0x1abb387da272de4775accf532e2953385e1f7de3905b753a3b698ba046ce6f04,
);
/// Odd-order multiplicative subgroup generator in Fp: `5^(2^32) mod p` (Halo 2 `DELTA`).
pub const delta: Fp = Fp.from_u256_comptime(
    0x0a757d0f0006ab6cbd455b7112a5049df5e4f3f13eee56366a6ccd20dd7b9ba2,
);
/// Multiplicative inverse of the domain size `N = 2048` in Fp.
pub const n_inv: Fp = Fp.from_u256_comptime(
    0x3ff8000000000000000000000000000022425028e9cbcf7c75ba0b46e2600001,
);

pub const Query = struct {
    column: u8,
    rotation: i32,
};

pub const ColumnKind = enum {
    instance,
    advice,
    fixed,
};

pub const PermutationColumn = struct {
    kind: ColumnKind,
    index: u8,
};

const QueryRun = struct {
    start: u8,
    end: u8,
    rotation: i32,
};

const PermRun = struct {
    kind: ColumnKind,
    start: u8,
    end: u8,
};

fn build_queries(comptime count: u32, comptime runs: []const QueryRun) [count]Query {
    assert(count > 0);
    assert(runs.len > 0);
    var out: [count]Query = undefined;
    var cursor: u32 = 0;
    for (runs) |run| {
        assert(run.start < run.end);
        var col: u8 = run.start;
        while (col < run.end) : (col += 1) {
            assert(cursor < count);
            out[cursor] = .{ .column = col, .rotation = run.rotation };
            cursor += 1;
        }
    }
    assert(cursor == count);
    return out;
}

fn build_permutation_columns(
    comptime count: u32,
    comptime runs: []const PermRun,
) [count]PermutationColumn {
    assert(count > 0);
    assert(runs.len > 0);
    var out: [count]PermutationColumn = undefined;
    var cursor: u32 = 0;
    for (runs) |run| {
        assert(run.start < run.end);
        var idx: u8 = run.start;
        while (idx < run.end) : (idx += 1) {
            assert(cursor < count);
            out[cursor] = .{ .kind = run.kind, .index = idx };
            cursor += 1;
        }
    }
    assert(cursor == count);
    return out;
}

/// Instance column queries in protocol transcript order.
pub const instance_queries: [1]Query = build_queries(1, &.{
    .{ .start = 0, .end = 1, .rotation = 0 },
});

/// Fixed column queries in protocol transcript order (registration order differs from column ID).
pub const fixed_queries: [29]Query = build_queries(29, &.{
    .{ .start = 3, .end = 4, .rotation = 0 },
    .{ .start = 0, .end = 1, .rotation = 0 },
    .{ .start = 11, .end = 12, .rotation = 0 },
    .{ .start = 4, .end = 11, .rotation = 0 },
    .{ .start = 12, .end = 13, .rotation = 0 },
    .{ .start = 1, .end = 3, .rotation = 0 },
    .{ .start = 13, .end = 29, .rotation = 0 },
});

/// Advice column queries in protocol transcript order.
pub const advice_queries: [25]Query = build_queries(25, &.{
    .{ .start = 0, .end = 10, .rotation = 0 },
    .{ .start = 9, .end = 10, .rotation = 1 },
    .{ .start = 9, .end = 10, .rotation = -1 },
    .{ .start = 2, .end = 6, .rotation = 1 },
    .{ .start = 0, .end = 2, .rotation = 1 },
    .{ .start = 7, .end = 9, .rotation = 1 },
    .{ .start = 6, .end = 7, .rotation = -1 },
    .{ .start = 1, .end = 2, .rotation = -1 },
    .{ .start = 6, .end = 7, .rotation = 1 },
    .{ .start = 7, .end = 9, .rotation = -1 },
});

/// Columns participating in the permutation argument in protocol order.
pub const permutation_columns: [permutation_column_count]PermutationColumn =
    build_permutation_columns(permutation_column_count, &.{
        .{ .kind = .instance, .start = 0, .end = 1 },
        .{ .kind = .advice, .start = 0, .end = 10 },
        .{ .kind = .fixed, .start = 3, .end = 4 },
        .{ .kind = .fixed, .start = 8, .end = 11 },
    });

const missing_query: u8 = 0xff;

const fixed_query_map: [fixed_columns]u8 = blk: {
    var map = [_]u8{missing_query} ** fixed_columns;
    var q: u32 = 0;
    while (q < fixed_queries.len) : (q += 1) {
        const col = fixed_queries[q].column;
        assert(col < fixed_columns);
        assert(fixed_queries[q].rotation == 0);
        assert(map[col] == missing_query);
        map[col] = @intCast(q);
    }
    for (map) |entry| assert(entry != missing_query);
    break :blk map;
};

// Rotations used by advice queries are -1 (slot 0), 0 (slot 1), and +1 (slot 2).
const advice_query_map: [advice_columns][3]u8 = blk: {
    var map = [_][3]u8{.{ missing_query, missing_query, missing_query }} ** advice_columns;
    var q: u32 = 0;
    while (q < advice_queries.len) : (q += 1) {
        const query = advice_queries[q];
        assert(query.column < advice_columns);
        assert(query.rotation >= -1);
        assert(query.rotation <= 1);
        const rot_slot: u32 = @intCast(query.rotation + 1);
        assert(map[query.column][rot_slot] == missing_query);
        map[query.column][rot_slot] = @intCast(q);
    }
    break :blk map;
};

comptime {
    assert(k == 11);
    assert(n == 2048);
    assert(quotient_pieces == 8);
    assert(usable_rows_end == 2042);
    assert(last_rotation == -6);
    assert(permutation_chunk_len == 7);
    assert(permutation_sets == 3);
    assert(permutation_sets * permutation_chunk_len >= permutation_column_count);
    assert((permutation_sets - 1) * permutation_chunk_len < permutation_column_count);
    assert(fixed_points == 33);
    assert(fixed_scalars == 52);
    assert(action_points == 22);
    assert(action_scalars == 49);
    assert(base_proof_bytes == 2720);
    assert(action_proof_bytes == 2272);
    assert(legacy_instance_value_count == 9);
    assert(instance_value_count == 10);
}

/// Returns the transcript query index for fixed column `column` (always at rotation 0).
pub fn fixed_query_index(column: u8) u8 {
    assert(column < fixed_columns);
    const index: u8 = fixed_query_map[column];
    assert(index < fixed_queries.len);
    assert(fixed_queries[index].column == column);
    return index;
}

/// Returns the transcript query index for advice `(column, rotation)` where rotation in {-1, 0, 1}.
pub fn advice_query_index(column: u8, rotation: i32) u8 {
    assert(column < advice_columns);
    assert(rotation >= -1);
    assert(rotation <= 1);
    const rot_slot: u32 = @intCast(rotation + 1);
    const index: u8 = advice_query_map[column][rot_slot];
    assert(index < advice_queries.len);
    assert(advice_queries[index].column == column);
    assert(advice_queries[index].rotation == rotation);
    return index;
}

/// Canonical proof length in bytes for `action_count` actions (`1..=max_actions`).
pub fn proof_bytes(action_count: u32) u32 {
    assert(action_count >= 1);
    assert(action_count <= max_actions);
    const total: u32 = base_proof_bytes + action_proof_bytes * action_count;
    assert(total > base_proof_bytes);
    return total;
}

/// Total number of compressed Vesta points serialized in a proof for `action_count` actions.
pub fn proof_point_count(action_count: u32) u32 {
    assert(action_count >= 1);
    assert(action_count <= max_actions);
    const total: u32 = fixed_points + action_points * action_count;
    assert(total > fixed_points);
    return total;
}

/// Rotates challenge `x` by `omega^rotation` for small protocol rotations (`|rotation| <= 16`).
pub fn rotate_point(x: Fp, rotation: i32) Fp {
    assert(rotation >= -16);
    assert(rotation <= 16);
    if (rotation == 0) return x;

    const step_base: Fp = if (rotation < 0) omega_inv else omega;
    const steps: u32 = @intCast(if (rotation < 0) -rotation else rotation);
    assert(steps >= 1);
    assert(steps <= 16);

    var acc: Fp = x;
    var i: u32 = 0;
    while (i < steps) : (i += 1) {
        acc = acc.mul(step_base);
    }
    return acc;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "domain constants satisfy exact Fp algebraic identities" {
    // omega has exact order N = 2048.
    var omega_pow: Fp = omega;
    var step: u32 = 0;
    while (step < k - 1) : (step += 1) {
        omega_pow = omega_pow.square();
    }
    try testing.expect(omega_pow.eql(Fp.one.neg()));
    try testing.expect(omega_pow.square().eql(Fp.one));
    try testing.expect(omega.mul(omega_inv).eql(Fp.one));

    // n_inv is the exact inverse of N = 2048.
    try testing.expect(n_inv.mul(Fp.from_u64(n)).eql(Fp.one));

    // delta == 5^(2^32) mod p (odd-order subgroup generator).
    var five_pow: Fp = Fp.from_u64(5);
    var sq: u32 = 0;
    while (sq < 32) : (sq += 1) {
        five_pow = five_pow.square();
    }
    try testing.expect(five_pow.eql(delta));
    try testing.expect(!delta.eql(Fp.one));
}

test "query tables and lookup indices are bijective and exact" {
    var col: u8 = 0;
    while (col < fixed_columns) : (col += 1) {
        const q = fixed_query_index(col);
        try testing.expectEqual(col, fixed_queries[q].column);
        try testing.expectEqual(@as(i32, 0), fixed_queries[q].rotation);
    }
    // Check known non-identity fixed query positions.
    try testing.expectEqual(@as(u8, 0), fixed_query_index(3));
    try testing.expectEqual(@as(u8, 1), fixed_query_index(0));
    try testing.expectEqual(@as(u8, 2), fixed_query_index(11));

    var q_idx: u32 = 0;
    while (q_idx < advice_queries.len) : (q_idx += 1) {
        const query = advice_queries[q_idx];
        try testing.expectEqual(@as(u8, @intCast(q_idx)), advice_query_index(
            query.column,
            query.rotation,
        ));
    }

    try testing.expectEqual(@as(u32, 4992), proof_bytes(1));
    try testing.expectEqual(@as(u32, 7264), proof_bytes(2));
    try testing.expectEqual(@as(u32, 150_400), proof_bytes(65));
    try testing.expectEqual(@as(u32, 752_480), proof_bytes(330));
    try testing.expectEqual(@as(u32, 632), max_actions);
    try testing.expectEqual(@as(u32, 1_438_624), proof_bytes(max_actions));
    try testing.expectEqual(@as(u32, 55), proof_point_count(1));
    try testing.expectEqual(@as(u32, 13_937), proof_point_count(max_actions));
}

test "rotate_point respects forward and inverse rotations" {
    const x: Fp = Fp.from_u64(0x1234_5678);
    const rotations = [_]i32{ 0, 1, -1, -6, 6, 11, -11 };
    for (rotations) |rot| {
        const rotated = rotate_point(x, rot);
        const restored = rotate_point(rotated, -rot);
        try testing.expect(restored.eql(x));
    }
    const last_rot = rotate_point(x, last_rotation);
    var expected = x;
    var i: u32 = 0;
    while (i < 6) : (i += 1) {
        expected = expected.mul(omega_inv);
    }
    try testing.expect(last_rot.eql(expected));
}
