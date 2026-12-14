//! Deterministic differential property tests for Sapling and Orchard
//! `Builder` + `Tree.append_summary` against sequential `Tree.append`.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const seed = @import("../../common/root.zig").seed;
const pallas = @import("../../crypto/root.zig").pallas;
const sapling = @import("sapling.zig");
const orchard = @import("orchard.zig");

const max_batch_leaves: u32 = 130;

fn canonical_leaf(rng: *seed.Random) [32]u8 {
    var leaf: [32]u8 = undefined;
    rng.fill(&leaf);
    // Clear top nibble so the value is strictly below both Jubjub Fq and Pallas Fp moduli.
    leaf[31] &= 0x0f;
    assert((leaf[31] & 0xf0) == 0);
    assert(leaf.len == 32);
    return leaf;
}

fn pick_batch_size(rng: *seed.Random, step: u32) u32 {
    assert(max_batch_leaves == 130);
    const edges = [_]u32{ 0, 1, 2, 63, 64, 65, 128, 130 };
    const size: u32 = if (rng.below(4) == 0)
        edges[(step + rng.below(edges.len)) % edges.len]
    else
        rng.below(max_batch_leaves + 1);
    assert(size <= max_batch_leaves);
    return size;
}

fn assert_sapling_parity(seq: *const sapling.Tree, bat: *const sapling.Tree) !void {
    assert(seq.size() <= sapling.max_leaves);
    assert(bat.size() <= sapling.max_leaves);
    try testing.expectEqual(seq.size(), bat.size());
    try testing.expect(std.meta.eql(seq.*, bat.*));
    try testing.expectEqualSlices(u8, &seq.root(), &bat.root());
    var seq_buf: [sapling.legacy_max_bytes]u8 = undefined;
    var bat_buf: [sapling.legacy_max_bytes]u8 = undefined;
    const seq_enc = try seq.to_legacy(&seq_buf);
    const bat_enc = try bat.to_legacy(&bat_buf);
    try testing.expectEqualSlices(u8, seq_enc, bat_enc);
}

fn assert_orchard_parity(seq: *const orchard.Tree, bat: *const orchard.Tree) !void {
    assert(seq.size() <= orchard.max_leaves);
    assert(bat.size() <= orchard.max_leaves);
    try testing.expectEqual(seq.size(), bat.size());
    try testing.expect(std.meta.eql(seq.*, bat.*));
    try testing.expectEqualSlices(u8, &seq.root(), &bat.root());
    for (0..orchard.depth + 1) |d| {
        const s_bytes = seq.peaks[d].to_bytes();
        const b_bytes = bat.peaks[d].to_bytes();
        try testing.expectEqualSlices(u8, &s_bytes, &b_bytes);
    }
}

fn seed_sapling_tree(rng: *seed.Random, start_at: u64) sapling.Tree {
    assert(start_at > 0 and start_at < sapling.max_leaves);
    var tree = sapling.Tree.init();
    tree.leaf_count = start_at;
    tree.left = canonical_leaf(rng);
    if ((start_at & 1) == 0) {
        tree.right = canonical_leaf(rng);
    }
    const pmask: u32 = @intCast((start_at - 1) >> 1);
    for (0..sapling.depth - 1) |d| {
        if ((pmask & (@as(u32, 1) << @intCast(d))) != 0) {
            tree.parents[d] = canonical_leaf(rng);
        }
    }
    assert(tree.size() == start_at);
    return tree;
}

fn seed_orchard_tree(rng: *seed.Random, start_at: u64) !orchard.Tree {
    assert(start_at > 0 and start_at < orchard.max_leaves);
    var tree = orchard.Tree.init();
    tree.count = start_at;
    for (0..orchard.depth) |d| {
        if (((start_at >> @intCast(d)) & 1) == 1) {
            tree.peaks[d] = try pallas.Fp.from_bytes(canonical_leaf(rng));
        }
    }
    assert(tree.size() == start_at);
    return tree;
}

fn pick_boundary_start(rng: *seed.Random, trial: u32, subtree_leaves: u64) u64 {
    assert(subtree_leaves == 65_536);
    const k: u64 = switch (trial % 4) {
        0 => 1,
        1 => 2,
        2 => 1 + (trial / 4) % 2,
        3 => 1 + rng.below(16),
        else => unreachable,
    };
    const critical = [_]u64{ 1, 2, 3, 63, 64, 65, 127, 128 };
    const delta: u64 = if ((trial & 1) == 0)
        critical[(trial / 2) % critical.len]
    else
        1 + rng.below(max_batch_leaves);
    assert(delta >= 1 and delta <= max_batch_leaves);
    return k * subtree_leaves - delta;
}

fn step_sapling_boundary(
    rng: *seed.Random,
    seq: *sapling.Tree,
    bat: *sapling.Tree,
    count: u32,
) !bool {
    assert(seq.size() == bat.size());
    assert(count <= max_batch_leaves);
    var builder = sapling.Builder.init(bat.size());
    var exp_comp: ?[32]u8 = null;
    for (0..count) |_| {
        const cm = canonical_leaf(rng);
        if (try seq.append_tracking(cm)) |r| {
            try testing.expect(exp_comp == null);
            exp_comp = r;
        }
        try builder.push(cm);
    }
    const summary = builder.finish();
    const got_comp = try bat.append_summary(&summary);
    try testing.expectEqual(exp_comp, got_comp);
    try assert_sapling_parity(seq, bat);
    return got_comp != null;
}

fn step_orchard_boundary(
    rng: *seed.Random,
    seq: *orchard.Tree,
    bat: *orchard.Tree,
    count: u32,
) !bool {
    assert(seq.size() == bat.size());
    assert(count <= max_batch_leaves);
    var builder = orchard.Builder.init(bat.size());
    var exp_comp: ?[32]u8 = null;
    for (0..count) |_| {
        const cm = canonical_leaf(rng);
        if (try seq.append_tracking(cm)) |r| {
            try testing.expect(exp_comp == null);
            exp_comp = r;
        }
        try builder.push(cm);
    }
    const summary = builder.finish();
    const got_comp = try bat.append_summary(&summary);
    try testing.expectEqual(exp_comp, got_comp);
    try assert_orchard_parity(seq, bat);
    return got_comp != null;
}

test "proptest: Sapling Builder and append_summary match sequential append across 64 seeds" {
    for (0..64) |s| {
        var rng = seed.Random{ .state = 0x5a70_11c9_0000_0001 +% @as(u64, s) };
        var seq = sapling.Tree.init();
        var bat = sapling.Tree.init();
        const batches: u32 = 4 + rng.below(5);
        for (0..batches) |step| {
            const count = pick_batch_size(&rng, @intCast(step));
            var builder = sapling.Builder.init(bat.size());
            for (0..count) |_| {
                const cm = canonical_leaf(&rng);
                try seq.append(cm);
                try builder.push(cm);
            }
            const summary = builder.finish();
            const comp = try bat.append_summary(&summary);
            try testing.expectEqual(@as(?[32]u8, null), comp);
            try assert_sapling_parity(&seq, &bat);
        }
    }
}

test "proptest: Orchard Builder and append_summary match sequential append across 64 seeds" {
    for (0..64) |s| {
        var rng = seed.Random{ .state = 0x0c4a_12d9_0000_0001 +% @as(u64, s) };
        var seq = orchard.Tree.init();
        var bat = orchard.Tree.init();
        const batches: u32 = 4 + rng.below(5);
        for (0..batches) |step| {
            const count = pick_batch_size(&rng, @intCast(step));
            var builder = orchard.Builder.init(bat.size());
            for (0..count) |_| {
                const cm = canonical_leaf(&rng);
                try seq.append(cm);
                try builder.push(cm);
            }
            const summary = builder.finish();
            const comp = try bat.append_summary(&summary);
            try testing.expectEqual(@as(?[32]u8, null), comp);
            try assert_orchard_parity(&seq, &bat);
        }
    }
}

test "proptest: Sapling summaries match sequential append across 65536 subtree boundaries" {
    var rng = seed.Random{ .state = 0x5a70_6553_6000_0001 };
    var crossings: u32 = 0;
    for (0..64) |t| {
        const trial: u32 = @intCast(t);
        const start_at = pick_boundary_start(&rng, trial, sapling.subtree_leaves);
        const boundary = ((start_at / sapling.subtree_leaves) + 1) * sapling.subtree_leaves;
        var seq = seed_sapling_tree(&rng, start_at);
        var bat = seq;
        var crossed = false;
        for (0..5) |step| {
            const rem: u64 = if (seq.size() < boundary) boundary - seq.size() else 0;
            const count: u32 = if (step == 2 and rem > 0 and rem <= max_batch_leaves)
                @intCast(@min(max_batch_leaves, rem + rng.below(32)))
            else
                pick_batch_size(&rng, @intCast(step));
            if (try step_sapling_boundary(&rng, &seq, &bat, count)) {
                crossed = true;
                crossings += 1;
            }
        }
        try testing.expect(crossed);
        try testing.expect(seq.size() >= boundary);
    }
    try testing.expectEqual(@as(u32, 64), crossings);
}

test "proptest: Orchard summaries match sequential append across 65536 subtree boundaries" {
    var rng = seed.Random{ .state = 0x0c4a_6553_6000_0001 };
    var crossings: u32 = 0;
    for (0..64) |t| {
        const trial: u32 = @intCast(t);
        const start_at = pick_boundary_start(&rng, trial, orchard.subtree_leaves);
        const boundary = ((start_at / orchard.subtree_leaves) + 1) * orchard.subtree_leaves;
        var seq = try seed_orchard_tree(&rng, start_at);
        var bat = seq;
        var crossed = false;
        for (0..5) |step| {
            const rem: u64 = if (seq.size() < boundary) boundary - seq.size() else 0;
            const count: u32 = if (step == 2 and rem > 0 and rem <= max_batch_leaves)
                @intCast(@min(max_batch_leaves, rem + rng.below(32)))
            else
                pick_batch_size(&rng, @intCast(step));
            if (try step_orchard_boundary(&rng, &seq, &bat, count)) {
                crossed = true;
                crossings += 1;
            }
        }
        try testing.expect(crossed);
        try testing.expect(seq.size() >= boundary);
    }
    try testing.expectEqual(@as(u32, 64), crossings);
}
