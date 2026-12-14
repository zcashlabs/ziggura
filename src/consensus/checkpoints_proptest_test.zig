//! Deterministic property tests for `checkpoints.Window` and checkpoint lookups.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const common = @import("../common/root.zig");
const c = common.codec;
const seed = common.seed;
const rules = @import("../chain/root.zig").rules;
const checkpoints = @import("checkpoints.zig");

const max_checkpoints_in_window: usize = 16;

const ChainFixture = struct {
    base_hash: c.Hash,
    expected_len: u32,
    first_cp: ?u32,
    cp_count: u32,
};

fn pick_base_height(rng: *seed.Random, trial: u32) u32 {
    assert(checkpoints.mainnet_final_height > checkpoints.mainnet_stride_last);
    const max_slots: u32 = checkpoints.mainnet_stride_last / checkpoints.stride + 1;
    const height: u32 = switch (trial % 4) {
        0 => if (trial == 0)
            0
        else if (trial == 4)
            checkpoints.mainnet_stride_last
        else
            rng.below(max_slots) * checkpoints.stride,
        1 => rng.below(checkpoints.mainnet_stride_last),
        2 => blk: {
            const tail_start = checkpoints.mainnet_stride_last - 256;
            const span = checkpoints.mainnet_final_height - tail_start + 1;
            break :blk if (trial == 2)
                checkpoints.mainnet_stride_last
            else
                tail_start + rng.below(span);
        },
        3 => checkpoints.mainnet_final_height + rng.below(257),
        else => unreachable,
    };
    assert(height <= checkpoints.mainnet_final_height + 256);
    return height;
}

fn pick_batch_len(rng: *seed.Random, trial: u32) u32 {
    assert(checkpoints.max_window >= checkpoints.stride);
    const len: u32 = if (trial == 0)
        checkpoints.stride
    else if (trial == 1)
        1
    else if (trial == 2)
        checkpoints.max_window
    else if (rng.below(2) == 0)
        1 + rng.below(checkpoints.stride)
    else
        1 + rng.below(checkpoints.max_window);
    assert(len >= 1 and len <= checkpoints.max_window);
    return len;
}

fn flip_random_bit(rng: *seed.Random, hash: *c.Hash) struct { byte: usize, mask: u8 } {
    const byte: usize = rng.below(32);
    const bit: u3 = @intCast(rng.below(8));
    const mask: u8 = @as(u8, 1) << bit;
    assert(byte < 32);
    assert(mask != 0);
    hash[byte] ^= mask;
    return .{ .byte = byte, .mask = mask };
}

fn build_chain(
    rng: *seed.Random,
    base_height: u32,
    parents: []c.Hash,
    hashes: []c.Hash,
    cp_indices: *[max_checkpoints_in_window]u32,
) ChainFixture {
    assert(parents.len == hashes.len);
    assert(hashes.len >= 1 and hashes.len <= checkpoints.max_window);
    var base_hash: c.Hash = undefined;
    rng.fill(&base_hash);
    var prev = base_hash;
    var expected_len: u32 = 0;
    var first_cp: ?u32 = null;
    var cp_count: u32 = 0;
    for (0..hashes.len) |i| {
        const h = base_height + 1 + @as(u32, @intCast(i));
        parents[i] = prev;
        if (checkpoints.expected(.mainnet, h)) |pinned| {
            hashes[i] = pinned;
            expected_len = @intCast(i + 1);
            if (first_cp == null) first_cp = @intCast(i);
            assert(cp_count < max_checkpoints_in_window);
            cp_indices[cp_count] = @intCast(i);
            cp_count += 1;
        } else {
            rng.fill(&hashes[i]);
        }
        prev = hashes[i];
    }
    return .{
        .base_hash = base_hash,
        .expected_len = expected_len,
        .first_cp = first_cp,
        .cp_count = cp_count,
    };
}

fn verify_prefix_state(
    win: *const checkpoints.Window,
    base_height: u32,
    hashes: []const c.Hash,
    expected_len: u32,
    rng: *seed.Random,
) !void {
    assert(expected_len <= hashes.len);
    assert(win.len == expected_len);
    try testing.expect(!win.covers(.mainnet, base_height));
    try testing.expect(!win.is_authenticated(.mainnet, base_height, hashes[0]));
    for (hashes, 0..) |hash, i| {
        const h = base_height + 1 + @as(u32, @intCast(i));
        if (i < expected_len) {
            try testing.expect(win.covers(.mainnet, h));
            try testing.expect(win.is_authenticated(.mainnet, h, hash));
            var forged = hash;
            _ = flip_random_bit(rng, &forged);
            try testing.expect(!win.is_authenticated(.mainnet, h, forged));
            try testing.expect(!win.covers(.testnet, h));
            try testing.expect(!win.covers(.regtest, h));
            try testing.expect(!win.is_authenticated(.testnet, h, hash));
            try testing.expect(!win.is_authenticated(.regtest, h, hash));
        } else {
            try testing.expect(!win.covers(.mainnet, h));
            try testing.expect(!win.is_authenticated(.mainnet, h, hash));
        }
    }
}

fn verify_unauthenticated(
    win: *const checkpoints.Window,
    base_height: u32,
    hashes: []const c.Hash,
) !void {
    assert(hashes.len >= 1 and hashes.len <= checkpoints.max_window);
    assert(win.len == 0);
    for (hashes, 0..) |hash, i| {
        const h = base_height + 1 + @as(u32, @intCast(i));
        try testing.expect(!win.covers(.mainnet, h));
        try testing.expect(!win.is_authenticated(.mainnet, h, hash));
    }
}

fn verify_negative_cases(
    win: *checkpoints.Window,
    rng: *seed.Random,
    base_height: u32,
    fix: ChainFixture,
    parents: []c.Hash,
    hashes: []c.Hash,
    cp_indices: []const u32,
) !void {
    assert(parents.len == hashes.len);
    assert(cp_indices.len == fix.cp_count);

    // Non-mainnet networks always return 0 and leave the window empty.
    for ([_]rules.Network{ .testnet, .regtest }) |net| {
        const got = try win.authenticate(net, base_height, fix.base_hash, parents, hashes);
        try testing.expectEqual(@as(u32, 0), got);
        try verify_unauthenticated(win, base_height, hashes);
    }

    // Any partial prefix stopping strictly before the first checkpoint returns 0.
    if (fix.first_cp) |first| {
        if (first > 0) {
            const cut: usize = 1 + rng.below(first);
            const got = try win.authenticate(
                .mainnet,
                base_height,
                fix.base_hash,
                parents[0..cut],
                hashes[0..cut],
            );
            try testing.expectEqual(@as(u32, 0), got);
            try verify_unauthenticated(win, base_height, hashes[0..cut]);
        }
    }

    // Any single-bit mutation in a parent link within the anchored span returns 0.
    if (fix.expected_len > 0) {
        const idx: usize = rng.below(fix.expected_len);
        const flip = flip_random_bit(rng, &parents[idx]);
        const got = try win.authenticate(.mainnet, base_height, fix.base_hash, parents, hashes);
        try testing.expectEqual(@as(u32, 0), got);
        try verify_unauthenticated(win, base_height, hashes);
        parents[idx][flip.byte] ^= flip.mask;
    }

    // Any single-bit mutation in a checkpointed hash fails closed with CheckpointMismatch.
    if (cp_indices.len > 0) {
        const cp_slot = cp_indices[rng.below(@intCast(cp_indices.len))];
        const flip = flip_random_bit(rng, &hashes[cp_slot]);
        try testing.expectError(
            error.CheckpointMismatch,
            win.authenticate(.mainnet, base_height, fix.base_hash, parents, hashes),
        );
        try verify_unauthenticated(win, base_height, hashes);
        for ([_]rules.Network{ .testnet, .regtest }) |net| {
            const got = try win.authenticate(net, base_height, fix.base_hash, parents, hashes);
            try testing.expectEqual(@as(u32, 0), got);
        }
        hashes[cp_slot][flip.byte] ^= flip.mask;
    }
}

test "proptest: checkpoints Window authenticates prefixes and rejects partial or tampered chains" {
    var rng = seed.Random{ .state = 0xc4ec_7012_5ee0_0001 };
    var parents: [checkpoints.max_window]c.Hash = undefined;
    var hashes: [checkpoints.max_window]c.Hash = undefined;
    var cp_indices: [max_checkpoints_in_window]u32 = undefined;
    var win = checkpoints.Window{};

    var anchored_cases: u32 = 0;
    var unanchored_cases: u32 = 0;
    for (0..256) |t| {
        const trial: u32 = @intCast(t);
        const base_height = pick_base_height(&rng, trial);
        const len = pick_batch_len(&rng, trial);
        const p_slice = parents[0..len];
        const h_slice = hashes[0..len];
        const fix = build_chain(&rng, base_height, p_slice, h_slice, &cp_indices);

        const got = try win.authenticate(.mainnet, base_height, fix.base_hash, p_slice, h_slice);
        try testing.expectEqual(fix.expected_len, got);
        try verify_prefix_state(&win, base_height, h_slice, fix.expected_len, &rng);
        if (fix.expected_len > 0) {
            anchored_cases += 1;
        } else {
            unanchored_cases += 1;
        }

        try verify_negative_cases(
            &win,
            &rng,
            base_height,
            fix,
            p_slice,
            h_slice,
            cp_indices[0..fix.cp_count],
        );
    }
    try testing.expect(anchored_cases >= 96);
    try testing.expect(unanchored_cases >= 64);
}

test "proptest: checkpoints final tail, past-final heights, and lookup invariants" {
    var rng = seed.Random{ .state = 0xc4ec_7012_5ee0_0002 };
    var parents: [checkpoints.max_window]c.Hash = undefined;
    var hashes: [checkpoints.max_window]c.Hash = undefined;
    var cp_indices: [max_checkpoints_in_window]u32 = undefined;
    var win = checkpoints.Window{};

    const tail_len = checkpoints.mainnet_final_height - checkpoints.mainnet_stride_last;
    for (0..128) |t| {
        const trial: u32 = @intCast(t);
        const base_height = checkpoints.mainnet_stride_last + rng.below(tail_len + 64);
        const len: u32 = 1 + rng.below(256);
        const p_slice = parents[0..len];
        const h_slice = hashes[0..len];
        const fix = build_chain(&rng, base_height, p_slice, h_slice, &cp_indices);

        const got = try win.authenticate(.mainnet, base_height, fix.base_hash, p_slice, h_slice);
        if (base_height < checkpoints.mainnet_final_height and
            base_height + len >= checkpoints.mainnet_final_height)
        {
            try testing.expectEqual(checkpoints.mainnet_final_height - base_height, got);
        } else {
            try testing.expectEqual(@as(u32, 0), got);
        }
        try verify_prefix_state(&win, base_height, h_slice, got, &rng);

        // Lookup invariants for random heights across mainnet and non-mainnet.
        const probe = rng.below(checkpoints.mainnet_final_height + 512);
        const below = checkpoints.last_at_or_below(.mainnet, probe);
        try testing.expect(below <= probe);
        try testing.expect(checkpoints.expected(.mainnet, below) != null);
        try testing.expectEqual(@as(u32, 0), checkpoints.last_at_or_below(.testnet, probe));
        try testing.expectEqual(@as(u32, 0), checkpoints.last_at_or_below(.regtest, probe));
        if (checkpoints.expected(.mainnet, probe)) |pinned| {
            try checkpoints.check(.mainnet, probe, pinned);
            var mutated = pinned;
            _ = flip_random_bit(&rng, &mutated);
            try testing.expectError(
                error.CheckpointMismatch,
                checkpoints.check(.mainnet, probe, mutated),
            );
            try checkpoints.check(.testnet, probe, mutated);
            try checkpoints.check(.regtest, probe, mutated);
        }
        _ = trial;
    }
}
