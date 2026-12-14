//! Deterministic boundary, stock-policy vector, negative, and seeded property tests for
//! `bp_seeds.zig` against stock Zakura BPv1 §7 / `proposer.rs` invariants.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const profile = @import("../../wire/root.zig").propagation.profile;
const seeds = @import("seeds.zig");

fn make_peer_id(tag: u8) [32]u8 {
    var id = [_]u8{0} ** 32;
    id[0] = tag;
    id[31] = tag ^ 0x5a;
    assert(id[0] == tag);
    assert(id[31] == (tag ^ 0x5a));
    return id;
}

fn check_stock_invariants(plan: *const seeds.Plan, coding: profile.Coding) !void {
    const m: u32 = plan.peer_count;
    const n: u32 = plan.part_count;
    const k: u32 = coding.k;
    const parity: u32 = n - k;
    assert(m <= seeds.max_peers);
    assert(n <= seeds.max_parts);
    if (m == 0 or n == 0) return;

    const expected_cap = @min(parity, (n + m - 1) / m);
    try testing.expectEqual(@as(u8, @intCast(expected_cap)), plan.relay_cap);

    // 1. Per-peer close-20 bounds and stat consistency.
    var p: u32 = 0;
    while (p < m) : (p += 1) {
        const st = plan.peer_stats(p);
        try testing.expect(st.relay <= expected_cap);
        try testing.expect(st.relay <= parity);
        try testing.expect(st.total <= n);
        if (m == 1) {
            try testing.expectEqual(@as(u8, @intCast(parity)), st.relay);
            try testing.expectEqual(@as(u8, @intCast(k)), st.cover);
            try testing.expectEqual(@as(u8, 0), st.direct);
        } else {
            try testing.expect(st.total >= k);
            if (st.relay + st.cover <= k) {
                try testing.expectEqual(@as(u8, @intCast(k)), st.total);
            } else {
                try testing.expectEqual(@as(u8, 0), st.direct);
            }
        }
    }

    // 2. Every part has >= 1 covering seed (.relay or .cover) and <= 1 .relay holder.
    var total_relays: u32 = 0;
    var idx: u32 = 0;
    while (idx < n) : (idx += 1) {
        var relay_cnt: u32 = 0;
        var cover_cnt: u32 = 0;
        p = 0;
        while (p < m) : (p += 1) {
            switch (plan.action(p, idx)) {
                .relay => relay_cnt += 1,
                .cover => cover_cnt += 1,
                .direct, .none => {},
            }
        }
        try testing.expect(relay_cnt <= 1);
        try testing.expect(relay_cnt + cover_cnt >= 1);
        const seed_holders = plan.part_seed_holders(idx);
        try testing.expectEqual(@as(u8, @intCast(relay_cnt + cover_cnt)), seed_holders);
        try testing.expectEqual(relay_cnt == 1, plan.part_relay_holder(idx) != null);
        total_relays += relay_cnt;
    }
    try testing.expectEqual(@min(n, m * expected_cap), total_relays);
    if (m >= 2) try check_single_peer_loss_survival(plan, k);
}

fn check_single_peer_loss_survival(plan: *const seeds.Plan, k: u32) !void {
    const m: u32 = plan.peer_count;
    const n: u32 = plan.part_count;
    assert(m >= 2 and m <= seeds.max_peers);
    assert(k <= n);
    var lost: u32 = 0;
    while (lost < m) : (lost += 1) {
        var covered: u32 = 0;
        var idx: u32 = 0;
        while (idx < n) : (idx += 1) {
            var held_elsewhere = false;
            var p: u32 = 0;
            while (p < m) : (p += 1) {
                if (p == lost) continue;
                const act = plan.action(p, idx);
                if (act == .relay or act == .cover) held_elsewhere = true;
            }
            if (held_elsewhere) covered += 1;
        }
        try testing.expect(covered >= k);
    }
}

test "W2 2MB block fallbacks for 1, 2, 3, 4, and 5 peers match stock policy" {
    const coding = try profile.derive(2_000_000, 100); // k=64, n=86, parity=22
    try testing.expectEqual(@as(u32, 64), coding.k);
    try testing.expectEqual(@as(u32, 86), coding.n);
    const zero_block = [_]u8{0} ** 32;
    const all_peers = [_][32]u8{
        make_peer_id(1),
        make_peer_id(2),
        make_peer_id(3),
        make_peer_id(4),
        make_peer_id(5),
    };

    // m = 1: 22 relay + 64 cover + 0 direct (single peer gets all 86 parts, 22 relay cap).
    const p1 = try seeds.Plan.build(coding, zero_block, all_peers[0..1]);
    try check_stock_invariants(&p1, coding);
    try testing.expectEqual(
        seeds.PeerCounts{ .relay = 22, .cover = 64, .direct = 0, .total = 86 },
        p1.peer_stats(0),
    );

    // m = 2: 22 relay + 42 cover + 0 direct each (both peers hold k=64 for bpv1-67 survival).
    const p2 = try seeds.Plan.build(coding, zero_block, all_peers[0..2]);
    try check_stock_invariants(&p2, coding);
    try testing.expectEqual(
        seeds.PeerCounts{ .relay = 22, .cover = 42, .direct = 0, .total = 64 },
        p2.peer_stats(0),
    );
    try testing.expectEqual(
        seeds.PeerCounts{ .relay = 22, .cover = 42, .direct = 0, .total = 64 },
        p2.peer_stats(1),
    );

    // m = 3: 22 relay each, 20 deal-1 overflow + deal-2 covers, deal-3 fills to k=64;
    // unpushed overflow parts appear FIRST in direct_order (latest push_arrival = MAX).
    const p3 = try seeds.Plan.build(coding, zero_block, all_peers[0..3]);
    try check_stock_invariants(&p3, coding);
    var dir_buf: [seeds.max_parts]u32 = undefined;
    for (0..3) |i| {
        const pi: u32 = @intCast(i);
        const st = p3.peer_stats(pi);
        try testing.expectEqual(@as(u8, 22), st.relay);
        try testing.expect(st.cover > 0);
        try testing.expect(st.direct > 0);
        try testing.expectEqual(@as(u8, 64), st.total);
        const dirs = p3.collect_indices(pi, .direct, &dir_buf);
        try testing.expectEqual(@as(usize, st.direct), dirs.len);
        // First direct copy must be an unpushed (no relay holder) part when peer lacks one.
        try testing.expect(p3.part_relay_holder(dirs[0]) == null);
    }

    // m = 4: all 86 parts are .relay (22, 22, 21, 21), 0 .cover, deal-3 fills to 64.
    const p4 = try seeds.Plan.build(coding, zero_block, all_peers[0..4]);
    try check_stock_invariants(&p4, coding);
    for (0..4) |i| {
        const st = p4.peer_stats(@intCast(i));
        try testing.expectEqual(@as(u8, 0), st.cover);
        try testing.expectEqual(@as(u8, 64), st.total);
    }

    // m = 5: cap = ceil(86 / 5) = 18, all 86 parts .relay (18, 17, 17, 17, 17), 0 .cover.
    const p5 = try seeds.Plan.build(coding, zero_block, all_peers[0..5]);
    try check_stock_invariants(&p5, coding);
    try testing.expectEqual(@as(u8, 18), p5.relay_cap);
    var sum_relays: u32 = 0;
    for (0..5) |i| {
        const st = p5.peer_stats(@intCast(i));
        try testing.expectEqual(@as(u8, 0), st.cover);
        try testing.expectEqual(@as(u8, 64), st.total);
        sum_relays += st.relay;
    }
    try testing.expectEqual(@as(u32, 86), sum_relays);
}

test "exact hand-verified 5000-byte W2 block (k=2, n=3) checks trimmed byte weighting" {
    // body=5000 -> S=4096, k=2, n=3, parity=1; wire_len(0)=4096, wire_len(1)=904, wire_len(2)=4096.
    const coding = try profile.derive(5_000, 2);
    try testing.expectEqual(@as(?u32, 4_096), coding.wire_len(0));
    try testing.expectEqual(@as(?u32, 904), coding.wire_len(1));
    try testing.expectEqual(@as(?u32, 4_096), coding.wire_len(2));
    const zero_block = [_]u8{0} ** 32;
    const peers2 = [_][32]u8{ make_peer_id(10), make_peer_id(20) };

    // With 2 peers:
    // deal-1: part 0 (4096) -> P0 (.relay), part 1 (904) -> P1 (.relay).
    //         Both at cap=1; part 2 (4096) overflow -> P1 (904 < 4096) gets part 2 (.cover).
    // deal-2: losing P1 leaves P0 with 1 < k=2 -> P1's lowest unique part (1) copied to P0.
    const plan = try seeds.Plan.build(coding, zero_block, &peers2);
    try check_stock_invariants(&plan, coding);
    try testing.expectEqual(seeds.Action.relay, plan.action(0, 0));
    try testing.expectEqual(seeds.Action.cover, plan.action(0, 1));
    try testing.expectEqual(seeds.Action.none, plan.action(0, 2));
    try testing.expectEqual(seeds.Action.none, plan.action(1, 0));
    try testing.expectEqual(seeds.Action.relay, plan.action(1, 1));
    try testing.expectEqual(seeds.Action.cover, plan.action(1, 2));
}

test "input-order invariance and deterministic block_id rotation across 5 peers" {
    const coding = try profile.derive(2_000_000, 100);
    const sorted = [_][32]u8{
        make_peer_id(0x10),
        make_peer_id(0x20),
        make_peer_id(0x30),
        make_peer_id(0x40),
        make_peer_id(0x50),
    };
    // Permuted input order: maps new_idx -> sorted_idx via [3, 0, 4, 1, 2].
    const perm = [_]usize{ 3, 0, 4, 1, 2 };
    var shuffled: [5][32]u8 = undefined;
    for (perm, 0..) |orig, i| shuffled[i] = sorted[orig];

    var block = [_]u8{0} ** 32;
    block[0] = 0x37;
    block[1] = 0x12;

    const plan_sorted = try seeds.Plan.build(coding, block, &sorted);
    const plan_shuf = try seeds.Plan.build(coding, block, &shuffled);
    try testing.expectEqual(plan_sorted.rotation, plan_shuf.rotation);

    for (perm, 0..) |orig_idx, shuf_idx| {
        for (0..coding.n) |part| {
            try testing.expectEqual(
                plan_sorted.action(@intCast(orig_idx), @intCast(part)),
                plan_shuf.action(@intCast(shuf_idx), @intCast(part)),
            );
        }
    }

    // Stepping block_id[0] = 0..5 rotates part-0 relay holder across all 5 peers cleanly.
    var saw_leader = [_]bool{false} ** 5;
    for (0..5) |r| {
        var b = [_]u8{0} ** 32;
        b[0] = @intCast(r);
        const plan = try seeds.Plan.build(coding, b, &sorted);
        try testing.expectEqual(@as(u8, @intCast(r)), plan.rotation);
        const leader = plan.part_relay_holder(0).?;
        try testing.expectEqual(@as(u32, @intCast(r)), leader);
        saw_leader[leader] = true;
    }
    for (saw_leader) |seen| try testing.expect(seen);

    // Zero block_id matches rotate_by_block = false bit-for-bit.
    const z_rot = try seeds.Plan.build(coding, [_]u8{0} ** 32, &sorted);
    const no_rot = try seeds.Plan.build_with_options(
        coding,
        block,
        &sorted,
        .{ .rotate_by_block = false },
    );
    for (0..5) |p| {
        for (0..coding.n) |part| {
            try testing.expectEqual(
                z_rot.action(@intCast(p), @intCast(part)),
                no_rot.action(@intCast(p), @intCast(part)),
            );
        }
    }
}

test "options (direct_copies=false, source_first_push=true), empty/zero, and negative rejections" {
    const coding = try profile.derive(200_000, 10); // S=4096, k=49, n=66, parity=17
    const peers = [_][32]u8{
        make_peer_id(1),
        make_peer_id(2),
        make_peer_id(3),
        make_peer_id(4),
    };
    const block = [_]u8{0x02} ++ ([_]u8{0} ** 31);

    // direct_copies = false emits zero .direct actions while keeping .relay and .cover intact.
    const no_dir = try seeds.Plan.build_with_options(
        coding,
        block,
        &peers,
        .{ .direct_copies = false },
    );
    for (0..peers.len) |p| {
        try testing.expectEqual(@as(u8, 0), no_dir.peer_stats(@intCast(p)).direct);
    }
    try testing.expectEqual(seeds.Action.none, no_dir.action(99, 0));
    try testing.expectEqual(seeds.Action.none, no_dir.action(0, 99));

    // source_first_push = true never assigns .relay to parity slots k..n and gives all parity
    // to one peer as .cover (plus any deal-2 copies).
    const sfp = try seeds.Plan.build_with_options(
        coding,
        block,
        &peers,
        .{ .direct_copies = false, .source_first_push = true },
    );
    for (coding.k..coding.n) |idx| {
        try testing.expect(sfp.part_relay_holder(@intCast(idx)) == null);
        try testing.expect(sfp.part_seed_holders(@intCast(idx)) >= 1);
    }

    // Empty body coding and empty peer slice produce valid all-.none plans.
    const empty_coding = try profile.derive(0, 1);
    const empty_body_plan = try seeds.Plan.build(empty_coding, block, &peers);
    try testing.expectEqual(@as(u8, 0), empty_body_plan.part_count);
    try testing.expectEqual(seeds.Action.none, empty_body_plan.action(0, 0));

    const no_peers_plan = try seeds.Plan.build(coding, block, &.{});
    try testing.expectEqual(@as(u8, 0), no_peers_plan.peer_count);
    try testing.expectEqual(seeds.Action.none, no_peers_plan.action(0, 0));

    // Reject duplicate peers, >16 peers, and non-W2 / oversized codings.
    const dup_peers = [_][32]u8{ make_peer_id(7), make_peer_id(9), make_peer_id(7) };
    try testing.expectError(error.DuplicatePeer, seeds.Plan.build(coding, block, &dup_peers));

    var too_many: [17][32]u8 = undefined;
    for (&too_many, 0..) |*id, i| id.* = make_peer_id(@intCast(i + 1));
    try testing.expectError(error.TooManyPeers, seeds.Plan.build(coding, block, &too_many));

    const tiny_coding = try profile.Profile.tiny.derive_coding(200, 3);
    try testing.expectError(error.InvalidCoding, seeds.Plan.build(tiny_coding, block, &peers));
    var bad_coding = coding;
    bad_coding.codec_id = 99;
    try testing.expectError(error.InvalidCoding, seeds.Plan.build(bad_coding, block, &peers));
}

test "seeded randomized property test verifies stock invariants across 1..16 peers and W2 sizes" {
    var prng = std.Random.DefaultPrng.init(0x5345_4544_504c_414e);
    const rand = prng.random();

    var peers: [seeds.max_peers][32]u8 = undefined;
    var buf: [seeds.max_parts]u32 = undefined;

    for (0..32) |_| {
        const body_bytes = rand.intRangeAtMost(u64, 1, 2_000_000);
        const tx_count = rand.intRangeAtMost(u32, 2, 500);
        const coding = try profile.derive(body_bytes, tx_count);

        const m = rand.intRangeAtMost(usize, 1, seeds.max_peers);
        for (0..m) |i| {
            rand.bytes(&peers[i]);
            // Ensure distinctness by tagging byte 0 with unique index.
            peers[i][0] = @intCast(i);
        }
        // Shuffle peer order deterministically.
        for (0..m) |i| {
            const j = rand.intRangeLessThan(usize, i, m);
            std.mem.swap([32]u8, &peers[i], &peers[j]);
        }

        var block_id: [32]u8 = undefined;
        rand.bytes(&block_id);

        var plan: seeds.Plan = undefined;
        try plan.init(coding, block_id, peers[0..m]);
        try check_stock_invariants(&plan, coding);

        // Verify collect_indices matches peer_stats for every action kind.
        for (0..m) |p| {
            const pi: u32 = @intCast(p);
            const st = plan.peer_stats(pi);
            const r_len = plan.collect_indices(pi, .relay, &buf).len;
            const c_len = plan.collect_indices(pi, .cover, &buf).len;
            const d_len = plan.collect_indices(pi, .direct, &buf).len;
            try testing.expectEqual(@as(usize, st.relay), r_len);
            try testing.expectEqual(@as(usize, st.cover), c_len);
            try testing.expectEqual(@as(usize, st.direct), d_len);
        }
    }
}
