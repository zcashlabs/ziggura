//! Deterministic tests for the pure P2P v2 range IBD scheduler and external hash matching.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const v2 = @import("../../wire/root.zig").v2;
const exchange = @import("../v2/exchange/root.zig");
const t = @import("types.zig");
const sched = @import("v2_scheduler.zig");

fn make_regtest_block(
    parent: c.Hash,
    height: u32,
    dst: []u8,
) struct { raw: []const u8, hash: c.Hash } {
    assert(dst.len >= 256);
    var w = c.Writer{ .bytes = dst };
    w.int(u32, 4) catch unreachable;
    w.put(&parent) catch unreachable;
    var merkle = c.zero;
    std.mem.writeInt(u32, merkle[0..4], height, .little);
    w.put(&merkle) catch unreachable;
    w.put(&c.zero) catch unreachable;
    w.int(u32, 1_700_000_000 + height * 75) catch unreachable;
    w.int(u32, 0x2007_ffff) catch unreachable;
    w.put(&c.zero) catch unreachable;
    w.compact(36) catch unreachable;
    var sol: [36]u8 = @splat(0);
    std.mem.writeInt(u32, sol[0..4], height, .little);
    w.put(&sol) catch unreachable;
    const hdr_len = w.pos;
    assert(hdr_len == 177);
    const hash = c.sha256d(dst[0..hdr_len]);
    w.compact(1) catch unreachable;
    w.put(&[_]u8{0} ** 10) catch unreachable;
    return .{ .raw = dst[0..w.pos], .hash = hash };
}

fn make_header_page(
    sub_id: u64,
    target_hash: c.Hash,
    anc_h: u32,
    anc_hash: c.Hash,
    blocks_buf: []const [256]u8,
    count: u32,
    reaches_target: bool,
    scratch: []u8,
    sizes: []u32,
) exchange.HeadersPageEvent {
    assert(count >= 1 and scratch.len >= count * 177 and sizes.len >= count);
    var last_hash = anc_hash;
    for (0..count) |i| {
        const h = anc_h + 1 + @as(u32, @intCast(i));
        const hdr = blocks_buf[h][0..177];
        @memcpy(scratch[i * 177 .. (i + 1) * 177], hdr);
        sizes[i] = 178;
        last_hash = c.sha256d(hdr);
    }
    const page = v2.header_sync.HeadersPage{
        .subscription_id = sub_id,
        .initial_target_tip_hash = target_hash,
        .common_ancestor_height = anc_h,
        .common_ancestor_hash = anc_hash,
        .reaches_initial_target = reaches_target,
        .tree_aux_schema = .none,
        .count = count,
        .header_bytes = 177,
        .headers_section = scratch[0 .. count * 177],
        .body_sizes_section = &.{},
        .tree_aux_section = &.{},
    };
    return .{
        .subscription_id = sub_id,
        .first_height = anc_h + 1,
        .last_height = anc_h + count,
        .count = count,
        .payload_len = count * 177 + 86,
        .last_hash = last_hash,
        .reaches_initial_target = reaches_target,
        .page = page,
    };
}

fn ready_v2_peer(
    eng: *sched.V2Engine,
    slot: u8,
    tip_h: u32,
    tip_hash: c.Hash,
    max_blk: u32,
    now_ms: u64,
) void {
    eng.activate_peer(slot, now_ms);
    eng.on_header_status(slot, .{
        .work_anchor_height = 0,
        .work_anchor_hash = eng.genesis_hash,
        .selected_tip_height = tip_h,
        .selected_tip_hash = tip_hash,
        .suffix_cumulative_work = @splat(0),
        .oldest_retained_height = 0,
        .max_headers_per_response = 64,
        .max_subscriptions = 1,
        .max_message_bytes = 1_000_000,
        .tree_aux_schema_mask = 0,
    }, now_ms);
    eng.on_block_status(slot, .{
        .servable_low = 0,
        .servable_high = tip_h,
        .tip_hash = tip_hash,
        .max_blocks_per_response = max_blk,
        .max_inflight_requests = 8,
        .max_response_bytes = 8 * 1024 * 1024,
    }, now_ms);
    assert(eng.peers[slot].is_ready());
}

test "p2p/ibd/v2: multi-peer range pipelining, stall hedging, disconnect, and quarantine" {
    const eng = try testing.allocator.create(sched.V2Engine);
    defer testing.allocator.destroy(eng);
    var arena_val = try t.Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    const total: u32 = 200;
    const blocks_buf = try testing.allocator.alloc([256]u8, total + 1);
    defer testing.allocator.free(blocks_buf);
    var hashes: [total + 1]c.Hash = undefined;
    var lens: [total + 1]usize = undefined;
    hashes[0] = c.sha256d("genesis-v2-ibd-test");
    for (1..total + 1) |h| {
        const built = make_regtest_block(hashes[h - 1], @intCast(h), &blocks_buf[h]);
        hashes[h] = built.hash;
        lens[h] = built.raw.len;
    }

    eng.init(.regtest, 0, hashes[0], hashes[0], total, arena);
    ready_v2_peer(eng, 0, total, hashes[total], 32, 100);
    ready_v2_peer(eng, 1, total, hashes[total], 32, 100);
    ready_v2_peer(eng, 2, total, hashes[total], 32, 100);
    try testing.expectEqual(@as(u8, 3), eng.ready_peer_count);

    // Stream headers in two pages of 100.
    const act1 = eng.poll_header_action(0, 120, false, false);
    try testing.expect(act1 == .open);
    const sub_id = act1.open.sub_id;

    const hdr_scratch = try testing.allocator.alloc(u8, 100 * 177);
    defer testing.allocator.free(hdr_scratch);
    var sizes: [100]u32 = undefined;
    const pg1 = make_header_page(
        sub_id,
        hashes[total],
        0,
        hashes[0],
        blocks_buf,
        100,
        false,
        hdr_scratch,
        &sizes,
    );
    try testing.expect(eng.on_headers_page(0, &pg1, 150));
    try testing.expectEqual(@as(u32, 100), eng.discovered_height);

    const pg2 = make_header_page(
        sub_id,
        hashes[total],
        100,
        hashes[100],
        blocks_buf,
        100,
        true,
        hdr_scratch,
        &sizes,
    );
    try testing.expect(eng.on_headers_page(0, &pg2, 180));
    try testing.expectEqual(@as(u32, total), eng.discovered_height);
    const close_act = eng.poll_header_action(0, 190, false, true);
    try testing.expect(close_act == .close);

    // Assign ranges across peers; stall first range on its owner and verify hedge.
    const r0 = eng.next_range_assignment(200) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 1), r0.start_height);
    try testing.expectEqual(@as(u32, 32), r0.count);

    const hedge = eng.next_range_assignment(200 + sched.hedge_stall_ms + 50) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 1), hedge.start_height);
    try testing.expect(hedge.slot != r0.slot);
    try testing.expectEqual(@as(u64, 1), eng.stats.hedges_issued);
    // Spec 05 §6.3: floor-watchdog revokes exclusively (no dual-peer ownership).
    try testing.expectEqual(hedge.slot, eng.window[1 & t.window_mask].primary_peer);
    try testing.expectEqual(t.no_peer, eng.window[1 & t.window_mask].hedge_peer);

    // Late body from revoked peer r0.slot is dropped cleanly without faulting or buffering.
    const late_cand = exchange.CandidateBlock{
        .height = 1,
        .header_hash = hashes[1],
        .parent_hash = hashes[0],
        .bytes = blocks_buf[1][0..lens[1]],
    };
    try testing.expect(eng.on_candidate_block(r0.slot, &late_cand, 1_800, arena));
    try testing.expectEqual(t.SlotState.assigned, eng.window[1 & t.window_mask].state);

    // Disconnect r0.slot mid-range; hedge.slot delivers heights 1..32 cleanly.
    eng.on_disconnect(r0.slot, 2_000);
    for (1..33) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const cand = exchange.CandidateBlock{
            .height = h,
            .header_hash = hashes[h],
            .parent_hash = hashes[h - 1],
            .bytes = blocks_buf[h][0..lens[h]],
        };
        try testing.expect(eng.on_candidate_block(hedge.slot, &cand, 2_050, arena));
    }
    eng.on_blocks_done(hedge.slot, .{ .start_height = 1, .count = 32 }, 2_060);

    // Reject a lying block with wrong header hash (fail-closed).
    const bogus = exchange.CandidateBlock{
        .height = 33,
        .header_hash = hashes[1],
        .parent_hash = hashes[32],
        .bytes = blocks_buf[33][0..lens[33]],
    };
    try testing.expect(!eng.on_candidate_block(hedge.slot, &bogus, 2_070, arena));

    // Deliver remaining heights 33..200 via assigned ranges and commit 160 + 40.
    var cur_ms: u64 = 2_100;
    for (0..32) |_| {
        const a = eng.next_range_assignment(cur_ms) orelse break;
        for (0..a.count) |i| {
            const h = a.start_height + @as(u32, @intCast(i));
            const cand = exchange.CandidateBlock{
                .height = h,
                .header_hash = hashes[h],
                .parent_hash = hashes[h - 1],
                .bytes = blocks_buf[h][0..lens[h]],
            };
            try testing.expect(eng.on_candidate_block(a.slot, &cand, cur_ms + 5, arena));
        }
        eng.on_blocks_done(
            a.slot,
            .{ .start_height = a.start_height, .count = a.count },
            cur_ms + 10,
        );
        cur_ms += 20;
    }

    try testing.expectEqual(@as(u32, 160), eng.ready_group_len(cur_ms));
    eng.mark_committed(160, hashes[160], cur_ms);
    try testing.expectEqual(@as(u32, 40), eng.ready_group_len(cur_ms + 10));
    eng.mark_committed(40, hashes[200], cur_ms + 10);
    try testing.expect(eng.is_complete());
}

test "p2p/ibd/v2: Stream 6 interleaved multi-range disambiguation via ExpectedHashes" {
    var arena_val = try t.Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    var blocks_buf: [5][256]u8 = undefined;
    var hashes: [5]c.Hash = undefined;
    var lens: [5]usize = undefined;
    hashes[0] = c.sha256d("genesis-interleave");
    arena.hashes[0] = hashes[0];
    for (1..5) |h| {
        const built = make_regtest_block(hashes[h - 1], @intCast(h), &blocks_buf[h]);
        hashes[h] = built.hash;
        lens[h] = built.raw.len;
        arena.hashes[h] = hashes[h];
    }

    var bs = exchange.block_sync.BlockSyncState.init(.regtest, 64 * 1024);
    bs.peer_status = .{
        .servable_low = 0,
        .servable_high = 10,
        .tip_hash = hashes[4],
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 1024 * 1024,
    };
    bs.expected_hashes = .{
        .hashes = arena.hashes,
        .mask = t.hash_queue_mask,
        .min_height = 0,
        .max_height = 4,
    };
    try bs.request_range(1, 2);
    try bs.request_range(3, 2);
    var out: [256]u8 = undefined;
    _ = try bs.poll_outbound(null, &out); // GetBlocks(1, 2)
    _ = try bs.poll_outbound(null, &out); // GetBlocks(3, 2)

    // Deliver block 3 BEFORE block 1 (interleaved out-of-order across active ranges).
    var frame3: [512]u8 = undefined;
    const f3 = try v2.block_sync.encode_frame(
        &frame3,
        &.{ .block = blocks_buf[3][0..lens[3]] },
        64 * 1024,
    );
    const ev3 = try bs.on_frame(f3, null, 64 * 1024);
    try testing.expectEqual(@as(u32, 3), ev3.candidate_block.height);

    var frame1: [512]u8 = undefined;
    const f1 = try v2.block_sync.encode_frame(
        &frame1,
        &.{ .block = blocks_buf[1][0..lens[1]] },
        64 * 1024,
    );
    const ev1 = try bs.on_frame(f1, null, 64 * 1024);
    try testing.expectEqual(@as(u32, 1), ev1.candidate_block.height);
}

test "p2p/ibd/v2: RangeUnavailable non-fault reassignment and quarantine_bad_block" {
    const eng = try testing.allocator.create(sched.V2Engine);
    defer testing.allocator.destroy(eng);
    var arena_val = try t.Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    var blocks_buf: [5][256]u8 = undefined;
    var hashes: [5]c.Hash = undefined;
    var lens: [5]usize = undefined;
    hashes[0] = c.sha256d("genesis-quarantine");
    for (1..5) |h| {
        const built = make_regtest_block(hashes[h - 1], @intCast(h), &blocks_buf[h]);
        hashes[h] = built.hash;
        lens[h] = built.raw.len;
    }

    eng.init(.regtest, 0, hashes[0], hashes[0], 4, arena);
    ready_v2_peer(eng, 0, 4, hashes[4], 4, 100);
    ready_v2_peer(eng, 1, 4, hashes[4], 4, 100);
    for (1..5) |h| arena.hashes[h] = hashes[h];
    eng.discovered_height = 4;
    eng.fill_window();

    // Spec 05 §4.5 rule 4: RangeUnavailable is non-fault (0 strikes, keep=true) and
    // reassigns the range to another peer first.
    const first = eng.next_range_assignment(200) orelse return error.TestUnexpectedResult;
    const keep_first = eng.on_range_unavailable(
        first.slot,
        .{ .start_height = first.start_height, .count = first.count },
        205,
    );
    try testing.expect(keep_first);
    try testing.expectEqual(@as(u8, 0), eng.peers[first.slot].strikes);
    const second = eng.next_range_assignment(210) orelse return error.TestUnexpectedResult;
    try testing.expect(second.slot != first.slot);
    try testing.expect(eng.on_range_unavailable(
        second.slot,
        .{ .start_height = second.start_height, .count = second.count },
        215,
    ));
    eng.on_disconnect(1, 220);

    // Repeated sole-peer RangeUnavailable still triggers rollback_discovered without strikes.
    for (0..t.max_notfound_rollbacks) |attempt| {
        const a = eng.next_range_assignment(300 + attempt * 10) orelse break;
        const keep = eng.on_range_unavailable(
            a.slot,
            .{ .start_height = a.start_height, .count = a.count },
            305 + attempt * 10,
        );
        try testing.expect(keep);
        try testing.expectEqual(@as(u8, 0), eng.peers[a.slot].strikes);
    }

    try testing.expectEqual(@as(u32, 0), eng.discovered_height);

    // Re-activate peer 1, deliver 1..4, quarantine height 3 -> bans peer 1 & rolls back to 2.
    eng.on_disconnect(0, 490);
    ready_v2_peer(eng, 1, 4, hashes[4], 4, 500);
    for (1..5) |h| arena.hashes[h] = hashes[h];
    eng.discovered_height = 4;
    eng.fill_window();
    const a = eng.next_range_assignment(510) orelse return error.TestUnexpectedResult;
    for (0..a.count) |i| {
        const h = a.start_height + @as(u32, @intCast(i));
        const cand = exchange.CandidateBlock{
            .height = h,
            .header_hash = hashes[h],
            .parent_hash = hashes[h - 1],
            .bytes = blocks_buf[h][0..lens[h]],
        };
        try testing.expect(eng.on_candidate_block(1, &cand, 520, arena));
    }
    const banned = eng.quarantine_bad_block(3, 600);
    try testing.expectEqual(@as(?u8, 1), banned);
    try testing.expectEqual(@as(u32, 2), eng.discovered_height);
    try testing.expectEqual(@as(u64, 1), eng.stats.bans);
}

test "p2p/ibd/v2: atomic header reject, head recovery on full buffer, and clean sub close" {
    const eng = try testing.allocator.create(sched.V2Engine);
    defer testing.allocator.destroy(eng);
    var arena_val = try t.Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    var blocks_buf: [5][256]u8 = undefined;
    var hashes: [5]c.Hash = undefined;
    hashes[0] = c.sha256d("genesis-v2-invariants");
    for (1..5) |h| {
        const built = make_regtest_block(hashes[h - 1], @intCast(h), &blocks_buf[h]);
        hashes[h] = built.hash;
    }

    eng.init(.regtest, 0, hashes[0], hashes[0], null, arena);
    ready_v2_peer(eng, 0, 4, hashes[4], 4, 100);
    const open_act = eng.poll_header_action(0, 110, false, false);
    try testing.expect(open_act == .open);
    const sub_id = open_act.open.sub_id;

    // F-160: forged reaches_initial_target before target height must fail closed.
    var scratch: [4 * 177]u8 = undefined;
    var sizes: [4]u32 = undefined;
    const forged = make_header_page(
        sub_id,
        hashes[4],
        0,
        hashes[0],
        &blocks_buf,
        2,
        true,
        &scratch,
        &sizes,
    );
    try testing.expect(!eng.on_headers_page(0, &forged, 120));
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);

    // F-152: mid-page broken parent must not mutate discovered_height or hashes.
    var bad_blocks = blocks_buf;
    bad_blocks[2][8] ^= 0xff;
    const bad_pg = make_header_page(
        sub_id,
        hashes[4],
        0,
        hashes[0],
        &bad_blocks,
        2,
        false,
        &scratch,
        &sizes,
    );
    try testing.expect(!eng.on_headers_page(0, &bad_pg, 130));
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);

    // Valid page succeeds, then F-157: head-of-line still assigns when buffer is full.
    const good_pg = make_header_page(
        sub_id,
        hashes[4],
        0,
        hashes[0],
        &blocks_buf,
        4,
        true,
        &scratch,
        &sizes,
    );
    try testing.expect(eng.on_headers_page(0, &good_pg, 140));
    eng.buffered_bytes = t.max_buffered_bytes;
    const head_assign = eng.next_range_assignment(150) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 1), head_assign.start_height);

    // F-159: repeated Status frames must not mask a stalled block range.
    eng.on_block_status(0, .{
        .servable_low = 0,
        .servable_high = 4,
        .tip_hash = hashes[4],
        .max_blocks_per_response = 4,
        .max_inflight_requests = 8,
        .max_response_bytes = 8 * 1024 * 1024,
    }, 150 + sched.peer_stall_ms - 10);
    try testing.expectEqual(@as(?u8, 0), eng.tick(150 + sched.peer_stall_ms));

    // F-162: close emits .close, sets sub_closing, and clears cleanly on outcome.
    const close_act = eng.poll_header_action(0, 160, false, true);
    try testing.expect(close_act == .close);
    try testing.expect(eng.peers[0].sub_closing);
    eng.on_headers_outcome(0, 170);
    try testing.expect(!eng.peers[0].sub_closing);
}
