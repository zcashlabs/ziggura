//! TigerStyle pipelined multi-peer Initial Block Download (IBD) state machine.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("../legacy/peer.zig");

pub const types = @import("types.zig");
pub const scheduler = @import("scheduler.zig");
pub const v2_scheduler = @import("v2_scheduler.zig");

pub const Arena = types.Arena;
pub const Engine = scheduler.Engine;
pub const V2Engine = v2_scheduler.V2Engine;
pub const FrameEffect = types.FrameEffect;
pub const GroupSource = types.GroupSource;
pub const Stats = types.Stats;
pub const max_peers = types.max_peers;
pub const window_size = types.window_size;
pub const group_max = types.group_max;

test {
    _ = @import("v2_scheduler_test.zig");
}

fn make_synthetic_block(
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
    // Regtest solution length = 36 bytes (177-byte header).
    w.compact(36) catch unreachable;
    var sol: [36]u8 = @splat(0);
    std.mem.writeInt(u32, sol[0..4], height, .little);
    w.put(&sol) catch unreachable;
    const hdr_len = w.pos;
    assert(hdr_len == 177);
    const hash = c.sha256d(dst[0..hdr_len]);
    w.compact(0) catch unreachable;
    return .{ .raw = dst[0..w.pos], .hash = hash };
}

fn make_frame(cmd: []const u8, payload: []const u8) wire.Frame {
    assert(cmd.len > 0 and cmd.len <= wire.command_bytes);
    return .{
        .command = cmd,
        .payload = payload,
        .consumed = @intCast(wire.header_bytes + payload.len),
    };
}

fn handshake_peer(eng: *Engine, slot: u8, remote_height: u32, now_ms: u64, arena: *Arena) !void {
    var out: [512]u8 = undefined;
    const addr = wire.NetAddr.ipv4(wire.service_network, .{ 10, 0, 0, slot + 1 }, 18233);
    _ = try eng.connect_peer(slot, addr, @as(u64, slot) + 100, now_ms, 1_700_000_000, &out);
    var ver_buf: [512]u8 = undefined;
    const remote_ver = wire.Version{
        .version = peer.local_version,
        .services = wire.service_network,
        .timestamp = 1_700_000_000,
        .addr_recv = addr,
        .addr_from = addr,
        .nonce = @as(u64, slot) + 9999,
        .user_agent = "/sim/",
        .start_height = remote_height,
        .relay = false,
    };
    const ver_payload = try wire.write_version(&ver_buf, &remote_ver, .{});
    const f1 = make_frame("version", ver_payload);
    try testing.expect(eng.on_frame(slot, f1, now_ms + 10, arena) == .send);
    const f2 = make_frame("verack", "");
    try testing.expect(eng.on_frame(slot, f2, now_ms + 20, arena) == .none);
    try testing.expect(eng.peers[slot].is_ready());
}

test "p2p/ibd: multi-peer out-of-order pipelining, stall hedge, disconnect, and quarantine" {
    const eng = try testing.allocator.create(Engine);
    defer testing.allocator.destroy(eng);
    var arena_val = try Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    const total: u32 = 200;
    const blocks_buf = try testing.allocator.alloc([256]u8, total + 1);
    defer testing.allocator.free(blocks_buf);
    var hashes: [total + 1]c.Hash = undefined;
    var lens: [total + 1]usize = undefined;
    hashes[0] = c.sha256d("genesis-ibd-test");
    for (1..total + 1) |h| {
        const built = make_synthetic_block(hashes[h - 1], @intCast(h), &blocks_buf[h]);
        hashes[h] = built.hash;
        lens[h] = built.raw.len;
    }

    eng.init(.regtest, 0, hashes[0], hashes[0], total, false, arena);
    const peers: []types.PeerSlot = &eng.peers;
    const win: []types.WindowSlot = &eng.window;
    for (0..4) |s| try handshake_peer(eng, @intCast(s), total, 100, arena);

    // 1. Lowest-RTT peer requests getblocks; inject an unsolicited tip gossip inv first and
    // verify it cannot poison discovered_height or our locator!
    const out = try testing.allocator.alloc(u8, 12 * 1024);
    defer testing.allocator.free(out);
    const tip_gossip = [_]wire.InventoryItem{.{ .block = c.sha256d("live-tip-4747859") }};
    var gossip_buf: [64]u8 = undefined;
    const gossip_payload = try wire.write_inventory(&gossip_buf, &tip_gossip, .{});
    try testing.expect(eng.on_frame(1, make_frame("inv", gossip_payload), 190, arena) == .none);
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);
    const loc_msg = (try eng.next_outbound(0, 200, out)).?;
    try testing.expectEqualStrings("getblocks", loc_msg.command);
    // Also verify a 1-block gossip inv arriving on the locator peer itself while far behind tip
    // is ignored and keeps locator_peer intact until the real 500-hash reply arrives.
    try testing.expect(eng.on_frame(0, make_frame("inv", gossip_payload), 210, arena) == .none);
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);
    try testing.expectEqual(@as(u8, 0), eng.locator_peer);
    const inv_items = try testing.allocator.alloc(wire.InventoryItem, total);
    defer testing.allocator.free(inv_items);
    for (0..total) |i| inv_items[i] = .{ .block = hashes[i + 1] };
    const inv_buf = try testing.allocator.alloc(u8, total * 36 + 16);
    defer testing.allocator.free(inv_buf);
    const inv_payload = try wire.write_inventory(inv_buf, inv_items, .{});
    const inv_eff = eng.on_frame(0, make_frame("inv", inv_payload), 250, arena);
    try testing.expect(inv_eff == .none);
    try testing.expectEqual(total, eng.discovered_height);

    // 2. Dispatch probe batches across all 4 peers simultaneously.
    for (0..4) |s| {
        const gd = try eng.next_outbound(@intCast(s), 300, out);
        try testing.expect(gd != null and std.mem.eql(u8, gd.?.command, "getdata"));
    }
    try testing.expect(eng.in_flight_total() >= 32);

    // 3. Peer 0 stalls on head slots -> Peer 1 proves itself, then hedges Peer 0 at hedge_stall_ms!
    const p0_first_h = peers[0].in_flight[0].height;
    while (peers[1].in_flight_len > 0) {
        const h = peers[1].in_flight[0].height;
        const raw = blocks_buf[h][0..lens[h]];
        try testing.expect(eng.on_frame(1, make_frame("block", raw), 400, arena) == .none);
    }
    const now_hedge: u64 = 300 + types.hedge_stall_ms + 50;
    const hedge_msg = try eng.next_outbound(1, now_hedge, out);
    try testing.expect(hedge_msg != null);
    try testing.expect(eng.stats.hedges_issued > 0);
    try testing.expectEqual(@as(u8, 1), win[p0_first_h & types.window_mask].hedge_peer);

    // 4. Disconnect peer 2 mid-flight -> its slots return to pending without losing others.
    eng.on_disconnect(2, now_hedge + 10);
    try testing.expect(!peers[2].active);

    // 5. Quarantine a bad block from peer 1 -> clears peer 1's blocks, rolls back bad_h, bans 1.
    const bad_h: u32 = peers[1].in_flight[0].height;
    try testing.expect(eng.on_frame(
        1,
        make_frame("block", blocks_buf[bad_h][0..lens[bad_h]]),
        now_hedge + 20,
        arena,
    ) == .none);
    const banned = eng.quarantine_bad_block(bad_h, now_hedge + 30);
    try testing.expectEqual(@as(?u8, 1), banned);
    try testing.expect(!peers[1].active);
    try testing.expectEqual(bad_h - 1, eng.discovered_height);

    // 6. Reconnect peer 2 and drain all 200 blocks cleanly in grouped commits (160 + 40).
    try handshake_peer(eng, 2, total, now_hedge + 40, arena);
    var now_ms = now_hedge + 100;
    const scratch = try testing.allocator.create([c.max_block]u8);
    defer testing.allocator.destroy(scratch);
    for (0..1000) |_| {
        if (eng.is_complete()) break;
        for ([_]u8{ 0, 2, 3 }) |s| {
            if (try eng.next_outbound(s, now_ms, out)) |msg| {
                if (std.mem.eql(u8, msg.command, "getblocks")) {
                    try testing.expect(
                        eng.on_frame(s, make_frame("inv", inv_payload), now_ms + 2, arena) == .none,
                    );
                }
            }
            while (peers[s].in_flight_len > 0) {
                const h = peers[s].in_flight[0].height;
                const raw = blocks_buf[h][0..lens[h]];
                const bf = make_frame("block", raw);
                try testing.expect(eng.on_frame(s, bf, now_ms + 5, arena) == .none);
            }
        }
        const ready = eng.ready_group_len(now_ms + 10);
        if (ready > 0) {
            var src = eng.group_source(arena, ready);
            var drained: u32 = 0;
            while (try src.next({}, scratch)) |bytes| {
                const exp_h = eng.committed_height + 1 + drained;
                try testing.expectEqualSlices(u8, blocks_buf[exp_h][0..lens[exp_h]], bytes);
                drained += 1;
            }
            try testing.expectEqual(ready, drained);
            eng.mark_committed(ready, hashes[eng.committed_height + ready], now_ms + 15);
        }
        now_ms += 50;
    }
    try testing.expect(eng.is_complete());
    try testing.expectEqual(total, eng.committed_height);
    try testing.expectEqualSlices(u8, &hashes[total], &eng.committed_tip);
}

test "p2p/ibd: ready_peer_count, ABA supplier gen, stale height, and notfound rollback" {
    const eng = try testing.allocator.create(Engine);
    defer testing.allocator.destroy(eng);
    var arena_val = try Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    const gen_hash = c.sha256d("genesis-v12-regression");
    eng.init(.regtest, 0, gen_hash, gen_hash, null, false, arena);
    const peers: []types.PeerSlot = &eng.peers;
    const out = try testing.allocator.alloc(u8, 8 * 1024);
    defer testing.allocator.free(out);

    // 1. Stale forged height shrinks when the claiming peer disconnects.
    try handshake_peer(eng, 0, 999_999, 100, arena);
    try handshake_peer(eng, 1, 1, 100, arena);
    try testing.expectEqual(@as(u8, 2), eng.ready_peer_count);
    try testing.expectEqual(@as(u32, 999_999), eng.best_remote_height);
    eng.on_disconnect(0, 150);
    try testing.expectEqual(@as(u8, 1), eng.ready_peer_count);
    try testing.expectEqual(@as(u32, 1), eng.best_remote_height);

    // 2. Reused slot generation prevents banning an innocent replacement peer.
    var blk_buf: [256]u8 = undefined;
    const b1 = make_synthetic_block(gen_hash, 1, &blk_buf);
    const inv1 = [_]wire.InventoryItem{.{ .block = b1.hash }};
    var inv_buf: [64]u8 = undefined;
    const inv_payload = try wire.write_inventory(&inv_buf, &inv1, .{});
    try handshake_peer(eng, 0, 1, 200, arena);
    _ = try eng.next_outbound(0, 210, out); // getblocks
    try testing.expect(eng.on_frame(0, make_frame("inv", inv_payload), 220, arena) == .none);
    try testing.expectEqual(@as(u32, 1), eng.discovered_height);
    _ = try eng.next_outbound(0, 230, out); // getdata(b1)
    try testing.expect(eng.on_frame(0, make_frame("block", b1.raw), 240, arena) == .none);
    eng.on_disconnect(0, 250);
    try handshake_peer(eng, 0, 1, 260, arena); // Innocent new peer reuses slot 0.
    const banned = eng.quarantine_bad_block(1, 270);
    try testing.expectEqual(@as(?u8, null), banned);
    try testing.expect(peers[0].is_ready());
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);

    // 3. Unrelated notfound does not refresh last_progress_ms; repeated notfound rolls back.
    const bogus = [_]wire.InventoryItem{.{ .block = c.sha256d("unavailable-hash") }};
    const bogus_payload = try wire.write_inventory(&inv_buf, &bogus, .{});
    _ = try eng.next_outbound(0, 300, out); // getblocks
    try testing.expect(eng.on_frame(0, make_frame("inv", bogus_payload), 310, arena) == .none);
    try testing.expectEqual(@as(u32, 1), eng.discovered_height);
    const prev_prog = peers[1].last_progress_ms;
    const unrelated = [_]wire.InventoryItem{.{ .block = c.sha256d("unrelated") }};
    var unrel_buf: [64]u8 = undefined;
    const unrel_payload = try wire.write_inventory(&unrel_buf, &unrelated, .{});
    try testing.expect(eng.on_frame(1, make_frame("notfound", unrel_payload), 999, arena) == .none);
    try testing.expectEqual(prev_prog, peers[1].last_progress_ms);
    for (0..types.max_notfound_rollbacks) |k| {
        const ts: u64 = 1_050 + @as(u64, @intCast(k)) * 50;
        var msg = (try eng.next_outbound(1, ts, out)).?;
        if (std.mem.eql(u8, msg.command, "getblocks")) {
            msg = (try eng.next_outbound(1, ts + 1, out)).?;
        }
        try testing.expectEqualStrings("getdata", msg.command);
        try testing.expect(
            eng.on_frame(1, make_frame("notfound", bogus_payload), ts + 10, arena) == .none,
        );
    }
    try testing.expectEqual(@as(u32, 0), eng.discovered_height);
}
