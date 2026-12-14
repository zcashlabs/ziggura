//! End-to-end deterministic QUIC `StreamMux` reorg tests for `Link(node.Trial)`
//! using real consensus-valid Canopy regtest blocks, real `node.Trial`
//! (`open_fork` / `extend_fork` / `select_fork`), and crash-recovery checks.

const std = @import("std");
const test_pages = @import("../../../testing/root.zig").pages.allocator;
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../../common/root.zig").codec;
const difficulty = @import("../../../consensus/root.zig").difficulty;
const funding = @import("../../../consensus/root.zig").funding;
const journal = @import("../../../storage/root.zig").journal;
const ledger = @import("../../../state/root.zig").ledger;
const node = @import("../../../node/root.zig").host;
const quic_streams = @import("../../../quic/root.zig").streams;
const quic_wire_frame = @import("../../../quic/root.zig").frame;
const rules = @import("../../../chain/root.zig").rules;
const tx = @import("../../../chain/root.zig").transaction;
const v2 = @import("../../../wire/root.zig").v2;
const v2_link = @import("root.zig");

const test_journal_id = [_]u8{0x6b} ** 16;
const test_wall_time: u64 = 1_900_000_000;
const disk_bytes: usize = 1024 * 1024;

fn TestMux(comptime slots: u32, comptime buf_bytes: u32) type {
    return struct {
        const Self = @This();
        stream_slots: [slots]quic_streams.StreamSlot = undefined,
        recv_bytes: [slots * buf_bytes]u8 = undefined,
        recv_ranges: [slots * 16]quic_streams.RecvRange = undefined,
        send_bytes: [slots * buf_bytes]u8 = undefined,
        send_ranges: [slots * 16]quic_streams.ByteRange = undefined,
        in_flight: [512]quic_streams.InFlightFrame = undefined,
        mux: quic_streams.StreamMux = undefined,
        next_pn: u64 = 1,

        fn init(self: *Self, role: quic_streams.Role) !void {
            self.mux = try quic_streams.StreamMux.init(.{
                .streams = &self.stream_slots,
                .recv_bytes = &self.recv_bytes,
                .recv_ranges = &self.recv_ranges,
                .send_bytes = &self.send_bytes,
                .send_ranges = &self.send_ranges,
                .in_flight = &self.in_flight,
            }, .{
                .role = role,
                .recv_buf_per_stream = buf_bytes,
                .recv_ranges_per_stream = 16,
                .send_buf_per_stream = buf_bytes,
                .send_ranges_per_stream = 16,
                .local_initial_max_data = 32 * 1024 * 1024,
                .local_initial_max_stream_data_bidi_local = buf_bytes,
                .local_initial_max_stream_data_bidi_remote = buf_bytes,
                .local_initial_max_stream_data_uni = buf_bytes,
                .local_initial_max_streams_bidi = slots,
                .local_initial_max_streams_uni = slots,
                .peer_initial_max_data = 32 * 1024 * 1024,
                .peer_initial_max_stream_data_bidi_local = buf_bytes,
                .peer_initial_max_stream_data_bidi_remote = buf_bytes,
                .peer_initial_max_stream_data_uni = buf_bytes,
                .peer_initial_max_streams_bidi = slots,
                .peer_initial_max_streams_uni = slots,
            });
            self.next_pn = 1;
        }

        fn flush_to(self: *Self, dst: *Self, pkt_budget: usize) !u32 {
            var pkt: [1400]u8 = undefined;
            const cap = @min(pkt_budget, pkt.len);
            var sent: u32 = 0;
            for (0..32) |_| {
                var off: usize = 0;
                const pn = self.next_pn;
                while (off < cap) {
                    const em = (try self.mux.poll_frame(pn, pkt[off..cap])) orelse break;
                    off += em.bytes_written;
                }
                if (off == 0) break;
                self.next_pn += 1;
                var rx_off: usize = 0;
                while (rx_off < off) {
                    const dec = try quic_wire_frame.decode_frame(pkt[rx_off..off], .application);
                    try dst.mux.on_frame(dec.frame);
                    rx_off += dec.consumed;
                }
                self.mux.on_packet_acked(pn);
                sent += 1;
            }
            return sent;
        }
    };
}

fn build_regtest_coinbase(height: u32, subsidy: u64, tag: u64, out: *[192]u8) ![]const u8 {
    var height_buf: [6]u8 = undefined;
    const h_prefix = rules.height_script(height, &height_buf);
    var script_buf: [20]u8 = undefined;
    @memcpy(script_buf[0..h_prefix.len], h_prefix);
    script_buf[h_prefix.len] = 8;
    std.mem.writeInt(u64, script_buf[h_prefix.len + 1 ..][0..8], tag, .little);
    const script = script_buf[0 .. h_prefix.len + 9];

    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4 | 0x8000_0000);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(script.len);
    try w.put(script);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, @intCast(subsidy));
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.compact(0);
    try w.compact(0);
    try w.compact(0);
    return w.written();
}

fn build_regtest_block(parent: *const ledger.State, tag: u64, out: *[512]u8) ![]const u8 {
    const height = parent.chain.height + 1;
    const subsidy = try funding.scheduled_subsidy(.regtest, height);
    var cb_buf: [192]u8 = undefined;
    const reward = try build_regtest_coinbase(height, subsidy, tag, &cb_buf);
    const parent_time = parent.chain.samples[0].time;
    const next_time = parent_time + difficulty.post_blossom_spacing_seconds;
    const commitment = parent.tree.root() orelse c.zero;

    var w = c.Writer{ .bytes = out };
    try w.int(i32, 4);
    try w.put(&parent.chain.tip);
    try w.put(&c.sha256d(reward));
    try w.put(&commitment);
    try w.int(u32, next_time);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    var nonce: [32]u8 = @splat(0);
    std.mem.writeInt(u64, nonce[0..8], tag, .little);
    try w.put(&nonce);
    try w.compact(36);
    var sol: [36]u8 = @splat(0);
    try w.put(&sol);
    assert(w.pos == 177);
    try w.compact(1);
    try w.put(reward);
    return w.written();
}

fn mine_blocks(host: *node.Trial, count: u32, tag_base: u64) !void {
    var out: [512]u8 = undefined;
    for (0..count) |i| {
        const raw = try build_regtest_block(&host.head, tag_base + @as(u64, i), &out);
        _ = try host.accept(raw, test_wall_time);
    }
}

const ReorgOutcome = struct {
    cli_height: u32,
    cli_tip: [32]u8,
    srv_height: u32,
    srv_tip: [32]u8,
    orig_cli_tip: [32]u8,
    cli_stats: v2_link.Stats,
};

fn pump_reorg_pair(
    cli_host: *node.Trial,
    srv_host: *node.Trial,
) !v2_link.Stats {
    const LinkT = v2_link.Link(node.Trial);
    const cli_link = try test_pages.create(LinkT);
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(LinkT);
    defer test_pages.destroy(srv_link);
    try cli_link.init(cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = null },
        .local_node_id = [_]u8{0x11} ** 32,
        .remote_node_id = [_]u8{0x22} ** 32,
        .local_nonce = [_]u8{0x31} ** 32,
    }, 100);
    try srv_link.init(srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x22} ** 32,
        .remote_node_id = [_]u8{0x11} ** 32,
        .local_nonce = [_]u8{0x42} ** 32,
    }, 100);

    const Peer = TestMux(8, 8192);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client);
    try srv_mux.init(.server);

    for (0..3000) |step| {
        const now_ms: u64 = 110 + step * 5;
        try cli_link.pump(cli_host, &cli_mux.mux, now_ms, test_wall_time);
        const p1 = try cli_mux.flush_to(srv_mux, 1200);
        try srv_link.pump(srv_host, &srv_mux.mux, now_ms, test_wall_time);
        const p2 = try srv_mux.flush_to(cli_mux, 1200);
        if (cli_link.complete() and p1 == 0 and p2 == 0) break;
    }
    try testing.expect(cli_link.complete());
    try testing.expect(!cli_link.is_closed());
    try testing.expect(!srv_link.is_closed());
    return cli_link.stats();
}

fn run_reorg_scenario(
    shared: u32,
    local_extra: u32,
    peer_extra: u32,
    verify_crash_recovery: bool,
) !ReorgOutcome {
    const mem_cli = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_cli);
    const mem_srv = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_srv);
    const disk_mem = try testing.allocator.alloc(u8, disk_bytes * 4);
    defer testing.allocator.free(disk_mem);

    var d_cli = journal.FaultStore.init(
        disk_mem[0..disk_bytes],
        disk_mem[disk_bytes .. 2 * disk_bytes],
    );
    var d_srv = journal.FaultStore.init(
        disk_mem[2 * disk_bytes .. 3 * disk_bytes],
        disk_mem[3 * disk_bytes .. 4 * disk_bytes],
    );
    var cli_host: node.Trial = undefined;
    var srv_host: node.Trial = undefined;
    try cli_host.open(mem_cli, &d_cli, .regtest, test_journal_id, test_wall_time);
    try srv_host.open(mem_srv, &d_srv, .regtest, test_journal_id, test_wall_time);

    try mine_blocks(&cli_host, shared, 1);
    for (1..shared + 1) |h| {
        const raw = try cli_host.catalog.at(@intCast(h));
        _ = try srv_host.accept(raw, test_wall_time);
    }
    try mine_blocks(&cli_host, local_extra, 100_000);
    try mine_blocks(&srv_host, peer_extra, 500_000);
    const orig_cli_tip = cli_host.catalog.tip();

    const stats = try pump_reorg_pair(&cli_host, &srv_host);
    const out = ReorgOutcome{
        .cli_height = cli_host.catalog.height,
        .cli_tip = cli_host.catalog.tip(),
        .srv_height = srv_host.catalog.height,
        .srv_tip = srv_host.catalog.tip(),
        .orig_cli_tip = orig_cli_tip,
        .cli_stats = stats,
    };
    if (verify_crash_recovery) {
        d_cli.crash_drop_unflushed();
        try cli_host.open(mem_cli, &d_cli, .regtest, test_journal_id, test_wall_time);
        try testing.expectEqual(out.cli_height, cli_host.catalog.height);
        try testing.expectEqual(out.cli_tip, cli_host.catalog.tip());
    }
    return out;
}

test "Link(node.Trial) honest reorg switches tip atomically and survives crash recovery" {
    const r = try run_reorg_scenario(2, 3, 5, true);
    try testing.expectEqual(@as(u32, 7), r.cli_height);
    try testing.expectEqual(r.srv_tip, r.cli_tip);
    try testing.expectEqual(@as(u32, 3), r.cli_stats.removed);
    try testing.expectEqual(@as(u32, 1), r.cli_stats.reorgs_committed);
}

test "Link(node.Trial) equal-work fork keeps original chain without reorg" {
    const r = try run_reorg_scenario(3, 4, 4, false);
    try testing.expectEqual(@as(u32, 7), r.cli_height);
    try testing.expectEqual(r.orig_cli_tip, r.cli_tip);
    try testing.expectEqual(@as(u32, 0), r.cli_stats.removed);
    try testing.expectEqual(@as(u32, 0), r.cli_stats.reorgs_committed);
}

test "Link(node.Trial) max-depth 100 reorg crosses 64-header limit; depth 101 keeps original" {
    // Depth 100 (105 fork blocks > 64 ring limit) reorgs cleanly.
    const r100 = try run_reorg_scenario(5, 100, 105, true);
    try testing.expectEqual(@as(u32, 110), r100.cli_height);
    try testing.expectEqual(r100.srv_tip, r100.cli_tip);
    try testing.expectEqual(@as(u32, 100), r100.cli_stats.removed);
    try testing.expectEqual(@as(u32, 1), r100.cli_stats.reorgs_committed);

    // Depth 101 (> branch.depth_max = 100) fails closed and keeps original chain.
    const r101 = try run_reorg_scenario(2, 101, 105, false);
    try testing.expectEqual(@as(u32, 103), r101.cli_height);
    try testing.expectEqual(r101.orig_cli_tip, r101.cli_tip);
    try testing.expectEqual(@as(u32, 0), r101.cli_stats.removed);
    try testing.expectEqual(@as(u32, 0), r101.cli_stats.reorgs_committed);
}

test "Link(node.Trial) long reorg crosses both 64-header and 160-block replacement limits" {
    // Depth 40, peer fork length 180 (> journal.replacement_max = 160): commits 160-block
    // switch at height 165, then continues straight-line acceptance up to height 185.
    const r = try run_reorg_scenario(5, 40, 180, true);
    try testing.expectEqual(@as(u32, 185), r.cli_height);
    try testing.expectEqual(r.srv_tip, r.cli_tip);
    try testing.expectEqual(@as(u32, 40), r.cli_stats.removed);
    try testing.expectEqual(@as(u32, 1), r.cli_stats.reorgs_committed);
}

fn inject_restarted_header_status(
    srv_link: *v2_link.Link(node.Trial),
    srv_host: *const node.Trial,
    srv_mux: *quic_streams.StreamMux,
    anchor_h: u32,
) !bool {
    const hs = &(srv_link.exchange.headers orelse return false);
    const hstream = srv_link.exchange.header_stream orelse return false;
    if (srv_link.pending_tx.active) return false;
    hs.status_dirty = false;
    var buf: [256]u8 = undefined;
    const frame = try v2.header_sync.encode_status_frame(&buf, &.{
        .work_anchor_height = anchor_h,
        .work_anchor_hash = srv_host.catalog.entries[anchor_h].hash,
        .selected_tip_height = srv_host.catalog.height,
        .selected_tip_hash = srv_host.catalog.tip(),
        .suffix_cumulative_work = @splat(0x42),
        .oldest_retained_height = anchor_h,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    }, 177);
    const wrote = try srv_mux.write_stream(hstream.stream_id, frame);
    try testing.expectEqual(frame.len, wrote);
    return true;
}

fn inject_pruned_block_status(
    srv_link: *v2_link.Link(node.Trial),
    srv_host: *const node.Trial,
    srv_mux: *quic_streams.StreamMux,
    servable_low: u32,
) !bool {
    const bs = &(srv_link.exchange.blocks orelse return false);
    const bstream = srv_link.exchange.block_stream orelse return false;
    if (srv_link.pending_tx.active) return false;
    bs.status_dirty = false;
    var buf: [128]u8 = undefined;
    const msg = v2.block_sync.Message{ .status = .{
        .servable_low = servable_low,
        .servable_high = srv_host.catalog.height,
        .tip_hash = srv_host.catalog.tip(),
        .max_blocks_per_response = 16,
        .max_inflight_requests = 8,
        .max_response_bytes = 8 * 1024 * 1024,
    } };
    const frame = try v2.block_sync.encode_frame(&buf, &msg, bstream.outbound_frame_cap);
    const wrote = try srv_mux.write_stream(bstream.stream_id, frame);
    try testing.expectEqual(frame.len, wrote);
    return true;
}

test "Link(node.Trial) syncs from genesis against restarted peer with oldest_retained_height > 0" {
    const peer_total: u32 = 340;
    const anchor_h: u32 = 240;
    const mem_cli = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_cli);
    const mem_srv = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_srv);
    const disk_mem = try testing.allocator.alloc(u8, disk_bytes * 4);
    defer testing.allocator.free(disk_mem);

    var d_cli = journal.FaultStore.init(
        disk_mem[0..disk_bytes],
        disk_mem[disk_bytes .. 2 * disk_bytes],
    );
    var d_srv = journal.FaultStore.init(
        disk_mem[2 * disk_bytes .. 3 * disk_bytes],
        disk_mem[3 * disk_bytes .. 4 * disk_bytes],
    );
    var cli_host: node.Trial = undefined;
    var srv_host: node.Trial = undefined;
    try cli_host.open(mem_cli, &d_cli, .regtest, test_journal_id, test_wall_time);
    try srv_host.open(mem_srv, &d_srv, .regtest, test_journal_id, test_wall_time);
    try mine_blocks(&srv_host, peer_total, 700_000);

    const LinkT = v2_link.Link(node.Trial);
    const cli_link = try test_pages.create(LinkT);
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(LinkT);
    defer test_pages.destroy(srv_link);
    try cli_link.init(&cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = null },
        .local_node_id = [_]u8{0x11} ** 32,
        .remote_node_id = [_]u8{0x22} ** 32,
        .local_nonce = [_]u8{0x51} ** 32,
    }, 100);
    try srv_link.init(&srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x22} ** 32,
        .remote_node_id = [_]u8{0x11} ** 32,
        .local_nonce = [_]u8{0x62} ** 32,
    }, 100);

    const Peer = TestMux(8, 8192);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client);
    try srv_mux.init(.server);

    var injected = false;
    for (0..6000) |step| {
        const now_ms: u64 = 110 + step * 5;
        if (!injected) {
            injected = try inject_restarted_header_status(
                srv_link,
                &srv_host,
                &srv_mux.mux,
                anchor_h,
            );
        }
        try cli_link.pump(&cli_host, &cli_mux.mux, now_ms, test_wall_time);
        const p1 = try cli_mux.flush_to(srv_mux, 1200);
        try srv_link.pump(&srv_host, &srv_mux.mux, now_ms, test_wall_time);
        const p2 = try srv_mux.flush_to(cli_mux, 1200);
        if (cli_link.complete() and p1 == 0 and p2 == 0) break;
    }
    try testing.expect(injected);
    try testing.expect(cli_link.complete());
    try testing.expect(!cli_link.is_closed());
    try testing.expectEqual(peer_total, cli_host.catalog.height);
    try testing.expectEqual(srv_host.catalog.tip(), cli_host.catalog.tip());
    try testing.expectEqual(peer_total, cli_link.stats().blocks_accepted);
    try testing.expectEqual(@as(u32, 0), cli_link.stats().removed);
    // All 340 blocks synced on ONE Stream 5 Open via Grant resumption (next_sub_id == 2).
    try testing.expectEqual(@as(u64, 2), cli_link.sync_ctl.planner.next_sub_id);
}

test "Link(node.Trial) aborts cleanly on pruned Stream 6 bodies and retains abort across refresh" {
    const peer_total: u32 = 200;
    const anchor_h: u32 = 100;
    const mem_cli = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_cli);
    const mem_srv = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_srv);
    const disk_mem = try testing.allocator.alloc(u8, disk_bytes * 4);
    defer testing.allocator.free(disk_mem);

    var d_cli = journal.FaultStore.init(
        disk_mem[0..disk_bytes],
        disk_mem[disk_bytes .. 2 * disk_bytes],
    );
    var d_srv = journal.FaultStore.init(
        disk_mem[2 * disk_bytes .. 3 * disk_bytes],
        disk_mem[3 * disk_bytes .. 4 * disk_bytes],
    );
    var cli_host: node.Trial = undefined;
    var srv_host: node.Trial = undefined;
    try cli_host.open(mem_cli, &d_cli, .regtest, test_journal_id, test_wall_time);
    try srv_host.open(mem_srv, &d_srv, .regtest, test_journal_id, test_wall_time);
    try mine_blocks(&srv_host, peer_total, 800_000);

    const LinkT = v2_link.Link(node.Trial);
    const cli_link = try test_pages.create(LinkT);
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(LinkT);
    defer test_pages.destroy(srv_link);
    try cli_link.init(&cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = null },
        .local_node_id = [_]u8{0x11} ** 32,
        .remote_node_id = [_]u8{0x22} ** 32,
        .local_nonce = [_]u8{0x71} ** 32,
    }, 100);
    try srv_link.init(&srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x22} ** 32,
        .remote_node_id = [_]u8{0x11} ** 32,
        .local_nonce = [_]u8{0x82} ** 32,
    }, 100);

    const Peer = TestMux(8, 8192);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client);
    try srv_mux.init(.server);

    var hdr_injected = false;
    var blk_injected = false;
    var refresh_sent = false;
    for (0..3000) |step| {
        const now_ms: u64 = 110 + step * 5;
        if (!hdr_injected) {
            hdr_injected = try inject_restarted_header_status(
                srv_link,
                &srv_host,
                &srv_mux.mux,
                anchor_h,
            );
        }
        if (!blk_injected) {
            blk_injected = try inject_pruned_block_status(
                srv_link,
                &srv_host,
                &srv_mux.mux,
                anchor_h,
            );
        }
        try cli_link.pump(&cli_host, &cli_mux.mux, now_ms, test_wall_time);
        const p1 = try cli_mux.flush_to(srv_mux, 1200);
        try srv_link.pump(&srv_host, &srv_mux.mux, now_ms, test_wall_time);
        const p2 = try srv_mux.flush_to(cli_mux, 1200);
        if (cli_link.complete() and !refresh_sent) {
            // Send an identical periodic Stream 5 Status refresh; abort must persist.
            _ = try inject_restarted_header_status(srv_link, &srv_host, &srv_mux.mux, anchor_h);
            refresh_sent = true;
            continue;
        }
        if (cli_link.complete() and refresh_sent and p1 == 0 and p2 == 0) break;
    }
    try testing.expect(hdr_injected and blk_injected and refresh_sent);
    try testing.expect(cli_link.complete());
    try testing.expect(!cli_link.is_closed());
    try testing.expect(cli_link.sync_ctl.download_aborted);
    try testing.expectEqual(@as(u32, 0), cli_host.catalog.height);
}

test "superseded Stream 6 responses never report acceptance or conceal a changed body" {
    const Controller = @import("sync.zig").Controller;
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const bytes = try testing.allocator.alloc(u8, 2 * disk_bytes);
    defer testing.allocator.free(bytes);
    var disk = journal.FaultStore.init(bytes[0..disk_bytes], bytes[disk_bytes..]);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, test_wall_time);
    const cat = &host.catalog;
    var ctl = try Controller.init(cat);
    ctl.download = .{
        .active = true,
        .next_height = 1,
        .end_height = 2,
        .expected_local_tip = cat.tip(),
    };
    try ctl.sync_local_tip(cat);
    try testing.expect(ctl.in_download() and !ctl.draining_blocks);
    try mine_blocks(&host, 1, 7);
    try ctl.sync_local_tip(cat);
    try testing.expect(!ctl.in_download() and ctl.draining_blocks);
    const before = host.log.generation();
    const id = cat.tip();
    const raw = try cat.at(1);
    var response = @import("../exchange/root.zig").CandidateBlock{
        .height = 1,
        .header_hash = id,
        .parent_hash = cat.entries[0].hash,
        .bytes = raw,
    };
    try ctl.drain_block(cat, &response);
    var damaged: [512]u8 = undefined;
    @memcpy(damaged[0..raw.len], raw);
    damaged[raw.len - 1] ^= 0x80;
    response.bytes = damaged[0..raw.len];
    try testing.expectError(error.UnexpectedBlockHash, ctl.drain_block(cat, &response));
    response.height = 2;
    try ctl.drain_block(cat, &response);
    try testing.expect(ctl.draining_blocks and !ctl.in_download());
    try testing.expectEqual(before, host.log.generation());
    try testing.expectEqual(id, cat.tip());
}
