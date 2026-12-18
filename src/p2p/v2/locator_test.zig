//! Deterministic unit, wire-level, real-Mainnet, and seeded property tests for
//! `src/p2p/v2/locator.zig`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../../storage/root.zig").catalog;
const codec_chain = @import("../../common/root.zig").codec;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const locator = @import("locator.zig");
const pow = @import("../../consensus/root.zig").pow;
const reference = @import("../../testing/root.zig").reference;
const rules = @import("../../chain/root.zig").rules;
const v2 = @import("../../wire/root.zig").v2;
const v2_hdr = @import("exchange/headers.zig");
const v2_src = @import("exchange/source.zig");

const regtest_template = @embedFile("../../testdata/regtest/regtest-1.bin");
const regtest_cap: usize = 384;
const genesis_time: u32 = 1_296_688_602;
const test_now_seconds: u64 = 1_800_000_000;

fn make_regtest_block(
    buf: *[regtest_cap]u8,
    parent: codec_chain.Hash,
    time: u32,
    nonce: u64,
) []const u8 {
    assert(regtest_template.len <= buf.len);
    @memcpy(buf[0..regtest_template.len], regtest_template);
    @memcpy(buf[4..36], &parent);
    std.mem.writeInt(u32, buf[100..104], time, .little);
    std.mem.writeInt(u32, buf[104..108], difficulty.pow_limit_bits_regtest, .little);
    std.mem.writeInt(u64, buf[108..116], nonce, .little);
    return buf[0..regtest_template.len];
}

fn extend_regtest_catalog(
    cat: *catalog.Catalog,
    count: u32,
    nonce_base: u64,
) !void {
    var buf: [regtest_cap]u8 = undefined;
    for (0..count) |i| {
        const next_h = cat.height + 1;
        const t = genesis_time + next_h * 10;
        const raw = make_regtest_block(&buf, cat.tip(), t, nonce_base + @as(u64, i));
        const parsed = try block.Parsed.parse(raw, .regtest);
        try cat.reserve(&parsed, raw.len);
        cat.publish(&parsed, raw);
    }
}

fn build_forked_pair(
    allocator: std.mem.Allocator,
    shared_height: u32,
    local_extra: u32,
    peer_extra: u32,
    seed: u64,
) !struct {
    local_entries: []catalog.Entry,
    local_bodies: []u8,
    local_cat: catalog.Catalog,
    peer_entries: []catalog.Entry,
    peer_bodies: []u8,
    peer_cat: catalog.Catalog,
} {
    const local_cap = shared_height + local_extra + 4;
    const peer_cap = shared_height + peer_extra + 4;
    const local_entries = try allocator.alloc(catalog.Entry, local_cap);
    errdefer allocator.free(local_entries);
    const local_bodies = try allocator.alloc(u8, local_cap * regtest_cap);
    errdefer allocator.free(local_bodies);
    const peer_entries = try allocator.alloc(catalog.Entry, peer_cap);
    errdefer allocator.free(peer_entries);
    const peer_bodies = try allocator.alloc(u8, peer_cap * regtest_cap);
    errdefer allocator.free(peer_bodies);

    var local_cat = try catalog.Catalog.init(.regtest, local_entries, local_bodies);
    try extend_regtest_catalog(&local_cat, shared_height, seed * 10_000 + 1);

    var peer_cat = try catalog.Catalog.init(.regtest, peer_entries, peer_bodies);
    for (1..shared_height + 1) |h| {
        const raw = try local_cat.at(@intCast(h));
        const parsed = try block.Parsed.parse(raw, .regtest);
        peer_cat.publish(&parsed, raw);
    }
    try extend_regtest_catalog(&local_cat, local_extra, seed * 10_000 + 500_000);
    try extend_regtest_catalog(&peer_cat, peer_extra, seed * 10_000 + 900_000);

    return .{
        .local_entries = local_entries,
        .local_bodies = local_bodies,
        .local_cat = local_cat,
        .peer_entries = peer_entries,
        .peer_bodies = peer_bodies,
        .peer_cat = peer_cat,
    };
}

const RunResult = struct {
    decision: locator.Decision,
    opens: u32 = 0,
    grants: u32 = 0,
    pages: u32 = 0,
};

const WireHarness = struct {
    planner: *locator.Planner,
    pub_st: *v2_hdr.HeaderSyncState,
    local_cat: *const catalog.Catalog,
    adapter: *const v2_src.CatalogSource,
    frame_buf: []u8,
    hdr_bytes: u32,
    now_seconds: u64,
    res: *RunResult,

    fn send_sub(self: *WireHarness, msg: *const v2.header_sync.SubscribeHeaders) !void {
        const f = try v2.header_sync.encode_subscribe_frame(self.frame_buf, msg, self.hdr_bytes);
        _ = try self.pub_st.on_frame(f, self.adapter.as_source(), v2.header_sync.frame_cap);
    }

    fn poll_publisher(self: *WireHarness) !void {
        const out = (try self.pub_st.poll_outbound(self.adapter.as_source(), self.frame_buf)) orelse
            return error.TestUnexpectedResult;
        const dec = try v2.header_sync.decode_frame(out, self.hdr_bytes, v2.header_sync.frame_cap);
        const payload_len: u32 = @intCast(out.len - v2.frame_header_bytes);
        switch (dec.message) {
            .headers => |page| {
                self.res.pages += 1;
                try self.planner.on_headers_page(
                    self.local_cat,
                    &page,
                    payload_len,
                    self.now_seconds,
                );
            },
            .headers_outcome => |outcome| try self.planner.on_outcome(self.local_cat, &outcome),
            else => return error.TestUnexpectedResult,
        }
    }

    fn step(self: *WireHarness) !bool {
        switch (try self.planner.poll_action(self.local_cat)) {
            .decided => |dec| {
                self.res.decision = dec;
                return true;
            },
            .open_subscription => |req| {
                self.res.opens += 1;
                try self.send_sub(&.{
                    .operation = .open,
                    .subscription_id = req.subscription_id,
                    .update_sequence = 0,
                    .initial_target_tip_hash = req.target_hash,
                    .acknowledged = req.acknowledged,
                    .locator_hashes = req.locators.slice(),
                    .added_credit_headers = req.added_credit_headers,
                    .added_credit_bytes = req.added_credit_bytes,
                    .tree_aux_schema = .none,
                });
            },
            .grant_credit => |req| {
                self.res.grants += 1;
                try self.send_sub(&.{
                    .operation = .grant,
                    .subscription_id = req.subscription_id,
                    .update_sequence = req.update_sequence,
                    .initial_target_tip_hash = req.target_hash,
                    .acknowledged = req.acknowledged,
                    .locator_hashes = &.{},
                    .added_credit_headers = req.added_credit_headers,
                    .added_credit_bytes = req.added_credit_bytes,
                    .tree_aux_schema = .none,
                });
            },
            .close_subscription => |req| {
                try self.send_sub(&.{
                    .operation = .close,
                    .subscription_id = req.subscription_id,
                    .update_sequence = req.update_sequence,
                    .initial_target_tip_hash = req.target_hash,
                    .acknowledged = req.acknowledged,
                    .locator_hashes = &.{},
                    .added_credit_headers = 0,
                    .added_credit_bytes = 0,
                    .tree_aux_schema = .none,
                });
            },
            .idle => try self.poll_publisher(),
        }
        return false;
    }
};

fn run_planner_against_publisher(
    planner: *locator.Planner,
    local_cat: *const catalog.Catalog,
    peer_cat: *const catalog.Catalog,
    fake_peer_work: u256,
    now_seconds: u64,
) !RunResult {
    const hdr_bytes: u32 = if (local_cat.network == .regtest) 177 else 1487;
    var pub_st = v2_hdr.HeaderSyncState.init(
        peer_cat.network,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );
    const adapter = v2_src.CatalogSource.init(peer_cat, fake_peer_work);
    const frame_buf = try testing.allocator.alloc(u8, v2.header_sync.frame_cap);
    defer testing.allocator.free(frame_buf);

    const status_frame = (try pub_st.poll_outbound(adapter.as_source(), frame_buf)).?;
    const status_dec = try v2.header_sync.decode_frame(
        status_frame,
        hdr_bytes,
        v2.header_sync.frame_cap,
    );
    try planner.on_peer_status(local_cat, status_dec.message.status);

    var res: RunResult = .{ .decision = .same_tip };
    var harness = WireHarness{
        .planner = planner,
        .pub_st = &pub_st,
        .local_cat = local_cat,
        .adapter = &adapter,
        .frame_buf = frame_buf,
        .hdr_bytes = hdr_bytes,
        .now_seconds = now_seconds,
        .res = &res,
    };
    for (0..512) |_| {
        if (try harness.step()) return res;
    }
    return error.TestUnexpectedResult;
}

test "build_probe_locators invariants across small, 100-block, and wide spans" {
    const cap: u32 = 310;
    const entries = try testing.allocator.alloc(catalog.Entry, cap);
    defer testing.allocator.free(entries);
    const bodies = try testing.allocator.alloc(u8, cap * regtest_cap);
    defer testing.allocator.free(bodies);
    var cat = try catalog.Catalog.init(.regtest, entries, bodies);
    try extend_regtest_catalog(&cat, 300, 1);

    for ([_]struct { lo: u32, hi: u32 }{
        .{ .lo = 0, .hi = 0 },
        .{ .lo = 5, .hi = 10 },
        .{ .lo = 100, .hi = 112 },
        .{ .lo = 100, .hi = 113 },
        .{ .lo = 200, .hi = 300 },
        .{ .lo = 0, .hi = 300 },
    }) |case| {
        const set = locator.build_probe_locators(&cat, case.lo, case.hi);
        const hs = set.height_slice();
        const hashes = set.slice();
        try testing.expectEqual(case.hi, hs[0]);
        try testing.expectEqual(case.lo, hs[hs.len - 1]);
        for (hs, hashes) |h, hash| {
            try testing.expectEqual(cat.entries[h].hash, hash);
        }
        var max_gap: u32 = 0;
        for (1..hs.len) |i| {
            try testing.expect(hs[i - 1] > hs[i]);
            max_gap = @max(max_gap, hs[i - 1] - hs[i]);
        }
        if (case.hi - case.lo <= 100) try testing.expect(max_gap <= 10);
    }
}

test "fork depths 0..100 succeed in 1 round, depth 101 rejected, and many headers continue" {
    for ([_]struct { shared: u32, local_ext: u32, peer_ext: u32 }{
        .{ .shared = 50, .local_ext = 0, .peer_ext = 5 },
        .{ .shared = 50, .local_ext = 1, .peer_ext = 2 },
        .{ .shared = 50, .local_ext = 12, .peer_ext = 15 },
        .{ .shared = 50, .local_ext = 55, .peer_ext = 60 },
        .{ .shared = 20, .local_ext = 100, .peer_ext = 105 },
        // Continuation across 140 headers (18 pages of 8 + multiple credit grants).
        .{ .shared = 30, .local_ext = 60, .peer_ext = 140 },
    }) |case| {
        const pair = try build_forked_pair(
            testing.allocator,
            case.shared,
            case.local_ext,
            case.peer_ext,
            10 + case.local_ext,
        );
        defer testing.allocator.free(pair.local_entries);
        defer testing.allocator.free(pair.local_bodies);
        defer testing.allocator.free(pair.peer_entries);
        defer testing.allocator.free(pair.peer_bodies);

        var planner = try locator.Planner.init(&pair.local_cat, .{});
        const run = try run_planner_against_publisher(
            &planner,
            &pair.local_cat,
            &pair.peer_cat,
            1,
            test_now_seconds,
        );
        try testing.expectEqual(@as(u32, 1), run.opens);
        switch (run.decision) {
            .select_candidate => |plan| {
                try testing.expectEqual(case.shared, plan.ancestor_height);
                const anc_h = pair.local_cat.entries[case.shared].hash;
                try testing.expectEqual(anc_h, plan.ancestor_hash);
                try testing.expectEqual(case.local_ext > 0, plan.is_reorg);
                try testing.expectEqual(pair.peer_cat.height, plan.end_height);
                try testing.expectEqual(pair.peer_cat.tip(), plan.end_hash);
                try testing.expect(plan.reaches_peer_tip);
                try testing.expect(plan.peer_suffix_work > plan.local_suffix_work);
                const first_hdr = planner.retained_header(case.shared + 1).?;
                const want_first = pair.peer_cat.entries[case.shared + 1].hash;
                try testing.expectEqual(want_first, first_hdr.hash);
                if (case.peer_ext == 140) try testing.expect(run.grants >= 3);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // Depth 101 (> default_max_depth = 100) fails closed without false agreement.
    const deep = try build_forked_pair(testing.allocator, 10, 101, 105, 777);
    defer testing.allocator.free(deep.local_entries);
    defer testing.allocator.free(deep.local_bodies);
    defer testing.allocator.free(deep.peer_entries);
    defer testing.allocator.free(deep.peer_bodies);
    var deep_planner = try locator.Planner.init(&deep.local_cat, .{});
    const deep_run = try run_planner_against_publisher(
        &deep_planner,
        &deep.local_cat,
        &deep.peer_cat,
        std.math.maxInt(u256),
        test_now_seconds,
    );
    try testing.expectEqual(
        locator.Decision{ .rejected = .no_common_ancestor },
        deep_run.decision,
    );
}

test "multi-round narrowing handles max_depth > 130 cleanly across subscription close/reopen" {
    const pair = try build_forked_pair(testing.allocator, 45, 155, 160, 888);
    defer testing.allocator.free(pair.local_entries);
    defer testing.allocator.free(pair.local_bodies);
    defer testing.allocator.free(pair.peer_entries);
    defer testing.allocator.free(pair.peer_bodies);

    var planner = try locator.Planner.init(&pair.local_cat, .{ .max_depth = 200 });
    const run = try run_planner_against_publisher(
        &planner,
        &pair.local_cat,
        &pair.peer_cat,
        1,
        test_now_seconds,
    );
    try testing.expectEqual(@as(u32, 2), run.opens);
    switch (run.decision) {
        .select_candidate => |plan| {
            try testing.expectEqual(@as(u32, 45), plan.ancestor_height);
            try testing.expect(plan.is_reorg);
            try testing.expect(plan.peer_suffix_work > plan.local_suffix_work);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "no chain chosen absent work, peer behind, same tip, and stale local tip races" {
    // Equal work fork (even with fake maxInt(u256) advertised in Status) is rejected.
    const eq = try build_forked_pair(testing.allocator, 20, 15, 15, 303);
    defer testing.allocator.free(eq.local_entries);
    defer testing.allocator.free(eq.local_bodies);
    defer testing.allocator.free(eq.peer_entries);
    defer testing.allocator.free(eq.peer_bodies);

    var p_eq = try locator.Planner.init(&eq.local_cat, .{});
    const r_eq = try run_planner_against_publisher(
        &p_eq,
        &eq.local_cat,
        &eq.peer_cat,
        std.math.maxInt(u256),
        test_now_seconds,
    );
    try testing.expectEqual(locator.Decision{ .rejected = .insufficient_work }, r_eq.decision);

    // Peer behind on same chain and identical tip require zero subscriptions.
    const behind = try build_forked_pair(testing.allocator, 20, 10, 0, 304);
    defer testing.allocator.free(behind.local_entries);
    defer testing.allocator.free(behind.local_bodies);
    defer testing.allocator.free(behind.peer_entries);
    defer testing.allocator.free(behind.peer_bodies);
    var p_beh = try locator.Planner.init(&behind.local_cat, .{});
    const r_beh = try run_planner_against_publisher(
        &p_beh,
        &behind.local_cat,
        &behind.peer_cat,
        std.math.maxInt(u256),
        test_now_seconds,
    );
    try testing.expectEqual(@as(u32, 0), r_beh.opens);
    try testing.expectEqual(locator.Decision{ .rejected = .peer_behind }, r_beh.decision);

    var p_same = try locator.Planner.init(&behind.local_cat, .{});
    const r_same = try run_planner_against_publisher(
        &p_same,
        &behind.local_cat,
        &behind.local_cat,
        1,
        test_now_seconds,
    );
    try testing.expectEqual(@as(u32, 0), r_same.opens);
    try testing.expectEqual(locator.Decision.same_tip, r_same.decision);

    // Stale local tip race: advancing local catalog mid-probe fails closed until reset_for_tip.
    var mutable_local = behind.local_cat;
    var p_race = try locator.Planner.init(&mutable_local, .{});
    try extend_regtest_catalog(&mutable_local, 1, 999_999);
    try testing.expect(p_race.is_stale(&mutable_local));
    try testing.expectError(error.StaleLocalTip, p_race.poll_action(&mutable_local));
    p_race.reset_for_tip(&mutable_local);
    try testing.expect(!p_race.is_stale(&mutable_local));
}

test "negative faults: wrong network, bad status, tampered difficulty, tip move restart" {
    var entries: [12]catalog.Entry = undefined;
    var bodies: [12 * regtest_cap]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    try extend_regtest_catalog(&cat, 5, 11);

    var planner = try locator.Planner.init(&cat, .{ .max_tip_restarts = 1 });
    // Inconsistent peer height claim for our own tip -> PeerHeightMismatch.
    var bad_st = v2.header_sync.Status{
        .work_anchor_height = 0,
        .work_anchor_hash = cat.entries[0].hash,
        .selected_tip_height = 99,
        .selected_tip_hash = cat.tip(),
        .suffix_cumulative_work = @splat(0),
        .oldest_retained_height = 0,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    };
    try testing.expectError(error.PeerHeightMismatch, planner.on_peer_status(&cat, bad_st));

    // Wrong-network small max_message_bytes on Mainnet fails InvalidPeerStatus.
    var main_entries: [4]catalog.Entry = undefined;
    var main_bodies: [32 * 1024]u8 = undefined;
    const main_cat = try catalog.Catalog.init(.mainnet, &main_entries, &main_bodies);
    var main_planner = try locator.Planner.init(&main_cat, .{});
    bad_st.max_message_bytes = 300;
    try testing.expectError(
        error.InvalidPeerStatus,
        main_planner.on_peer_status(&main_cat, bad_st),
    );

    // Peer tip race: target_not_retained with updated Status restarts once, then rejects.
    const tip_a = codec_chain.sha256d("tip-a");
    const tip_b = codec_chain.sha256d("tip-b");
    bad_st.max_message_bytes = 65_536;
    bad_st.selected_tip_height = 7;
    bad_st.selected_tip_hash = tip_a;
    try planner.on_peer_status(&cat, bad_st);
    const open1 = (try planner.poll_action(&cat)).open_subscription;
    bad_st.selected_tip_hash = tip_b;
    try planner.on_peer_status(&cat, bad_st);
    try planner.on_outcome(&cat, &.{
        .subscription_id = open1.subscription_id,
        .initial_target_tip_hash = tip_a,
        .outcome = .target_not_retained,
    });
    const open2 = (try planner.poll_action(&cat)).open_subscription;
    try testing.expectEqual(tip_b, open2.target_hash);
    try planner.on_outcome(&cat, &.{
        .subscription_id = open2.subscription_id,
        .initial_target_tip_hash = tip_b,
        .outcome = .target_not_retained,
    });
    try testing.expectEqual(
        locator.Decision{ .rejected = .peer_tip_moved },
        (try planner.poll_action(&cat)).decided,
    );
}

test "adversarial header pages: wrong difficulty, broken linkage, lower locator, premature close" {
    var entries: [8]catalog.Entry = undefined;
    var bodies: [8 * regtest_cap]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    try extend_regtest_catalog(&cat, 4, 21);

    var blk_buf: [regtest_cap]u8 = undefined;
    const raw_next = make_regtest_block(&blk_buf, cat.tip(), genesis_time + 50, 999);
    var hdr_bad_bits: [177]u8 = undefined;
    @memcpy(&hdr_bad_bits, raw_next[0..177]);
    std.mem.writeInt(u32, hdr_bad_bits[104..108], difficulty.pow_limit_bits_regtest + 1, .little);
    const bad_bits_hash = codec_chain.sha256d(&hdr_bad_bits);

    var planner = try locator.Planner.init(&cat, .{});
    try planner.on_peer_status(&cat, .{
        .work_anchor_height = 0,
        .work_anchor_hash = cat.entries[0].hash,
        .selected_tip_height = 5,
        .selected_tip_hash = bad_bits_hash,
        .suffix_cumulative_work = @splat(0xff),
        .oldest_retained_height = 0,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    });
    const open = (try planner.poll_action(&cat)).open_subscription;
    var page_buf: [512]u8 = undefined;
    const f_bits = try v2.header_sync.encode_headers_frame(&page_buf, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = bad_bits_hash,
        .common_ancestor_height = 4,
        .common_ancestor_hash = cat.tip(),
        .reaches_initial_target = true,
        .tree_aux_schema = .none,
        .headers_bytes = &hdr_bad_bits,
        .body_sizes = &.{322},
        .tree_aux_records = &.{},
    }, 177);
    const dec_bits = try v2.header_sync.decode_frame(f_bits, 177, v2.header_sync.frame_cap);
    try testing.expectError(error.WrongDifficulty, planner.on_headers_page(
        &cat,
        &dec_bits.message.headers,
        @intCast(f_bits.len - v2.frame_header_bytes),
        test_now_seconds,
    ));

    // Dishonest peer skipping higher locator triggers LowerLocatorPassed.
    const hdr_at_4 = try cat.header(4);
    const f_low = try v2.header_sync.encode_headers_frame(&page_buf, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = bad_bits_hash,
        .common_ancestor_height = 3,
        .common_ancestor_hash = cat.entries[3].hash,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = hdr_at_4,
        .body_sizes = &.{322},
        .tree_aux_records = &.{},
    }, 177);
    const dec_low = try v2.header_sync.decode_frame(f_low, 177, v2.header_sync.frame_cap);
    try testing.expectError(error.LowerLocatorPassed, planner.on_headers_page(
        &cat,
        &dec_low.message.headers,
        @intCast(f_low.len - v2.frame_header_bytes),
        test_now_seconds,
    ));

    // Premature subscription_closed fails closed without selecting a chain.
    try planner.on_outcome(&cat, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = bad_bits_hash,
        .outcome = .subscription_closed,
    });
    try testing.expectEqual(
        locator.Decision{ .rejected = .premature_close },
        (try planner.poll_action(&cat)).decided,
    );
}

test "delayed outcome after reset_for_tip matches once on both fields and rejects extras" {
    var entries: [10]catalog.Entry = undefined;
    var bodies: [10 * regtest_cap]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    try extend_regtest_catalog(&cat, 3, 41);

    const target_a = codec_chain.sha256d("target-delayed-a");
    const target_wrong = codec_chain.sha256d("target-delayed-wrong");
    var planner = try locator.Planner.init(&cat, .{});
    try planner.on_peer_status(&cat, .{
        .work_anchor_height = 0,
        .work_anchor_hash = cat.entries[0].hash,
        .selected_tip_height = 6,
        .selected_tip_hash = target_a,
        .suffix_cumulative_work = @splat(0),
        .oldest_retained_height = 0,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    });
    const open = (try planner.poll_action(&cat)).open_subscription;

    // External local tip move while subscription is live moves it to draining and emits Close.
    try extend_regtest_catalog(&cat, 1, 88);
    planner.reset_for_tip(&cat);
    try testing.expect(planner.has_draining());
    try testing.expect(planner.needs_draining_close());
    const close_req = (try planner.poll_action(&cat)).close_subscription;
    try testing.expectEqual(open.subscription_id, close_req.subscription_id);
    try testing.expectEqual(target_a, close_req.target_hash);
    try testing.expect(!planner.needs_draining_close());

    // Wrong sub_id or wrong target_hash must be rejected without clearing draining.
    try testing.expectError(error.UnexpectedOutcome, planner.on_outcome(&cat, &.{
        .subscription_id = open.subscription_id + 1,
        .initial_target_tip_hash = target_a,
        .outcome = .subscription_closed,
    }));
    try testing.expectError(error.TargetMismatch, planner.on_outcome(&cat, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target_wrong,
        .outcome = .subscription_closed,
    }));
    try testing.expect(planner.has_draining());

    // Exact match on BOTH fields succeeds once; any duplicate/extra outcome fails closed.
    try planner.on_outcome(&cat, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target_a,
        .outcome = .subscription_closed,
    });
    try testing.expect(!planner.has_draining());
    try testing.expectError(error.UnexpectedOutcome, planner.on_outcome(&cat, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target_a,
        .outcome = .subscription_closed,
    }));
}

test "real Mainnet blocks 0..10 extension and real NU7 recording rejection" {
    var local_entries: [11]catalog.Entry = undefined;
    var local_bodies: [32 * 1024]u8 = undefined;
    var local_cat = try catalog.Catalog.init(.mainnet, &local_entries, &local_bodies);
    var peer_entries: [11]catalog.Entry = undefined;
    var peer_bodies: [32 * 1024]u8 = undefined;
    var peer_cat = try catalog.Catalog.init(.mainnet, &peer_entries, &peer_bodies);

    inline for (1..11) |i| {
        const raw = @embedFile(std.fmt.comptimePrint("../../testdata/mainnet/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(raw, .mainnet);
        peer_cat.publish(&parsed, raw);
        if (i <= 4) local_cat.publish(&parsed, raw);
    }
    const last_hdr_raw = try peer_cat.header(10);
    var hr = try codec_chain.Reader.init(last_hdr_raw);
    const last_hdr = try block.Header.read(&hr, .mainnet);

    var planner = try locator.Planner.init(&local_cat, .{});
    const run = try run_planner_against_publisher(
        &planner,
        &local_cat,
        &peer_cat,
        1,
        last_hdr.time,
    );
    switch (run.decision) {
        .select_candidate => |plan| {
            try testing.expectEqual(@as(u32, 4), plan.ancestor_height);
            try testing.expect(!plan.is_reorg);
            try testing.expectEqual(@as(u32, 10), plan.end_height);
            try testing.expectEqual(@as(u256, 0), plan.local_suffix_work);
            try testing.expect(plan.peer_suffix_work > 0);
        },
        else => return error.TestUnexpectedResult,
    }

    // Real Mainnet NU7 tip (height 3,543,291+) with finalized `oldest_retained_height` far
    // above local tip must NOT pre-reject: Stream 5 v9 publishers still serve finalized
    // headers down to genesis unless they reply with `HistoryPruned` / `NoLocatorIntersection`.
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);
    var ref_r = try reference.Reader.init(zref);
    const rec = try ref_r.next();
    const nu7_st = v2.header_sync.Status{
        .work_anchor_height = rec.height,
        .work_anchor_hash = rec.hash,
        .selected_tip_height = rec.height,
        .selected_tip_hash = rec.hash,
        .suffix_cumulative_work = @splat(0xff),
        .oldest_retained_height = rec.height,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    };
    var p_nu7 = try locator.Planner.init(&local_cat, .{});
    try p_nu7.on_peer_status(&local_cat, nu7_st);
    const nu7_open = (try p_nu7.poll_action(&local_cat)).open_subscription;
    try testing.expectEqual(rec.hash, nu7_open.target_hash);
    try testing.expectEqual(@as(u32, 4), nu7_open.locators.heights[0]);
    try testing.expectEqual(@as(u32, 0), nu7_open.locators.heights[nu7_open.locators.count - 1]);
    try p_nu7.on_outcome(&local_cat, &.{
        .subscription_id = nu7_open.subscription_id,
        .initial_target_tip_hash = rec.hash,
        .outcome = .history_pruned,
    });
    try testing.expectEqual(
        locator.Decision{ .rejected = .history_pruned },
        (try p_nu7.poll_action(&local_cat)).decided,
    );

    var p_nu7_disjoint = try locator.Planner.init(&local_cat, .{});
    try p_nu7_disjoint.on_peer_status(&local_cat, nu7_st);
    const open_dis = (try p_nu7_disjoint.poll_action(&local_cat)).open_subscription;
    try p_nu7_disjoint.on_outcome(&local_cat, &.{
        .subscription_id = open_dis.subscription_id,
        .initial_target_tip_hash = rec.hash,
        .outcome = .no_locator_intersection,
    });
    try testing.expectEqual(
        locator.Decision{ .rejected = .no_common_ancestor },
        (try p_nu7_disjoint.poll_action(&local_cat)).decided,
    );
}

test "S3: draining subscription enforces credit, parent, and linkage checks" {
    var entries: [10]catalog.Entry = undefined;
    var bodies: [10 * regtest_cap]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    try extend_regtest_catalog(&cat, 2, 19);

    const target = codec_chain.sha256d("draining-strict-target");
    var planner = try locator.Planner.init(&cat, .{ .page_window_headers = 1 });
    try planner.on_peer_status(&cat, .{
        .work_anchor_height = 0,
        .work_anchor_hash = cat.entries[0].hash,
        .selected_tip_height = 5,
        .selected_tip_hash = target,
        .suffix_cumulative_work = @splat(0),
        .oldest_retained_height = 0,
        .max_headers_per_response = 4,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    });
    const open = (try planner.poll_action(&cat)).open_subscription;
    planner.reset_for_tip(&cat);
    try testing.expect(planner.has_draining());

    var page_buf: [2048]u8 = undefined;
    const h0 = try cat.header(0);
    // 1. Over-credit draining page (count=2 when credit=1) fails CreditExhausted.
    var two_hdrs: [2 * 177]u8 = undefined;
    @memcpy(two_hdrs[0..177], h0);
    @memcpy(two_hdrs[177..], h0);
    const f_over = try v2.header_sync.encode_headers_frame(&page_buf, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target,
        .common_ancestor_height = 2,
        .common_ancestor_hash = cat.tip(),
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = &two_hdrs,
        .body_sizes = &.{ 200, 200 },
        .tree_aux_records = &.{},
    }, 177);
    const d_over = try v2.header_sync.decode_frame(f_over, 177, v2.header_sync.frame_cap);
    try testing.expectError(
        error.CreditExhausted,
        planner.on_headers_page(
            &cat,
            &d_over.message.headers,
            @intCast(f_over.len - 8),
            test_now_seconds,
        ),
    );

    // 2. Wrong parent on draining page fails InvalidParent.
    const f_par = try v2.header_sync.encode_headers_frame(&page_buf, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target,
        .common_ancestor_height = 2,
        .common_ancestor_hash = [_]u8{0xef} ** 32,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = h0,
        .body_sizes = &.{200},
        .tree_aux_records = &.{},
    }, 177);
    const d_par = try v2.header_sync.decode_frame(f_par, 177, v2.header_sync.frame_cap);
    try testing.expectError(
        error.InvalidParent,
        planner.on_headers_page(
            &cat,
            &d_par.message.headers,
            @intCast(f_par.len - 8),
            test_now_seconds,
        ),
    );

    // 3. Broken header linkage on draining page fails InvalidLinkage.
    const f_lnk = try v2.header_sync.encode_headers_frame(&page_buf, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target,
        .common_ancestor_height = 2,
        .common_ancestor_hash = cat.tip(),
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = h0,
        .body_sizes = &.{200},
        .tree_aux_records = &.{},
    }, 177);
    const d_lnk = try v2.header_sync.decode_frame(f_lnk, 177, v2.header_sync.frame_cap);
    try testing.expectError(
        error.InvalidLinkage,
        planner.on_headers_page(
            &cat,
            &d_lnk.message.headers,
            @intCast(f_lnk.len - 8),
            test_now_seconds,
        ),
    );
}

test "restarted peer with finalized oldest_retained_height > 0 syncs from genesis via Grant" {
    const peer_total: u32 = 340;
    const finalized_anchor: u32 = 240;
    const local_entries = try testing.allocator.alloc(catalog.Entry, peer_total + 4);
    defer testing.allocator.free(local_entries);
    const local_bodies = try testing.allocator.alloc(u8, (peer_total + 4) * regtest_cap);
    defer testing.allocator.free(local_bodies);
    const peer_entries = try testing.allocator.alloc(catalog.Entry, peer_total + 4);
    defer testing.allocator.free(peer_entries);
    const peer_bodies = try testing.allocator.alloc(u8, (peer_total + 4) * regtest_cap);
    defer testing.allocator.free(peer_bodies);

    var local_cat = try catalog.Catalog.init(.regtest, local_entries, local_bodies);
    var peer_cat = try catalog.Catalog.init(.regtest, peer_entries, peer_bodies);
    try extend_regtest_catalog(&peer_cat, peer_total, 77_000);

    var pub_st = v2_hdr.HeaderSyncState.init(
        .regtest,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );
    pub_st.status_dirty = false;
    const adapter = v2_src.CatalogSource.init(&peer_cat, peer_total);
    const frame_buf = try testing.allocator.alloc(u8, v2.header_sync.frame_cap);
    defer testing.allocator.free(frame_buf);

    var planner = try locator.Planner.init(&local_cat, .{});
    // Advertise restarted stock Zakura Status: work_anchor & oldest_retained_height == 240.
    try planner.on_peer_status(&local_cat, .{
        .work_anchor_height = finalized_anchor,
        .work_anchor_hash = peer_cat.entries[finalized_anchor].hash,
        .selected_tip_height = peer_total,
        .selected_tip_hash = peer_cat.tip(),
        .suffix_cumulative_work = @splat(0x55),
        .oldest_retained_height = finalized_anchor,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    });

    var res: RunResult = .{ .decision = .same_tip };
    var batches: u32 = 0;
    while (local_cat.height < peer_total) {
        var harness = WireHarness{
            .planner = &planner,
            .pub_st = &pub_st,
            .local_cat = &local_cat,
            .adapter = &adapter,
            .frame_buf = frame_buf,
            .hdr_bytes = 177,
            .now_seconds = test_now_seconds,
            .res = &res,
        };
        var decided = false;
        for (0..512) |_| {
            if (try harness.step()) {
                decided = true;
                break;
            }
        }
        try testing.expect(decided);
        const plan = res.decision.select_candidate;
        try testing.expect(!plan.is_reorg);
        try testing.expectEqual(local_cat.height + 1, plan.start_height);
        for (plan.start_height..plan.end_height + 1) |h_usize| {
            const h: u32 = @intCast(h_usize);
            const raw = try peer_cat.at(h);
            const parsed = try block.Parsed.parse(raw, .regtest);
            try testing.expectEqual(planner.retained_header(h).?.hash, parsed.header.hash);
            try local_cat.reserve(&parsed, raw.len);
            local_cat.publish(&parsed, raw);
        }
        batches += 1;
        if (local_cat.height < peer_total) {
            try testing.expect(planner.has_paused_subscription());
            try testing.expect(planner.resume_after_batch(&local_cat));
        } else {
            try testing.expect(!planner.has_paused_subscription());
        }
    }
    try testing.expectEqual(peer_total, local_cat.height);
    try testing.expectEqual(peer_cat.tip(), local_cat.tip());
    try testing.expectEqual(@as(u32, 3), batches);
    // All 340 blocks synced over ONE Stream 5 Open using Grant continuation across batches.
    try testing.expectEqual(@as(u32, 1), res.opens);
    try testing.expect(res.grants >= 10);
}

test "negative outcomes and Stream 5 v9 outcome window enforcement" {
    const pair = try build_forked_pair(testing.allocator, 0, 0, 200, 912);
    defer testing.allocator.free(pair.local_entries);
    defer testing.allocator.free(pair.local_bodies);
    defer testing.allocator.free(pair.peer_entries);
    defer testing.allocator.free(pair.peer_bodies);

    var pub_st = v2_hdr.HeaderSyncState.init(
        .regtest,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );
    pub_st.status_dirty = false;
    const adapter = v2_src.CatalogSource.init(&pair.peer_cat, 200);
    const frame_buf = try testing.allocator.alloc(u8, v2.header_sync.frame_cap);
    defer testing.allocator.free(frame_buf);

    var planner = try locator.Planner.init(&pair.local_cat, .{});
    try planner.on_peer_status(&pair.local_cat, .{
        .work_anchor_height = 100,
        .work_anchor_hash = pair.peer_cat.entries[100].hash,
        .selected_tip_height = 200,
        .selected_tip_hash = pair.peer_cat.tip(),
        .suffix_cumulative_work = @splat(0x22),
        .oldest_retained_height = 100,
        .max_headers_per_response = 8,
        .max_subscriptions = 1,
        .max_message_bytes = 65_536,
        .tree_aux_schema_mask = 0,
    });
    const open = (try planner.poll_action(&pair.local_cat)).open_subscription;
    const f_open = try v2.header_sync.encode_subscribe_frame(frame_buf, &.{
        .operation = .open,
        .subscription_id = open.subscription_id,
        .update_sequence = 0,
        .initial_target_tip_hash = open.target_hash,
        .acknowledged = open.acknowledged,
        .locator_hashes = open.locators.slice(),
        .added_credit_headers = open.added_credit_headers,
        .added_credit_bytes = open.added_credit_bytes,
        .tree_aux_schema = .none,
    }, 177);
    _ = try pub_st.on_frame(f_open, adapter.as_source(), v2.header_sync.frame_cap);
    const p1 = (try pub_st.poll_outbound(adapter.as_source(), frame_buf)).?;
    const dec1 = try v2.header_sync.decode_frame(p1, 177, v2.header_sync.frame_cap);
    try planner.on_headers_page(
        &pair.local_cat,
        &dec1.message.headers,
        @intCast(p1.len - v2.frame_header_bytes),
        test_now_seconds,
    );

    // After page 1, NoLocatorIntersection / TargetNotRetained / TargetNotSelected are illegal.
    for ([_]v2.header_sync.OutcomeCode{
        .no_locator_intersection,
        .target_not_retained,
        .target_not_selected,
    }) |bad_code| {
        try testing.expectError(error.UnexpectedOutcome, planner.on_outcome(&pair.local_cat, &.{
            .subscription_id = open.subscription_id,
            .initial_target_tip_hash = open.target_hash,
            .outcome = bad_code,
        }));
    }

    // Legal mid-stream HistoryPruned (before reaching initial target) settles as history_pruned.
    try planner.on_outcome(&pair.local_cat, &.{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = open.target_hash,
        .outcome = .history_pruned,
    });
    try testing.expectEqual(
        locator.Decision{ .rejected = .history_pruned },
        (try planner.poll_action(&pair.local_cat)).decided,
    );

    // SubscriptionSuperseded while paused between batches clears paused_for_batch cleanly;
    // out-of-window SubscriptionClosed without Close sent is rejected.
    var p2 = try locator.Planner.init(&pair.local_cat, .{});
    const run2 = try run_planner_against_publisher(
        &p2,
        &pair.local_cat,
        &pair.peer_cat,
        200,
        test_now_seconds,
    );
    try testing.expectEqual(@as(u32, 160), run2.decision.select_candidate.end_height);
    try testing.expect(p2.has_paused_subscription());
    try testing.expectError(error.UnexpectedOutcome, p2.on_outcome(&pair.local_cat, &.{
        .subscription_id = p2.active.sub_id,
        .initial_target_tip_hash = pair.peer_cat.tip(),
        .outcome = .subscription_closed,
    }));
    try p2.on_outcome(&pair.local_cat, &.{
        .subscription_id = p2.active.sub_id,
        .initial_target_tip_hash = pair.peer_cat.tip(),
        .outcome = .subscription_superseded,
    });
    try testing.expect(!p2.has_paused_subscription());
}

test "seeded deterministic property test across arbitrary forks and depths" {
    var prng = std.Random.DefaultPrng.init(0x4c4f_4341_544f_5232);
    const rng = prng.random();

    for (0..30) |trial| {
        const shared = rng.intRangeLessThan(u32, 0, 35);
        const local_ext = rng.intRangeLessThan(u32, 0, 115);
        const peer_ext = rng.intRangeLessThan(u32, 0, 115);
        const pair = try build_forked_pair(
            testing.allocator,
            shared,
            local_ext,
            peer_ext,
            1000 + trial,
        );
        defer testing.allocator.free(pair.local_entries);
        defer testing.allocator.free(pair.local_bodies);
        defer testing.allocator.free(pair.peer_entries);
        defer testing.allocator.free(pair.peer_bodies);

        var planner = try locator.Planner.init(&pair.local_cat, .{});
        const run = try run_planner_against_publisher(
            &planner,
            &pair.local_cat,
            &pair.peer_cat,
            std.math.maxInt(u256),
            test_now_seconds,
        );
        if (local_ext == 0 and peer_ext == 0) {
            try testing.expectEqual(locator.Decision.same_tip, run.decision);
        } else if (peer_ext == 0) {
            try testing.expectEqual(locator.Decision{ .rejected = .peer_behind }, run.decision);
        } else if (local_ext > locator.default_max_depth) {
            const ok_rej = std.meta.eql(
                run.decision,
                .{ .rejected = .no_common_ancestor },
            ) or std.meta.eql(run.decision, .{ .rejected = .fork_too_deep });
            try testing.expect(ok_rej);
        } else if (peer_ext <= local_ext) {
            try testing.expectEqual(
                locator.Decision{ .rejected = .insufficient_work },
                run.decision,
            );
        } else {
            switch (run.decision) {
                .select_candidate => |plan| {
                    try testing.expectEqual(shared, plan.ancestor_height);
                    try testing.expectEqual(local_ext > 0, plan.is_reorg);
                    try testing.expect(plan.peer_suffix_work > plan.local_suffix_work);
                },
                else => return error.TestUnexpectedResult,
            }
        }
    }
}
