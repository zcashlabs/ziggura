//! Deterministic TigerStyle DST property-testing suite for Zakura P2P v2 Sync:
//! - Spec 04: Stream 5, Version 9 Header Sync (`wire/v2/header_sync.zig`,
//!   `p2p/v2/locator.zig`, `p2p/v2/exchange/headers.zig`).
//! - Spec 05: Stream 6, Version 3 Regulated Block Sync (`wire/v2/block_sync.zig`,
//!   `p2p/v2/exchange/blocks.zig`, `p2p/v2/exchange/root.zig`, `p2p/ibd/v2_scheduler.zig`).
//!
//! Exercises wire boundaries, canonical round-trips, fork-aware locator probing, dual header+byte
//! credit accounting, crossed updates/outcomes, reservation & terminal invariants, bidirectional
//! sync without deadlock, and multi-peer pipelined IBD scheduling under stalls/disconnects/faults.
//!
//! Zero ambient time, zero OS RNG, zero recursion, bounded loops, one startup `Runner` allocation
//! per `run`, zero hot-path allocations, and zero resource leaks on drain/close/disconnect.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const Random = @import("../../common/root.zig").seed.Random;
const crypto = @import("../../crypto/root.zig");
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const difficulty = @import("../../consensus/root.zig").difficulty;
const catalog = @import("../../storage/root.zig").catalog;
const node = @import("../../node/root.zig").host;
const v2 = @import("../../wire/root.zig").v2;
const p2p = @import("../../p2p/root.zig");

const v2_exchange = p2p.v2_exchange;
const hdr_sync = v2_exchange.header_sync;
const blk_sync = v2_exchange.block_sync;
const src_mod = v2_exchange.source_mod;
const ibd = p2p.ibd;
const v2_sched = ibd.v2_scheduler;
const ibd_types = ibd.types;
const LinkSync = @FieldType(p2p.v2_link.Link(node.Trial), "sync_ctl");
const LocatorPlanner = @FieldType(LinkSync, "planner");
const Hasher = std.crypto.hash.blake2.Blake2b256;

pub const max_cases: u32 = 65_536;
pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };

pub const Suite = enum(u8) {
    header_wire_bounds = 0,
    fork_locator_planner = 1,
    header_exchange_dst = 2,
    block_wire_bounds = 3,
    block_exchange_dst = 4,
    ibd_v2_scheduler_dst = 5,
};

pub const FailureClass = enum(u8) {
    none = 0,
    header_wire_roundtrip,
    header_wire_boundary,
    locator_invariant,
    locator_work_decision,
    header_sub_credit,
    header_sub_adversarial,
    header_sub_leak,
    block_wire_roundtrip,
    block_wire_boundary,
    block_resv_accounting,
    block_resv_adversarial,
    block_resv_leak,
    ibd_scheduler_invariant,
    ibd_scheduler_progress,
    ibd_scheduler_leak,
};

pub const Fault = enum(u8) {
    none = 0,
    corrupt_header_wire,
    corrupt_locator_work,
    corrupt_header_credit,
    corrupt_block_wire,
    corrupt_block_resv,
    corrupt_ibd_inflight,
    corrupt_drain_leak,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    suite: Suite = .header_wire_bounds,
    class: FailureClass = .none,
    case_index: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert((self.class == .none) == (self.detail_len == 0));
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, summary: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s}: {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

const max_cat_blocks: usize = 96;
const regtest_blk_cap: usize = 512;
const max_ibd_blocks: usize = 200;
const genesis_time: u32 = 1_296_688_602;
const sim_now_seconds: u64 = 1_800_000_000;
const wire_buf_size: usize = 32_768;

/// Startup-allocated workspace holding all state machines, catalogs, and frame scratch buffers.
pub const Runner = struct {
    wire_a: [wire_buf_size]u8 = undefined,
    wire_b: [wire_buf_size]u8 = undefined,
    hdr_scratch: [12 * v2.header_sync.common_header_bytes]u8 = undefined,
    local_entries: [max_cat_blocks]catalog.Entry = undefined,
    peer_entries: [max_cat_blocks]catalog.Entry = undefined,
    local_bodies: [max_cat_blocks * regtest_blk_cap]u8 = undefined,
    peer_bodies: [max_cat_blocks * regtest_blk_cap]u8 = undefined,
    local_cat: catalog.Catalog = undefined,
    peer_cat: catalog.Catalog = undefined,
    planner: LocatorPlanner = undefined,
    pub_hdr: hdr_sync.HeaderSyncState = undefined,
    sub_hdr: hdr_sync.HeaderSyncState = undefined,
    req_blk: blk_sync.BlockSyncState = undefined,
    srv_blk: blk_sync.BlockSyncState = undefined,
    ex_a: v2_exchange.Exchange = undefined,
    ex_b: v2_exchange.Exchange = undefined,
    ctrl_rx_a: [1024]u8 = undefined,
    ctrl_rx_b: [1024]u8 = undefined,
    hdr_rx_a: [16_384]u8 = undefined,
    hdr_rx_b: [16_384]u8 = undefined,
    blk_rx_a: [16_384]u8 = undefined,
    blk_rx_b: [16_384]u8 = undefined,
    ibd_engine: v2_sched.V2Engine = undefined,
    ibd_blocks: [max_ibd_blocks + 1][288]u8 = undefined,
    ibd_hashes: [max_ibd_blocks + 1]c.Hash = undefined,
    ibd_lens: [max_ibd_blocks + 1]u16 = undefined,
    ibd_hdr_scratch: [64 * v2.header_sync.regtest_header_bytes]u8 = undefined,
    ibd_sizes: [64]u32 = undefined,
    expected_ring: [128][32]u8 = undefined,
    arena: ibd.Arena = undefined,
    arena_mapped: bool = false,
    fault: Fault = .none,
};

const CaseResult = struct {
    ok: bool,
    steps: u32 = 0,
    digest: c.Hash = c.zero,
};

const CaseCtx = struct {
    failure: *Failure,
    seed: u64,
    index: u32,
    suite: Suite,

    fn fail(self: CaseCtx, class: FailureClass, steps: u32, summary: []const u8) CaseResult {
        assert(class != .none);
        assert(steps >= 1);
        self.failure.* = .{
            .seed = self.seed,
            .steps = steps,
            .suite = self.suite,
            .class = class,
            .case_index = self.index,
        };
        self.failure.set_detail(summary);
        return .{ .ok = false, .steps = steps };
    }
};

comptime {
    assert(max_cases == 65_536);
    assert(std.meta.fields(Suite).len == 6);
    assert(@sizeOf(Runner) <= 2 * 1024 * 1024);
    assert(block.genesis(.regtest).len <= regtest_blk_cap);
    assert(wire_buf_size >= 16 * v2.header_sync.common_header_bytes);
}

/// Maps any case seed deterministically to one of the 6 sync property suites.
pub fn suite_for_seed(case_seed: u64) Suite {
    const count = std.meta.fields(Suite).len;
    const out: Suite = @enumFromInt(case_seed % count);
    assert(@intFromEnum(out) < count);
    assert(count == 6);
    return out;
}

/// Runs `cases` deterministic sync property cases from `seed` with no injected faults.
pub fn run(allocator: std.mem.Allocator, seed: u64, cases: u32, failure: *Failure) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

/// Runs `cases` deterministic sync property cases with optional `fault` injection.
pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const runner = try allocator.create(Runner);
    defer allocator.destroy(runner);
    runner.fault = fault;
    runner.arena_mapped = false;
    runner.arena = ibd.Arena.map() catch return error.OutOfMemory;
    runner.arena_mapped = true;
    defer if (runner.arena_mapped) runner.arena.unmap();

    var hasher = c.hash_init("ZakuraSyncDst001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        const outcome = run_suite(runner, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        mix_u64(&hasher, case_seed);
        mix_u32(&hasher, outcome.steps);
        hasher.update(&outcome.digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out_digest };
}

fn run_suite(
    r: *Runner,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseResult {
    assert(case_index < max_cases);
    assert(r.arena_mapped);
    const ctx = CaseCtx{
        .failure = failure,
        .seed = case_seed,
        .index = case_index,
        .suite = suite,
    };
    return switch (suite) {
        .header_wire_bounds => eval_header_wire_bounds(r, ctx),
        .fork_locator_planner => eval_fork_locator_planner(r, ctx),
        .header_exchange_dst => eval_header_exchange_dst(r, ctx),
        .block_wire_bounds => eval_block_wire_bounds(r, ctx),
        .block_exchange_dst => eval_block_exchange_dst(r, ctx),
        .ibd_v2_scheduler_dst => eval_ibd_v2_scheduler_dst(r, ctx),
    };
}

fn mix_u32(hasher: *Hasher, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(buf.len == 4);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    hasher.update(&buf);
}

fn mix_u64(hasher: *Hasher, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == value);
    hasher.update(&buf);
}

fn finish_case(hasher: *Hasher, steps: u32) CaseResult {
    assert(steps >= 1);
    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return .{ .ok = true, .steps = steps, .digest = out };
}

fn make_regtest_block(
    buf: *[regtest_blk_cap]u8,
    parent: c.Hash,
    time: u32,
    nonce: u64,
) []const u8 {
    const gen = block.genesis(.regtest);
    assert(gen.len <= buf.len);
    @memcpy(buf[0..gen.len], gen);
    @memcpy(buf[4..36], &parent);
    std.mem.writeInt(u32, buf[100..104], time, .little);
    std.mem.writeInt(u32, buf[104..108], difficulty.pow_limit_bits_regtest, .little);
    std.mem.writeInt(u64, buf[108..116], nonce, .little);
    assert(std.mem.eql(u8, buf[4..36], &parent));
    return buf[0..gen.len];
}

fn extend_regtest_cat(cat: *catalog.Catalog, count: u32, nonce_base: u64) !void {
    assert(cat.network == .regtest);
    assert(cat.height + count < cat.entries.len);
    var buf: [regtest_blk_cap]u8 = undefined;
    for (0..count) |i| {
        const next_h = cat.height + 1;
        const t = genesis_time + next_h * 10;
        const raw = make_regtest_block(&buf, cat.tip(), t, nonce_base + @as(u64, i));
        const parsed = try block.Parsed.parse(raw, .regtest);
        try cat.reserve(&parsed, raw.len);
        cat.publish(&parsed, raw);
    }
}

fn init_forked_catalogs(
    r: *Runner,
    shared: u32,
    local_extra: u32,
    peer_extra: u32,
    seed: u64,
) !void {
    assert(shared + local_extra + 2 < max_cat_blocks);
    assert(shared + peer_extra + 2 < max_cat_blocks);
    r.local_cat = try catalog.Catalog.init(.regtest, &r.local_entries, &r.local_bodies);
    try extend_regtest_cat(&r.local_cat, shared, seed *% 10_000 + 1);
    r.peer_cat = try catalog.Catalog.init(.regtest, &r.peer_entries, &r.peer_bodies);
    for (1..shared + 1) |h| {
        const raw = try r.local_cat.at(@intCast(h));
        const parsed = try block.Parsed.parse(raw, .regtest);
        try r.peer_cat.reserve(&parsed, raw.len);
        r.peer_cat.publish(&parsed, raw);
    }
    try extend_regtest_cat(&r.local_cat, local_extra, seed *% 10_000 + 500_000);
    try extend_regtest_cat(&r.peer_cat, peer_extra, seed *% 10_000 + 900_000);
}

// =============================================================================
// Suite 0: Header Sync v9 Wire & Bounds (Spec 04 §4)
// =============================================================================

const WireCheckResult = enum { ok, roundtrip_fail, boundary_fail };

fn eval_header_wire_bounds(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4101 };
    var hasher = c.hash_init("SyncHdrWire00001".*);
    const profiles = [_]u32{
        v2.header_sync.regtest_header_bytes,
        v2.header_sync.common_header_bytes,
    };
    var steps: u32 = 0;
    for (profiles) |hdr_bytes| {
        if (!check_hdr_status_wire(r, &rng, &hasher, hdr_bytes)) {
            return ctx.fail(.header_wire_boundary, steps + 1, "status wire check failed");
        }
        steps += 1;
        if (!check_hdr_subscribe_wire(r, &rng, &hasher, hdr_bytes)) {
            return ctx.fail(.header_wire_boundary, steps + 1, "subscribe wire check failed");
        }
        steps += 1;
        const page_ok = check_hdr_page_wire(r, &rng, &hasher, hdr_bytes);
        if (page_ok == .roundtrip_fail) {
            return ctx.fail(.header_wire_roundtrip, steps + 1, "headers page roundtrip");
        }
        if (page_ok == .boundary_fail) {
            return ctx.fail(.header_wire_boundary, steps + 1, "headers page boundary");
        }
        if (check_hdr_outcomes_wire(r, hdr_bytes) != .ok) {
            return ctx.fail(.header_wire_boundary, steps + 1, "headers outcome boundary");
        }
        steps += 1;
    }
    if (!fuzz_hdr_decode(r, &rng, &hasher)) {
        return ctx.fail(.header_wire_boundary, steps + 1, "fuzz header decode");
    }
    steps += 1;
    assert(steps == 7);
    assert(r.fault != .corrupt_header_wire);
    return finish_case(&hasher, steps);
}

fn check_hdr_status_wire(r: *Runner, rng: *Random, hasher: *Hasher, hdr_bytes: u32) bool {
    const hs = v2.header_sync;
    const tip_h: u32 = rng.below(v2.codec.height_max);
    const anchor_h: u32 = if (tip_h == 0) 0 else rng.below(tip_h + 1);
    const oldest_h: u32 = if (tip_h == 0) 0 else rng.below(tip_h + 1);
    const schema_mask: u32 = rng.below(2);
    const min_msg = hs.smallest_page(hdr_bytes, if (schema_mask == 1) .v1 else .none);
    var st = hs.Status{
        .work_anchor_height = anchor_h,
        .work_anchor_hash = undefined,
        .selected_tip_height = tip_h,
        .selected_tip_hash = undefined,
        .suffix_cumulative_work = undefined,
        .oldest_retained_height = oldest_h,
        .max_headers_per_response = 1 + rng.below(hs.max_range),
        .max_subscriptions = 1,
        .max_message_bytes = min_msg + rng.below(hs.max_message_bytes - min_msg + 1),
        .tree_aux_schema_mask = schema_mask,
    };
    rng.fill(&st.work_anchor_hash);
    rng.fill(&st.selected_tip_hash);
    rng.fill(&st.suffix_cumulative_work);

    const f = hs.encode_status_frame(&r.wire_a, &st, hdr_bytes) catch return false;
    if (f.len != v2.frame_header_bytes + hs.status_payload_bytes) return false;
    const dec = hs.decode_frame(f, hdr_bytes, hs.frame_cap) catch return false;
    if (!std.meta.eql(dec.message.status, st)) return false;

    var bad = st;
    bad.max_headers_per_response = 0;
    if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    bad = st;
    bad.max_headers_per_response = hs.max_range + 1;
    if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    bad = st;
    bad.max_subscriptions = 2;
    if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    bad = st;
    bad.max_message_bytes = min_msg - 1;
    if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    bad = st;
    bad.tree_aux_schema_mask = 2;
    if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    if (st.selected_tip_height < v2.codec.height_max) {
        bad = st;
        bad.work_anchor_height = st.selected_tip_height + 1;
        if (hs.encode_status_frame(&r.wire_b, &bad, hdr_bytes)) |_| return false else |_| {}
    }

    var mut: [130]u8 = undefined;
    @memcpy(&mut, f);
    mut[2] = 1;
    if (hs.decode_frame(&mut, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    if (hs.decode_frame(f[0 .. f.len - 1], hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    hasher.update(f);
    assert(f.len == 130);
    assert(dec.consumed == 130);
    return true;
}

fn check_hdr_subscribe_wire(r: *Runner, rng: *Random, hasher: *Hasher, hdr_bytes: u32) bool {
    const hs = v2.header_sync;
    const loc_n: usize = 1 + rng.below(hs.max_locator_hashes);
    var locs: [hs.max_locator_hashes][32]u8 = undefined;
    for (0..loc_n) |i| {
        rng.fill(&locs[i]);
        locs[i][0] = @intCast(i);
    }
    const schema: hs.AuxSchema = if (rng.below(2) == 0) .none else .v1;
    const min_b = hs.smallest_page(hdr_bytes, schema);
    var target: [32]u8 = undefined;
    rng.fill(&target);
    const sub_id = 1 + rng.next();
    const open = hs.SubscribeHeaders{
        .operation = .open,
        .subscription_id = if (sub_id == 0) 1 else sub_id,
        .update_sequence = 0,
        .initial_target_tip_hash = target,
        .acknowledged = .{ .height = 10, .hash = locs[0], .headers = 0, .bytes = 0 },
        .locator_hashes = locs[0..loc_n],
        .added_credit_headers = 1 + rng.below(hs.max_push_credit_headers),
        .added_credit_bytes = min_b + rng.below(hs.max_push_credit_bytes - min_b + 1),
        .tree_aux_schema = schema,
    };
    const f_open = hs.encode_subscribe_frame(&r.wire_a, &open, hdr_bytes) catch return false;
    const d_open = hs.decode_frame(f_open, hdr_bytes, hs.frame_cap) catch return false;
    if (d_open.message.subscribe_headers.locator_hashes.len != loc_n) return false;
    hasher.update(f_open);

    if (loc_n >= 2) {
        var dup_locs = locs;
        dup_locs[1] = dup_locs[0];
        var bad_dup = open;
        bad_dup.locator_hashes = dup_locs[0..loc_n];
        if (hs.encode_subscribe_frame(&r.wire_b, &bad_dup, hdr_bytes)) |_| return false else |_| {}
    }
    var bad_open = open;
    bad_open.added_credit_bytes = min_b - 1;
    if (hs.encode_subscribe_frame(&r.wire_b, &bad_open, hdr_bytes)) |_| return false else |_| {}
    bad_open = open;
    bad_open.update_sequence = 1;
    if (hs.encode_subscribe_frame(&r.wire_b, &bad_open, hdr_bytes)) |_| return false else |_| {}

    assert(f_open.len >= v2.frame_header_bytes + hs.subscribe_min_bytes);
    assert(f_open.len <= v2.frame_header_bytes + hs.subscribe_max_bytes);
    return check_hdr_grant_close_wire(r, open.subscription_id, target, schema, min_b, hdr_bytes);
}

fn check_hdr_grant_close_wire(
    r: *Runner,
    sub_id: u64,
    target: [32]u8,
    schema: v2.header_sync.AuxSchema,
    min_open_b: u32,
    hdr_bytes: u32,
) bool {
    const hs = v2.header_sync;
    const min_grant_b = hs.smallest_page(hdr_bytes, .none);
    const grant_ok = hs.SubscribeHeaders{
        .operation = .grant,
        .subscription_id = sub_id,
        .update_sequence = 1,
        .initial_target_tip_hash = target,
        .acknowledged = .{ .height = 11, .hash = target, .headers = 1, .bytes = min_open_b },
        .locator_hashes = &.{},
        .added_credit_headers = 0,
        .added_credit_bytes = min_grant_b,
        .tree_aux_schema = schema,
    };
    const fg = hs.encode_subscribe_frame(&r.wire_a, &grant_ok, hdr_bytes) catch return false;
    _ = hs.decode_frame(fg, hdr_bytes, hs.frame_cap) catch return false;
    var bad_grant = grant_ok;
    bad_grant.added_credit_bytes = min_grant_b - 1;
    if (hs.encode_subscribe_frame(&r.wire_b, &bad_grant, hdr_bytes)) |_| return false else |_| {}

    var close_msg = grant_ok;
    close_msg.operation = .close;
    close_msg.added_credit_headers = 0;
    close_msg.added_credit_bytes = 0;
    const fc = hs.encode_subscribe_frame(&r.wire_a, &close_msg, hdr_bytes) catch return false;
    _ = hs.decode_frame(fc, hdr_bytes, hs.frame_cap) catch return false;
    close_msg.added_credit_headers = 1;
    if (hs.encode_subscribe_frame(&r.wire_b, &close_msg, hdr_bytes)) |_| return false else |_| {}
    assert(fg.len == v2.frame_header_bytes + hs.subscribe_min_bytes);
    assert(fc.len == v2.frame_header_bytes + hs.subscribe_min_bytes);
    return true;
}

fn fill_valid_wire_headers(buf: []u8, count: u32, hdr_bytes: u32, rng: *Random) void {
    const hs = v2.header_sync;
    assert(buf.len == count * hdr_bytes);
    assert(hdr_bytes == hs.regtest_header_bytes or hdr_bytes == hs.common_header_bytes);
    rng.fill(buf);
    for (0..count) |i| {
        const hdr = buf[i * hdr_bytes .. (i + 1) * hdr_bytes];
        std.mem.writeInt(u32, hdr[0..4], 4 + rng.below(4), .little);
        if (hdr_bytes == hs.regtest_header_bytes) {
            hdr[hs.header_prefix_bytes] = hs.regtest_solution_bytes;
        } else {
            hdr[hs.header_prefix_bytes] = 0xfd;
            std.mem.writeInt(
                u16,
                hdr[hs.header_prefix_bytes + 1 ..][0..2],
                hs.common_solution_bytes,
                .little,
            );
        }
    }
}

fn build_valid_aux(
    aux: *[4]v2.header_sync.TreeAuxRecordV1,
    base_h: u32,
    count: u32,
    hdr_bytes: u32,
) void {
    const hs = v2.header_sync;
    assert(count >= 1 and count <= 4);
    assert(base_h + count <= v2.codec.height_max);
    for (0..count) |i| {
        const h = base_h + 1 + @as(u32, @intCast(i));
        const nu5_ok = hdr_bytes == hs.common_header_bytes and
            (rules.epoch(.mainnet, h).at_least(.nu5) or rules.epoch(.testnet, h).at_least(.nu5));
        const nu63_ok = hdr_bytes == hs.common_header_bytes and
            (rules.epoch(.mainnet, h).at_least(.nu6_3) or
                rules.epoch(.testnet, h).at_least(.nu6_3));
        aux[i] = .{
            .height = h,
            .sapling_root = @splat(@intCast(i + 1)),
            .orchard_root = if (nu5_ok) @splat(@intCast(i + 2)) else hs.empty_orchard_root,
            .ironwood_root = if (nu63_ok) @splat(@intCast(i + 3)) else hs.empty_ironwood_root,
            .sapling_tx_count = i,
            .orchard_tx_count = if (nu5_ok) i + 1 else 0,
            .ironwood_tx_count = 0,
            .auth_data_root = if (nu5_ok) @splat(@intCast(i + 4)) else @splat(0),
        };
    }
}

fn check_hdr_page_s1_negatives(r: *Runner, hdr_bytes: u32) bool {
    const hs = v2.header_sync;
    const hdr = r.hdr_scratch[0..hdr_bytes];
    @memset(hdr, 0);
    std.mem.writeInt(u32, hdr[0..4], 4, .little);
    if (hdr_bytes == hs.regtest_header_bytes) {
        hdr[hs.header_prefix_bytes] = hs.regtest_solution_bytes;
    } else {
        hdr[hs.header_prefix_bytes] = 0xfd;
        std.mem.writeInt(
            u16,
            hdr[hs.header_prefix_bytes + 1 ..][0..2],
            hs.common_solution_bytes,
            .little,
        );
    }
    const sizes = [_]u32{200};
    var aux = [_]hs.TreeAuxRecordV1{.{
        .height = 11,
        .sapling_root = @splat(0x01),
        .orchard_root = hs.empty_orchard_root,
        .ironwood_root = hs.empty_ironwood_root,
        .sapling_tx_count = 0,
        .orchard_tx_count = 0,
        .ironwood_tx_count = 0,
        .auth_data_root = @splat(0),
    }};
    const base_in = hs.HeadersInput{
        .subscription_id = 7,
        .initial_target_tip_hash = @splat(0x55),
        .common_ancestor_height = 10,
        .common_ancestor_hash = @splat(0x44),
        .reaches_initial_target = false,
        .tree_aux_schema = .v1,
        .headers_bytes = hdr,
        .body_sizes = &sizes,
        .tree_aux_records = &aux,
    };
    // S1: version < 4, bit 31 set, bad solution size, non-canonical roots, pre-NU5 roots fail.
    std.mem.writeInt(u32, hdr[0..4], 3, .little);
    const f_v3 = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_v3, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    std.mem.writeInt(u32, hdr[0..4], 0x8000_0004, .little);
    const f_v31 = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_v31, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    std.mem.writeInt(u32, hdr[0..4], 4, .little);
    hdr[hs.header_prefix_bytes] ^= 1;
    const f_sol = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_sol, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    hdr[hs.header_prefix_bytes] ^= 1;

    std.mem.writeInt(u256, &aux[0].sapling_root, crypto.jubjub.fq_modulus, .little);
    const f_sap = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_sap, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    aux[0].sapling_root = @splat(0x01);

    std.mem.writeInt(u256, &aux[0].orchard_root, crypto.pallas.fp_modulus, .little);
    const f_orc = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_orc, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    aux[0].orchard_root = @splat(0x02); // canonical, but non-empty pre-NU5!
    const f_pre = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_pre, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    aux[0].orchard_root = hs.empty_orchard_root;
    aux[0].height = 10; // height mismatch (expected 11)
    const f_hm = hs.encode_headers_frame(&r.wire_b, &base_in, hdr_bytes) catch return false;
    if (hs.decode_frame(f_hm, hdr_bytes, hs.frame_cap)) |_| return false else |_| {}
    assert(hdr_bytes == hs.regtest_header_bytes or hdr_bytes == hs.common_header_bytes);
    assert(sizes[0] == 200);
    return true;
}

fn check_hdr_page_wire(
    r: *Runner,
    rng: *Random,
    hasher: *Hasher,
    hdr_bytes: u32,
) WireCheckResult {
    const hs = v2.header_sync;
    const count: u32 = 1 + rng.below(4);
    const schema: hs.AuxSchema = if (rng.below(2) == 0) .none else .v1;
    const hdr_slice = r.hdr_scratch[0 .. count * hdr_bytes];
    fill_valid_wire_headers(hdr_slice, count, hdr_bytes, rng);
    var sizes: [4]u32 = undefined;
    var aux: [4]hs.TreeAuxRecordV1 = undefined;
    const base_h: u32 = rng.below(v2.codec.height_max - 10);
    for (0..count) |i| sizes[i] = rng.below(v2.codec.max_block_bytes + 1);
    build_valid_aux(&aux, base_h, count, hdr_bytes);
    const input = hs.HeadersInput{
        .subscription_id = 1 + rng.below(10_000),
        .initial_target_tip_hash = @splat(0x55),
        .common_ancestor_height = base_h,
        .common_ancestor_hash = @splat(0x44),
        .reaches_initial_target = rng.below(2) == 1,
        .tree_aux_schema = schema,
        .headers_bytes = hdr_slice,
        .body_sizes = sizes[0..count],
        .tree_aux_records = if (schema == .v1) aux[0..count] else &.{},
    };
    const fp = hs.encode_headers_frame(&r.wire_a, &input, hdr_bytes) catch return .boundary_fail;
    const dp = hs.decode_frame(fp, hdr_bytes, hs.frame_cap) catch return .roundtrip_fail;
    const pg = dp.message.headers;
    const exp_cnt = if (r.fault == .corrupt_header_wire) count + 1 else count;
    if (pg.count != exp_cnt or pg.tree_aux_schema != schema) return .roundtrip_fail;
    if (!std.mem.eql(u8, pg.header_at(0), hdr_slice[0..hdr_bytes])) return .roundtrip_fail;
    if (pg.body_size_at(count - 1) != sizes[count - 1]) return .roundtrip_fail;
    if (schema == .v1 and !std.meta.eql(pg.tree_aux_at(0).?, aux[0])) return .roundtrip_fail;
    hasher.update(fp);

    var bad_in = input;
    bad_in.common_ancestor_height = v2.codec.height_max;
    if (hs.encode_headers_frame(&r.wire_b, &bad_in, hdr_bytes)) |_| {
        return .boundary_fail;
    } else |_| {}
    sizes[0] = v2.codec.max_block_bytes + 1;
    bad_in = input;
    bad_in.body_sizes = sizes[0..count];
    if (hs.encode_headers_frame(&r.wire_b, &bad_in, hdr_bytes)) |_| {
        return .boundary_fail;
    } else |_| {}
    if (!check_hdr_page_s1_negatives(r, hdr_bytes)) return .boundary_fail;
    assert(pg.count == count);
    assert(dp.consumed == fp.len);
    return .ok;
}

fn check_hdr_outcomes_wire(r: *Runner, hdr_bytes: u32) WireCheckResult {
    const hs = v2.header_sync;
    const legal_codes = [_]hs.OutcomeCode{
        .target_not_retained, .no_locator_intersection, .history_pruned,
        .target_not_selected, .subscription_superseded, .subscription_closed,
    };
    var checked: u32 = 0;
    for (legal_codes) |code| {
        const out_msg = hs.HeadersOutcome{
            .subscription_id = 77,
            .initial_target_tip_hash = @splat(0x55),
            .outcome = code,
        };
        const fo = hs.encode_outcome_frame(&r.wire_b, &out_msg) catch return .boundary_fail;
        const do = hs.decode_frame(fo, hdr_bytes, hs.frame_cap) catch return .roundtrip_fail;
        if (!std.meta.eql(do.message.headers_outcome, out_msg)) return .roundtrip_fail;
        checked += 1;
        if (code == .subscription_closed) {
            var bad_code: [49]u8 = undefined;
            @memcpy(&bad_code, fo);
            bad_code[48] = 4;
            if (hs.decode_frame(&bad_code, hdr_bytes, hs.frame_cap)) |_| {
                return .boundary_fail;
            } else |_| {}
            bad_code[48] = 7;
            @memset(bad_code[8..16], 0); // sub_id = 0
            if (hs.decode_frame(&bad_code, hdr_bytes, hs.frame_cap)) |_| {
                return .boundary_fail;
            } else |_| {}
        }
    }
    assert(checked == legal_codes.len);
    assert(hdr_bytes == hs.regtest_header_bytes or hdr_bytes == hs.common_header_bytes);
    return .ok;
}

fn fuzz_hdr_decode(r: *Runner, rng: *Random, hasher: *Hasher) bool {
    var accepted: u32 = 0;
    for (0..32) |_| {
        const len: usize = rng.below(300);
        rng.fill(r.wire_b[0..len]);
        if (v2.header_sync.decode_frame(
            r.wire_b[0..len],
            v2.header_sync.regtest_header_bytes,
            4096,
        )) |_| accepted += 1 else |_| {}
        if (v2.header_sync.decode_frame(
            r.wire_b[0..len],
            v2.header_sync.common_header_bytes,
            4096,
        )) |_| accepted += 1 else |_| {}
    }
    mix_u32(hasher, accepted);
    assert(accepted <= 64);
    assert(wire_buf_size >= 300);
    return true;
}

// =============================================================================
// Suite 1: Fork-Aware Locator & Chain Selection Planner (Spec 04 §6.11)
// =============================================================================

fn eval_fork_locator_planner(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4202 };
    var hasher = c.hash_init("SyncLocator00001".*);
    const shared: u32 = rng.below(24);
    const local_extra: u32 = rng.below(28);
    const peer_extra: u32 = rng.below(32);
    const page_win: u32 = switch (rng.below(4)) {
        0 => 1,
        1 => 3,
        2 => 6,
        else => 12,
    };
    init_forked_catalogs(r, shared, local_extra, peer_extra, ctx.seed) catch {
        return ctx.fail(.locator_invariant, 1, "catalog init failed");
    };
    r.planner = LocatorPlanner.init(&r.local_cat, .{
        .max_depth = 64,
        .page_window_headers = page_win,
    }) catch return ctx.fail(.locator_invariant, 1, "planner init failed");
    r.pub_hdr = hdr_sync.HeaderSyncState.init(
        .regtest,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );
    r.pub_hdr.status_dirty = false;

    const peer_adapter = src_mod.CatalogSource.init(&r.peer_cat, r.peer_cat.height + 1);
    const peer_src = peer_adapter.as_source();
    const peer_st = make_status_from_source(peer_src, @min(page_win, 8));
    r.planner.on_peer_status(&r.local_cat, peer_st) catch {
        return ctx.fail(.locator_invariant, 2, "on_peer_status failed");
    };

    const run_res = drive_locator_exchange(r, peer_src, &hasher, ctx);
    if (!run_res.ok) return run_res;
    const dec = r.planner.current_decision() orelse {
        return ctx.fail(.locator_invariant, run_res.steps + 1, "planner did not settle");
    };
    if (!verify_locator_decision(r, dec, shared, local_extra, peer_extra)) {
        return ctx.fail(.locator_work_decision, run_res.steps + 1, "work/decision mismatch");
    }
    if (!check_locator_adversarial(r, ctx.seed)) {
        return ctx.fail(.locator_invariant, run_res.steps + 2, "adversarial locator check");
    }
    if (!drain_locator_sub(r, peer_src)) {
        return ctx.fail(.header_sub_leak, run_res.steps + 3, "locator draining sub leaked");
    }
    mix_u32(&hasher, @intFromEnum(dec));
    assert(!r.planner.has_draining());
    assert(r.pub_hdr.pub_sub == null);
    return finish_case(&hasher, run_res.steps + 3);
}

fn make_status_from_source(source: src_mod.ChainSource, max_per_resp: u32) v2.header_sync.Status {
    const t = source.tip();
    assert(max_per_resp >= 1 and max_per_resp <= v2.header_sync.max_range);
    assert(t.low_height <= t.high_height);
    return .{
        .work_anchor_height = t.low_height,
        .work_anchor_hash = t.anchor_hash,
        .selected_tip_height = t.high_height,
        .selected_tip_hash = t.tip_hash,
        .suffix_cumulative_work = src_mod.work_to_le_bytes(t.work),
        .oldest_retained_height = t.low_height,
        .max_headers_per_response = max_per_resp,
        .max_subscriptions = 1,
        .max_message_bytes = v2.header_sync.max_message_bytes,
        .tree_aux_schema_mask = 0,
    };
}

fn drive_locator_exchange(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    hasher: *Hasher,
    ctx: CaseCtx,
) CaseResult {
    const hdr_bytes = v2.header_sync.regtest_header_bytes;
    var steps: u32 = 2;
    assert(hdr_bytes == 177);
    assert(!r.planner.is_stale(&r.local_cat));
    for (0..256) |_| {
        steps += 1;
        const act = r.planner.poll_action(&r.local_cat) catch {
            return ctx.fail(.locator_invariant, steps, "poll_action error");
        };
        if (act == .decided) return .{ .ok = true, .steps = steps };
        if (!dispatch_locator_action(r, act, peer_src, hdr_bytes, hasher)) {
            return ctx.fail(.locator_invariant, steps, "locator step failed");
        }
    }
    return ctx.fail(.locator_invariant, steps, "locator exchange did not converge");
}

fn dispatch_locator_action(
    r: *Runner,
    act: anytype,
    peer_src: src_mod.ChainSource,
    hdr_bytes: u32,
    hasher: *Hasher,
) bool {
    assert(hdr_bytes == v2.header_sync.regtest_header_bytes);
    assert(act != .decided);
    switch (act) {
        .open_subscription => |req| {
            if (!check_locator_set(&r.local_cat, &req.locators)) return false;
            const msg = v2.header_sync.SubscribeHeaders{
                .operation = .open,
                .subscription_id = req.subscription_id,
                .update_sequence = 0,
                .initial_target_tip_hash = req.target_hash,
                .acknowledged = req.acknowledged,
                .locator_hashes = req.locators.slice(),
                .added_credit_headers = req.added_credit_headers,
                .added_credit_bytes = req.added_credit_bytes,
                .tree_aux_schema = .none,
            };
            mix_u32(hasher, req.locators.count);
            return send_sub_to_pub(r, &msg, peer_src, hdr_bytes);
        },
        .grant_credit => |req| {
            const msg = v2.header_sync.SubscribeHeaders{
                .operation = .grant,
                .subscription_id = req.subscription_id,
                .update_sequence = req.update_sequence,
                .initial_target_tip_hash = req.target_hash,
                .acknowledged = req.acknowledged,
                .locator_hashes = &.{},
                .added_credit_headers = req.added_credit_headers,
                .added_credit_bytes = req.added_credit_bytes,
                .tree_aux_schema = .none,
            };
            return send_sub_to_pub(r, &msg, peer_src, hdr_bytes);
        },
        .close_subscription => |req| {
            const msg = v2.header_sync.SubscribeHeaders{
                .operation = .close,
                .subscription_id = req.subscription_id,
                .update_sequence = req.update_sequence,
                .initial_target_tip_hash = req.target_hash,
                .acknowledged = req.acknowledged,
                .locator_hashes = &.{},
                .added_credit_headers = 0,
                .added_credit_bytes = 0,
                .tree_aux_schema = .none,
            };
            return send_sub_to_pub(r, &msg, peer_src, hdr_bytes);
        },
        .idle => return deliver_one_pub_frame_to_planner(r, peer_src, hdr_bytes, hasher),
        .decided => unreachable,
    }
}

fn check_locator_set(cat: *const catalog.Catalog, locs: *const @FieldType(
    @FieldType(LocatorPlanner, "active"),
    "locators",
)) bool {
    if (locs.count == 0 or locs.count > v2.header_sync.max_locator_hashes) return false;
    for (0..locs.count) |i| {
        const h = locs.heights[i];
        if (h > cat.height) return false;
        if (!std.mem.eql(u8, &locs.hashes[i], &cat.entries[h].hash)) return false;
        if (i > 0 and locs.heights[i] >= locs.heights[i - 1]) return false;
    }
    assert(locs.count >= 1);
    assert(locs.count <= 13);
    return true;
}

fn send_sub_to_pub(
    r: *Runner,
    msg: *const v2.header_sync.SubscribeHeaders,
    peer_src: src_mod.ChainSource,
    hdr_bytes: u32,
) bool {
    const f = v2.header_sync.encode_subscribe_frame(&r.wire_a, msg, hdr_bytes) catch return false;
    _ = r.pub_hdr.on_frame(f, peer_src, v2.header_sync.frame_cap) catch return false;
    assert(f.len >= v2.frame_header_bytes + v2.header_sync.subscribe_min_bytes);
    assert(msg.subscription_id >= 1);
    return true;
}

fn deliver_one_pub_frame_to_planner(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    hdr_bytes: u32,
    hasher: *Hasher,
) bool {
    const out = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse
        return false;
    const dec = v2.header_sync.decode_frame(out, hdr_bytes, v2.header_sync.frame_cap) catch
        return false;
    const plen: u32 = @intCast(out.len - v2.frame_header_bytes);
    switch (dec.message) {
        .headers => |pg| {
            r.planner.on_headers_page(&r.local_cat, &pg, plen, sim_now_seconds) catch return false;
            mix_u32(hasher, pg.count);
        },
        .headers_outcome => |oc| {
            r.planner.on_outcome(&r.local_cat, &oc) catch return false;
            mix_u32(hasher, @intFromEnum(oc.outcome));
        },
        else => return false,
    }
    assert(plen > 0);
    assert(dec.consumed == out.len);
    return true;
}

fn verify_locator_decision(
    r: *const Runner,
    dec: @TypeOf(r.planner.decision.?),
    shared: u32,
    local_extra: u32,
    peer_extra: u32,
) bool {
    const expect_win = if (r.fault == .corrupt_locator_work)
        peer_extra <= local_extra
    else
        peer_extra > local_extra;
    assert(r.local_cat.height == shared + local_extra);
    assert(r.peer_cat.height == shared + peer_extra);
    if (local_extra == 0 and peer_extra == 0) {
        return if (r.fault == .corrupt_locator_work) false else dec == .same_tip;
    }
    if (peer_extra == 0 and local_extra > 0) {
        return if (r.fault == .corrupt_locator_work)
            false
        else
            (dec == .rejected and dec.rejected == .peer_behind);
    }
    if (expect_win) {
        if (dec != .select_candidate) return false;
        const plan = dec.select_candidate;
        if (plan.ancestor_height != shared) return false;
        if (plan.peer_suffix_work <= plan.local_suffix_work) return false;
        if (plan.is_reorg != (local_extra > 0)) return false;
        return plan.end_height == shared + peer_extra;
    }
    return dec == .rejected and dec.rejected == .insufficient_work;
}

fn drain_locator_sub(r: *Runner, peer_src: src_mod.ChainSource) bool {
    const hdr_bytes = v2.header_sync.regtest_header_bytes;
    var dummy = c.hash_init("DrainLocator0001".*);
    for (0..16) |_| {
        if (r.pub_hdr.pending_outcome_tx == null and r.pub_hdr.pub_sub == null and
            !r.planner.has_draining())
        {
            break;
        }
        if (r.planner.needs_draining_close()) {
            const act = r.planner.poll_action(&r.local_cat) catch return false;
            if (act == .close_subscription) {
                const req = act.close_subscription;
                const msg = v2.header_sync.SubscribeHeaders{
                    .operation = .close,
                    .subscription_id = req.subscription_id,
                    .update_sequence = req.update_sequence,
                    .initial_target_tip_hash = req.target_hash,
                    .acknowledged = req.acknowledged,
                    .locator_hashes = &.{},
                    .added_credit_headers = 0,
                    .added_credit_bytes = 0,
                    .tree_aux_schema = .none,
                };
                if (!send_sub_to_pub(r, &msg, peer_src, hdr_bytes)) return false;
            }
        }
        if (r.pub_hdr.pending_outcome_tx != null or r.pub_hdr.pub_sub != null) {
            if (!deliver_one_pub_frame_to_planner(r, peer_src, hdr_bytes, &dummy)) break;
        }
    }
    assert(r.pub_hdr.pending_outcome_tx == null);
    assert(!r.planner.has_draining());
    return r.pub_hdr.pub_sub == null;
}

fn check_locator_adversarial(r: *Runner, seed: u64) bool {
    var p2 = LocatorPlanner.init(&r.local_cat, .{ .max_depth = 32 }) catch return false;
    var bad_st = make_status_from_source(
        src_mod.CatalogSource.init(&r.peer_cat, 1).as_source(),
        4,
    );
    bad_st.selected_tip_height = v2.codec.height_max + 1;
    if (p2.on_peer_status(&r.local_cat, bad_st)) |_| return false else |_| {}

    const unsol_out = v2.header_sync.HeadersOutcome{
        .subscription_id = 999,
        .initial_target_tip_hash = @splat(0x11),
        .outcome = .subscription_closed,
    };
    if (p2.on_outcome(&r.local_cat, &unsol_out)) |_| return false else |_| {}
    if (!check_locator_draining_s3(r)) return false;
    assert(seed == seed);
    assert(!p2.has_draining());
    return true;
}

fn check_locator_draining_s3(r: *Runner) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    var p3 = LocatorPlanner.init(&r.local_cat, .{ .max_depth = 32, .page_window_headers = 1 }) catch
        return false;
    const target = c.sha256d("locator-draining-s3-target");
    p3.on_peer_status(&r.local_cat, .{
        .work_anchor_height = 0,
        .work_anchor_hash = r.local_cat.entries[0].hash,
        .selected_tip_height = r.local_cat.height + 4,
        .selected_tip_hash = target,
        .suffix_cumulative_work = @splat(0x11),
        .oldest_retained_height = 0,
        .max_headers_per_response = 4,
        .max_subscriptions = 1,
        .max_message_bytes = hs.max_message_bytes,
        .tree_aux_schema_mask = 0,
    }) catch return false;
    const open = (p3.poll_action(&r.local_cat) catch return false).open_subscription;
    p3.reset_for_tip(&r.local_cat);
    // S3: draining page with wrong parent MUST fail closed (InvalidParent).
    const h0 = r.local_cat.header(0) catch return false;
    @memcpy(r.hdr_scratch[0..hb], h0);
    const sizes1 = [_]u32{200};
    const bad_parent = hs.HeadersInput{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target,
        .common_ancestor_height = r.local_cat.height,
        .common_ancestor_hash = @splat(0xfe),
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = r.hdr_scratch[0..hb],
        .body_sizes = &sizes1,
        .tree_aux_records = &.{},
    };
    const f_bp = hs.encode_headers_frame(&r.wire_b, &bad_parent, hb) catch return false;
    const d_bp = hs.decode_frame(f_bp, hb, hs.frame_cap) catch return false;
    const p_bp: u32 = @intCast(f_bp.len - v2.frame_header_bytes);
    if (p3.on_headers_page(&r.local_cat, &d_bp.message.headers, p_bp, sim_now_seconds)) |_| {
        return false;
    } else |_| {}
    // S3: draining page exceeding credit (count=2 when credit=1) MUST fail closed.
    @memcpy(r.hdr_scratch[hb .. 2 * hb], h0);
    const sizes2 = [_]u32{ 200, 200 };
    const over_cred = hs.HeadersInput{
        .subscription_id = open.subscription_id,
        .initial_target_tip_hash = target,
        .common_ancestor_height = r.local_cat.height,
        .common_ancestor_hash = r.local_cat.tip(),
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = r.hdr_scratch[0 .. 2 * hb],
        .body_sizes = &sizes2,
        .tree_aux_records = &.{},
    };
    const f_oc = hs.encode_headers_frame(&r.wire_b, &over_cred, hb) catch return false;
    const d_oc = hs.decode_frame(f_oc, hb, hs.frame_cap) catch return false;
    const p_oc: u32 = @intCast(f_oc.len - v2.frame_header_bytes);
    if (p3.on_headers_page(&r.local_cat, &d_oc.message.headers, p_oc, sim_now_seconds)) |_| {
        return false;
    } else |_| {}
    assert(p3.has_draining());
    assert(open.subscription_id >= 1);
    return true;
}

// =============================================================================
// Suite 2: Header Sync Subscription / Credit / Crossed Close DST (Spec 04)
// =============================================================================

fn eval_header_exchange_dst(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4303 };
    var hasher = c.hash_init("SyncHdrExch00001".*);
    const peer_len: u32 = 12 + rng.below(24);
    const local_len: u32 = rng.below(6);
    init_forked_catalogs(r, local_len, 0, peer_len - local_len, ctx.seed) catch {
        return ctx.fail(.header_sub_credit, 1, "catalog init failed");
    };
    r.sub_hdr = hdr_sync.HeaderSyncState.init(
        .regtest,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );
    r.pub_hdr = hdr_sync.HeaderSyncState.init(
        .regtest,
        v2.header_sync.frame_cap,
        v2.header_sync.max_message_bytes,
    );

    const local_ad = src_mod.CatalogSource.init(&r.local_cat, r.local_cat.height + 1);
    const peer_ad = src_mod.CatalogSource.init(&r.peer_cat, r.peer_cat.height + 1);
    const local_src = local_ad.as_source();
    const peer_src = peer_ad.as_source();

    const st_p = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch {
        return ctx.fail(.header_sub_credit, 2, "pub status encode");
    }).?;
    _ = r.sub_hdr.on_frame(st_p, local_src, v2.header_sync.frame_cap) catch {
        return ctx.fail(.header_sub_credit, 2, "sub status decode");
    };
    const st_s = (r.sub_hdr.poll_outbound(local_src, &r.wire_b) catch {
        return ctx.fail(.header_sub_credit, 3, "sub status encode");
    }).?;
    _ = r.pub_hdr.on_frame(st_s, peer_src, v2.header_sync.frame_cap) catch {
        return ctx.fail(.header_sub_credit, 3, "pub status decode");
    };

    const window: u32 = 2 + rng.below(10);
    const use_stop = rng.below(3) == 0;
    const stop_span = peer_len - local_len - 3;
    const stop_h: ?u32 = if (use_stop) local_len + 3 + rng.below(stop_span) else null;
    _ = r.sub_hdr.open_subscription_until(local_src, window, stop_h) catch {
        return ctx.fail(.header_sub_credit, 4, "open_subscription_until failed");
    };

    const drive = drive_header_sub_dst(r, &rng, local_src, peer_src, &hasher, ctx);
    if (!drive.ok) return drive;
    if (!check_hdr_sub_adversarial(r, local_src, peer_src)) {
        return ctx.fail(.header_sub_adversarial, drive.steps + 1, "adversarial check failed");
    }

    r.sub_hdr.prune_tracked_through(peer_len);
    const leaked = r.sub_hdr.sub != null or r.pub_hdr.pub_sub != null or
        r.sub_hdr.pending_sub_tx != null or r.pub_hdr.pending_outcome_tx != null or
        r.sub_hdr.tracked_len != 0 or r.fault == .corrupt_drain_leak;
    if (leaked) return ctx.fail(.header_sub_leak, drive.steps + 2, "resource leak after drain");
    assert(r.sub_hdr.tracked_len == 0);
    assert(r.pub_hdr.pub_sub == null);
    return finish_case(&hasher, drive.steps + 2);
}

fn drive_header_sub_dst(
    r: *Runner,
    rng: *Random,
    local_src: src_mod.ChainSource,
    peer_src: src_mod.ChainSource,
    hasher: *Hasher,
    ctx: CaseCtx,
) CaseResult {
    var steps: u32 = 4;
    var saw_outcome = false;
    var cross_tested = false;
    assert(r.sub_hdr.sub != null);
    assert(r.sub_hdr.pending_sub_tx != null);
    for (0..256) |_| {
        steps += 1;
        if (r.sub_hdr.tracked_len > 0 and rng.below(3) == 0) {
            if (r.sub_hdr.highest_tracked_height()) |hi| {
                r.sub_hdr.prune_tracked_through(hi -| rng.below(3));
            }
        }
        if (!maybe_test_crossed_close(r, local_src, peer_src, &cross_tested, hasher)) {
            return ctx.fail(.header_sub_credit, steps, "crossed page rejected");
        }
        if (r.sub_hdr.poll_outbound(local_src, &r.wire_b) catch {
            return ctx.fail(.header_sub_credit, steps, "sub poll_outbound err");
        }) |upd_f| {
            _ = r.pub_hdr.on_frame(upd_f, peer_src, v2.header_sync.frame_cap) catch {
                return ctx.fail(.header_sub_credit, steps, "pub on_frame upd err");
            };
            mix_u32(hasher, @intCast(upd_f.len));
        }
        if (!deliver_pub_frame_to_sub(r, local_src, peer_src, &saw_outcome, hasher)) {
            return ctx.fail(.header_sub_credit, steps, "dual credit accounting drift");
        }
        if (r.sub_hdr.sub) |*s| {
            if (r.sub_hdr.tracked_len + s.credit_headers > hdr_sync.max_tracked_headers) {
                return ctx.fail(.header_sub_credit, steps, "tracked+credit exceeds ring");
            }
        }
        if (saw_outcome and r.sub_hdr.sub == null and r.pub_hdr.pub_sub == null) {
            return .{ .ok = true, .steps = steps };
        }
    }
    return ctx.fail(.header_sub_credit, steps, "header exchange did not finish");
}

fn maybe_test_crossed_close(
    r: *Runner,
    local_src: src_mod.ChainSource,
    peer_src: src_mod.ChainSource,
    cross_tested: *bool,
    hasher: *Hasher,
) bool {
    assert(r.sub_hdr.tracked_len <= hdr_sync.max_tracked_headers);
    if (cross_tested.* or r.pub_hdr.pub_sub == null or r.sub_hdr.sub == null) {
        assert(r.sub_hdr.header_bytes == v2.header_sync.regtest_header_bytes);
        return true;
    }
    const sub = &(r.sub_hdr.sub.?);
    if (sub.close_sent or r.sub_hdr.pending_sub_tx != null or sub.pages_received == 0) return true;
    const in_flight = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse {
        return true;
    };
    cross_tested.* = true;
    if (r.sub_hdr.close_subscription()) |_| {
        _ = r.sub_hdr.on_frame(in_flight, local_src, v2.header_sync.frame_cap) catch return false;
        mix_u32(hasher, 0xC105_E001);
    } else |_| {
        _ = r.sub_hdr.on_frame(in_flight, local_src, v2.header_sync.frame_cap) catch return false;
    }
    assert(cross_tested.*);
    return true;
}

fn deliver_pub_frame_to_sub(
    r: *Runner,
    local_src: src_mod.ChainSource,
    peer_src: src_mod.ChainSource,
    saw_outcome: *bool,
    hasher: *Hasher,
) bool {
    const pub_f = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse {
        assert(r.pub_hdr.pending_outcome_tx == null);
        assert(r.sub_hdr.tracked_len <= hdr_sync.max_tracked_headers);
        return true;
    };
    const pre_hdr = if (r.sub_hdr.sub) |*s| s.credit_headers else 0;
    const pre_bytes = if (r.sub_hdr.sub) |*s| s.credit_bytes else 0;
    const ev = r.sub_hdr.on_frame(pub_f, local_src, v2.header_sync.frame_cap) catch return false;
    if (ev == .headers_page) {
        const pg = ev.headers_page;
        const post_hdr = if (r.sub_hdr.sub) |*s| s.credit_headers else 0;
        const post_bytes = if (r.sub_hdr.sub) |*s| s.credit_bytes else 0;
        const obs_hdr = if (r.fault == .corrupt_header_credit) post_hdr + 1 else post_hdr;
        if (obs_hdr > v2.header_sync.max_push_credit_headers or
            post_bytes > v2.header_sync.max_push_credit_bytes)
        {
            return false;
        }
        const added_h: u32 = if (r.sub_hdr.pending_sub_tx) |*tx| tx.added_credit_headers else 0;
        const added_b: u32 = if (r.sub_hdr.pending_sub_tx) |*tx| tx.added_credit_bytes else 0;
        if (obs_hdr != pre_hdr - pg.count + added_h or
            post_bytes != pre_bytes - pg.payload_len + added_b)
        {
            return false;
        }
        mix_u32(hasher, pg.last_height);
    } else if (ev == .headers_outcome) {
        saw_outcome.* = true;
        mix_u32(hasher, @intFromEnum(ev.headers_outcome.outcome));
    }
    assert(pub_f.len > v2.frame_header_bytes);
    assert(r.sub_hdr.tracked_len <= hdr_sync.max_tracked_headers);
    return true;
}

fn check_hdr_sub_adversarial(
    r: *Runner,
    local_src: src_mod.ChainSource,
    peer_src: src_mod.ChainSource,
) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    const unsol_out = hs.HeadersOutcome{
        .subscription_id = 42,
        .initial_target_tip_hash = peer_src.tip().tip_hash,
        .outcome = .subscription_closed,
    };
    const f_out = hs.encode_outcome_frame(&r.wire_a, &unsol_out) catch return false;
    if (r.sub_hdr.on_frame(f_out, local_src, hs.frame_cap)) |_| return false else |_| {}

    const tip_h = local_src.tip().tip_hash;
    const open_v1 = hs.SubscribeHeaders{
        .operation = .open,
        .subscription_id = 55,
        .update_sequence = 0,
        .initial_target_tip_hash = peer_src.tip().tip_hash,
        .acknowledged = .{ .height = 0, .hash = tip_h, .headers = 0, .bytes = 0 },
        .locator_hashes = &.{tip_h},
        .added_credit_headers = 4,
        .added_credit_bytes = hs.smallest_page(hb, .v1),
        .tree_aux_schema = .v1,
    };
    const f_v1 = hs.encode_subscribe_frame(&r.wire_a, &open_v1, hb) catch return false;
    if (r.pub_hdr.on_frame(f_v1, peer_src, hs.frame_cap)) |_| return false else |_| {}
    assert(r.sub_hdr.sub == null);
    assert(r.pub_hdr.pub_sub == null);
    return check_hdr_pub_credit_overflow(r, peer_src, open_v1);
}

fn check_hdr_pub_credit_overflow(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    base_open: v2.header_sync.SubscribeHeaders,
) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    var open_ok = base_open;
    open_ok.tree_aux_schema = .none;
    open_ok.added_credit_headers = hs.max_push_credit_headers;
    open_ok.added_credit_bytes = hs.max_push_credit_bytes;
    const f_ok = hs.encode_subscribe_frame(&r.wire_a, &open_ok, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_ok, peer_src, hs.frame_cap) catch return false;

    const bad_grant = hs.SubscribeHeaders{
        .operation = .grant,
        .subscription_id = 55,
        .update_sequence = 1,
        .initial_target_tip_hash = open_ok.initial_target_tip_hash,
        .acknowledged = open_ok.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 1,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    const f_bg = hs.encode_subscribe_frame(&r.wire_a, &bad_grant, hb) catch return false;
    if (r.pub_hdr.on_frame(f_bg, peer_src, hs.frame_cap)) |_| return false else |_| {}

    var bad_target = bad_grant;
    bad_target.added_credit_headers = 0;
    bad_target.added_credit_bytes = hs.smallest_page(hb, .none);
    bad_target.initial_target_tip_hash[0] ^= 0xff;
    const f_bt = hs.encode_subscribe_frame(&r.wire_a, &bad_target, hb) catch return false;
    if (r.pub_hdr.on_frame(f_bt, peer_src, hs.frame_cap)) |_| return false else |_| {}

    const close_ok = hs.SubscribeHeaders{
        .operation = .close,
        .subscription_id = 55,
        .update_sequence = 1,
        .initial_target_tip_hash = open_ok.initial_target_tip_hash,
        .acknowledged = open_ok.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 0,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    // S2: sequence gap (seq=2 when last_seq=0) and bogus ack cursor MUST fail closed.
    var gap_grant = bad_grant;
    gap_grant.update_sequence = 2;
    gap_grant.added_credit_headers = 0;
    gap_grant.added_credit_bytes = hs.smallest_page(hb, .none);
    const f_gap = hs.encode_subscribe_frame(&r.wire_a, &gap_grant, hb) catch return false;
    if (r.pub_hdr.on_frame(f_gap, peer_src, hs.frame_cap)) |_| return false else |_| {}
    var bad_ack = close_ok;
    bad_ack.acknowledged.height += 1;
    const f_ba = hs.encode_subscribe_frame(&r.wire_a, &bad_ack, hb) catch return false;
    if (r.pub_hdr.on_frame(f_ba, peer_src, hs.frame_cap)) |_| return false else |_| {}

    const f_cl = hs.encode_subscribe_frame(&r.wire_a, &close_ok, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_cl, peer_src, hs.frame_cap) catch return false;
    _ = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse return false;
    // S2: reusing closed subscription_id 55 MUST fail closed (REG_CLOSE_18).
    const f_reuse = hs.encode_subscribe_frame(&r.wire_a, &open_ok, hb) catch return false;
    if (r.pub_hdr.on_frame(f_reuse, peer_src, hs.frame_cap)) |_| return false else |_| {}
    assert(r.pub_hdr.pub_sub == null);
    assert(r.pub_hdr.pending_outcome_tx == null);
    if (!check_hdr_pub_tombstone(r, peer_src, open_ok)) return false;
    if (!check_hdr_pub_unacked_overflow(r, peer_src, open_ok)) return false;
    return check_hdr_sub_overcredit_and_outcome(r, peer_src);
}

fn check_hdr_pub_tombstone(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    base_open: v2.header_sync.SubscribeHeaders,
) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    var miss = base_open;
    miss.subscription_id = 56;
    miss.initial_target_tip_hash = @splat(0xee);
    miss.added_credit_headers = 4;
    miss.added_credit_bytes = 4 * hs.smallest_page(hb, .none);
    const f_miss = hs.encode_subscribe_frame(&r.wire_a, &miss, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_miss, peer_src, hs.frame_cap) catch return false;
    _ = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse return false;

    const x_grant = hs.SubscribeHeaders{
        .operation = .grant,
        .subscription_id = 56,
        .update_sequence = 1,
        .initial_target_tip_hash = miss.initial_target_tip_hash,
        .acknowledged = miss.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 2,
        .added_credit_bytes = 2 * hs.smallest_page(hb, .none),
        .tree_aux_schema = .none,
    };
    const f_xg = hs.encode_subscribe_frame(&r.wire_a, &x_grant, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_xg, peer_src, hs.frame_cap) catch return false;
    const x_close = hs.SubscribeHeaders{
        .operation = .close,
        .subscription_id = 56,
        .update_sequence = 2,
        .initial_target_tip_hash = miss.initial_target_tip_hash,
        .acknowledged = miss.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 0,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    const f_xc = hs.encode_subscribe_frame(&r.wire_a, &x_close, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_xc, peer_src, hs.frame_cap) catch return false;
    if (r.pub_hdr.pending_outcome_tx != null) return false;
    const f_reuse56 = hs.encode_subscribe_frame(&r.wire_a, &miss, hb) catch return false;
    if (r.pub_hdr.on_frame(f_reuse56, peer_src, hs.frame_cap)) |_| return false else |_| {}
    assert(r.pub_hdr.pub_sub == null);
    assert(r.pub_hdr.pending_outcome_tx == null);
    return true;
}

fn check_hdr_pub_unacked_overflow(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    base_open: v2.header_sync.SubscribeHeaders,
) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    var full = base_open;
    full.subscription_id = 57;
    full.added_credit_headers = hs.max_push_credit_headers;
    full.added_credit_bytes = hs.max_push_credit_bytes;
    const f_full = hs.encode_subscribe_frame(&r.wire_a, &full, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_full, peer_src, hs.frame_cap) catch return false;
    _ = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse return false;
    const over_unacked = hs.SubscribeHeaders{
        .operation = .grant,
        .subscription_id = 57,
        .update_sequence = 1,
        .initial_target_tip_hash = full.initial_target_tip_hash,
        .acknowledged = full.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 1,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    const f_ou = hs.encode_subscribe_frame(&r.wire_a, &over_unacked, hb) catch return false;
    if (r.pub_hdr.on_frame(f_ou, peer_src, hs.frame_cap)) |_| return false else |_| {}
    const cl57 = hs.SubscribeHeaders{
        .operation = .close,
        .subscription_id = 57,
        .update_sequence = 1,
        .initial_target_tip_hash = full.initial_target_tip_hash,
        .acknowledged = full.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 0,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    const f_cl57 = hs.encode_subscribe_frame(&r.wire_a, &cl57, hb) catch return false;
    _ = r.pub_hdr.on_frame(f_cl57, peer_src, hs.frame_cap) catch return false;
    _ = (r.pub_hdr.poll_outbound(peer_src, &r.wire_a) catch return false) orelse return false;
    assert(r.pub_hdr.pub_sub == null);
    assert(r.pub_hdr.pending_outcome_tx == null);
    return true;
}

fn check_hdr_sub_overcredit_and_outcome(r: *Runner, peer_src: src_mod.ChainSource) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    const tip = peer_src.tip();
    const loc = [_][32]u8{tip.anchor_hash};
    const lh = [_]u32{tip.low_height};
    r.sub_hdr.open_custom_subscription(
        900,
        tip.tip_hash,
        tip.high_height,
        .{ .height = tip.low_height, .hash = tip.anchor_hash, .headers = 0, .bytes = 0 },
        &loc,
        &lh,
        1,
        hs.smallest_page(hb, .none),
    ) catch return false;
    _ = r.sub_hdr.poll_outbound(null, &r.wire_a) catch return false;

    // Premature SubscriptionClosed before Close was sent MUST fail closed.
    const bad_out = hs.HeadersOutcome{
        .subscription_id = 900,
        .initial_target_tip_hash = tip.tip_hash,
        .outcome = .subscription_closed,
    };
    const f_bad = hs.encode_outcome_frame(&r.wire_a, &bad_out) catch return false;
    if (r.sub_hdr.on_frame(f_bad, null, hs.frame_cap)) |_| return false else |_| {}

    // Over-credit Headers page (count=2 when credit=1) MUST fail closed.
    const h1 = peer_src.header_at(1).?;
    const h2 = peer_src.header_at(2).?;
    @memcpy(r.hdr_scratch[0..hb], h1);
    @memcpy(r.hdr_scratch[hb .. 2 * hb], h2);
    const sizes = [_]u32{ 200, 200 };
    const over_pg = hs.HeadersInput{
        .subscription_id = 900,
        .initial_target_tip_hash = tip.tip_hash,
        .common_ancestor_height = tip.low_height,
        .common_ancestor_hash = tip.anchor_hash,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = r.hdr_scratch[0 .. 2 * hb],
        .body_sizes = &sizes,
        .tree_aux_records = &.{},
    };
    const f_over = hs.encode_headers_frame(&r.wire_a, &over_pg, hb) catch return false;
    if (r.sub_hdr.on_frame(f_over, null, hs.frame_cap)) |_| return false else |_| {}

    // Legal SubscriptionSuperseded cleanly terminates the custom subscription.
    const ok_out = hs.HeadersOutcome{
        .subscription_id = 900,
        .initial_target_tip_hash = tip.tip_hash,
        .outcome = .subscription_superseded,
    };
    const f_ok = hs.encode_outcome_frame(&r.wire_a, &ok_out) catch return false;
    _ = r.sub_hdr.on_frame(f_ok, null, hs.frame_cap) catch return false;
    assert(r.sub_hdr.sub == null);
    assert(r.sub_hdr.pending_sub_tx == null);
    return check_hdr_sub_target_locator_s3(r, peer_src);
}

fn check_hdr_sub_target_locator_s3(r: *Runner, peer_src: src_mod.ChainSource) bool {
    const hs = v2.header_sync;
    const hb = hs.regtest_header_bytes;
    const tip = peer_src.tip();
    const locs_eq = [_][32]u8{ tip.tip_hash, tip.anchor_hash };
    const lh_eq = [_]u32{ tip.high_height, tip.low_height };
    r.sub_hdr.open_custom_subscription(
        901,
        tip.tip_hash,
        tip.high_height,
        .{ .height = tip.high_height, .hash = tip.tip_hash, .headers = 0, .bytes = 0 },
        &locs_eq,
        &lh_eq,
        2,
        2 * hs.smallest_page(hb, .none),
    ) catch return false;
    _ = r.sub_hdr.poll_outbound(null, &r.wire_a) catch return false;
    const sizes = [_]u32{200};
    const bad_anc_pg = hs.HeadersInput{
        .subscription_id = 901,
        .initial_target_tip_hash = tip.tip_hash,
        .common_ancestor_height = tip.low_height,
        .common_ancestor_hash = tip.anchor_hash,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = r.hdr_scratch[0..hb],
        .body_sizes = &sizes,
        .tree_aux_records = &.{},
    };
    const f_ba_pg = hs.encode_headers_frame(&r.wire_a, &bad_anc_pg, hb) catch return false;
    if (r.sub_hdr.on_frame(f_ba_pg, null, hs.frame_cap)) |_| return false else |_| {}
    const end_901 = hs.HeadersOutcome{
        .subscription_id = 901,
        .initial_target_tip_hash = tip.tip_hash,
        .outcome = .subscription_superseded,
    };
    const f_e901 = hs.encode_outcome_frame(&r.wire_a, &end_901) catch return false;
    _ = r.sub_hdr.on_frame(f_e901, null, hs.frame_cap) catch return false;
    assert(r.sub_hdr.sub == null);
    assert(r.sub_hdr.pending_sub_tx == null);
    return true;
}

// =============================================================================
// Suite 3: Block Sync v3 Wire & Bounds (Spec 05 §4)
// =============================================================================

fn eval_block_wire_bounds(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4404 };
    var hasher = c.hash_init("SyncBlkWire00001".*);
    const bs = v2.block_sync;
    const cap: u32 = bs.max_message_bytes + v2.frame_header_bytes;

    if (!check_blk_status_wire(r, &rng, &hasher, cap)) {
        return ctx.fail(.block_wire_boundary, 1, "block status wire check failed");
    }
    const r_res = check_blk_ranges_and_body_wire(r, &rng, &hasher, cap);
    if (r_res == .roundtrip_fail) {
        return ctx.fail(.block_wire_roundtrip, 2, "block range/body roundtrip failed");
    }
    if (r_res == .boundary_fail) {
        return ctx.fail(.block_wire_boundary, 2, "block range/body boundary failed");
    }
    if (!fuzz_blk_decode(r, &rng, &hasher)) {
        return ctx.fail(.block_wire_boundary, 3, "block fuzz decode failed");
    }
    assert(r.fault != .corrupt_block_wire);
    assert(cap == 3_145_736);
    return finish_case(&hasher, 3);
}

fn check_blk_status_wire(r: *Runner, rng: *Random, hasher: *Hasher, cap: u32) bool {
    const bs = v2.block_sync;
    const high: u32 = rng.below(v2.codec.height_max);
    const low: u32 = if (high == 0) 0 else rng.below(high + 1);
    var tip: [32]u8 = undefined;
    rng.fill(&tip);
    const st = bs.Status{
        .servable_low = low,
        .servable_high = high,
        .tip_hash = tip,
        .max_blocks_per_response = 1 + rng.below(bs.max_blocks_per_request),
        .max_inflight_requests = 1 + rng.below(bs.max_inflight_requests),
        .max_response_bytes = 1 + rng.below(bs.max_response_bytes),
    };
    const msg = bs.Message{ .status = st };
    const f = bs.encode_frame(&r.wire_a, &msg, cap) catch return false;
    if (f.len != v2.frame_header_bytes + bs.status_payload_bytes) return false;
    const dec = bs.decode_frame(f, cap) catch return false;
    if (!std.meta.eql(dec.message.status, st)) return false;

    var bad = st;
    bad.max_blocks_per_response = 0;
    if (bs.encode_payload(&r.wire_b, &.{ .status = bad })) |_| return false else |_| {}
    bad = st;
    bad.max_blocks_per_response = bs.max_blocks_per_request + 1;
    if (bs.encode_payload(&r.wire_b, &.{ .status = bad })) |_| return false else |_| {}
    bad = st;
    bad.max_inflight_requests = bs.max_inflight_requests + 1;
    if (bs.encode_payload(&r.wire_b, &.{ .status = bad })) |_| return false else |_| {}
    bad = st;
    bad.max_response_bytes = bs.max_response_bytes + 1;
    if (bs.encode_payload(&r.wire_b, &.{ .status = bad })) |_| return false else |_| {}
    if (low < v2.codec.height_max) {
        bad = st;
        bad.servable_low = high + 1;
        if (bs.encode_payload(&r.wire_b, &.{ .status = bad })) |_| return false else |_| {}
    }
    hasher.update(f);
    assert(f.len == 61);
    assert(dec.consumed == 61);
    return true;
}

fn check_blk_ranges_and_body_wire(
    r: *Runner,
    rng: *Random,
    hasher: *Hasher,
    cap: u32,
) WireCheckResult {
    const bs = v2.block_sync;
    const count: u32 = 1 + rng.below(bs.max_blocks_per_request);
    const max_start = v2.codec.height_max - (count - 1);
    const start: u32 = if (rng.below(4) == 0) max_start else rng.below(max_start + 1);
    const msgs = [_]bs.Message{
        .{ .get_blocks = .{ .start_height = start, .count = count } },
        .{ .blocks_done = .{ .start_height = start, .count = count } },
        .{ .range_unavailable = .{ .start_height = start, .count = count } },
    };
    for (msgs) |m| {
        const f = bs.encode_frame(&r.wire_a, &m, cap) catch return .boundary_fail;
        const dec = bs.decode_frame(f, cap) catch return .roundtrip_fail;
        if (r.fault == .corrupt_block_wire) return .roundtrip_fail;
        if (!std.meta.eql(dec.message, m)) return .roundtrip_fail;
        var mut: [17]u8 = undefined;
        @memcpy(&mut, f);
        mut[8] ^= 0x01;
        if (bs.decode_frame(&mut, cap)) |_| return .boundary_fail else |_| {}
        @memcpy(&mut, f);
        mut[2] = 1;
        if (bs.decode_frame(&mut, cap)) |_| return .boundary_fail else |_| {}
        hasher.update(f);
    }

    const bad_ranges = [_]bs.BlockRange{
        .{ .start_height = v2.codec.height_max, .count = 2 },
        .{ .start_height = 0, .count = 0 },
        .{ .start_height = 0, .count = bs.max_blocks_per_request + 1 },
        .{ .start_height = v2.codec.height_max + 1, .count = 1 },
    };
    for (bad_ranges) |br| {
        if (bs.encode_payload(&r.wire_b, &.{ .get_blocks = br })) |_| {
            return .boundary_fail;
        } else |_| {}
    }

    const gen = block.genesis(.regtest);
    const body_samples = [_][]const u8{ &.{0x42}, gen };
    for (body_samples) |raw| {
        const f = bs.encode_frame(&r.wire_a, &.{ .block = raw }, cap) catch return .boundary_fail;
        const dec = bs.decode_frame(f, cap) catch return .roundtrip_fail;
        if (!std.mem.eql(u8, dec.message.block, raw)) return .roundtrip_fail;
        hasher.update(f[0..@min(f.len, 64)]);
    }
    if (bs.encode_payload(&r.wire_b, &.{ .block = &.{} })) |_| return .boundary_fail else |_| {}
    assert(gen.len > 177);
    assert(count >= 1 and count <= 128);
    return .ok;
}

fn fuzz_blk_decode(r: *Runner, rng: *Random, hasher: *Hasher) bool {
    var ok_cnt: u32 = 0;
    for (0..32) |_| {
        const len: usize = rng.below(256);
        rng.fill(r.wire_b[0..len]);
        if (v2.block_sync.decode_payload(r.wire_b[0..len])) |_| ok_cnt += 1 else |_| {}
        if (v2.block_sync.decode_frame(r.wire_b[0..len], 1024)) |_| ok_cnt += 1 else |_| {}
    }
    mix_u32(hasher, ok_cnt);
    assert(ok_cnt <= 64);
    assert(wire_buf_size >= 256);
    return true;
}

// =============================================================================
// Suite 4: Block Sync Reservation, Interleaving & Bidirectional DST (Spec 05)
// =============================================================================

fn eval_block_exchange_dst(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4505 };
    var hasher = c.hash_init("SyncBlkExch00001".*);
    const chain_len: u32 = 10 + rng.below(18);
    init_forked_catalogs(r, 0, 0, chain_len, ctx.seed) catch {
        return ctx.fail(.block_resv_accounting, 1, "catalog init failed");
    };
    const peer_ad = src_mod.CatalogSource.init(&r.peer_cat, chain_len + 1);
    const peer_src = peer_ad.as_source();

    const part_a = run_interleaved_block_resv_dst(r, &rng, peer_src, chain_len, &hasher, ctx);
    if (!part_a.ok) return part_a;
    if (!check_blk_resv_adversarial(r, peer_src, chain_len)) {
        return ctx.fail(.block_resv_adversarial, part_a.steps + 1, "block adversarial check");
    }

    const part_c = run_bidirectional_exchange_dst(
        r,
        &rng,
        ctx.seed,
        &hasher,
        part_a.steps + 1,
        ctx,
    );
    if (!part_c.ok) return part_c;

    if (r.req_blk.req_len != 0 or r.srv_blk.serve_len != 0) {
        return ctx.fail(.block_resv_leak, part_c.steps + 1, "block reservations leaked");
    }
    assert(r.req_blk.req_len == 0);
    assert(r.srv_blk.serve_len == 0);
    return finish_case(&hasher, part_c.steps + 1);
}

fn setup_interleaved_block_pair(
    r: *Runner,
    rng: *Random,
    peer_src: src_mod.ChainSource,
    chain_len: u32,
    cap: u32,
) ?u32 {
    r.req_blk = blk_sync.BlockSyncState.init(.regtest, cap);
    r.srv_blk = blk_sync.BlockSyncState.init(.regtest, cap);
    r.srv_blk.max_blocks_per_response = 2 + rng.below(4);
    r.srv_blk.max_response_bytes = 600 + rng.below(2_000);
    r.req_blk.status_dirty = false;

    for (0..chain_len + 1) |h| r.expected_ring[h & 127] = r.peer_cat.entries[h].hash;
    r.req_blk.expected_hashes = .{
        .hashes = &r.expected_ring,
        .mask = 127,
        .min_height = 0,
        .max_height = chain_len,
    };

    const st_f = (r.srv_blk.poll_outbound(peer_src, &r.wire_a) catch return null) orelse {
        return null;
    };
    _ = r.req_blk.on_frame(st_f, null, cap) catch return null;

    const split: u32 = @min(r.srv_blk.max_blocks_per_response, chain_len / 2);
    r.req_blk.request_range(1, split) catch return null;
    r.req_blk.request_range(1 + split, split) catch return null;
    if (r.req_blk.request_range(split, 1)) |_| return null else |_| {}

    for (0..2) |_| {
        const gf = (r.req_blk.poll_outbound(null, &r.wire_a) catch return null) orelse return null;
        _ = r.srv_blk.on_frame(gf, null, cap) catch return null;
    }
    assert(r.req_blk.req_len == 2);
    assert(r.srv_blk.serve_len == 2);
    return split;
}

fn run_interleaved_block_resv_dst(
    r: *Runner,
    rng: *Random,
    peer_src: src_mod.ChainSource,
    chain_len: u32,
    hasher: *Hasher,
    ctx: CaseCtx,
) CaseResult {
    const cap: u32 = 65_536;
    const split = setup_interleaved_block_pair(r, rng, peer_src, chain_len, cap) orelse {
        return ctx.fail(.block_resv_accounting, 2, "setup interleaved block pair failed");
    };
    var steps: u32 = 5;
    const b2 = peer_src.block_at(1 + split).?;
    const bf2 = v2.block_sync.encode_frame(&r.wire_b, &.{ .block = b2 }, cap) catch {
        return ctx.fail(.block_resv_accounting, steps, "encode interleaved blk");
    };
    const ev2 = r.req_blk.on_frame(bf2, null, cap) catch {
        return ctx.fail(.block_resv_accounting, steps, "interleaved blk rejected");
    };
    const raw_h = ev2.candidate_block.height;
    const got_h = if (r.fault == .corrupt_block_resv) raw_h + 1 else raw_h;
    if (got_h != 1 + split) {
        return ctx.fail(.block_resv_accounting, steps, "interleaved height mismatch");
    }
    const done2 = v2.block_sync.encode_frame(
        &r.wire_b,
        &.{ .blocks_done = .{ .start_height = 1 + split, .count = 1 } },
        cap,
    ) catch return ctx.fail(.block_resv_accounting, steps, "encode done2");
    _ = r.req_blk.on_frame(done2, null, cap) catch {
        return ctx.fail(.block_resv_accounting, steps, "done2 rejected");
    };
    for (0..64) |_| {
        steps += 1;
        const sf = (r.srv_blk.poll_outbound(peer_src, &r.wire_a) catch {
            return ctx.fail(.block_resv_accounting, steps, "srv poll err");
        }) orelse break;
        const dec = v2.block_sync.decode_frame(sf, cap) catch {
            return ctx.fail(.block_resv_accounting, steps, "srv frame decode");
        };
        if (r.req_blk.req_len > 0) {
            _ = r.req_blk.on_frame(sf, null, cap) catch {
                return ctx.fail(.block_resv_accounting, steps, "req on_frame err");
            };
        }
        mix_u32(hasher, @intFromEnum(dec.message));
    }
    assert(r.req_blk.req_len == 0);
    assert(r.srv_blk.serve_len == 0);
    return .{ .ok = true, .steps = steps };
}

fn check_blk_resv_adversarial(
    r: *Runner,
    peer_src: src_mod.ChainSource,
    chain_len: u32,
) bool {
    const cap: u32 = 65_536;
    const bs = v2.block_sync;
    const b1 = peer_src.block_at(1).?;
    const b2 = peer_src.block_at(2).?;

    // 1. Unsolicited block & ending rejected when req_len == 0.
    const f_unsol = bs.encode_frame(&r.wire_a, &.{ .block = b1 }, cap) catch return false;
    if (r.req_blk.on_frame(f_unsol, null, cap)) |_| return false else |_| {}
    const f_done1 = bs.encode_frame(
        &r.wire_b,
        &.{ .blocks_done = .{ .start_height = 1, .count = 1 } },
        cap,
    ) catch return false;
    if (r.req_blk.on_frame(f_done1, null, cap)) |_| return false else |_| {}

    // 2. Request height 1, send wrong hash block (b2) -> UnexpectedBlockHash.
    r.req_blk.request_range(1, 1) catch return false;
    _ = r.req_blk.poll_outbound(null, &r.wire_a) catch return false;
    const f_b2 = bs.encode_frame(&r.wire_a, &.{ .block = b2 }, cap) catch return false;
    if (r.req_blk.on_frame(f_b2, null, cap)) |_| return false else |_| {}

    // 3. Wrong-count BlocksDone (count=1 when 0 received) -> EndingCountMismatch.
    if (r.req_blk.on_frame(f_done1, null, cap)) |_| return false else |_| {}

    // 4. Deliver valid block 1, then RangeUnavailable MUST fail (received_count != 0).
    const f_b1 = bs.encode_frame(&r.wire_a, &.{ .block = b1 }, cap) catch return false;
    _ = r.req_blk.on_frame(f_b1, null, cap) catch return false;
    const f_unavail = bs.encode_frame(
        &r.wire_a,
        &.{ .range_unavailable = .{ .start_height = 1, .count = 1 } },
        cap,
    ) catch return false;
    if (r.req_blk.on_frame(f_unavail, null, cap)) |_| return false else |_| {}

    // 5. Valid BlocksDone(1, 1) consumes reservation; duplicate BlocksDone fails!
    _ = r.req_blk.on_frame(f_done1, null, cap) catch return false;
    if (r.req_blk.on_frame(f_done1, null, cap)) |_| return false else |_| {}

    // 6. Server returns RangeUnavailable for height > chain_len and drains serve_len to 0.
    const get_miss = bs.encode_frame(
        &r.wire_a,
        &.{ .get_blocks = .{ .start_height = chain_len + 5, .count = 2 } },
        cap,
    ) catch return false;
    _ = r.srv_blk.on_frame(get_miss, null, cap) catch return false;
    const out_u = (r.srv_blk.poll_outbound(peer_src, &r.wire_a) catch return false) orelse
        return false;
    const dec_u = bs.decode_frame(out_u, cap) catch return false;
    if (dec_u.message != .range_unavailable) return false;
    assert(r.req_blk.req_len == 0);
    assert(r.srv_blk.serve_len == 0);
    if (!check_blk_s4_s5(r, peer_src)) return false;
    return check_blk_s6_s7(r, peer_src, chain_len);
}

fn check_blk_s4_s5(r: *Runner, peer_src: src_mod.ChainSource) bool {
    const cap: u32 = 65_536;
    const bs = v2.block_sync;
    const b1 = peer_src.block_at(1).?;
    const b2 = peer_src.block_at(2).?;
    const saved_st = r.req_blk.peer_status.?;

    // S4: partial RangeUnavailable (1 <= count < requested_count) accepted; > requested fails.
    r.req_blk.peer_status.?.max_blocks_per_response = 4;
    r.req_blk.request_range(1, 3) catch return false;
    _ = r.req_blk.poll_outbound(null, &r.wire_a) catch return false;
    const f_bad_u = bs.encode_frame(
        &r.wire_a,
        &.{ .range_unavailable = .{ .start_height = 1, .count = 4 } },
        cap,
    ) catch return false;
    if (r.req_blk.on_frame(f_bad_u, null, cap)) |_| return false else |_| {}
    const f_part_u = bs.encode_frame(
        &r.wire_a,
        &.{ .range_unavailable = .{ .start_height = 1, .count = 1 } },
        cap,
    ) catch return false;
    _ = r.req_blk.on_frame(f_part_u, null, cap) catch return false;

    // S5: per-range max_response_bytes budget overflow fails closed (BSYNC_CLOSE_14).
    r.req_blk.peer_status.?.max_response_bytes = @intCast(b1.len);
    r.req_blk.request_range(1, 2) catch return false;
    _ = r.req_blk.poll_outbound(null, &r.wire_a) catch return false;
    const f_b1 = bs.encode_frame(&r.wire_a, &.{ .block = b1 }, cap) catch return false;
    _ = r.req_blk.on_frame(f_b1, null, cap) catch return false;
    const f_b2 = bs.encode_frame(&r.wire_a, &.{ .block = b2 }, cap) catch return false;
    if (r.req_blk.on_frame(f_b2, null, cap)) |_| return false else |_| {}
    const f_d1 = bs.encode_frame(
        &r.wire_a,
        &.{ .blocks_done = .{ .start_height = 1, .count = 1 } },
        cap,
    ) catch return false;
    _ = r.req_blk.on_frame(f_d1, null, cap) catch return false;
    r.req_blk.peer_status = saved_st;
    assert(r.req_blk.req_len == 0);
    assert(r.srv_blk.serve_len == 0);
    return true;
}

fn check_blk_s6_s7(r: *Runner, peer_src: src_mod.ChainSource, chain_len: u32) bool {
    const cap: u32 = 65_536;
    const bs = v2.block_sync;
    const b1 = peer_src.block_at(1).?;
    const b2 = peer_src.block_at(2).?;

    // S6: expected hash snapshot survives later mutation of expected_hashes ring.
    r.req_blk.request_range(1, 1) catch return false;
    _ = r.req_blk.poll_outbound(null, &r.wire_a) catch return false;
    const orig_h1 = r.expected_ring[1];
    r.expected_ring[1] = @splat(0xdd);
    const f_b2 = bs.encode_frame(&r.wire_a, &.{ .block = b2 }, cap) catch return false;
    if (r.req_blk.on_frame(f_b2, null, cap)) |_| return false else |_| {}
    const f_b1 = bs.encode_frame(&r.wire_a, &.{ .block = b1 }, cap) catch return false;
    _ = r.req_blk.on_frame(f_b1, null, cap) catch return false;
    const f_d1 = bs.encode_frame(
        &r.wire_a,
        &.{ .blocks_done = .{ .start_height = 1, .count = 1 } },
        cap,
    ) catch return false;
    _ = r.req_blk.on_frame(f_d1, null, cap) catch return false;
    r.expected_ring[1] = orig_h1;

    // S7: responder serves up to 2x max_serve_ranges (16) and rejects 17th (REG_CLOSE_5).
    for (0..blk_sync.max_serve_commitments) |i| {
        const h: u32 = chain_len + 100 + @as(u32, @intCast(i * 2));
        const g = bs.encode_frame(
            &r.wire_a,
            &.{ .get_blocks = .{ .start_height = h, .count = 1 } },
            cap,
        ) catch return false;
        _ = r.srv_blk.on_frame(g, null, cap) catch return false;
    }
    const g17 = bs.encode_frame(
        &r.wire_a,
        &.{ .get_blocks = .{ .start_height = chain_len + 500, .count = 1 } },
        cap,
    ) catch return false;
    if (r.srv_blk.on_frame(g17, null, cap)) |_| return false else |_| {}
    for (0..blk_sync.max_serve_commitments) |_| {
        _ = (r.srv_blk.poll_outbound(peer_src, &r.wire_a) catch return false) orelse return false;
    }
    assert(r.req_blk.req_len == 0);
    assert(r.srv_blk.serve_len == 0);
    return true;
}

fn init_one_exchange(
    dst: *v2_exchange.Exchange,
    role: v2_exchange.Role,
    local_id: [32]u8,
    peer_id: [32]u8,
    ctrl_rx: []u8,
    hdr_rx: []u8,
    blk_rx: []u8,
    nonce: [32]u8,
) !void {
    dst.* = try v2_exchange.Exchange.init(
        v2_exchange.Config.for_network(role, .regtest, local_id, peer_id),
        .{ .control_rx = ctrl_rx, .header_rx = hdr_rx, .block_rx = blk_rx },
    );
    try dst.start(100, nonce);
    assert(!dst.is_closed());
    assert(dst.ctrl.phase != .idle);
}

fn init_bidir_exchanges(r: *Runner, rng: *Random) !void {
    const id_a = [_]u8{0x11} ** 32;
    const id_b = [_]u8{0x22} ** 32;
    var na: [32]u8 = undefined;
    var nb: [32]u8 = undefined;
    rng.fill(&na);
    rng.fill(&nb);
    try init_one_exchange(
        &r.ex_a,
        .initiator,
        id_a,
        id_b,
        &r.ctrl_rx_a,
        &r.hdr_rx_a,
        &r.blk_rx_a,
        na,
    );
    try init_one_exchange(
        &r.ex_b,
        .responder,
        id_b,
        id_a,
        &r.ctrl_rx_b,
        &r.hdr_rx_b,
        &r.blk_rx_b,
        nb,
    );
    assert(!r.ex_a.is_closed());
    assert(!r.ex_b.is_closed());
}

fn run_bidirectional_exchange_dst(
    r: *Runner,
    rng: *Random,
    seed: u64,
    hasher: *Hasher,
    start_steps: u32,
    ctx: CaseCtx,
) CaseResult {
    init_forked_catalogs(r, 2, 3, 4, seed ^ 0xBEEF) catch {
        return ctx.fail(.block_resv_accounting, start_steps, "bidir cat init");
    };
    init_bidir_exchanges(r, rng) catch {
        return ctx.fail(.block_resv_accounting, start_steps, "bidir ex init");
    };

    const src_a = src_mod.CatalogSource.init(&r.local_cat, r.local_cat.height + 1).as_source();
    const src_b = src_mod.CatalogSource.init(&r.peer_cat, r.peer_cat.height + 1).as_source();
    var steps = start_steps;
    var req_a = false;
    var req_b = false;
    var done_a: u32 = 0;
    var done_b: u32 = 0;
    for (0..128) |_| {
        steps += 1;
        if (r.ex_a.is_established() and r.ex_b.is_established()) {
            if (!req_a and r.ex_a.blocks != null and r.ex_a.blocks.?.peer_status != null) {
                r.ex_a.request_blocks(1, 2) catch
                    return ctx.fail(.block_resv_accounting, steps, "bidir req A");
                req_a = true;
            }
            if (!req_b and r.ex_b.blocks != null and r.ex_b.blocks.?.peer_status != null) {
                r.ex_b.request_blocks(1, 2) catch
                    return ctx.fail(.block_resv_accounting, steps, "bidir req B");
                req_b = true;
            }
        }
        const m1 = pump_ex_step(&r.ex_a, src_a, &r.ex_b, src_b, &r.wire_a, &done_b) catch
            return ctx.fail(.block_resv_accounting, steps, "bidir pump A->B");
        const m2 = pump_ex_step(&r.ex_b, src_b, &r.ex_a, src_a, &r.wire_b, &done_a) catch
            return ctx.fail(.block_resv_accounting, steps, "bidir pump B->A");
        if (!m1 and !m2) break;
    }
    const clean = done_a == 1 and done_b == 1 and
        r.ex_a.blocks.?.req_len == 0 and r.ex_b.blocks.?.req_len == 0;
    if (!clean) {
        return ctx.fail(.block_resv_accounting, steps, "bidirectional sync deadlocked");
    }
    assert(r.ex_a.is_established());
    assert(r.ex_b.is_established());
    mix_u32(hasher, done_a + done_b);
    return .{ .ok = true, .steps = steps };
}

fn pump_ex_step(
    sender: *v2_exchange.Exchange,
    src_s: src_mod.ChainSource,
    receiver: *v2_exchange.Exchange,
    src_r: src_mod.ChainSource,
    buf: []u8,
    done_cnt: *u32,
) !bool {
    const act = (try sender.poll_action(src_s, buf)) orelse return false;
    switch (act) {
        .open_stream => |op| {
            try receiver.on_stream_opened(op.stream_id, 200);
            try feed_all_ex(receiver, op.stream_id, op.bytes, op.fin, src_r, done_cnt);
        },
        .send_bytes => |sb| {
            try feed_all_ex(receiver, sb.stream_id, sb.bytes, sb.fin, src_r, done_cnt);
        },
        .reset_stream => |rs| try receiver.on_stream_reset(rs.stream_id, rs.error_code, 200),
        .close_connection => return false,
    }
    assert(!sender.is_closed());
    assert(!receiver.is_closed());
    return true;
}

fn feed_all_ex(
    dst: *v2_exchange.Exchange,
    sid: u64,
    bytes: []const u8,
    fin: bool,
    src_r: src_mod.ChainSource,
    done_cnt: *u32,
) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const res = try dst.feed_stream_data(sid, bytes[off..], fin and off == 0, 200, src_r);
        assert(res.consumed > 0);
        off += res.consumed;
        if (res.event == .blocks_done) done_cnt.* += 1;
    }
    assert(off == bytes.len);
}

// =============================================================================
// Suite 5: Multi-Peer Pipelined IBD v2 Scheduler DST (Spec 05 §6)
// =============================================================================

fn build_ibd_synth_blocks(r: *Runner, total: u32, seed: u64) void {
    assert(total >= 1 and total <= max_ibd_blocks);
    var seed_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &seed_buf, seed, .little);
    r.ibd_hashes[0] = c.sha256d(&seed_buf);
    for (1..total + 1) |h_usize| {
        const h: u32 = @intCast(h_usize);
        var w = c.Writer{ .bytes = &r.ibd_blocks[h] };
        w.int(u32, 4) catch unreachable;
        w.put(&r.ibd_hashes[h - 1]) catch unreachable;
        var merkle = c.zero;
        std.mem.writeInt(u32, merkle[0..4], h, .little);
        w.put(&merkle) catch unreachable;
        w.put(&c.zero) catch unreachable;
        w.int(u32, 1_700_000_000 + h * 75) catch unreachable;
        w.int(u32, 0x2007_ffff) catch unreachable;
        w.put(&c.zero) catch unreachable;
        w.compact(36) catch unreachable;
        var sol: [36]u8 = @splat(0);
        std.mem.writeInt(u32, sol[0..4], h, .little);
        w.put(&sol) catch unreachable;
        assert(w.pos == 177);
        r.ibd_hashes[h] = c.sha256d(r.ibd_blocks[h][0..177]);
        w.compact(1) catch unreachable;
        w.put(&[_]u8{0} ** 10) catch unreachable;
        r.ibd_lens[h] = @intCast(w.pos);
    }
    assert(r.ibd_lens[total] == 188);
}

fn eval_ibd_v2_scheduler_dst(r: *Runner, ctx: CaseCtx) CaseResult {
    var rng = Random{ .state = ctx.seed ^ 0x4606 };
    var hasher = c.hash_init("SyncIbdV2Dst0001".*);
    const total: u32 = 48 + rng.below(128);
    const peer_count: u8 = 3 + @as(u8, @intCast(rng.below(4)));
    build_ibd_synth_blocks(r, total, ctx.seed);

    const eng = &r.ibd_engine;
    eng.init(.regtest, 0, r.ibd_hashes[0], r.ibd_hashes[0], total, &r.arena);
    for (0..peer_count) |i| {
        const s: u8 = @intCast(i);
        const max_blk: u32 = 1 + rng.below(24);
        const max_inf: u32 = 2 + rng.below(6);
        activate_ibd_peer(eng, s, total, r.ibd_hashes[total], max_blk, max_inf, 100);
    }

    const run_res = drive_ibd_dst_loop(r, &rng, total, peer_count, &hasher, ctx);
    if (!run_res.ok) return run_res;

    if (!eng.is_complete() or eng.committed_height != total) {
        return ctx.fail(.ibd_scheduler_progress, run_res.steps, "IBD did not reach target");
    }
    if (!check_ibd_aba_quarantine(r, total)) {
        return ctx.fail(.ibd_scheduler_invariant, run_res.steps + 1, "ABA quarantine failed");
    }

    for (0..v2_sched.max_peers) |i| eng.on_disconnect(@intCast(i), 999_000);
    if (eng.ready_peer_count != 0 or eng.in_flight_total() != 0 or
        eng.buffered_bytes != 0 or eng.header_peer != ibd_types.no_peer)
    {
        return ctx.fail(.ibd_scheduler_leak, run_res.steps + 2, "IBD resources leaked on drain");
    }
    assert(eng.committed_height == total);
    assert(eng.in_flight_total() == 0);
    return finish_case(&hasher, run_res.steps + 2);
}

fn check_ibd_aba_quarantine(r: *Runner, total: u32) bool {
    const eng = &r.ibd_engine;
    const saved_tip = r.ibd_hashes[total];
    eng.init(.regtest, 0, r.ibd_hashes[0], r.ibd_hashes[0], 4, &r.arena);
    activate_ibd_peer(eng, 0, 4, r.ibd_hashes[4], 4, 4, 100);
    for (1..5) |h| r.arena.hashes[h] = r.ibd_hashes[h];
    eng.discovered_height = 4;
    eng.fill_window();
    const a = eng.next_range_assignment(110) orelse return false;
    for (0..a.count) |i| {
        const h = a.start_height + @as(u32, @intCast(i));
        const cand = v2_exchange.CandidateBlock{
            .height = h,
            .header_hash = r.ibd_hashes[h],
            .parent_hash = r.ibd_hashes[h - 1],
            .bytes = r.ibd_blocks[h][0..r.ibd_lens[h]],
        };
        if (!eng.on_candidate_block(0, &cand, 120, &r.arena)) return false;
    }
    // Disconnect old peer 0 and reuse slot 0 for a fresh innocent peer (higher gen).
    eng.on_disconnect(0, 130);
    activate_ibd_peer(eng, 0, 4, r.ibd_hashes[4], 4, 4, 140);
    const banned = eng.quarantine_bad_block(3, 150);
    if (banned != null or !eng.peers[0].active or eng.discovered_height != 2) return false;
    // Reset back to final committed height so post-condition assertions hold cleanly.
    eng.init(.regtest, total, saved_tip, r.ibd_hashes[0], total, &r.arena);
    assert(eng.committed_height == total);
    assert(eng.buffered_bytes == 0);
    return true;
}

fn activate_ibd_peer(
    eng: *v2_sched.V2Engine,
    slot: u8,
    tip_h: u32,
    tip_hash: c.Hash,
    max_blk: u32,
    max_inf: u32,
    now_ms: u64,
) void {
    assert(slot < v2_sched.max_peers);
    assert(max_blk >= 1 and max_inf >= 1);
    eng.activate_peer(slot, now_ms);
    eng.on_header_status(slot, .{
        .work_anchor_height = 0,
        .work_anchor_hash = eng.genesis_hash,
        .selected_tip_height = tip_h,
        .selected_tip_hash = tip_hash,
        .suffix_cumulative_work = src_mod.work_to_le_bytes(tip_h),
        .oldest_retained_height = 0,
        .max_headers_per_response = 32,
        .max_subscriptions = 1,
        .max_message_bytes = 1_000_000,
        .tree_aux_schema_mask = 0,
    }, now_ms);
    eng.on_block_status(slot, .{
        .servable_low = 0,
        .servable_high = tip_h,
        .tip_hash = tip_hash,
        .max_blocks_per_response = max_blk,
        .max_inflight_requests = max_inf,
        .max_response_bytes = 8 * 1024 * 1024,
    }, now_ms);
}

fn drive_ibd_dst_loop(
    r: *Runner,
    rng: *Random,
    total: u32,
    peer_count: u8,
    hasher: *Hasher,
    ctx: CaseCtx,
) CaseResult {
    const eng = &r.ibd_engine;
    var now_ms: u64 = 120;
    var steps: u32 = 1;
    var did_fault_chaos = false;
    assert(peer_count >= 3 and peer_count <= v2_sched.max_peers);
    assert(total >= 1 and total <= max_ibd_blocks);

    for (0..400) |_| {
        steps += 1;
        if (eng.is_complete()) return .{ .ok = true, .steps = steps };
        if (!step_ibd_headers(r, rng, total, peer_count, now_ms, hasher)) {
            return ctx.fail(.ibd_scheduler_invariant, steps, "header streaming failed");
        }
        if (!step_ibd_blocks(r, rng, peer_count, now_ms, &did_fault_chaos, total, hasher)) {
            return ctx.fail(.ibd_scheduler_invariant, steps, "block delivery/chaos failed");
        }
        if (eng.tick(now_ms)) |stalled| {
            eng.on_disconnect(stalled, now_ms);
            activate_ibd_peer(eng, stalled, total, r.ibd_hashes[total], 16, 4, now_ms + 5);
        }
        const ready = eng.ready_group_len(now_ms);
        if (ready > 0) {
            const new_h = eng.committed_height + ready;
            eng.mark_committed(ready, r.ibd_hashes[new_h], now_ms);
            mix_u32(hasher, new_h);
        }
        if (!verify_ibd_invariants(eng, total, r.fault)) {
            return ctx.fail(.ibd_scheduler_invariant, steps, "IBD step invariant violated");
        }
        now_ms += 40;
    }
    return .{ .ok = true, .steps = steps };
}

fn step_ibd_headers(
    r: *Runner,
    rng: *Random,
    total: u32,
    peer_count: u8,
    now_ms: u64,
    hasher: *Hasher,
) bool {
    const eng = &r.ibd_engine;
    for (0..peer_count) |i| {
        const s: u8 = @intCast(i);
        const p = &eng.peers[s];
        const has_sub = p.sub_active or p.sub_closing;
        const act = eng.poll_header_action(s, now_ms, false, has_sub);
        switch (act) {
            .open => |op| {
                const rem = total - eng.discovered_height;
                if (rem > 0) {
                    const cnt: u32 = @min(rem, 4 + rng.below(24));
                    const pg = build_ibd_hdr_page(r, op.sub_id, total, eng.discovered_height, cnt);
                    if (!eng.on_headers_page(s, &pg, now_ms + 5)) return false;
                    mix_u32(hasher, pg.last_height);
                }
            },
            .grant => {},
            .close => eng.on_headers_outcome(s, now_ms + 5),
            .none => {
                if (p.sub_active and !p.sub_closing and eng.discovered_height < total) {
                    const rem = total - eng.discovered_height;
                    const cnt: u32 = @min(rem, 4 + rng.below(24));
                    const pg = build_ibd_hdr_page(r, p.sub_id, total, eng.discovered_height, cnt);
                    if (!eng.on_headers_page(s, &pg, now_ms + 5)) return false;
                    mix_u32(hasher, pg.last_height);
                }
            },
        }
    }
    assert(eng.discovered_height <= total);
    assert(eng.discovered_height >= eng.committed_height);
    return true;
}

fn build_ibd_hdr_page(
    r: *Runner,
    sub_id: u64,
    total: u32,
    anc_h: u32,
    count: u32,
) v2_exchange.HeadersPageEvent {
    assert(count >= 1 and count <= 64);
    assert(anc_h + count <= total);
    var last_hash = r.ibd_hashes[anc_h];
    for (0..count) |i| {
        const h = anc_h + 1 + @as(u32, @intCast(i));
        const hdr = r.ibd_blocks[h][0..177];
        @memcpy(r.ibd_hdr_scratch[i * 177 .. (i + 1) * 177], hdr);
        r.ibd_sizes[i] = r.ibd_lens[h];
        last_hash = r.ibd_hashes[h];
    }
    const reaches = anc_h + count == total;
    return .{
        .subscription_id = sub_id,
        .first_height = anc_h + 1,
        .last_height = anc_h + count,
        .count = count,
        .payload_len = count * 177 + 86,
        .last_hash = last_hash,
        .reaches_initial_target = reaches,
        .page = .{
            .subscription_id = sub_id,
            .initial_target_tip_hash = r.ibd_hashes[total],
            .common_ancestor_height = anc_h,
            .common_ancestor_hash = r.ibd_hashes[anc_h],
            .reaches_initial_target = reaches,
            .tree_aux_schema = .none,
            .count = count,
            .header_bytes = 177,
            .headers_section = r.ibd_hdr_scratch[0 .. count * 177],
            .body_sizes_section = &.{},
            .tree_aux_section = &.{},
        },
    };
}

fn step_ibd_blocks(
    r: *Runner,
    rng: *Random,
    peer_count: u8,
    now_ms: u64,
    did_chaos: *bool,
    total: u32,
    hasher: *Hasher,
) bool {
    const eng = &r.ibd_engine;
    for (0..3) |_| {
        const assign = eng.next_range_assignment(now_ms) orelse break;
        mix_u32(hasher, assign.start_height);
    }
    if (!did_chaos.* and eng.discovered_height >= 24 and eng.peers[0].ranges_len > 0) {
        did_chaos.* = true;
        const bogus = v2_exchange.CandidateBlock{
            .height = eng.discovered_height,
            .header_hash = r.ibd_hashes[0],
            .parent_hash = r.ibd_hashes[0],
            .bytes = r.ibd_blocks[1][0..r.ibd_lens[1]],
        };
        if (eng.on_candidate_block(0, &bogus, now_ms + 1, &r.arena)) return false;
        const hedge_time = now_ms + v2_sched.hedge_stall_ms + 10;
        _ = eng.next_range_assignment(hedge_time);
        eng.on_disconnect(0, hedge_time + 5);
        activate_ibd_peer(eng, 0, total, r.ibd_hashes[total], 16, 4, hedge_time + 10);
    }
    for (0..peer_count) |i| {
        const s: u8 = @intCast(i);
        const p = &eng.peers[s];
        if (!p.active or p.ranges_len == 0) continue;
        const rng_idx: usize = rng.below(p.ranges_len);
        const ar = p.ranges[rng_idx];
        const roll = rng.below(12);
        if (roll == 0 and ar.received == 0) {
            const keep = eng.on_range_unavailable(
                s,
                .{ .start_height = ar.start_height, .count = ar.count },
                now_ms + 5,
            );
            // S8: RangeUnavailable is non-fault — must keep peer connected with 0 strikes.
            if (!keep or p.strikes != 0) return false;
            continue;
        }
        const deliver_n: u32 = if (roll == 1 and ar.count > 1) ar.count - 1 else ar.count;
        var delivered: u32 = ar.received;
        while (delivered < deliver_n) : (delivered += 1) {
            const h = ar.start_height + delivered;
            const cand = v2_exchange.CandidateBlock{
                .height = h,
                .header_hash = r.ibd_hashes[h],
                .parent_hash = r.ibd_hashes[h - 1],
                .bytes = r.ibd_blocks[h][0..r.ibd_lens[h]],
            };
            if (!eng.on_candidate_block(s, &cand, now_ms + 5, &r.arena)) return false;
        }
        eng.on_blocks_done(s, .{ .start_height = ar.start_height, .count = deliver_n }, now_ms + 8);
    }
    assert(eng.ready_peer_count <= peer_count);
    assert(eng.committed_height <= eng.discovered_height);
    return true;
}

fn verify_ibd_invariants(eng: *const v2_sched.V2Engine, total: u32, fault: Fault) bool {
    if (eng.committed_height > eng.window_filled_height) return false;
    if (eng.window_filled_height > eng.discovered_height) return false;
    if (eng.discovered_height > total) return false;
    if (eng.window_filled_height - eng.committed_height > ibd_types.window_size) return false;

    var sum_ready: u8 = 0;
    var sum_inflight: u32 = 0;
    for (&eng.peers) |*p| {
        if (!p.active) continue;
        if (p.counted_ready) sum_ready += 1;
        const lim: u32 = @min(@as(u32, v2_sched.max_peer_ranges), p.max_inflight_requests);
        if (p.ranges_len > lim) return false;
        var peer_rem: u32 = 0;
        for (p.ranges[0..p.ranges_len], 0..) |r1, a| {
            peer_rem += r1.count -| r1.received;
            for (p.ranges[a + 1 .. p.ranges_len]) |r2| {
                const e1 = r1.start_height + r1.count - 1;
                const e2 = r2.start_height + r2.count - 1;
                if (r1.start_height <= e2 and r2.start_height <= e1) return false;
            }
        }
        if (p.in_flight_blocks != peer_rem) return false;
        sum_inflight += p.in_flight_blocks;
    }
    const obs_inflight = if (fault == .corrupt_ibd_inflight) sum_inflight + 1 else sum_inflight;
    if (obs_inflight != eng.in_flight_total()) return false;
    if (sum_ready != eng.ready_peer_count) return false;

    var sum_buf: u64 = 0;
    var h = eng.committed_height + 1;
    while (h <= eng.window_filled_height) : (h += 1) {
        const ws = &eng.window[h & ibd_types.window_mask];
        if (ws.height != h) return false;
        // S8: floor-watchdog revocation preserves single-owner invariant (no dual hedge).
        if (ws.hedge_peer != ibd_types.no_peer) return false;
        if (ws.state == .ready) sum_buf += ws.body_len;
    }
    if (sum_buf != eng.buffered_bytes) return false;
    assert(sum_ready <= v2_sched.max_peers);
    assert(sum_buf == eng.buffered_bytes);
    return true;
}

test {
    _ = @import("sync_test.zig");
}
