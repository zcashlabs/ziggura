//! Deterministic unit, negative, ProbeLimit, randomized-ladder, and real-NU7 tests
//! for `src/state/index/resize.zig`.
//!
//! Provenance & licensing:
//!   - Original clean-room Zig test suite for `ziggura`.
//!   - Uses `seed.zig` (SplitMix64, Steele et al. 2014, public domain / CC0),
//!     `node/diagnostics/digest.zig` canonical diagnostic fingerprints, and runtime
//!     `fixtures/nu7.zref`
//!     via `reference.zig` in tests only.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block_mod = @import("../../consensus/root.zig").block;
const tx_mod = @import("../../chain/root.zig").transaction;
const digest_mod = @import("../../chain/root.zig").digest;
const index = @import("root.zig");
const ledger = @import("../ledger.zig");
const compact = @import("compact.zig");
const resize_mod = @import("resize.zig");
const state_digest = @import("../../node/root.zig").digest;
const reference = @import("../../testing/root.zig").reference;
const seed_mod = @import("../../common/root.zig").seed;

const MockHost = struct {
    network: rules.Network,
    index: index.Index,
    head: ledger.State,
    stopped: bool = false,
};

fn pq_key(hash: c.Hash, out_idx: u32) index.Key {
    var key = index.outpoint(hash, out_idx);
    key[0] = 9;
    assert(key[0] == 9);
    assert(std.mem.readInt(u32, key[33..37], .little) == out_idx);
    return key;
}

fn logical_digest(target: *const index.Index, scratch_u32: []u32) ![32]u8 {
    assert(scratch_u32.len >= target.table.len);
    assert(target.state != .preparing);
    var head = ledger.State{
        .chain = try @import("../../consensus/root.zig").headers.Chain.init(.mainnet),
        .tree = @import("../../consensus/root.zig").history.Tree.init(.v3, 0),
        .notes = @import("../pools.zig").Trees.init(),
        .balances = @splat(0),
        .reserve = null,
    };
    head.chain.tip = target.stamp.tip;
    const host = MockHost{
        .network = .mainnet,
        .index = target.*,
        .head = head,
        .stopped = false,
    };
    return try state_digest.compute(&host, scratch_u32);
}

fn all_bytes_equal(slice: []const u8, byte: u8) bool {
    assert(slice.len <= std.math.maxInt(usize));
    var matched: usize = 0;
    for (slice) |b| {
        if (b != byte) return false;
        matched += 1;
    }
    assert(matched == slice.len);
    return true;
}

const AllNamespaceKeys = struct {
    spent_t0: index.Key,
    live_t0: index.Key,
    empty_t0: index.Key,
    sap_nf: index.Key,
    orc_nf: index.Key,
    irn_nf: index.Key,
    sap_anc: index.Key,
    orc_anc: index.Key,
    irn_anc: index.Key,
    spr_nf: index.Key,
    spr_root: c.Hash,
    spent_pq: index.Key,
    live_pq: index.Key,
};

fn populate_all_namespaces(target: *index.Index) !AllNamespaceKeys {
    assert(target.state != .preparing);
    const out: AllNamespaceKeys = .{
        .spent_t0 = index.outpoint(@splat(0x01), 0),
        .live_t0 = index.outpoint(@splat(0x02), 1),
        .empty_t0 = index.outpoint(@splat(0x03), 2),
        .sap_nf = index.nullifier(.sapling, @splat(0x11)),
        .orc_nf = index.nullifier(.orchard, @splat(0x12)),
        .irn_nf = index.nullifier(.ironwood, @splat(0x13)),
        .sap_anc = index.anchor(.sapling, @splat(0x21)),
        .orc_anc = index.anchor(.orchard, @splat(0x22)),
        .irn_anc = index.anchor(.ironwood, @splat(0x23)),
        .spr_nf = index.sprout_nullifier(@splat(0x31)),
        .spr_root = @as(c.Hash, @splat(0x32)),
        .spent_pq = pq_key(@splat(0x91), 0),
        .live_pq = pq_key(@splat(0x92), 7),
    };

    try target.begin(target.stamp);
    try target.insert(out.spent_t0, .{
        .amount = 100,
        .height = 1,
        .coinbase = true,
        .script = "dead-transparent-script-bytes",
    });
    try target.insert(out.live_t0, .{
        .amount = 300,
        .height = 1,
        .coinbase = false,
        .script = "live-p2pkh-script",
    });
    try target.insert(out.empty_t0, .{ .amount = 0, .height = 1, .coinbase = false, .script = "" });
    for ([_]index.Key{
        out.sap_nf,  out.orc_nf,  out.irn_nf,
        out.sap_anc, out.orc_anc, out.irn_anc,
        out.spr_nf,
    }) |k| try target.mark(k, 1);
    try target.insert_sprout_anchor(out.spr_root, 1, "sprout-frontier-payload");
    try target.insert(out.spent_pq, .{
        .amount = 400,
        .height = 1,
        .coinbase = false,
        .script = "dead-pq-lock-bytes",
    });
    try target.insert(out.live_pq, .{
        .amount = 500,
        .height = 1,
        .coinbase = false,
        .script = "live-pq-ml-dsa-lock-bytes",
    });
    target.publish(@splat(0xaa));

    // Block 2 spends one tag-0 coin and one tag-9 PQ coin -> tombstones + dead scripts.
    try target.begin(target.stamp);
    _ = try target.spend(out.spent_t0);
    _ = try target.spend(out.spent_pq);
    target.publish(@splat(0xbb));
    assert(target.live == 11);
    return out;
}

test "index_resize: deterministic 2^18..2^27 ladder policy and 3/8 load boundary" {
    try testing.expectEqual(@as(u32, 1 << 18), resize_mod.default_initial_cells);
    try testing.expectEqual(@as(u32, 1 << 27), resize_mod.max_reserved_cells);
    try testing.expectEqual(@as(u32, 2 * 1024 * 1024 * 1024), resize_mod.default_scripts_bytes);

    // Full production ladder 2^18 -> 2^27 (9 doublings) then null at ceiling.
    var cur: u32 = resize_mod.default_initial_cells;
    var steps: u32 = 0;
    while (resize_mod.next_cells(cur, resize_mod.max_reserved_cells)) |next| {
        try testing.expectEqual(cur * 2, next);
        cur = next;
        steps += 1;
    }
    try testing.expectEqual(@as(u32, 9), steps);
    try testing.expectEqual(resize_mod.max_reserved_cells, cur);

    // Invalid inputs return false / null.
    try testing.expect(!resize_mod.is_valid_cells(0, 1024));
    try testing.expect(!resize_mod.is_valid_cells(2, 1024));
    try testing.expect(!resize_mod.is_valid_cells(12, 1024));
    try testing.expect(!resize_mod.is_valid_cells(2048, 1024));
    try testing.expect(resize_mod.next_cells(12, 1024) == null);
    try testing.expect(resize_mod.next_cells(1024, 1024) == null);

    // Exact 3/8 load boundary at 2^18 (3/8 * 262144 = 98304).
    const cap = resize_mod.max_reserved_cells;
    try testing.expect(resize_mod.target_cells_for_load(1 << 18, 98_304, cap) == null);
    try testing.expectEqual(
        @as(?u32, 1 << 19),
        resize_mod.target_cells_for_load(1 << 18, 98_305, cap),
    );
    try testing.expectEqual(
        @as(?u32, 1 << 20),
        resize_mod.target_cells_for_load(1 << 18, (1 << 18), cap),
    );
    try testing.expect(resize_mod.target_cells_for_load(cap, cap, cap) == null);
}

test "index_resize: init_prefix and resize_in_place never memset beyond active lengths" {
    const Reserved = index.Memory(.{
        .cells = 1024,
        .changes = 64,
        .scripts = 4096,
        .added_scripts = 512,
    });
    const alloc = testing.allocator;
    const bank0 = try alloc.create(Reserved);
    defer alloc.destroy(bank0);
    const bank1 = try alloc.create(Reserved);
    defer alloc.destroy(bank1);
    @memset(std.mem.asBytes(bank0), 0xaa);
    @memset(std.mem.asBytes(bank1), 0xaa);

    // Invalid prefix sizes fail before touching memory.
    try testing.expectError(error.IndexCapacity, resize_mod.init_prefix(bank0, c.zero, 0));
    try testing.expectError(error.IndexCapacity, resize_mod.init_prefix(bank0, c.zero, 2));
    try testing.expectError(error.IndexCapacity, resize_mod.init_prefix(bank0, c.zero, 12));
    try testing.expectError(error.IndexCapacity, resize_mod.init_prefix(bank0, c.zero, 2048));
    try testing.expect(all_bytes_equal(std.mem.asBytes(bank0), 0xaa));

    var active = try resize_mod.init_prefix(bank0, c.zero, 16);
    try testing.expectEqual(@as(usize, 16), active.table.len);
    try testing.expectEqual(@as(usize, 16), active.mapping.len);
    try testing.expectEqual(@as(usize, 4096), active.scripts.len);
    try testing.expectEqual(@as(usize, 64), active.writes.len);
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank0.table[16..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank0.mapping[16..]), 0xaa));
    try testing.expect(all_bytes_equal(bank0.scripts[0..], 0xaa));

    // Insert 7 coins (> 3/8 * 16 = 6), spend 1 -> live=6, then add 1 more -> live=7 (> 3/8).
    try active.begin(active.stamp);
    for (0..8) |i| {
        const k = index.outpoint(@splat(0x55), @intCast(i));
        try active.insert(k, .{
            .amount = 10 + @as(i64, @intCast(i)),
            .height = 1,
            .coinbase = false,
            .script = "script-payload",
        });
    }
    active.publish(@splat(1));
    try active.begin(active.stamp);
    _ = try active.spend(index.outpoint(@splat(0x55), 0));
    active.publish(@splat(2));

    const old_used = active.used;
    try testing.expectEqual(@as(?u32, 32), resize_mod.recommended(&active, 1024));
    try resize_mod.resize_in_place(&active, bank0, bank1, 32);

    // Active grew to 32, reclaimed 1 dead script, and NEVER touched beyond 32 or old_used.
    try testing.expectEqual(@as(usize, 32), active.table.len);
    try testing.expectEqual(@as(u32, 7), active.live);
    try testing.expectEqual(@as(u32, 0), compact.inspect(&active).erased);
    try testing.expectEqual(@as(u32, 7 * "script-payload".len), active.used);
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank0.table[32..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank0.mapping[32..]), 0xaa));
    try testing.expect(all_bytes_equal(bank0.scripts[old_used..], 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank1.table[32..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(bank1.mapping[32..]), 0xaa));
    try testing.expect(all_bytes_equal(bank1.scripts[active.used..], 0xaa));
    try testing.expect(resize_mod.recommended(&active, 1024) == null);
}

test "index_resize: preserves all namespaces 0..9, stamp, and canonical state_digest" {
    const Reserved = index.Memory(.{
        .cells = 256,
        .changes = 32,
        .scripts = 512,
        .added_scripts = 256,
    });
    var bank0: Reserved = undefined;
    var bank1: Reserved = undefined;
    var bank_det: Reserved = undefined;
    var active = try resize_mod.init_prefix(&bank0, c.zero, 32);
    const keys = try populate_all_namespaces(&active);

    var digest_scratch: [256]u32 = undefined;
    const pre_digest = try logical_digest(&active, &digest_scratch);
    const stamp_before = active.stamp;
    const before_st = compact.inspect(&active);
    try testing.expectEqual(@as(u32, 2), before_st.erased);
    try testing.expect(before_st.obsolete_script_bytes > 0);

    // 1. Out-of-place `resize(active, target)` into distinct larger prefix (32 -> 64).
    var target = try resize_mod.init_prefix(&bank1, c.zero, 64);
    try resize_mod.resize(&active, &target);
    try testing.expect(target.stamp.same(stamp_before));
    try testing.expectEqual(@as(u32, 0), compact.inspect(&target).erased);
    try testing.expectEqual(@as(u32, 0), compact.inspect(&target).obsolete_script_bytes);
    try testing.expectEqual(before_st.live, target.live);
    try testing.expectEqual(before_st.live_script_bytes, target.used);
    try testing.expect(target.table.ptr != active.table.ptr);
    try testing.expect(target.scripts.ptr != active.scripts.ptr);
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&target, &digest_scratch)));

    // Determinism check: identical resize into `bank_det` produces bit-exact table & scripts.
    var det_target = try resize_mod.init_prefix(&bank_det, c.zero, 64);
    try resize_mod.resize(&active, &det_target);
    try testing.expectEqualSlices(
        u8,
        std.mem.sliceAsBytes(target.table),
        std.mem.sliceAsBytes(det_target.table),
    );
    try testing.expectEqualSlices(
        u8,
        target.scripts[0..target.used],
        det_target.scripts[0..det_target.used],
    );

    // 2. In-place ladder `32 -> 64 -> 128` preserving bank0 ownership and exact digest.
    try resize_mod.resize_in_place(&active, &bank0, &bank1, 64);
    try testing.expectEqual(@as(usize, 64), active.table.len);
    try testing.expectEqual(bank0.table[0..].ptr, active.table.ptr);
    try testing.expectEqual(bank0.scripts[0..].ptr, active.scripts.ptr);
    try testing.expect(active.stamp.same(stamp_before));
    try testing.expectError(error.NoUndo, active.undo_last(stamp_before));
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&active, &digest_scratch)));

    try resize_mod.resize_in_place(&active, &bank0, &bank1, 128);
    try testing.expectEqual(@as(usize, 128), active.table.len);
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&active, &digest_scratch)));

    // Verify every single namespace key (tags 0..9) directly.
    try testing.expect(!try active.contains(keys.spent_t0));
    try testing.expect(!try active.contains(keys.spent_pq));
    try testing.expectEqualStrings(
        "live-p2pkh-script",
        (try active.lookup(keys.live_t0, false)).script,
    );
    try testing.expectEqual(@as(usize, 0), (try active.lookup(keys.empty_t0, false)).script.len);
    try testing.expectEqualStrings(
        "sprout-frontier-payload",
        (try active.lookup_sprout_anchor(keys.spr_root, false)).?,
    );
    const pq_got = try active.lookup(keys.live_pq, false);
    try testing.expectEqual(@as(i64, 500), pq_got.amount);
    try testing.expectEqualStrings("live-pq-ml-dsa-lock-bytes", pq_got.script);
    for ([_]index.Key{
        keys.sap_nf,  keys.orc_nf,  keys.irn_nf,
        keys.sap_anc, keys.orc_anc, keys.irn_anc,
        keys.spr_nf,
    }) |k| try testing.expect(try active.contains(k));
}

test "index_resize: abort impossible targets leaves active and backing byte-exact" {
    const Mem = index.Memory(.{ .cells = 64, .changes = 16, .scripts = 128, .added_scripts = 64 });
    const TinyScr = index.Memory(.{
        .cells = 64,
        .changes = 16,
        .scripts = 16,
        .added_scripts = 8,
    });
    const SmallTbl = index.Memory(.{
        .cells = 16,
        .changes = 8,
        .scripts = 128,
        .added_scripts = 64,
    });

    var bank0: Mem = undefined;
    var bank1: Mem = undefined;
    var tiny_scr: TinyScr = undefined;
    var small_tbl: SmallTbl = undefined;
    var active = try resize_mod.init_prefix(&bank0, c.zero, 16);

    try active.begin(active.stamp);
    try active.insert(index.outpoint(@splat(1), 0), .{
        .amount = 10,
        .height = 1,
        .coinbase = false,
        .script = "thirty-byte-payload-0123456789",
    });
    active.publish(@splat(1));

    // Snapshot active struct and full bank0 bytes for byte-exact invariance check.
    const snap_active = active;
    const snap_bank0 = bank0;

    // 1. Active preparing -> error.StaleParent; overlay remains intact.
    try active.begin(active.stamp);
    var dst32 = try resize_mod.init_prefix(&bank1, c.zero, 32);
    try testing.expect(resize_mod.recommended(&active, 64) == null);
    try testing.expect(resize_mod.on_probe_limit(&active, 64) == null);
    try testing.expectError(error.StaleParent, resize_mod.resize(&active, &dst32));
    try testing.expectError(
        error.StaleParent,
        resize_mod.resize_in_place(&active, &bank0, &bank1, 32),
    );
    active.discard();

    // 2. Target preparing, self/alias, equal/smaller target, tiny target scripts.
    try dst32.begin(dst32.stamp);
    try testing.expectError(error.StaleParent, resize_mod.resize(&active, &dst32));
    dst32.discard();

    try testing.expectError(error.IndexCapacity, resize_mod.resize(&active, &active));
    var alias = active;
    try testing.expectError(error.IndexCapacity, resize_mod.resize(&active, &alias));

    var same16 = try resize_mod.init_prefix(&bank1, c.zero, 16);
    var smaller8 = try resize_mod.init_prefix(&bank1, c.zero, 8);
    try testing.expectError(error.IndexCapacity, resize_mod.resize(&active, &same16));
    try testing.expectError(error.IndexCapacity, resize_mod.resize(&active, &smaller8));

    var tiny_dst = try resize_mod.init_prefix(&tiny_scr, c.zero, 32);
    try testing.expectError(error.ScriptCapacity, resize_mod.resize(&active, &tiny_dst));
    try testing.expectEqual(@as(u32, 0), tiny_dst.live);

    // 3. resize_in_place impossible targets: aliased bank, wrong bank, bad cells, tiny spare.
    try testing.expectError(
        error.IndexCapacity,
        resize_mod.resize_in_place(&active, &bank0, &bank0, 32),
    );
    try testing.expectError(
        error.IndexCapacity,
        resize_mod.resize_in_place(&active, &bank1, &bank0, 32),
    );
    for ([_]u32{ 16, 8, 24, 128 }) |bad_cells| {
        try testing.expectError(
            error.IndexCapacity,
            resize_mod.resize_in_place(&active, &bank0, &bank1, bad_cells),
        );
    }
    try testing.expectError(
        error.IndexCapacity,
        resize_mod.resize_in_place(&active, &bank0, &small_tbl, 32),
    );
    try testing.expectError(
        error.ScriptCapacity,
        resize_mod.resize_in_place(&active, &bank0, &tiny_scr, 32),
    );

    // 4. Corrupt active metadata (`live` mismatch, bad script span, duplicate key) fails closed.
    active.live += 1;
    try testing.expectError(error.IndexCapacity, resize_mod.resize(&active, &dst32));
    try testing.expectEqual(@as(u32, 2), active.live);
    active.live -= 1;

    var present_slot: usize = 0;
    var empty_slot: usize = 0;
    for (active.table, 0..) |cell, i| {
        if (cell.tag == .present) present_slot = i else empty_slot = i;
    }
    const saved_cell = active.table[present_slot];
    active.table[present_slot].value.start = active.used + 1;
    try testing.expectError(error.ScriptCapacity, resize_mod.resize(&active, &dst32));
    try testing.expectEqual(@as(u32, 0), dst32.live);
    active.table[present_slot] = saved_cell;

    active.table[empty_slot] = saved_cell;
    active.live += 1;
    try testing.expectError(error.AlreadyPresent, resize_mod.resize(&active, &dst32));
    try testing.expectEqual(@as(u32, 0), dst32.live);
    active.table[empty_slot] = .{};
    active.live -= 1;

    // Verify byte-exact preservation of active and backing across all aborted operations.
    try testing.expectEqual(snap_active.live, active.live);
    try testing.expectEqual(snap_active.used, active.used);
    try testing.expect(snap_active.stamp.same(active.stamp));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&snap_bank0), std.mem.asBytes(&bank0));
}

fn find_keys_at_slot(comptime count: usize, slot: u32, mask: u32, tag: u8) [count]index.Key {
    assert(std.math.isPowerOfTwo(mask + 1));
    assert(slot <= mask);
    var out: [count]index.Key = undefined;
    var found: usize = 0;
    var nonce: u32 = 0;
    while (found < count and nonce < 200_000) : (nonce += 1) {
        const k = index.outpoint(@splat(tag), nonce);
        const h = @as(u32, @truncate(std.hash.Wyhash.hash(0, &k))) & mask;
        if (h == slot) {
            out[found] = k;
            found += 1;
        }
    }
    assert(found == count);
    return out;
}

test "index_resize: ProbeLimit recovery doubles table and breaks collision chain" {
    const Mem = index.Memory(.{
        .cells = 512,
        .changes = 256,
        .scripts = 128,
        .added_scripts = 64,
    });
    const alloc = testing.allocator;
    const bank0 = try alloc.create(Mem);
    defer alloc.destroy(bank0);
    const bank1 = try alloc.create(Mem);
    defer alloc.destroy(bank1);

    var active = try resize_mod.init_prefix(bank0, c.zero, 256);
    const keys = find_keys_at_slot(129, 0, 255, 0x77);
    const coin: index.Coin = .{ .amount = 5, .height = 1, .coinbase = false, .script = "" };

    // Use all 128 probe positions for home slot zero.
    try active.begin(active.stamp);
    for (keys[0..128]) |k| try active.insert(k, coin);
    active.publish(@splat(1));

    // 129th colliding key hits ProbeLimit (`error.IndexCapacity`).
    try active.begin(active.stamp);
    try testing.expectError(error.IndexCapacity, active.insert(keys[128], coin));
    active.discard();

    var digest_scratch: [512]u32 = undefined;
    const pre_digest = try logical_digest(&active, &digest_scratch);

    // Policy triggers 2x step (256 -> 512) on ProbeLimit; resize splits slot-0 bucket in two.
    const next = resize_mod.step_for(&active, 512, true).?;
    try testing.expectEqual(@as(u32, 512), next);
    try resize_mod.resize_in_place(&active, bank0, bank1, next);
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&active, &digest_scratch)));

    // Retrying the 129th colliding key now succeeds cleanly.
    try active.begin(active.stamp);
    try active.insert(keys[128], coin);
    active.publish(@splat(2));
    for (keys) |k| try testing.expect(try active.contains(k));
}

const ShadowCoin = struct {
    amount: i64,
    height: u32,
    coinbase: bool,
    len: u8,
    script: [12]u8,
};

const ShadowModel = struct {
    const coin_slots: u32 = 48;
    const pq_slots: u32 = 16;
    coins: [coin_slots]?ShadowCoin = @splat(null),
    pq_coins: [pq_slots]?ShadowCoin = @splat(null),
    marks: [18]bool = @splat(false),
    sprout_present: [4]bool = @splat(false),
    sprout_payloads: [4][10]u8 = undefined,

    fn verify(self: *const ShadowModel, target: *const index.Index) !void {
        assert(target.state != .preparing);
        var expected_live: u32 = 0;
        for (self.coins, 0..) |opt, i| {
            const k = index.outpoint(@splat(0xaa), @intCast(i));
            if (opt) |sc| {
                const got = try target.lookup(k, false);
                try testing.expectEqual(sc.amount, got.amount);
                try testing.expectEqualSlices(u8, sc.script[0..sc.len], got.script);
                expected_live += 1;
            } else {
                try testing.expectError(error.MissingCoin, target.lookup(k, false));
            }
        }
        for (self.pq_coins, 0..) |opt, i| {
            const k = pq_key(@splat(0xbb), @intCast(i));
            if (opt) |sc| {
                const got = try target.lookup(k, false);
                try testing.expectEqual(sc.amount, got.amount);
                try testing.expectEqualSlices(u8, sc.script[0..sc.len], got.script);
                expected_live += 1;
            } else {
                try testing.expectError(error.MissingCoin, target.lookup(k, false));
            }
        }
        for (self.marks, 0..) |present, i| {
            const k = if (i < 12)
                index.nullifier(@enumFromInt(i % 3), @splat(@intCast(i + 1)))
            else
                index.sprout_nullifier(@splat(@intCast(i + 1)));
            try testing.expectEqual(present, try target.contains(k));
            if (present) expected_live += 1;
        }
        for (self.sprout_present, 0..) |present, i| {
            const root: c.Hash = @splat(@intCast(0xe0 + i));
            const got = try target.lookup_sprout_anchor(root, false);
            if (present) {
                try testing.expectEqualSlices(u8, &self.sprout_payloads[i], got.?);
                expected_live += 1;
            } else {
                try testing.expect(got == null);
            }
        }
        try testing.expectEqual(expected_live, target.live);
        assert(target.live <= target.table.len);
    }
};

fn apply_random_coin(
    active: *index.Index,
    slot: *?ShadowCoin,
    key: index.Key,
    rng: *seed_mod.Random,
    height: u32,
    allow_empty: bool,
) bool {
    assert(active.state == .preparing);
    assert(height > 0);
    if (slot.* != null and rng.below(3) == 0) {
        _ = active.spend(key) catch return false;
        slot.* = null;
        return true;
    }
    if (slot.* != null) return true;
    const len: u8 = if (allow_empty) @intCast(rng.below(13)) else @intCast(1 + rng.below(12));
    var sc: ShadowCoin = .{
        .amount = 1 + @as(i64, rng.below(5000)),
        .height = height,
        .coinbase = allow_empty and rng.below(4) == 0,
        .len = len,
        .script = @splat(0),
    };
    rng.fill(sc.script[0..sc.len]);
    active.insert(key, .{
        .amount = sc.amount,
        .height = sc.height,
        .coinbase = sc.coinbase,
        .script = sc.script[0..sc.len],
    }) catch return false;
    slot.* = sc;
    return true;
}

fn apply_random_op(
    active: *index.Index,
    model: *ShadowModel,
    rng: *seed_mod.Random,
    height: u32,
) bool {
    assert(active.state == .preparing);
    assert(height > 0);
    const kind = rng.below(10);
    if (kind < 5) {
        const id = rng.below(ShadowModel.coin_slots);
        const k = index.outpoint(@splat(0xaa), id);
        return apply_random_coin(active, &model.coins[id], k, rng, height, true);
    }
    if (kind < 8) {
        const id = rng.below(ShadowModel.pq_slots);
        const k = pq_key(@splat(0xbb), id);
        return apply_random_coin(active, &model.pq_coins[id], k, rng, height, false);
    }
    if (kind == 8) {
        const m = rng.below(18);
        if (!model.marks[m]) {
            const k = if (m < 12)
                index.nullifier(@enumFromInt(m % 3), @splat(@intCast(m + 1)))
            else
                index.sprout_nullifier(@splat(@intCast(m + 1)));
            active.mark(k, height) catch return false;
            model.marks[m] = true;
        }
        return true;
    }
    const s = rng.below(4);
    if (!model.sprout_present[s]) {
        var pay: [10]u8 = undefined;
        rng.fill(&pay);
        active.insert_sprout_anchor(@splat(@intCast(0xe0 + s)), height, &pay) catch return false;
        model.sprout_payloads[s] = pay;
        model.sprout_present[s] = true;
    }
    return true;
}

test "index_resize: randomized ladder 16..256 with all namespaces preserves oracle & digest" {
    const Mem = index.Memory(.{
        .cells = 256,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 256,
    });
    const alloc = testing.allocator;
    const bank0 = try alloc.create(Mem);
    defer alloc.destroy(bank0);
    const bank1 = try alloc.create(Mem);
    defer alloc.destroy(bank1);
    @memset(std.mem.asBytes(bank0), 0xaa);
    @memset(std.mem.asBytes(bank1), 0xaa);

    var active = try resize_mod.init_prefix(bank0, c.zero, 16);
    var model: ShadowModel = .{};
    var rng: seed_mod.Random = .{ .state = 0x5245_5349_5a45_0001 };
    var digest_scratch: [256]u32 = undefined;
    var resizes: u32 = 0;

    for (1..140) |h_usize| {
        const height: u32 = @intCast(h_usize);
        if (resize_mod.recommended(&active, 256)) |next_cells| {
            const before_dg = try logical_digest(&active, &digest_scratch);
            const before_stamp = active.stamp;
            try resize_mod.resize_in_place(&active, bank0, bank1, next_cells);
            try testing.expect(active.stamp.same(before_stamp));
            try testing.expectEqual(@as(u32, 0), compact.inspect(&active).erased);
            try testing.expectEqualSlices(
                u8,
                &before_dg,
                &(try logical_digest(&active, &digest_scratch)),
            );
            try testing.expect(
                all_bytes_equal(std.mem.sliceAsBytes(bank0.table[next_cells..]), 0xaa),
            );
            try testing.expect(
                all_bytes_equal(std.mem.sliceAsBytes(bank1.table[next_cells..]), 0xaa),
            );
            try model.verify(&active);
            resizes += 1;
        }

        const snap = model;
        try active.begin(active.stamp);
        var ok = true;
        for (0..(1 + rng.below(4))) |_| {
            if (!apply_random_op(&active, &model, &rng, height)) {
                ok = false;
                break;
            }
        }
        if (!ok or rng.below(9) == 0) {
            active.discard();
            model = snap;
        } else {
            var tip: c.Hash = undefined;
            rng.fill(&tip);
            active.publish(tip);
        }
        try model.verify(&active);
    }
    try testing.expect(resizes >= 3);
    try testing.expect(active.table.len >= 128);
}

test "index_resize: real NU7 transactions from fixtures/nu7.zref climb ladder & keep digest" {
    const alloc = testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const Mem = index.Memory(.{
        .cells = 2048,
        .changes = 512,
        .scripts = 32 * 1024,
        .added_scripts = 8 * 1024,
    });
    const bank0 = try alloc.create(Mem);
    defer alloc.destroy(bank0);
    const bank1 = try alloc.create(Mem);
    defer alloc.destroy(bank1);
    @memset(std.mem.asBytes(bank0), 0xaa);
    @memset(std.mem.asBytes(bank1), 0xaa);

    // Start at a 256-cell prefix inside the 2048-cell reserved bank.
    var active = try resize_mod.init_prefix(bank0, c.zero, 256);
    var digest_scratch: [2048]u32 = undefined;
    var ref_reader = try reference.Reader.init(zref);

    // Load 286 seed coins in batches so the ladder climbs 256 -> 512 -> 1024 during seeding.
    var coin_r = try c.Reader.init(ref_reader.coins);
    var seed_keys: [286]index.Key = undefined;
    var seed_live: [286]bool = @splat(true);
    var resizes: u32 = 0;
    var idx_coin: usize = 0;
    while (idx_coin < 286) {
        if (resize_mod.recommended(&active, 2048)) |next_cells| {
            const dg = try logical_digest(&active, &digest_scratch);
            try resize_mod.resize_in_place(&active, bank0, bank1, next_cells);
            try testing.expectEqualSlices(u8, &dg, &(try logical_digest(&active, &digest_scratch)));
            resizes += 1;
        }
        try active.begin(active.stamp);
        const batch_end = @min(idx_coin + 64, 286);
        while (idx_coin < batch_end) : (idx_coin += 1) {
            const coin = try reference.Coin.read(&coin_r);
            seed_keys[idx_coin] = index.outpoint(coin.id, coin.index);
            try active.insert(seed_keys[idx_coin], .{
                .amount = coin.amount,
                .height = coin.height,
                .coinbase = coin.coinbase,
                .script = coin.script,
            });
        }
        active.publish(@splat(@intCast(1 + idx_coin / 64)));
    }

    var anc_r = try c.Reader.init(ref_reader.anchors);
    var seed_anchors: [6]index.Key = undefined;
    try active.begin(active.stamp);
    for (0..6) |i| {
        const pool = try anc_r.int(u8);
        const h = try anc_r.int(u32);
        const root = try anc_r.fixed(32);
        seed_anchors[i] = index.anchor(@enumFromInt(pool), root.*);
        try active.mark(seed_anchors[i], h);
    }
    active.publish(@splat(0x70));

    // Advance past pre-activation prefix, then apply 30 real post-activation NU7 blocks.
    for (reference.first..reference.activation + 1) |_| _ = try ref_reader.next();
    var spent: u32 = 0;
    for (0..30) |_| {
        const rec = try ref_reader.next();
        const parsed = try block_mod.Parsed.parse(rec.bytes, .mainnet);
        try active.begin(active.stamp);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx_mod.Tx.read(&tr);
            if (!t.is_coinbase()) {
                var ir = try c.Reader.init(t.inputs);
                for (0..t.input_count) |_| {
                    const inp = try tx_mod.Input.read(&ir);
                    const k = index.outpoint(inp.prev.hash, inp.prev.index);
                    if (active.spend(k)) |_| {
                        spent += 1;
                        for (seed_keys, 0..) |sk, s_i| {
                            if (std.mem.eql(u8, &sk, &k)) seed_live[s_i] = false;
                        }
                    } else |_| {}
                }
            }
            const txid = digest_mod.ids(&t).txid;
            var ordr = try c.Reader.init(t.outputs);
            for (0..t.output_count) |n| {
                const out = try tx_mod.Output.read(&ordr);
                try active.insert(index.outpoint(txid, @intCast(n)), .{
                    .amount = out.value,
                    .height = rec.height,
                    .coinbase = t.is_coinbase(),
                    .script = out.script,
                });
            }
        }
        active.publish(rec.hash);
        if (resize_mod.recommended(&active, 2048)) |next_cells| {
            const dg = try logical_digest(&active, &digest_scratch);
            try resize_mod.resize_in_place(&active, bank0, bank1, next_cells);
            try testing.expectEqualSlices(u8, &dg, &(try logical_digest(&active, &digest_scratch)));
            resizes += 1;
        }
    }

    try testing.expect(spent > 0);
    try testing.expect(resizes >= 2);
    try testing.expect(active.table.len >= 1024);
    for (seed_keys, 0..) |sk, i| try testing.expectEqual(seed_live[i], try active.contains(sk));
    for (seed_anchors) |ak| try testing.expect(try active.contains(ak));
}

test "index_resize: slice-backed index.Reservation init_prefix, resize_in_place, digest, bounds" {
    const limits = index.Limits{
        .cells = 256,
        .changes = 32,
        .scripts = 512,
        .added_scripts = 256,
    };
    const alloc = testing.allocator;
    const align_val = comptime std.mem.Alignment.fromByteUnits(index.Reservation.alignment);
    const bytes0 = try alloc.alignedAlloc(u8, align_val, index.Reservation.size(limits));
    defer alloc.free(bytes0);
    const bytes1 = try alloc.alignedAlloc(u8, align_val, index.Reservation.size(limits));
    defer alloc.free(bytes1);
    @memset(bytes0, 0xaa);
    @memset(bytes1, 0xaa);

    var res0 = index.Reservation.bind(limits, bytes0);
    var res1 = index.Reservation.bind(limits, bytes1);

    var active = try resize_mod.init_prefix(&res0, c.zero, 32);
    try testing.expectEqual(@as(usize, 32), active.table.len);
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res0.table[32..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res0.mapping[32..]), 0xaa));
    try testing.expect(all_bytes_equal(res0.scripts, 0xaa));

    const keys = try populate_all_namespaces(&active);
    var digest_scratch: [256]u32 = undefined;
    const pre_digest = try logical_digest(&active, &digest_scratch);
    const stamp_before = active.stamp;
    const old_used = active.used;

    // Aliased reservation and malformed slice-backed reservation fail closed without mutation.
    const snap_bytes0 = try alloc.dupe(u8, bytes0);
    defer alloc.free(snap_bytes0);
    try testing.expectError(
        error.IndexCapacity,
        resize_mod.resize_in_place(&active, &res0, &res0, 64),
    );
    var bad_res = res1;
    bad_res.mapping = bad_res.mapping[0..16];
    try testing.expectError(
        error.IndexCapacity,
        resize_mod.resize_in_place(&active, &res0, &bad_res, 64),
    );
    try testing.expectEqualSlices(u8, snap_bytes0, bytes0);

    // Grow in place across 32 -> 64 -> 128 on slice-backed Reservation; preserve digest & tails.
    try resize_mod.resize_in_place(&active, &res0, &res1, 64);
    try testing.expectEqual(@as(usize, 64), active.table.len);
    try testing.expectEqual(res0.table.ptr, active.table.ptr);
    try testing.expectEqual(res0.scripts.ptr, active.scripts.ptr);
    try testing.expect(active.stamp.same(stamp_before));
    try testing.expectEqual(@as(u32, 0), compact.inspect(&active).erased);
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&active, &digest_scratch)));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res0.table[64..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res0.mapping[64..]), 0xaa));
    try testing.expect(all_bytes_equal(res0.scripts[old_used..], 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res1.table[64..]), 0xaa));
    try testing.expect(all_bytes_equal(std.mem.sliceAsBytes(res1.mapping[64..]), 0xaa));

    try resize_mod.resize_in_place(&active, &res0, &res1, 128);
    try testing.expectEqual(@as(usize, 128), active.table.len);
    try testing.expectEqualSlices(u8, &pre_digest, &(try logical_digest(&active, &digest_scratch)));
    try testing.expectEqualStrings(
        "live-pq-ml-dsa-lock-bytes",
        (try active.lookup(keys.live_pq, false)).script,
    );
    try testing.expectEqualStrings(
        "sprout-frontier-payload",
        (try active.lookup_sprout_anchor(keys.spr_root, false)).?,
    );
}
