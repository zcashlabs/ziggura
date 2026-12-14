//! Deterministic, zero-heap compaction for `src/state/index/root.zig` long-running service.
//!
//! Call contract & quiescent boundary:
//!   - Call `compact(active, spare)` ONLY outside an in-progress overlay (`active.state !=
//!     .preparing` and `spare.state != .preparing`) at a known quiescent block boundary.
//!   - Intended for use with a node's equal-capacity inactive fork bank (e.g., `node.zig`
//!     `memory.banks[side ^ 1].index` while `!competing` and no fork lease is live):
//!       ```zig
//!       if (!node.competing and index_compact.recommended(&node.index)) {
//!           var spare = node.memory.banks[node.side ^ 1].index.init(codec.zero);
//!           try index_compact.compact(&node.index, &spare);
//!       }
//!       ```
//!   - Ownership & pointer contract:
//!     * `active` and `spare` must have equal capacities and strictly disjoint backing memory.
//!     * On success, `active` and `spare` retain ownership of their OWN original backing
//!       slices (zero duplicate storage pointers; safe without flipping `node.side`), `spare`
//!       is left cleanly empty (`.idle`), `active.stamp` and all visible entries are preserved,
//!       all `.erased` tombstones are cleared, and obsolete script/payload bytes are reclaimed.
//!     * Any previously borrowed `Coin.script` or `lookup_sprout_anchor` slices into
//!       `active.scripts` ARE INVALIDATED by compaction because payloads relocate.
//!     * Any retained single-block `undo_last` before-images are retired (`active.state`
//!       becomes `.idle`, so subsequent `undo_last` returns `error.NoUndo`; longer rollbacks
//!       replay from the journal as documented in `index.zig`).
//!     * On any error, `active` is guaranteed byte-for-byte unchanged.
//!   - Time & space complexity:
//!     * `recommended(active)` / `inspect(active)`: `O(table.len)` time, `O(1)` stack space.
//!     * `compact(active, spare)`: `O(table.len + live_script_bytes)` time, `0` heap bytes
//!       (uses caller's equal-capacity `spare` backing memory as the rebuild buffer).
//!
//! Provenance & compatibility note:
//!   - Shares the bounded triangular probe sequence with the active index.
//!     Private `Cell`/`Tag`/`Value` types are accessed via Zig
//!     field/enum reflection on `pub const Index.table`. Preserves every key namespace
//!     uniformly: tag 0 (coins), tags 1..6 (Sapling/Orchard/Ironwood nullifiers & anchors),
//!     tags 7..8 (Sprout nullifiers & payload anchors), and tag 9 (future PQ entries, with or
//!     without payload bytes in `scripts`).
//!   - Original clean-room Zig implementation for `ziggura`. Seeded tests use `seed.zig`
//!     (SplitMix64, Steele et al. 2014, public domain / CC0) and runtime `fixtures/nu7.zref`
//!     via `reference.zig` in tests only.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const index = @import("root.zig");

pub const max_probes = index.max_probes;

/// Compaction recommendation thresholds.
pub const tombstone_ratio_divisor: u32 = 4; // >= 25% of table slots are tombstones.
pub const occupancy_numerator: u32 = 3; // >= 75% non-empty slots with >= 1 tombstone.
pub const occupancy_denominator: u32 = 4;
pub const probe_run_threshold: u32 = index.Usage.long_probe; // >= 64 probes for a live key.
pub const script_used_divisor: u32 = 2; // >= 50% of scripts arena used...
pub const script_obsolete_divisor: u32 = 4; // ...with >= 25% of used bytes reclaimable.

const Cell = std.meta.Elem(@TypeOf(@as(index.Index, undefined).table));

comptime {
    assert(max_probes == 128);
    assert(probe_run_threshold == 64);
    assert(occupancy_numerator < occupancy_denominator);
    assert(@sizeOf(Cell) > @sizeOf(index.Key));
}

/// Diagnostic snapshot of table density and reclaimable script arena bytes.
pub const Stats = struct {
    live: u32 = 0,
    erased: u32 = 0,
    empty: u32 = 0,
    live_script_bytes: u32 = 0,
    obsolete_script_bytes: u32 = 0,
    longest_probe: u32 = 0,
    long_probes: u32 = 0,
};

/// Single-pass `O(table.len)` inspection of live entries, tombstones, successful search length,
/// and reclaimable script/payload bytes.
pub fn inspect(active: *const index.Index) Stats {
    assert(active.table.len <= std.math.maxInt(u32));
    assert(active.used <= active.scripts.len);

    var out: Stats = .{};
    var live_bytes_u64: u64 = 0;
    for (active.table) |*cell| {
        switch (cell.tag) {
            .empty => out.empty += 1,
            .erased => out.erased += 1,
            .present => {
                out.live += 1;
                live_bytes_u64 += cell.value.size;
                const probes = @as(u32, cell.ordinal) + 1;
                out.longest_probe = @max(out.longest_probe, probes);
                out.long_probes += @intFromBool(probes >= probe_run_threshold);
            },
        }
    }

    const live_bytes: u32 = @intCast(@min(live_bytes_u64, @as(u64, active.used)));
    out.live_script_bytes = live_bytes;
    out.obsolete_script_bytes = active.used - live_bytes;
    assert(out.live + out.erased + out.empty == active.table.len);
    assert(out.live_script_bytes + out.obsolete_script_bytes == active.used);
    return out;
}

/// Returns true when `active` is quiescent and compaction will materially reclaim tombstones
/// or obsolete script bytes before probe/arena pressure degrades service.
pub fn recommended(active: *const index.Index) bool {
    if (active.state == .preparing) return false;
    if (active.table.len < 4 or active.table.len > std.math.maxInt(u32)) return false;
    if (active.used > active.scripts.len) return false;

    const st = inspect(active);
    assert(st.live <= active.table.len);
    assert((st.longest_probe >= probe_run_threshold) == (st.long_probes != 0));
    return policy(active, st);
}

/// The first check after an import or rewind measures the current table.
/// Regular publication maintains the same counters while visiting writes.
pub fn due(active: *index.Index) bool {
    assert(active.state != .preparing);
    assert(active.used <= active.scripts.len);
    if (active.usage == null) {
        const measured = inspect(active);
        active.usage = .{
            .erased = measured.erased,
            .live_bytes = measured.live_script_bytes,
            .long_probes = measured.long_probes,
        };
    }
    const usage = active.usage.?;
    assert(usage.long_probes <= active.live);
    assert(usage.live_bytes <= active.used);
    return policy(active, .{
        .live = active.live,
        .erased = usage.erased,
        .obsolete_script_bytes = active.used - usage.live_bytes,
        .long_probes = usage.long_probes,
    });
}

fn policy(active: *const index.Index, st: Stats) bool {
    assert(st.live <= active.table.len);
    assert(st.obsolete_script_bytes <= active.used);
    if (st.erased == 0 and st.obsolete_script_bytes == 0) return false;

    const table_len: u64 = active.table.len;
    if (st.erased > 0) {
        const occupied: u64 = @as(u64, st.live) + st.erased;
        if (@as(u64, st.erased) * tombstone_ratio_divisor >= table_len) return true;
        if (occupied * occupancy_denominator >= table_len * occupancy_numerator) return true;
        if (st.long_probes > 0) return true;
    }

    if (st.obsolete_script_bytes > 0) {
        const scripts_len: u64 = active.scripts.len;
        const used: u64 = active.used;
        const free_bytes: u64 = scripts_len - used;
        if (free_bytes < active.added_scripts.len) return true;
        if (used * script_used_divisor >= scripts_len and
            @as(u64, st.obsolete_script_bytes) * script_obsolete_divisor >= used)
        {
            return true;
        }
    }
    assert(st.erased > 0 or st.obsolete_script_bytes > 0);
    return false;
}

/// Deterministically compacts `active` using equal-capacity quiescent `spare` memory.
/// Clears all tombstones, reclaims dead script/payload bytes across every key tag (0..9+),
/// preserves `active.stamp` and visible state, leaves `active` unchanged on any error, and
/// preserves disjoint backing-memory ownership between `active` and `spare`.
pub fn compact(active: *index.Index, spare: *index.Index) index.Error!void {
    try validate_preconditions(active, spare);
    assert(active.state != .preparing);
    assert(spare.state != .preparing);

    // Phase 1: Rebuild completely inside `spare`. `active` is read-only until Phase 2.
    errdefer reset_empty(spare);
    const rebuilt = try rebuild_into_target(active, spare);

    // Phase 2: Infallible commit back into `active` and clean reset of `spare`.
    commit_compacted(active, spare, rebuilt.live, rebuilt.used);
    assert(active.live == rebuilt.live);
    assert(active.used == rebuilt.used);
    assert(spare.live == 0 and spare.used == 0);
    assert(active.table.ptr != spare.table.ptr);
    assert(active.scripts.ptr != spare.scripts.ptr);
}

pub const RebuiltCounts = struct {
    live: u32,
    used: u32,
};

fn validate_preconditions(active: *const index.Index, spare: *const index.Index) index.Error!void {
    if (active.state == .preparing or spare.state == .preparing) return error.StaleParent;
    if (active == spare) return error.IndexCapacity;

    const table_len = active.table.len;
    if (table_len < 4 or table_len > std.math.maxInt(u32)) return error.IndexCapacity;
    if (!std.math.isPowerOfTwo(table_len)) return error.IndexCapacity;
    if (spare.table.len != table_len) return error.IndexCapacity;
    if (active.mapping.len != table_len or spare.mapping.len != table_len) {
        return error.IndexCapacity;
    }
    if (active.scripts.len > std.math.maxInt(u32)) return error.ScriptCapacity;
    if (spare.scripts.len != active.scripts.len) return error.ScriptCapacity;
    if (spare.added_scripts.len != active.added_scripts.len) return error.ScriptCapacity;
    if (spare.writes.len != active.writes.len) return error.WriteCapacity;
    if (active.live > table_len) return error.IndexCapacity;
    if (active.used > active.scripts.len) return error.ScriptCapacity;

    if (has_storage_overlap(active, spare)) return error.IndexCapacity;
    assert(active.table.ptr != spare.table.ptr);
    assert(active.scripts.ptr != spare.scripts.ptr);
}

pub fn has_storage_overlap(a: *const index.Index, b: *const index.Index) bool {
    const a_ranges = [5]ByteSpan{
        slice_span(a.table),
        slice_span(a.scripts),
        slice_span(a.mapping),
        slice_span(a.writes),
        slice_span(a.added_scripts),
    };
    const b_ranges = [5]ByteSpan{
        slice_span(b.table),
        slice_span(b.scripts),
        slice_span(b.mapping),
        slice_span(b.writes),
        slice_span(b.added_scripts),
    };
    for (a_ranges) |ra| {
        for (b_ranges) |rb| {
            if (spans_overlap(ra, rb)) return true;
        }
    }
    assert(a.table.ptr != b.table.ptr);
    assert(a.scripts.ptr != b.scripts.ptr);
    return false;
}

pub const ByteSpan = struct {
    start: usize,
    end: usize,
};

pub fn slice_span(slice: anytype) ByteSpan {
    const Elem = std.meta.Elem(@TypeOf(slice));
    const byte_len = slice.len * @sizeOf(Elem);
    const start = @intFromPtr(slice.ptr);
    assert(start <= std.math.maxInt(usize) - byte_len);
    const end = start + byte_len;
    assert(end >= start);
    return .{ .start = start, .end = end };
}

pub fn spans_overlap(a: ByteSpan, b: ByteSpan) bool {
    assert(a.start <= a.end);
    assert(b.start <= b.end);
    if (a.start == a.end or b.start == b.end) return false;
    return a.start < b.end and b.start < a.end;
}

/// Rebuilds all `.present` entries from `active` into freshly cleared `target`
/// (`target.table.len >= active.table.len`, both powers of two, strictly disjoint).
/// Keeps `active` read-only and never touches memory beyond `target`'s active slices.
pub fn rebuild_into_target(
    active: *const index.Index,
    target: *index.Index,
) index.Error!RebuiltCounts {
    assert(active.table.len >= 4 and std.math.isPowerOfTwo(active.table.len));
    assert(target.table.len >= active.table.len and std.math.isPowerOfTwo(target.table.len));
    assert(target.mapping.len == target.table.len);

    @memset(target.table, .{});
    @memset(target.mapping, 0);

    var rebuilt_live: u32 = 0;
    var rebuilt_used: u32 = 0;
    var long_probes: u32 = 0;
    for (active.table) |*cell| {
        if (cell.tag != .present) continue;

        const dst = try find_empty_slot(target.table, &cell.key);
        var next_val = cell.value;
        if (cell.value.size > 0) {
            if (cell.value.start > active.used) return error.ScriptCapacity;
            if (cell.value.size > active.used - cell.value.start) return error.ScriptCapacity;
            if (cell.value.size > target.scripts.len - rebuilt_used) return error.ScriptCapacity;
            const src_end = cell.value.start + cell.value.size;
            @memcpy(
                target.scripts[rebuilt_used..][0..cell.value.size],
                active.scripts[cell.value.start..src_end],
            );
            next_val.start = rebuilt_used;
            rebuilt_used += cell.value.size;
        } else {
            next_val.start = 0;
            next_val.size = 0;
        }
        target.table[dst.slot] = .{
            .ordinal = dst.ordinal,
            .key = cell.key,
            .tag = .present,
            .value = next_val,
        };
        rebuilt_live += 1;
        long_probes += @intFromBool(dst.ordinal >= probe_run_threshold - 1);
    }

    if (rebuilt_live != active.live) return error.IndexCapacity;
    assert(rebuilt_used <= active.used);
    target.usage = .{ .live_bytes = rebuilt_used, .long_probes = long_probes };
    return .{ .live = rebuilt_live, .used = rebuilt_used };
}

const Placement = struct { slot: u32, ordinal: u8 };

fn find_empty_slot(table: []const Cell, key: *const index.Key) index.Error!Placement {
    assert(table.len >= 4);
    assert(std.math.isPowerOfTwo(table.len));

    const mask: u32 = @intCast(table.len - 1);
    const hash: u32 = @truncate(std.hash.Wyhash.hash(0, key));
    const limit = @min(table.len, max_probes);
    for (0..limit) |i| {
        const slot = index.probe_slot(hash, mask, i);
        const cell = &table[slot];
        switch (cell.tag) {
            .empty => return .{ .slot = slot, .ordinal = @intCast(i) },
            .present => if (std.mem.eql(u8, &cell.key, key)) return error.AlreadyPresent,
            .erased => unreachable, // Freshly cleared `spare.table` has zero tombstones.
        }
    }
    return error.IndexCapacity;
}

fn commit_compacted(
    active: *index.Index,
    spare: *index.Index,
    rebuilt_live: u32,
    rebuilt_used: u32,
) void {
    assert(active.table.len == spare.table.len);
    assert(rebuilt_live == active.live);
    assert(rebuilt_used <= active.used);

    @memcpy(active.table, spare.table);
    if (rebuilt_used > 0) {
        @memcpy(active.scripts[0..rebuilt_used], spare.scripts[0..rebuilt_used]);
    }
    if (rebuilt_used < active.used) {
        @memset(active.scripts[rebuilt_used..active.used], 0);
    }
    @memset(active.mapping, 0);

    // Preserve `active.stamp`; retire single-block `undo_last` before-images cleanly.
    active.usage = spare.usage;
    active.live = rebuilt_live;
    active.used = rebuilt_used;
    active.state = .idle;
    active.changed = 0;
    active.pending_live = rebuilt_live;
    active.pending_used = rebuilt_used;
    active.prior = active.stamp;
    active.prior_live = rebuilt_live;
    active.prior_used = rebuilt_used;

    reset_empty(spare);
}

pub fn reset_empty(target: *index.Index) void {
    assert(target.table.len >= 4);
    assert(target.mapping.len == target.table.len);
    @memset(target.table, .{});
    @memset(target.mapping, 0);
    target.usage = null;
    target.live = 0;
    target.used = 0;
    target.state = .idle;
    target.changed = 0;
    target.pending_live = 0;
    target.pending_used = 0;
    target.prior = target.stamp;
    target.prior_live = 0;
    target.prior_used = 0;
}

// ============================================================================
// Tests: All Key Tags (incl. Tag 9), Tiny Boundaries, Errors, Oracle & NU7
// ============================================================================

fn pq_key(tag_id: u32, hash: c.Hash) index.Key {
    var key = index.outpoint(hash, tag_id);
    key[0] = 9;
    assert(key[0] == 9);
    assert(std.mem.readInt(u32, key[33..37], .little) == tag_id);
    return key;
}

/// Inserts a future tag-9 entry directly into a quiescent index for testing compaction support.
fn test_inject_tag9(
    target: *index.Index,
    key: index.Key,
    height: u32,
    payload: []const u8,
) !void {
    assert(target.state != .preparing);
    assert(key[0] == 9);
    const dst = try find_empty_slot(target.table, &key);
    var start: u32 = 0;
    const size: u32 = @intCast(payload.len);
    if (size > 0) {
        if (size > target.scripts.len - target.used) return error.ScriptCapacity;
        start = target.used;
        @memcpy(target.scripts[start..][0..size], payload);
        target.used += size;
    }
    target.table[dst.slot] = .{
        .ordinal = dst.ordinal,
        .key = key,
        .tag = .present,
        .value = .{ .height = height, .start = start, .size = size },
    };
    target.live += 1;
}

fn test_lookup_raw_payload(target: *const index.Index, key: index.Key) ?[]const u8 {
    assert(target.table.len >= 4);
    const mask: u32 = @intCast(target.table.len - 1);
    const hash: u32 = @truncate(std.hash.Wyhash.hash(0, &key));
    for (0..@min(target.table.len, max_probes)) |i| {
        const s = index.probe_slot(hash, mask, i);
        const cell = &target.table[s];
        if (cell.tag == .empty) return null;
        if (cell.tag == .present and std.mem.eql(u8, &cell.key, &key)) {
            return target.scripts[cell.value.start .. cell.value.start + cell.value.size];
        }
    }
    assert(target.table.len <= std.math.maxInt(u32));
    return null;
}

test "index_compact: preserves all key tags 0..9, reclaims tombstones/scripts and keeps ownership" {
    const Small = index.Memory(.{
        .cells = 32,
        .changes = 16,
        .scripts = 256,
        .added_scripts = 128,
    });
    var mem_active: Small = undefined;
    var mem_spare: Small = undefined;
    var active = mem_active.init(c.zero);
    var spare = mem_spare.init(c.zero);

    const active_table_ptr = active.table.ptr;
    const active_scripts_ptr = active.scripts.ptr;
    const spare_table_ptr = spare.table.ptr;
    const spare_scripts_ptr = spare.scripts.ptr;

    const k_spent1 = index.outpoint(@splat(0x01), 0);
    const k_spent2 = index.outpoint(@splat(0x02), 0);
    const k_live_coin = index.outpoint(@splat(0x03), 1);
    const k_empty_coin = index.outpoint(@splat(0x04), 2);
    const k_sap_nf = index.nullifier(.sapling, @splat(0x11));
    const k_orc_nf = index.nullifier(.orchard, @splat(0x12));
    const k_irn_nf = index.nullifier(.ironwood, @splat(0x13));
    const k_sap_anc = index.anchor(.sapling, @splat(0x21));
    const k_orc_anc = index.anchor(.orchard, @splat(0x22));
    const k_irn_anc = index.anchor(.ironwood, @splat(0x23));
    const k_spr_nf = index.sprout_nullifier(@splat(0x31));
    const spr_root: c.Hash = @splat(0x32);
    const k_pq_mark = pq_key(1, @splat(0x91));
    const k_pq_data = pq_key(2, @splat(0x92));

    // Block 1: insert coins (some to be spent), anchors, nullifiers, and Sprout anchor.
    try active.begin(active.stamp);
    try active.insert(k_spent1, .{
        .amount = 100,
        .height = 1,
        .coinbase = true,
        .script = "dead-script-one-0123456789",
    });
    try active.insert(k_spent2, .{
        .amount = 200,
        .height = 1,
        .coinbase = false,
        .script = "dead-script-two-abcdefghij",
    });
    try active.insert(k_live_coin, .{
        .amount = 300,
        .height = 1,
        .coinbase = false,
        .script = "live-p2pkh-script",
    });
    try active.insert(k_empty_coin, .{ .amount = 0, .height = 1, .coinbase = false, .script = "" });
    try active.mark(k_sap_nf, 1);
    try active.mark(k_orc_nf, 1);
    try active.mark(k_irn_nf, 1);
    try active.mark(k_sap_anc, 1);
    try active.mark(k_orc_anc, 1);
    try active.mark(k_irn_anc, 1);
    try active.mark(k_spr_nf, 1);
    try active.insert_sprout_anchor(spr_root, 1, "sprout-frontier-payload");
    active.publish(@splat(0xaa));

    // Inject future PQ tag-9 entries (both marker and payload variants) before spending.
    try test_inject_tag9(&active, k_pq_mark, 1, "");
    try test_inject_tag9(&active, k_pq_data, 1, "pq-ml-dsa-commitment-bytes");

    // Block 2: spend both dead coins to create tombstones and obsolete script bytes.
    try active.begin(active.stamp);
    _ = try active.spend(k_spent1);
    _ = try active.spend(k_spent2);
    active.publish(@splat(0xbb));

    // Clone pre-compaction state to verify deterministic bit-for-bit compacted output.
    var mem_det_a: Small = mem_active;
    var mem_det_b: Small = undefined;
    var det_active = mem_det_a.init(c.zero);
    @memcpy(det_active.table, active.table);
    @memcpy(det_active.scripts[0..active.used], active.scripts[0..active.used]);
    det_active.live = active.live;
    det_active.used = active.used;
    det_active.stamp = active.stamp;
    var det_spare = mem_det_b.init(c.zero);

    const stamp_before = active.stamp;
    const before_st = inspect(&active);
    try std.testing.expectEqual(@as(u32, 2), before_st.erased);
    try std.testing.expectEqual(@as(u32, 52), before_st.obsolete_script_bytes);

    try compact(&active, &spare);
    try compact(&det_active, &det_spare);
    try std.testing.expectEqualSlices(
        u8,
        std.mem.sliceAsBytes(active.table),
        std.mem.sliceAsBytes(det_active.table),
    );
    try std.testing.expectEqualSlices(
        u8,
        active.scripts[0..active.used],
        det_active.scripts[0..det_active.used],
    );

    // Ownership, stamp, zero tombstones, reclaimed bytes, retired undo_last.
    try std.testing.expect(active.stamp.same(stamp_before));
    try std.testing.expectEqual(active_table_ptr, active.table.ptr);
    try std.testing.expectEqual(active_scripts_ptr, active.scripts.ptr);
    try std.testing.expectEqual(spare_table_ptr, spare.table.ptr);
    try std.testing.expectEqual(spare_scripts_ptr, spare.scripts.ptr);
    try std.testing.expect(active.table.ptr != spare.table.ptr);
    try std.testing.expect(active.scripts.ptr != spare.scripts.ptr);
    try std.testing.expectEqual(@as(u32, 0), spare.live);
    try std.testing.expectEqual(@as(u32, 0), spare.used);
    try std.testing.expectError(error.NoUndo, active.undo_last(stamp_before));

    const after_st = inspect(&active);
    try std.testing.expectEqual(@as(u32, 0), after_st.erased);
    try std.testing.expectEqual(@as(u32, 0), after_st.obsolete_script_bytes);
    try std.testing.expectEqual(before_st.live, after_st.live);
    try std.testing.expectEqual(before_st.live_script_bytes, active.used);
    try std.testing.expect(!recommended(&active));

    // Every single entry across tags 0..9 must remain visible with exact payload bytes.
    try std.testing.expect(!try active.contains(k_spent1));
    try std.testing.expect(!try active.contains(k_spent2));
    const c_live = try active.lookup(k_live_coin, false);
    try std.testing.expectEqual(@as(i64, 300), c_live.amount);
    try std.testing.expectEqualStrings("live-p2pkh-script", c_live.script);
    const c_empty = try active.lookup(k_empty_coin, false);
    try std.testing.expectEqual(@as(usize, 0), c_empty.script.len);
    const present_keys = [_]index.Key{
        k_sap_nf,  k_orc_nf, k_irn_nf,  k_sap_anc, k_orc_anc,
        k_irn_anc, k_spr_nf, k_pq_mark, k_pq_data,
    };
    for (present_keys) |k| {
        try std.testing.expect(try active.contains(k));
    }
    try std.testing.expectEqualStrings(
        "sprout-frontier-payload",
        (try active.lookup_sprout_anchor(spr_root, false)).?,
    );
    try std.testing.expectEqualStrings(
        "",
        test_lookup_raw_payload(&active, k_pq_mark).?,
    );
    try std.testing.expectEqualStrings(
        "pq-ml-dsa-commitment-bytes",
        test_lookup_raw_payload(&active, k_pq_data).?,
    );
}

test "index_compact: tiny 4-cell boundary compaction frees full script arena and tombstones" {
    const Tiny = index.Memory(.{ .cells = 4, .changes = 4, .scripts = 12, .added_scripts = 6 });
    var mem_a: Tiny = undefined;
    var mem_b: Tiny = undefined;
    var active = mem_a.init(c.zero);
    var spare = mem_b.init(c.zero);

    // Fill script arena completely across two blocks, spending block 1's coin.
    const k1 = index.outpoint(@splat(1), 0);
    const k2 = index.outpoint(@splat(2), 0);
    const k3 = index.outpoint(@splat(3), 0);
    try active.begin(active.stamp);
    try active.insert(k1, .{ .amount = 10, .height = 1, .coinbase = false, .script = "aaaaaa" });
    active.publish(@splat(1));
    try active.begin(active.stamp);
    _ = try active.spend(k1);
    try active.insert(k2, .{ .amount = 20, .height = 2, .coinbase = false, .script = "bbbbbb" });
    active.publish(@splat(2));

    // Arena is now 12/12 full with 6 dead bytes; inserting k3 fails before compaction!
    try std.testing.expect(recommended(&active));
    try active.begin(active.stamp);
    try std.testing.expectError(
        error.ScriptCapacity,
        active.insert(k3, .{ .amount = 30, .height = 3, .coinbase = false, .script = "cccccc" }),
    );
    active.discard();

    // Compact reclaims the 6 dead bytes and tombstone; inserting k3 now succeeds!
    try compact(&active, &spare);
    try std.testing.expectEqual(@as(u32, 6), active.used);
    try std.testing.expectEqual(@as(u32, 0), inspect(&active).erased);
    try std.testing.expect(!recommended(&active));

    try active.begin(active.stamp);
    try active.insert(k3, .{ .amount = 30, .height = 3, .coinbase = false, .script = "cccccc" });
    active.publish(@splat(3));
    try std.testing.expectEqualStrings("bbbbbb", (try active.lookup(k2, false)).script);
    try std.testing.expectEqualStrings("cccccc", (try active.lookup(k3, false)).script);
}

fn find_keys_for_slot(
    comptime count: usize,
    target_slot: u32,
    mask: u32,
    tag: u8,
) [count]index.Key {
    assert(std.math.isPowerOfTwo(mask + 1));
    assert(target_slot <= mask);
    var out: [count]index.Key = undefined;
    var found: usize = 0;
    var nonce: u32 = 0;
    while (found < count and nonce < 200_000) : (nonce += 1) {
        const k = index.outpoint(@splat(tag), nonce);
        const slot = @as(u32, @truncate(std.hash.Wyhash.hash(0, &k))) & mask;
        if (slot == target_slot) {
            out[found] = k;
            found += 1;
        }
    }
    assert(found == count);
    return out;
}

test "index_compact: wrapped probe sequence near max_probes preserves reachability" {
    const Mem = index.Memory(.{ .cells = 256, .changes = 256, .scripts = 64, .added_scripts = 64 });
    var ma: Mem = undefined;
    var mb: Mem = undefined;
    var active = ma.init(c.zero);
    var spare = mb.init(c.zero);

    const k130 = find_keys_for_slot(126, 130, 255, 0x10);
    const k200 = find_keys_for_slot(4, 200, 255, 0x20);

    // The first home needs 126 probes, wrapping around the table. Mix in a second home.
    const coin1: index.Coin = .{ .amount = 1, .height = 1, .coinbase = false, .script = "" };
    const coin2: index.Coin = .{ .amount = 2, .height = 1, .coinbase = false, .script = "" };
    try active.begin(active.stamp);
    for (k130) |k| try active.insert(k, coin1);
    for (k200) |k| try active.insert(k, coin2);
    active.publish(@splat(1));

    try std.testing.expectEqual(126, inspect(&active).longest_probe);
    // Remove an interior key. Its tombstone must leave later keys reachable.
    try active.begin(active.stamp);
    _ = try active.spend(k130[5]);
    active.publish(@splat(2));

    try std.testing.expect(recommended(&active));
    try compact(&active, &spare);
    try std.testing.expectEqual(@as(u32, 0), inspect(&active).erased);
    try std.testing.expectEqual(@as(u32, 129), active.live);
    for (k130, 0..) |k, i| {
        if (i != 5) try std.testing.expect(try active.contains(k));
    }
    for (k200) |k| try std.testing.expect(try active.contains(k));

    // With fewer than 128 keys, every absent key must resolve within the search budget.
    try active.begin(active.stamp);
    _ = try active.spend(k130[6]);
    _ = try active.spend(k130[7]);
    active.publish(@splat(3));
    try compact(&active, &spare);
    try std.testing.expectEqual(@as(u32, 127), active.live);
    try std.testing.expect(!try active.contains(k130[5]));
    try std.testing.expect(!try active.contains(k130[6]));
    try std.testing.expect(!try active.contains(k130[7]));
}

test "index_compact: negative error paths leave active byte-for-byte unchanged" {
    const Small = index.Memory(.{ .cells = 16, .changes = 8, .scripts = 64, .added_scripts = 32 });
    const Diff = index.Memory(.{ .cells = 32, .changes = 8, .scripts = 64, .added_scripts = 32 });
    const DiffScr = index.Memory(.{
        .cells = 16,
        .changes = 8,
        .scripts = 32,
        .added_scripts = 32,
    });
    var ma: Small = undefined;
    var mb: Small = undefined;
    var md: Diff = undefined;
    var ms: DiffScr = undefined;
    var active = ma.init(c.zero);
    var spare = mb.init(c.zero);
    var diff_tbl = md.init(c.zero);
    var diff_scr = ms.init(c.zero);

    const k1 = index.outpoint(@splat(0x55), 0);
    try active.begin(active.stamp);
    try active.insert(k1, .{ .amount = 50, .height = 1, .coinbase = true, .script = "keep" });
    active.publish(@splat(1));

    // 1. Active overlay in progress -> error.StaleParent, overlay remains intact.
    try active.begin(active.stamp);
    try std.testing.expect(!recommended(&active));
    try std.testing.expectError(error.StaleParent, compact(&active, &spare));
    active.discard();

    // 2. Spare overlay in progress -> error.StaleParent.
    try spare.begin(spare.stamp);
    try std.testing.expectError(error.StaleParent, compact(&active, &spare));
    spare.discard();

    // 3. Aliased memory & unequal capacities -> explicit error, active unchanged.
    try std.testing.expectError(error.IndexCapacity, compact(&active, &active));
    var alias = active;
    try std.testing.expectError(error.IndexCapacity, compact(&active, &alias));
    try std.testing.expectError(error.IndexCapacity, compact(&active, &diff_tbl));
    try std.testing.expectError(error.ScriptCapacity, compact(&active, &diff_scr));

    // 4. Corrupt active metadata (`live` mismatch) leaves active intact.
    active.live += 1;
    try std.testing.expectError(error.IndexCapacity, compact(&active, &spare));
    try std.testing.expectEqual(@as(u32, 2), active.live);
    active.live -= 1;

    // 5. Clean compaction succeeds and produces identical result on identical state.
    try compact(&active, &spare);
    try std.testing.expectEqualStrings("keep", (try active.lookup(k1, false)).script);
}

const ShadowCoin = struct {
    amount: i64,
    height: u32,
    coinbase: bool,
    len: u8,
    script: [16]u8,
};

const ShadowModel = struct {
    const slots: u32 = 40;
    coins: [slots]?ShadowCoin = @splat(null),
    marks: [16]bool = @splat(false),
    sprout_present: [4]bool = @splat(false),
    sprout_payloads: [4][12]u8 = undefined,

    fn verify(self: *const ShadowModel, target: *const index.Index) !void {
        var expected_live: u32 = 0;
        for (self.coins, 0..) |opt, i| {
            const k = index.outpoint(@splat(0xaa), @intCast(i));
            if (opt) |sc| {
                const got = try target.lookup(k, false);
                try std.testing.expectEqual(sc.amount, got.amount);
                try std.testing.expectEqual(sc.height, got.height);
                try std.testing.expectEqual(sc.coinbase, got.coinbase);
                try std.testing.expectEqualSlices(u8, sc.script[0..sc.len], got.script);
                expected_live += 1;
            } else {
                try std.testing.expectError(error.MissingCoin, target.lookup(k, false));
            }
        }
        for (self.marks, 0..) |present, i| {
            const k = index.nullifier(@enumFromInt(i % 3), @splat(@intCast(i + 1)));
            try std.testing.expectEqual(present, try target.contains(k));
            if (present) expected_live += 1;
        }
        for (self.sprout_present, 0..) |present, i| {
            const root: c.Hash = @splat(@intCast(0xe0 + i));
            const got = try target.lookup_sprout_anchor(root, false);
            if (present) {
                try std.testing.expectEqualSlices(u8, &self.sprout_payloads[i], got.?);
                expected_live += 1;
            } else {
                try std.testing.expect(got == null);
            }
        }
        try std.testing.expectEqual(expected_live, target.live);
        assert(target.state != .preparing);
    }
};

fn apply_random_op(
    active: *index.Index,
    model: *ShadowModel,
    rng: *@import("../../common/root.zig").seed.Random,
    height: u32,
) bool {
    assert(active.state == .preparing);
    assert(height > 0);
    const action = rng.below(10);
    if (action < 7) {
        const id = rng.below(ShadowModel.slots);
        const k = index.outpoint(@splat(0xaa), id);
        if (model.coins[id] != null) {
            _ = active.spend(k) catch return false;
            model.coins[id] = null;
            return true;
        }
        var sc: ShadowCoin = .{
            .amount = 1 + @as(i64, rng.below(10_000)),
            .height = height,
            .coinbase = rng.below(4) == 0,
            .len = @intCast(rng.below(17)),
            .script = @splat(0),
        };
        rng.fill(sc.script[0..sc.len]);
        active.insert(k, .{
            .amount = sc.amount,
            .height = sc.height,
            .coinbase = sc.coinbase,
            .script = sc.script[0..sc.len],
        }) catch return false;
        model.coins[id] = sc;
        return true;
    }
    if (action < 9) {
        const m = rng.below(16);
        if (!model.marks[m]) {
            const k = index.nullifier(@enumFromInt(m % 3), @splat(@intCast(m + 1)));
            active.mark(k, height) catch return false;
            model.marks[m] = true;
        }
        return true;
    }
    const s = rng.below(4);
    if (!model.sprout_present[s]) {
        var pay: [12]u8 = undefined;
        rng.fill(&pay);
        active.insert_sprout_anchor(@splat(@intCast(0xe0 + s)), height, &pay) catch return false;
        model.sprout_payloads[s] = pay;
        model.sprout_present[s] = true;
    }
    return true;
}

fn run_random_history(seed: u64) !u32 {
    const seed_mod = @import("../../common/root.zig").seed;
    const Mem = index.Memory(.{
        .cells = 128,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 128,
    });
    var bank0: Mem = undefined;
    var bank1: Mem = undefined;
    var active = bank0.init(c.zero);
    var model: ShadowModel = .{};
    var rng: seed_mod.Random = .{ .state = seed };
    var compactions: u32 = 0;

    for (1..120) |h_usize| {
        const height: u32 = @intCast(h_usize);
        // Simulate inactive fork bank (`bank1`) free at quiescent boundary.
        if (recommended(&active)) {
            var spare = bank1.init(c.zero);
            const pre_stamp = active.stamp;
            try compact(&active, &spare);
            try std.testing.expect(active.stamp.same(pre_stamp));
            try std.testing.expect(!recommended(&active));
            try std.testing.expectEqual(@as(u32, 0), inspect(&active).erased);
            try model.verify(&active);
            compactions += 1;
        }

        const snapshot = model;
        try active.begin(active.stamp);
        var ok = true;
        const ops = 1 + rng.below(5);
        for (0..ops) |_| {
            if (!apply_random_op(&active, &model, &rng, height)) {
                ok = false;
                break;
            }
        }
        if (!ok or rng.below(8) == 0) {
            active.discard();
            model = snapshot;
        } else {
            var tip: c.Hash = undefined;
            rng.fill(&tip);
            active.publish(tip);
        }
        try model.verify(&active);
    }

    assert(active.live <= active.table.len);
    assert(compactions <= 120);
    return compactions;
}

test "index_compact: randomized histories with fork-bank compaction match shadow oracle" {
    var total_compactions: u32 = 0;
    for ([_]u64{ 0x1001, 0x2002, 0x3003, 0x4004 }) |seed| {
        total_compactions += try run_random_history(seed);
    }
    try std.testing.expect(total_compactions >= 4);
}

test "index_compact: real NU7 transactions from fixtures/nu7.zref compact cleanly" {
    const reference = @import("../../testing/root.zig").reference;
    const block_mod = @import("../../consensus/root.zig").block;
    const tx_mod = @import("../../chain/root.zig").transaction;
    const digest_mod = @import("../../chain/root.zig").digest;

    const alloc = std.testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const Mem = index.Memory(.{
        .cells = 2048,
        .changes = 512,
        .scripts = 32 * 1024,
        .added_scripts = 8 * 1024,
    });
    const mem_a = try alloc.create(Mem);
    defer alloc.destroy(mem_a);
    const mem_b = try alloc.create(Mem);
    defer alloc.destroy(mem_b);
    var active = mem_a.init(c.zero);
    var spare = mem_b.init(c.zero);

    var ref_reader = try reference.Reader.init(zref);
    // Load the 286 real seed coins and 6 real anchors for NU7 activation from fixtures/nu7.zref.
    try active.begin(active.stamp);
    var coin_r = try c.Reader.init(ref_reader.coins);
    var seed_keys: [286]index.Key = undefined;
    var seed_live: [286]bool = @splat(true);
    for (0..286) |i| {
        const coin = try reference.Coin.read(&coin_r);
        seed_keys[i] = index.outpoint(coin.id, coin.index);
        try active.insert(seed_keys[i], .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
            .script = coin.script,
        });
    }
    var anc_r = try c.Reader.init(ref_reader.anchors);
    var seed_anchors: [6]index.Key = undefined;
    for (0..6) |i| {
        const pool = try anc_r.int(u8);
        const h = try anc_r.int(u32);
        const root = try anc_r.fixed(32);
        seed_anchors[i] = index.anchor(@enumFromInt(pool), root.*);
        try active.mark(seed_anchors[i], h);
    }
    active.publish(@splat(1));

    // Advance past pre-activation prefix so post-activation blocks spend the seeded UTXOs.
    for (reference.first..reference.activation + 1) |_| {
        _ = try ref_reader.next();
    }

    // Apply 30 real post-activation NU7 blocks (spending seed coins -> tombstones & dead scripts).
    var spent_count: u32 = 0;
    var compacted_count: u32 = 0;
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
                        spent_count += 1;
                        for (seed_keys, 0..) |sk, idx_s| {
                            if (std.mem.eql(u8, &sk, &k)) seed_live[idx_s] = false;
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
        if (recommended(&active)) {
            try compact(&active, &spare);
            compacted_count += 1;
        }
    }

    // Force a final compaction and verify tombstones == 0, reclaimed bytes, and all anchors/coins.
    const pre = inspect(&active);
    try compact(&active, &spare);
    const post = inspect(&active);
    try std.testing.expect(spent_count > 0);
    try std.testing.expect(compacted_count <= 30);
    try std.testing.expectEqual(@as(u32, 0), post.erased);
    try std.testing.expectEqual(@as(u32, 0), post.obsolete_script_bytes);
    try std.testing.expectEqual(pre.live, post.live);
    try std.testing.expectEqual(pre.live_script_bytes, post.live_script_bytes);
    for (seed_keys, 0..) |sk, i| {
        try std.testing.expectEqual(seed_live[i], try active.contains(sk));
    }
    for (seed_anchors) |ak| {
        try std.testing.expect(try active.contains(ak));
    }
}

fn check_usage(active: *index.Index) !void {
    assert(active.state != .preparing);
    const measured = inspect(active);
    try std.testing.expectEqual(recommended(active), due(active));
    const usage = active.usage.?;
    assert(usage.long_probes <= active.live);
    try std.testing.expectEqual(measured.erased, usage.erased);
    try std.testing.expectEqual(measured.live_script_bytes, usage.live_bytes);
    try std.testing.expectEqual(measured.long_probes, usage.long_probes);
}

test "index maintenance tracks the last long probe across discard, undo and rebuild" {
    const Mem = index.Memory(.{
        .cells = 256,
        .changes = 128,
        .scripts = 512,
        .added_scripts = 128,
    });
    var a: Mem = undefined;
    var b: Mem = undefined;
    var active = a.init(c.zero);
    var spare = b.init(c.zero);
    const keys = find_keys_for_slot(probe_run_threshold, 249, 255, 0x7d);
    const coin = index.Coin{ .amount = 50, .height = 1, .coinbase = false, .script = "AB" };
    try check_usage(&active);
    try active.begin(active.stamp);
    for (keys) |key| try active.insert(key, coin);
    active.publish(@splat(1));
    try check_usage(&active);
    try std.testing.expectEqual(1, active.usage.?.long_probes);
    try std.testing.expect(!due(&active));
    try active.begin(active.stamp);
    _ = try active.spend(keys[1]);
    active.publish(@splat(2));
    try check_usage(&active);
    try std.testing.expect(due(&active));

    for (0..2) |k| {
        try active.begin(active.stamp);
        _ = try active.spend(keys[probe_run_threshold - 1]);
        if (k == 0) {
            active.discard();
            try check_usage(&active);
            try std.testing.expect(due(&active));
            continue;
        }
        active.publish(@splat(3));
        try check_usage(&active);
        try std.testing.expect(!due(&active));
        try active.undo_last(active.stamp);
        try check_usage(&active);
        try std.testing.expect(due(&active));
    }
    try compact(&active, &spare);
    try std.testing.expect(active.usage != null);
    try check_usage(&active);
    try std.testing.expect(!due(&active));
}

test "index maintenance counts final writes and matches scans during seeded churn" {
    const Mem = index.Memory(.{
        .cells = 128,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 256,
    });
    var a: Mem = undefined;
    var b: Mem = undefined;
    var active = a.init(c.zero);
    var spare = b.init(c.zero);
    var rng = std.Random.DefaultPrng.init(0xd0c0_9841_a81e_faff);
    const random = rng.random();
    const script = [_]u8{0x51} ** 16;
    try check_usage(&active);
    var rebuilt: u32 = 0;
    for (1..1025) |h| {
        try active.begin(active.stamp);
        for (0..12) |_| {
            var key = index.outpoint(@splat(0x43), random.uintLessThan(u32, 48));
            if (random.boolean()) key[0] = 9;
            if (active.lookup(key, true)) |_| {
                _ = try active.spend(key);
            } else |err| {
                try std.testing.expectEqual(error.MissingCoin, err);
                const len = random.uintLessThan(u32, 17);
                try active.insert(key, .{
                    .amount = 1,
                    .height = @intCast(h),
                    .coinbase = false,
                    .script = script[0..len],
                });
            }
        }
        if (h % 11 == 0) {
            active.discard();
        } else {
            active.publish(@splat(@truncate(h)));
            if (h % 19 == 0) try active.undo_last(active.stamp);
        }
        try check_usage(&active);
        if (due(&active)) {
            try compact(&active, &spare);
            try check_usage(&active);
            rebuilt += 1;
        }
    }
    try std.testing.expect(rebuilt > 10);
}
