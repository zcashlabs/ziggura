//! Deterministic startup-reserved size ladder and zero-heap resize for `src/state/index/root.zig`.
//!
//! Designed for long-running nodes that reserve a large virtual `index.Memory(max_limits)`
//! once at startup (e.g., `2^27` cells, `2 GiB` scripts) while starting at a small active
//! prefix (`2^18` cells) and growing by `2x` on demand without ever touching reserved pages
//! beyond active lengths.
//!
//! Public contract:
//!   - `init_prefix(backing, tip, cells)`: creates an `index.Index` over `backing.table[0..cells]`
//!     and `backing.mapping[0..cells]`, keeping full `scripts`/`writes`/`added_scripts` slices.
//!     Clears ONLY `[0..cells]` (zero O(reserved_capacity) eager memory touch).
//!   - `resize(active, target)`: outside an in-progress overlay (`state != .preparing`), rehashes
//!     and repacks all LIVE entries across all key namespaces (tags 0..9+, incl. Sprout & PQ)
//!     from `active` into a strictly larger, strictly disjoint pre-reserved `target`, dropping all
//!     tombstones, compacting live scripts, and preserving `active.stamp`. Leaves `active`
//!     byte-exact unchanged on any error and resets `target` empty.
//!   - `resize_in_place(active, backing, spare, cells)`: uses `spare`'s `[0..cells]` prefix as
//!     scratch via `init_prefix` + `resize`, then copies the resized table/scripts back into
//!     `backing`'s `[0..cells]` prefix, expands `active.table`/`active.mapping`, and clears ONLY
//!     `spare`'s `[0..cells]` prefix. Preserves same-bank ownership (`node.side` unchanged),
//!     leaves `active` and `backing` byte-exact unchanged on any error, and never touches bytes
//!     beyond `cells` or `old_used`.
//!   - Borrowed `Coin.script` / `lookup_sprout_anchor` slices into `active.scripts` are
//!     invalidated on resize because scripts relocate; single-block `undo_last` is retired
//!     (`state == .idle`).
//!   - Size ladder triggers (`2x` growth up to reserved ceiling): live load `> 3/8`
//!     (`live * 8 > table.len * 3`) or `ProbeLimit` (`max_probes = 128`).
//!
//! Provenance & licensing:
//!   - Original clean-room Zig implementation for `ziggura`, reusing
//!     `src/state/index/compact.zig`
//!     probing (`Wyhash(0, key)`, `max_probes = 128`), overlap checking, and rebuild mechanics.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const index = @import("root.zig");
const compact = @import("compact.zig");

/// Minimum valid hash table prefix cell count (matches `index.Memory` comptime bound).
pub const min_cells: u32 = 4;
/// Default initial active prefix size for production startup-reserved banks (2^18 cells).
pub const default_initial_cells: u32 = 1 << 18;
/// Target maximum startup-reserved cell count for the size ladder (2^27 cells).
pub const max_reserved_cells: u32 = 1 << 27;
/// Target shared script arena size (2 GiB) retained across prefix resizes.
pub const default_scripts_bytes: u32 = 2 * 1024 * 1024 * 1024;
/// Load threshold numerator/denominator: trigger 2x growth when `live * 8 > table.len * 3`.
pub const load_numerator: u32 = 3;
pub const load_denominator: u32 = 8;
/// Probe window ceiling mirrored from `index_compact` / `index.zig` (`max_probes = 128`).
pub const probe_limit: u32 = compact.max_probes;

const Cell = std.meta.Elem(@TypeOf(@as(index.Index, undefined).table));
const Write = std.meta.Elem(@TypeOf(@as(index.Index, undefined).writes));

comptime {
    assert(min_cells == 4 and std.math.isPowerOfTwo(min_cells));
    assert(default_initial_cells == (1 << 18));
    assert(max_reserved_cells == (1 << 27));
    assert(default_initial_cells < max_reserved_cells);
    assert(std.math.isPowerOfTwo(default_initial_cells));
    assert(std.math.isPowerOfTwo(max_reserved_cells));
    assert(default_scripts_bytes <= std.math.maxInt(u32) - c.max_block);
    assert(load_numerator < load_denominator);
    assert(probe_limit == 128);
}

/// Returns true iff `cells` is a power of two within `[min_cells, max_cells]`.
pub fn is_valid_cells(cells: u32, max_cells: u32) bool {
    const valid_max = max_cells >= min_cells and std.math.isPowerOfTwo(max_cells);
    const valid = valid_max and cells >= min_cells and cells <= max_cells and
        std.math.isPowerOfTwo(cells);
    assert(!valid or cells >= min_cells);
    assert(!valid or cells <= max_cells);
    return valid;
}

/// Deterministic `2x` ladder step from `current_cells` up to `max_cells`.
/// Returns `null` if inputs are invalid or `current_cells` is already at `max_cells`.
pub fn next_cells(current_cells: u32, max_cells: u32) ?u32 {
    if (!is_valid_cells(current_cells, max_cells)) return null;
    if (current_cells >= max_cells) return null;
    const doubled_u64: u64 = @as(u64, current_cells) * 2;
    if (doubled_u64 > max_cells) return null;
    const next: u32 = @intCast(doubled_u64);
    assert(next == current_cells * 2);
    assert(is_valid_cells(next, max_cells));
    return next;
}

/// Returns the smallest power-of-two step `> current_cells` (up to `max_cells`) that
/// brings `live` to `<= 3/8` load, or `null` if load is already `<= 3/8` or at ceiling.
pub fn target_cells_for_load(current_cells: u32, live: u32, max_cells: u32) ?u32 {
    if (!is_valid_cells(current_cells, max_cells)) return null;
    if (@as(u64, live) * load_denominator <= @as(u64, current_cells) * load_numerator) {
        return null;
    }
    if (current_cells >= max_cells) return null;
    var cells: u32 = current_cells;
    for (0..32) |_| {
        const doubled = next_cells(cells, max_cells) orelse break;
        cells = doubled;
        if (@as(u64, live) * load_denominator <= @as(u64, cells) * load_numerator) break;
    }
    assert(cells > current_cells);
    assert(is_valid_cells(cells, max_cells));
    return cells;
}

/// Shared post-publication policy for a durable branch and archive replay.
/// A true result invalidates slot-based undo history. Growth takes precedence
/// over compaction, and the stamp stays stable even when a rebuild fails.
pub fn maintain(
    active: *index.Index,
    backing: anytype,
    spare: anytype,
    height: u32,
) index.Error!bool {
    assert(active.state == .published);
    const size: u32 = @intCast(active.table.len);
    const limit: u32 = @intCast(backing.table.len);
    const stamp = active.stamp;
    assert(size <= limit);
    defer assert(active.stamp.same(stamp));
    if (target_cells_for_load(size, active.live, limit)) |cells| {
        try resize_in_place(active, backing, spare, cells);
        return true;
    }
    const free = active.scripts.len - active.used;
    if (height % 4096 != 0 and free >= active.added_scripts.len) return false;
    if (!compact.due(active)) return false;
    var scratch = try init_prefix(spare, stamp.tip, size);
    try compact.compact(active, &scratch);
    return true;
}

/// Returns the next `2x` cell count when `active` is quiescent and exceeds `3/8` live load
/// or a live key uses the entire probe budget.
pub fn recommended(active: *const index.Index, max_cells: u32) ?u32 {
    if (active.state == .preparing) return null;
    if (active.table.len < min_cells or active.table.len > max_cells) return null;
    if (active.used > active.scripts.len) return null;
    const cur: u32 = @intCast(active.table.len);
    const next = next_cells(cur, max_cells) orelse return null;
    // O(1) fast path for live load > 3/8 before scanning the table.
    if (@as(u64, active.live) * load_denominator > @as(u64, cur) * load_numerator) {
        assert(next == cur * 2);
        return next;
    }
    const st = compact.inspect(active);
    assert(st.live <= cur);
    if (st.longest_probe >= probe_limit) return next;
    return null;
}

/// Returns the next `2x` cell count immediately after an overlay failed with
/// `error.IndexCapacity` (`ProbeLimit`) and was discarded to a quiescent state.
pub fn on_probe_limit(active: *const index.Index, max_cells: u32) ?u32 {
    if (active.state == .preparing) return null;
    if (active.table.len < min_cells or active.table.len > max_cells) return null;
    const cur: u32 = @intCast(active.table.len);
    const next = next_cells(cur, max_cells) orelse return null;
    assert(next > cur);
    assert(is_valid_cells(next, max_cells));
    return next;
}

/// Unified ladder policy: returns next `2x` cell count on `hit_probe_limit` or `recommended`.
pub fn step_for(active: *const index.Index, max_cells: u32, hit_probe_limit: bool) ?u32 {
    assert(max_cells == 0 or max_cells >= min_cells);
    const out = if (hit_probe_limit)
        on_probe_limit(active, max_cells)
    else
        recommended(active, max_cells);
    assert(out == null or out.? <= max_cells);
    return out;
}

fn assert_memory_ptr(comptime Ptr: type) void {
    const info = @typeInfo(Ptr);
    if (info != .pointer or info.pointer.size != .one or info.pointer.is_const) {
        @compileError("expected mutable pointer *index.Memory(limits)");
    }
    const Mem = info.pointer.child;
    if (Mem == index.Reservation) return;
    comptime {
        assert(@hasField(Mem, "table"));
        assert(@hasField(Mem, "scripts"));
        assert(@hasField(Mem, "mapping"));
        assert(@hasField(Mem, "writes"));
        assert(@hasField(Mem, "added_scripts"));
        assert(@typeInfo(@FieldType(Mem, "table")).array.child == Cell);
        assert(@typeInfo(@FieldType(Mem, "mapping")).array.child == u32);
        assert(@typeInfo(@FieldType(Mem, "scripts")).array.child == u8);
        assert(@typeInfo(@FieldType(Mem, "writes")).array.child == Write);
        assert(@typeInfo(@FieldType(Mem, "added_scripts")).array.child == u8);
        assert(
            @typeInfo(@FieldType(Mem, "table")).array.len ==
                @typeInfo(@FieldType(Mem, "mapping")).array.len,
        );
    }
}

/// Initializes an `index.Index` over the active `[0..cells]` prefix of startup-reserved
/// `backing: *index.Memory(max_limits)`, keeping full `scripts`/`writes`/`added_scripts`
/// slices and clearing ONLY `table[0..cells]` and `mapping[0..cells]`.
pub fn init_prefix(backing: anytype, tip: index.Hash, cells: u32) index.Error!index.Index {
    comptime assert_memory_ptr(@TypeOf(backing));
    const max_cells: u32 = @intCast(backing.table.len);
    assert(max_cells == backing.mapping.len);
    if (!is_valid_cells(cells, max_cells)) return error.IndexCapacity;

    const table_prefix = backing.table[0..cells];
    const mapping_prefix = backing.mapping[0..cells];
    @memset(table_prefix, .{});
    @memset(mapping_prefix, 0);

    const out = index.Index{
        .stamp = .{ .generation = 0, .tip = tip },
        .table = table_prefix,
        .scripts = backing.scripts[0..],
        .mapping = mapping_prefix,
        .writes = backing.writes[0..],
        .added_scripts = backing.added_scripts[0..],
    };
    assert(out.table.len == cells);
    assert(out.mapping.len == cells);
    assert(out.live == 0 and out.used == 0);
    assert(out.state == .idle);
    return out;
}

/// Rehashes and repacks all LIVE entries from quiescent `active` into a strictly larger,
/// strictly disjoint pre-reserved quiescent `target`, dropping tombstones, compacting live
/// scripts, and preserving `active.stamp` and all key namespaces (tags 0..9+).
/// Leaves `active` byte-exact unchanged on any error and cleanly resets `target`.
pub fn resize(active: *index.Index, target: *index.Index) index.Error!void {
    try validate_resize(active, target);
    assert(active.state != .preparing);
    assert(target.state != .preparing);

    errdefer compact.reset_empty(target);
    const rebuilt = try compact.rebuild_into_target(active, target);

    // Commit metadata onto `target`; `active` stays untouched (no duplicate pointers).
    target.stamp = active.stamp;
    target.live = rebuilt.live;
    target.used = rebuilt.used;
    target.state = .idle;
    target.changed = 0;
    target.pending_live = rebuilt.live;
    target.pending_used = rebuilt.used;
    target.prior = active.stamp;
    target.prior_live = rebuilt.live;
    target.prior_used = rebuilt.used;

    assert(target.live == active.live);
    assert(target.used <= active.used);
    assert(target.stamp.same(active.stamp));
    assert(target.table.len > active.table.len);
}

/// Grows `active` in place within its own `backing` prefix from `active.table.len` to
/// `cells`, using disjoint `spare`'s `[0..cells]` prefix as scratch.
/// Never touches memory beyond `[0..cells]` or `old_used`; leaves `active` and `backing`
/// byte-exact unchanged on any error and cleans ONLY `spare`'s `[0..cells]` prefix.
pub fn resize_in_place(
    active: *index.Index,
    backing: anytype,
    spare: anytype,
    cells: u32,
) index.Error!void {
    comptime assert_memory_ptr(@TypeOf(backing));
    comptime assert_memory_ptr(@TypeOf(spare));

    try validate_in_place(active, backing, spare, cells);
    assert(active.state != .preparing);
    assert(cells > active.table.len);

    // Phase 1: Build completely inside `spare[0..cells]`. `active` & `backing` are read-only.
    var tmp = try init_prefix(spare, active.stamp.tip, cells);
    errdefer compact.reset_empty(&tmp);
    try resize(active, &tmp);

    // Phase 2: Infallible copy back into `backing[0..cells]` and prefix-only cleanup of `spare`.
    commit_in_place(active, backing, &tmp, cells);
    assert(active.table.len == cells);
    assert(active.mapping.len == cells);
    assert(active.table.ptr == backing.table[0..].ptr);
    assert(active.scripts.ptr == backing.scripts[0..].ptr);
    assert(tmp.live == 0 and tmp.used == 0);
}

fn validate_resize(active: *const index.Index, target: *const index.Index) index.Error!void {
    if (active.state == .preparing or target.state == .preparing) return error.StaleParent;
    if (active == target) return error.IndexCapacity;

    const src_len = active.table.len;
    const dst_len = target.table.len;
    if (src_len < min_cells or src_len > std.math.maxInt(u32)) return error.IndexCapacity;
    if (dst_len < min_cells or dst_len > std.math.maxInt(u32)) return error.IndexCapacity;
    if (!std.math.isPowerOfTwo(src_len) or !std.math.isPowerOfTwo(dst_len)) {
        return error.IndexCapacity;
    }
    if (dst_len <= src_len) return error.IndexCapacity;
    if (active.mapping.len != src_len or target.mapping.len != dst_len) {
        return error.IndexCapacity;
    }
    if (active.scripts.len > std.math.maxInt(u32) or target.scripts.len > std.math.maxInt(u32)) {
        return error.ScriptCapacity;
    }
    if (target.writes.len == 0) return error.WriteCapacity;
    if (target.added_scripts.len > target.scripts.len) return error.ScriptCapacity;
    if (active.live > src_len) return error.IndexCapacity;
    if (active.used > active.scripts.len) return error.ScriptCapacity;
    if (compact.has_storage_overlap(active, target)) return error.IndexCapacity;

    assert(dst_len > src_len);
    assert(active.table.ptr != target.table.ptr);
}

fn validate_in_place(
    active: *const index.Index,
    backing: anytype,
    spare: anytype,
    cells: u32,
) index.Error!void {
    if (active.state == .preparing) return error.StaleParent;
    if (backing.table.len != backing.mapping.len or backing.table.len > std.math.maxInt(u32)) {
        return error.IndexCapacity;
    }
    if (spare.table.len != spare.mapping.len or spare.table.len > std.math.maxInt(u32)) {
        return error.IndexCapacity;
    }
    if (backing.scripts.len > std.math.maxInt(u32) or spare.scripts.len > std.math.maxInt(u32)) {
        return error.ScriptCapacity;
    }
    if (backing.writes.len == 0 or spare.writes.len == 0) return error.WriteCapacity;
    if (spare.added_scripts.len > spare.scripts.len) return error.ScriptCapacity;

    const max_back: u32 = @intCast(backing.table.len);
    const max_spare: u32 = @intCast(spare.table.len);
    if (!is_valid_cells(cells, max_back) or !is_valid_cells(cells, max_spare)) {
        return error.IndexCapacity;
    }
    if (active.table.len < min_cells or !std.math.isPowerOfTwo(active.table.len)) {
        return error.IndexCapacity;
    }
    if (cells <= active.table.len) return error.IndexCapacity;
    if (active.table.len > max_back or active.mapping.len != active.table.len) {
        return error.IndexCapacity;
    }
    if (active.table.ptr != backing.table[0..].ptr or
        active.mapping.ptr != backing.mapping[0..].ptr)
    {
        return error.IndexCapacity;
    }
    if (active.scripts.ptr != backing.scripts[0..].ptr or
        active.scripts.len > backing.scripts.len)
    {
        return error.ScriptCapacity;
    }
    if (active.added_scripts.ptr != backing.added_scripts[0..].ptr or
        active.added_scripts.len > backing.added_scripts.len)
    {
        return error.ScriptCapacity;
    }
    if (active.writes.ptr != backing.writes[0..].ptr or active.writes.len > backing.writes.len) {
        return error.WriteCapacity;
    }
    if (memory_overlaps(backing, spare)) return error.IndexCapacity;

    assert(cells > active.table.len);
    assert(@intFromPtr(backing) != @intFromPtr(spare));
}

fn memory_overlaps(a: anytype, b: anytype) bool {
    const a_ranges = [5]compact.ByteSpan{
        compact.slice_span(a.table[0..]),
        compact.slice_span(a.scripts[0..]),
        compact.slice_span(a.mapping[0..]),
        compact.slice_span(a.writes[0..]),
        compact.slice_span(a.added_scripts[0..]),
    };
    const b_ranges = [5]compact.ByteSpan{
        compact.slice_span(b.table[0..]),
        compact.slice_span(b.scripts[0..]),
        compact.slice_span(b.mapping[0..]),
        compact.slice_span(b.writes[0..]),
        compact.slice_span(b.added_scripts[0..]),
    };
    for (a_ranges) |ra| {
        for (b_ranges) |rb| {
            if (compact.spans_overlap(ra, rb)) return true;
        }
    }
    assert(@intFromPtr(a.table[0..].ptr) != @intFromPtr(b.table[0..].ptr));
    assert(@intFromPtr(a.scripts[0..].ptr) != @intFromPtr(b.scripts[0..].ptr));
    return false;
}

fn commit_in_place(
    active: *index.Index,
    backing: anytype,
    spare_idx: *index.Index,
    cells: u32,
) void {
    const old_used = active.used;
    assert(spare_idx.table.len == cells);
    assert(spare_idx.live == active.live);
    assert(spare_idx.used <= old_used);
    assert(spare_idx.used <= active.scripts.len);

    @memcpy(backing.table[0..cells], spare_idx.table);
    if (spare_idx.used > 0) {
        @memcpy(backing.scripts[0..spare_idx.used], spare_idx.scripts[0..spare_idx.used]);
    }
    if (spare_idx.used < old_used) {
        @memset(backing.scripts[spare_idx.used..old_used], 0);
    }
    @memset(backing.mapping[0..cells], 0);

    // Preserve `active.stamp`, expand active prefix slices, retire `undo_last`.
    active.table = backing.table[0..cells];
    active.mapping = backing.mapping[0..cells];
    active.usage = spare_idx.usage;
    active.live = spare_idx.live;
    active.used = spare_idx.used;
    active.state = .idle;
    active.changed = 0;
    active.pending_live = spare_idx.live;
    active.pending_used = spare_idx.used;
    active.prior = active.stamp;
    active.prior_live = spare_idx.live;
    active.prior_used = spare_idx.used;

    compact.reset_empty(spare_idx);
}

test {
    _ = @import("resize_test.zig");
}
