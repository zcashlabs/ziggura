//! Bounded ring-buffer undo window for fast <= 100-block reorgs without full ancestry replay.
//!
//! Captures exact before-images (`index.writes[0..index.changed]`) and prior `ledger.State`
//! immediately after `index.publish(...)` (before `head` advances or any new `begin()`).
//! `rewind_into` clones the selected index table and active scripts into a caller-owned
//! `spare` bank, reverses before-images in descending block order to target `height`, restores
//! `spare.stamp` (`tip` and `generation`), populates `dst`, and preserves the remaining prior
//! prefix ring into `other` so candidate branches can continue capturing across consecutive
//! forks without losing ancestor history.
//!
//! Provenance and specifications:
//! - Original Zakura Zig implementation derived from `src/state/index/root.zig` (`Index`
//!   before-image
//!   swap semantics), `src/node/branch.zig` (`depth_max = 100`), and `src/node/host.zig`
//!   (`open_fork`
//!   / `select_fork` generation re-tagging and bank-swap invariants).
//! - Zcash reorg depth bound (`depth_max = 100`, Zcash Protocol Specification / ZIP 200).
//!
//! Core guarantees:
//! - Strictly bounded startup-only embedded storage (`Window(limit)`), zero heap allocation,
//!   zero recursion, zero hidden I/O in core.
//! - Pointer-only transfers of `ledger.State` and ring frames (no deep copies on stack in Debug).
//! - Fails closed (`return false`) on insufficient retained history, write-limit eviction,
//!   uncommitted `.preparing` overlays, or any hash/height/ordering/bounds mismatch so callers
//!   safely fall back to full ancestry replay.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const idx = @import("../state/root.zig").index;
const ledger = @import("../state/root.zig").ledger;
const branch = @import("branch.zig");

/// Maximum supported reorg rewind depth (matches `branch.depth_max`).
pub const depth_max: u32 = branch.depth_max;

/// Suggested aggregate before-image capacity for `node.Production`.
pub const production_limit: u32 = 1 << 18;

/// Suggested aggregate before-image capacity for `node.Trial`.
pub const trial_limit: u32 = 2048;

/// Private `index.Write` element type extracted without modifying `src/state/index/root.zig`.
pub const Write = std.meta.Elem(@FieldType(idx.Index, "writes"));

comptime {
    assert(depth_max == 100);
    assert(production_limit == 262_144);
    assert(trial_limit == 2048);
    assert(@hasField(Write, "slot"));
    assert(@hasField(Write, "cell"));
    assert(@FieldType(Write, "slot") == u32);
}

pub const FrameMeta = struct {
    prior_height: u32 = 0,
    child_height: u32 = 0,
    prior_stamp: idx.Stamp = .{ .generation = 0, .tip = c.zero },
    child_tip: c.Hash = c.zero,
    prior_live: u32 = 0,
    prior_used: u32 = 0,
    child_live: u32 = 0,
    child_used: u32 = 0,
    write_start: u32 = 0,
    write_count: u32 = 0,
};

fn wrap_add(base: u32, delta: u32, cap: u32) u32 {
    assert(cap > 0);
    assert(base < cap);
    assert(delta <= cap);
    const sum: u64 = @as(u64, base) + @as(u64, delta);
    const out: u32 = @intCast(if (sum >= cap) sum - cap else sum);
    assert(out < cap);
    return out;
}

fn copy_into_ring(dst: []Write, start: u32, src: []const Write) void {
    assert(dst.len > 0);
    assert(start < dst.len);
    assert(src.len <= dst.len);
    if (src.len == 0) return;
    const cap = dst.len;
    const first = @min(src.len, cap - @as(usize, start));
    @memcpy(dst[@as(usize, start)..][0..first], src[0..first]);
    if (first < src.len) {
        const rest = src.len - first;
        @memcpy(dst[0..rest], src[first..]);
    }
    assert(first > 0);
}

fn copy_from_ring(dst: []Write, src: []const Write, start: u32, count: u32) void {
    assert(src.len > 0);
    assert(start < src.len);
    assert(count <= src.len);
    assert(dst.len == count);
    if (count == 0) return;
    const cap = src.len;
    const first = @min(@as(usize, count), cap - @as(usize, start));
    @memcpy(dst[0..first], src[@as(usize, start)..][0..first]);
    if (first < @as(usize, count)) {
        const rest = @as(usize, count) - first;
        @memcpy(dst[first..], src[0..rest]);
    }
    assert(first > 0);
}

/// Compile-time bounded undo ring retaining up to `depth_max` (100) consecutive blocks and
/// at most `limit` aggregate index slot before-images.
pub fn Window(comptime limit: u32) type {
    comptime {
        assert(limit >= 1);
        assert(limit <= std.math.maxInt(u32) / 2);
    }
    return struct {
        const Self = @This();

        /// Maximum aggregate before-image write entries retained across the window.
        pub const write_limit: u32 = limit;
        /// Maximum number of consecutive blocks retained in the ring.
        pub const max_depth: u32 = depth_max;

        frame_head: u32 = 0,
        frame_len: u32 = 0,
        write_head: u32 = 0,
        write_len: u32 = 0,
        meta: [depth_max]FrameMeta = undefined,
        states: [depth_max]ledger.State = undefined,
        writes: [limit]Write = undefined,

        /// Clears all retained frames and before-images in O(1) time.
        pub fn reset(self: *Self) void {
            self.frame_head = 0;
            self.frame_len = 0;
            self.write_head = 0;
            self.write_len = 0;
            assert(self.frame_len == 0);
            assert(self.write_len == 0);
        }

        /// Returns the number of consecutive blocks currently retained (`0..=depth_max`).
        pub fn retained_blocks(self: *const Self) u32 {
            assert(self.frame_len <= depth_max);
            assert(self.write_len <= limit);
            return self.frame_len;
        }

        /// Returns the aggregate number of retained before-image writes (`0..=limit`).
        pub fn retained_writes(self: *const Self) u32 {
            assert(self.frame_len <= depth_max);
            assert(self.write_len <= limit);
            return self.write_len;
        }

        /// Returns the physical ring slot for logical offset `0..frame_len`.
        pub fn logical_slot(self: *const Self, offset: u32) u32 {
            assert(self.frame_head < depth_max);
            assert(offset < self.frame_len);
            return self.slot_at(offset);
        }

        /// Validates a deserialized undo ring against `(source, selected)` before use.
        pub fn validate_restored(
            self: *const Self,
            source: *const idx.Index,
            selected: *const ledger.State,
        ) bool {
            assert(source.table.len > 0);
            if (self.frame_len > depth_max or self.write_len > limit) return false;
            if (self.frame_head >= depth_max or self.write_head >= limit) return false;
            if (self.frame_len == 0) return self.write_len == 0;
            if (!self.verify_retained_chain(source, selected)) return false;
            for (0..self.frame_len) |i| {
                const slot = self.slot_at(@intCast(i));
                self.states[slot].check_context() catch return false;
            }
            assert(self.frame_len <= depth_max);
            return true;
        }

        fn slot_at(self: *const Self, offset: u32) u32 {
            assert(self.frame_head < depth_max);
            assert(offset < self.frame_len);
            return wrap_add(self.frame_head, offset, depth_max);
        }

        fn is_contiguous_after_last(
            self: *const Self,
            prior: *const ledger.State,
            after: *const idx.Index,
        ) bool {
            assert(self.frame_len > 0);
            assert(self.frame_len <= depth_max);
            const last = &self.meta[self.slot_at(self.frame_len - 1)];
            // Intentionally do not require `after.prior.generation == last.child_generation`:
            // `node.select_fork` re-tags `index.stamp.generation` and resets `index.state`.
            return prior.chain.height == last.child_height and
                std.mem.eql(u8, &prior.chain.tip, &last.child_tip) and
                after.prior_live == last.child_live and
                after.prior_used == last.child_used;
        }

        fn evict_for_space(self: *Self, needed: u32) void {
            assert(needed <= limit);
            assert(self.frame_len <= depth_max);
            assert(self.write_len <= limit);
            var steps: u32 = 0;
            while (steps < depth_max) : (steps += 1) {
                if (self.frame_len < depth_max and (limit - self.write_len) >= needed) {
                    break;
                }
                assert(self.frame_len > 0);
                const oldest = &self.meta[self.frame_head];
                assert(oldest.write_start == self.write_head);
                assert(oldest.write_count <= self.write_len);
                self.write_head = wrap_add(self.write_head, oldest.write_count, limit);
                self.write_len -= oldest.write_count;
                self.frame_head = wrap_add(self.frame_head, 1, depth_max);
                self.frame_len -= 1;
            }
            if (self.frame_len == 0) {
                assert(self.write_len == 0);
                self.frame_head = 0;
                self.write_head = 0;
            }
            assert(self.frame_len < depth_max);
            assert(limit - self.write_len >= needed);
        }

        /// Captures the before-images and prior `ledger.State` of the just-published block.
        /// Must be called immediately after `index.publish(...)` before `head` changes or
        /// any new `index.begin(...)`.
        pub fn capture(
            self: *Self,
            prior: *const ledger.State,
            after: *const idx.Index,
        ) void {
            assert(after.state == .published);
            assert(std.mem.eql(u8, &prior.chain.tip, &after.prior.tip));
            assert(after.changed <= after.writes.len);
            assert(after.prior_used <= after.used);
            assert(after.used <= after.scripts.len);
            assert(after.live <= after.table.len);
            assert(after.prior_live <= after.table.len);
            assert(prior.chain.height < std.math.maxInt(u32));
            assert(after.prior.generation < std.math.maxInt(u64));
            assert(self.frame_len <= depth_max);
            assert(self.write_len <= limit);

            if (after.changed > limit) {
                self.reset();
                return;
            }
            if (self.frame_len > 0 and !self.is_contiguous_after_last(prior, after)) {
                self.reset();
            }
            self.evict_for_space(after.changed);

            const dst_frame = wrap_add(self.frame_head, self.frame_len, depth_max);
            const write_start = wrap_add(self.write_head, self.write_len, limit);
            copy_into_ring(&self.writes, write_start, after.writes[0..after.changed]);

            self.meta[dst_frame] = .{
                .prior_height = prior.chain.height,
                .child_height = prior.chain.height + 1,
                .prior_stamp = after.prior,
                .child_tip = after.stamp.tip,
                .prior_live = after.prior_live,
                .prior_used = after.prior_used,
                .child_live = after.live,
                .child_used = after.used,
                .write_start = write_start,
                .write_count = after.changed,
            };
            self.states[dst_frame] = prior.*;
            self.frame_len += 1;
            self.write_len += after.changed;
            assert(self.frame_len >= 1 and self.frame_len <= depth_max);
            assert(self.write_len <= limit);
        }

        fn verify_frame_writes(
            self: *const Self,
            meta: *const FrameMeta,
            table_len: usize,
        ) bool {
            assert(table_len > 0);
            if (meta.write_start >= limit or meta.write_count > self.write_len) return false;
            var k: u32 = 0;
            while (k < meta.write_count) : (k += 1) {
                const w_idx = wrap_add(meta.write_start, k, limit);
                const write = &self.writes[w_idx];
                if (@as(usize, write.slot) >= table_len) return false;
            }
            assert(k == meta.write_count);
            return true;
        }

        fn verify_retained_chain(
            self: *const Self,
            source: *const idx.Index,
            selected: *const ledger.State,
        ) bool {
            assert(self.frame_len > 0 and self.frame_len <= depth_max);
            assert(self.write_len <= limit);

            var expected_height = selected.chain.height;
            var expected_tip = selected.chain.tip;
            var expected_live = source.live;
            var expected_used = source.used;
            var expected_write_end = wrap_add(self.write_head, self.write_len, limit);
            var total_writes: u32 = 0;

            var rev: u32 = 0;
            while (rev < self.frame_len) : (rev += 1) {
                const logical = self.frame_len - 1 - rev;
                const slot = self.slot_at(logical);
                const f = &self.meta[slot];
                const st = &self.states[slot];

                if (f.child_height == 0 or f.child_height != expected_height) return false;
                if (f.prior_height != f.child_height - 1) return false;
                if (!std.mem.eql(u8, &f.child_tip, &expected_tip)) return false;
                if (f.child_live != expected_live or f.child_used != expected_used) return false;
                if (f.prior_used > f.child_used or f.prior_used > source.scripts.len) return false;
                if (f.prior_live > source.table.len) return false;
                if (st.chain.height != f.prior_height) return false;
                if (!std.mem.eql(u8, &st.chain.tip, &f.prior_stamp.tip)) return false;
                if (f.prior_stamp.generation == std.math.maxInt(u64)) return false;
                if (f.write_count > self.write_len - total_writes) return false;
                if (!self.verify_frame_writes(f, source.table.len)) return false;
                if (wrap_add(f.write_start, f.write_count, limit) != expected_write_end) {
                    return false;
                }

                total_writes += f.write_count;
                expected_write_end = f.write_start;
                expected_height = f.prior_height;
                expected_tip = f.prior_stamp.tip;
                expected_live = f.prior_live;
                expected_used = f.prior_used;
            }

            if (total_writes != self.write_len) return false;
            if (expected_write_end != self.write_head) return false;
            return true;
        }

        fn apply_rewinds(
            self: *const Self,
            source: *const idx.Index,
            keep: u32,
            steps: u32,
            spare: *idx.Index,
            dst: *ledger.State,
        ) void {
            assert(steps >= 1 and keep + steps == self.frame_len);
            const target_slot = self.slot_at(keep);
            const target_meta = &self.meta[target_slot];
            const target_state = &self.states[target_slot];

            @memcpy(spare.table, source.table);
            const target_used: usize = @intCast(target_meta.prior_used);
            @memcpy(spare.scripts[0..target_used], source.scripts[0..target_used]);
            @memset(spare.mapping, 0);

            var rev: u32 = 0;
            while (rev < steps) : (rev += 1) {
                const logical = self.frame_len - 1 - rev;
                const f = &self.meta[self.slot_at(logical)];
                var k: u32 = 0;
                while (k < f.write_count) : (k += 1) {
                    const w_idx = wrap_add(f.write_start, k, limit);
                    const w = &self.writes[w_idx];
                    spare.table[@as(usize, w.slot)] = w.cell;
                }
            }

            spare.stamp = target_meta.prior_stamp;
            spare.usage = null;
            spare.live = target_meta.prior_live;
            spare.used = target_meta.prior_used;
            spare.state = .idle;
            spare.changed = 0;
            spare.pending_live = spare.live;
            spare.pending_used = spare.used;
            spare.prior = spare.stamp;
            spare.prior_live = spare.live;
            spare.prior_used = spare.used;
            dst.* = target_state.*;

            assert(spare.state == .idle);
            assert(std.mem.eql(u8, &spare.stamp.tip, &dst.chain.tip));
        }

        fn copy_prefix_into(self: *const Self, keep: u32, other: *Self) void {
            assert(keep <= self.frame_len);
            assert(other != self);
            other.reset();

            var i: u32 = 0;
            while (i < keep) : (i += 1) {
                const src_slot = self.slot_at(i);
                const src_meta = &self.meta[src_slot];
                const dst_start = wrap_add(other.write_head, other.write_len, limit);
                const count = src_meta.write_count;
                assert(count <= limit - other.write_len);
                copy_from_ring(
                    other.writes[other.write_len..][0..count],
                    &self.writes,
                    src_meta.write_start,
                    count,
                );
                other.meta[i] = src_meta.*;
                other.meta[i].write_start = dst_start;
                const source_state = &self.states[src_slot];
                other.states[i] = source_state.*;
                other.write_len += count;
                other.frame_len += 1;
            }
            assert(other.frame_len == keep);
            assert(other.write_len <= self.write_len);
        }

        /// Rewinds `(source, selected)` back to ancestor `height` into `(spare, dst)` and
        /// copies the retained prior prefix ring into `other` so candidate capture continues.
        /// Leaves `source` and `selected` unchanged. Returns `false` if history is missing
        /// or validation fails (caller falls back to full ancestry replay).
        pub fn rewind_into(
            self: *const Self,
            source: *const idx.Index,
            selected: *const ledger.State,
            height: u32,
            spare: *idx.Index,
            dst: *ledger.State,
            other: *Self,
        ) bool {
            assert(spare != source);
            assert(dst != selected);
            assert(other != self);
            assert(spare.table.ptr != source.table.ptr);
            assert(spare.scripts.ptr != source.scripts.ptr);
            assert(spare.mapping.ptr != source.mapping.ptr);
            assert(spare.table.len == source.table.len);
            assert(spare.scripts.len == source.scripts.len);
            assert(spare.mapping.len == source.mapping.len);
            assert(spare.writes.len == source.writes.len);
            assert(spare.added_scripts.len == source.added_scripts.len);
            assert(self.frame_len <= depth_max);
            assert(self.write_len <= limit);

            if (source.state == .preparing or
                !std.mem.eql(u8, &source.stamp.tip, &selected.chain.tip) or
                source.used > source.scripts.len or
                source.live > source.table.len or
                height >= selected.chain.height)
            {
                other.reset();
                return false;
            }

            const steps = selected.chain.height - height;
            if (steps > depth_max or steps > self.frame_len) {
                other.reset();
                return false;
            }
            if (!self.verify_retained_chain(source, selected)) {
                other.reset();
                return false;
            }

            const keep = self.frame_len - steps;
            self.apply_rewinds(source, keep, steps, spare, dst);
            self.copy_prefix_into(keep, other);

            assert(dst.chain.height == height);
            assert(other.frame_len == keep);
            return true;
        }
    };
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const block = @import("../consensus/root.zig").block;
const rules = @import("../chain/root.zig").rules;
const regtest = @import("regtest/root.zig");
const state_digest = @import("diagnostics/digest.zig");
const reference = @import("../testing/root.zig").reference;
const tx = @import("../chain/root.zig").transaction;
const digest = @import("../chain/root.zig").digest;
const sprout = @import("../consensus/root.zig").sprout;
const sprout_tree = @import("../consensus/root.zig").sprout_tree;
const v7_pq = @import("../state/root.zig").v7_pq;

const reg1 = @embedFile("../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../testdata/regtest/regtest-3.bin");
const reg4 = @embedFile("../testdata/regtest/regtest-4.bin");
const reg5 = @embedFile("../testdata/regtest/regtest-5.bin");
const reg6 = @embedFile("../testdata/regtest/regtest-6.bin");
const reg_blocks = [_][]const u8{ reg1, reg2, reg3, reg4, reg5, reg6 };

const never: u64 = std.math.maxInt(u32);
const test_limits: idx.Limits = .{
    .cells = 512,
    .changes = 128,
    .scripts = 32768,
    .added_scripts = 4096,
};

const TestHost = struct {
    network: rules.Network,
    index: idx.Index,
    head: ledger.State,
    stopped: bool = false,
};

const RegtestArena = struct {
    mem: [2]idx.Memory(test_limits),
    win: [2]Window(trial_limit),
    work: ledger.Workspace,
    ref_mem: idx.Memory(test_limits),
    ref_head: ledger.State,
    heads: [2]ledger.State,
    indices: [2]idx.Index,
    blocks_buf: [140][512]u8,
    block_lens: [140]u32,
    storage: [test_limits.cells]u32,
    ref_storage: [test_limits.cells]u32,
};

fn init_bank(
    mem: *idx.Memory(test_limits),
    index: *idx.Index,
    head: *ledger.State,
    win: *Window(trial_limit),
) !void {
    const genesis_bytes = block.genesis(.regtest);
    const genesis = try block.Parsed.parse(genesis_bytes, .regtest);
    index.* = mem.init(genesis.header.hash);
    head.* = try ledger.State.init(.regtest, index);
    win.reset();
    assert(head.chain.height == 0);
    assert(index.live == 3);
}

fn apply_block_with_capture(
    work: *ledger.Workspace,
    index: *idx.Index,
    head: *ledger.State,
    win: *Window(trial_limit),
    bytes: []const u8,
) !void {
    const parsed = try block.Parsed.parse(bytes, .regtest);
    try work.prepare(index, head, &parsed, never);
    index.publish(parsed.header.hash);
    win.capture(head, index);
    head.* = work.next;
    assert(std.mem.eql(u8, &head.chain.tip, &index.stamp.tip));
    assert(index.state == .published);
}

fn replay_blocks_into(
    work: *ledger.Workspace,
    mem: *idx.Memory(test_limits),
    ref_index: *idx.Index,
    ref_head: *ledger.State,
    blocks_buf: *const [140][512]u8,
    block_lens: *const [140]u32,
    target_height: u32,
) !void {
    const genesis = try block.Parsed.parse(block.genesis(.regtest), .regtest);
    ref_index.* = mem.init(genesis.header.hash);
    ref_head.* = try ledger.State.init(.regtest, ref_index);
    var h: u32 = 1;
    while (h <= target_height) : (h += 1) {
        const raw = blocks_buf[h][0..block_lens[h]];
        const parsed = try block.Parsed.parse(raw, .regtest);
        try work.prepare(ref_index, ref_head, &parsed, never);
        ref_index.publish(parsed.header.hash);
        ref_head.* = work.next;
    }
    assert(ref_head.chain.height == target_height);
    assert(std.mem.eql(u8, &ref_head.chain.tip, &ref_index.stamp.tip));
}

fn expect_exact_state_match(
    rewound_idx: *const idx.Index,
    rewound_head: *const ledger.State,
    ref_idx: *const idx.Index,
    ref_head: *const ledger.State,
    storage_a: []u32,
    storage_b: []u32,
) !void {
    assert(rewound_idx.table.len == ref_idx.table.len);
    assert(rewound_idx.scripts.len == ref_idx.scripts.len);

    try testing.expectEqual(ref_idx.live, rewound_idx.live);
    try testing.expectEqual(ref_idx.used, rewound_idx.used);
    try testing.expectEqual(ref_idx.stamp.tip, rewound_idx.stamp.tip);
    try testing.expectEqual(.idle, rewound_idx.state);
    try testing.expectEqual(@as(u32, 0), rewound_idx.changed);

    // Exact slot-for-slot table match (including tombstones) and active script slice match.
    for (rewound_idx.table, ref_idx.table) |a, b| {
        try testing.expect(std.meta.eql(a, b));
    }
    try testing.expectEqualSlices(
        u8,
        ref_idx.scripts[0..ref_idx.used],
        rewound_idx.scripts[0..rewound_idx.used],
    );
    for (rewound_idx.mapping) |m| try testing.expectEqual(@as(u32, 0), m);

    const host_a = try testing.allocator.create(TestHost);
    defer testing.allocator.destroy(host_a);
    const host_b = try testing.allocator.create(TestHost);
    defer testing.allocator.destroy(host_b);
    host_a.* = .{
        .network = rewound_head.chain.network,
        .index = rewound_idx.*,
        .head = rewound_head.*,
    };
    host_b.* = .{
        .network = ref_head.chain.network,
        .index = ref_idx.*,
        .head = ref_head.*,
    };
    const da = try state_digest.compute(host_a, storage_a);
    const db = try state_digest.compute(host_b, storage_b);
    try testing.expectEqual(db, da);
}

fn make_regtest_block(
    head: *const ledger.State,
    tag: u64,
    out_buf: *[512]u8,
) !u32 {
    const bytes = try regtest.candidate(head, .{ .tag = tag, .nonce = 77 }, out_buf);
    assert(bytes.len > 0);
    assert(bytes.len <= out_buf.len);
    return @intCast(bytes.len);
}

test "undo_window: exact reference crosscheck across regtest-1..6 and height 0" {
    const arena = try testing.allocator.create(RegtestArena);
    defer testing.allocator.destroy(arena);
    arena.work.init();

    try init_bank(&arena.mem[0], &arena.indices[0], &arena.heads[0], &arena.win[0]);
    for (reg_blocks, 1..) |blk, h| {
        @memcpy(arena.blocks_buf[h][0..blk.len], blk);
        arena.block_lens[h] = @intCast(blk.len);
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[0],
            &arena.heads[0],
            &arena.win[0],
            blk,
        );
    }
    try testing.expectEqual(@as(u32, 6), arena.win[0].retained_blocks());

    const src_snapshot_tip = arena.indices[0].stamp.tip;
    const src_snapshot_gen = arena.indices[0].stamp.generation;

    // Rewind to every ancestor height 0..5 and cross-check slot-for-slot + state_digest.
    var target: u32 = 0;
    while (target < 6) : (target += 1) {
        arena.indices[1] = arena.mem[1].init(c.zero);
        const ok = arena.win[0].rewind_into(
            &arena.indices[0],
            &arena.heads[0],
            target,
            &arena.indices[1],
            &arena.heads[1],
            &arena.win[1],
        );
        try testing.expect(ok);
        try testing.expectEqual(target, arena.win[1].retained_blocks());
        try testing.expectEqual(@as(u64, 1 + target), arena.indices[1].stamp.generation);

        var ref_idx: idx.Index = undefined;
        try replay_blocks_into(
            &arena.work,
            &arena.ref_mem,
            &ref_idx,
            &arena.ref_head,
            &arena.blocks_buf,
            &arena.block_lens,
            target,
        );
        try expect_exact_state_match(
            &arena.indices[1],
            &arena.heads[1],
            &ref_idx,
            &arena.ref_head,
            &arena.storage,
            &arena.ref_storage,
        );
    }
    // Verify source was untouched.
    try testing.expectEqual(src_snapshot_tip, arena.indices[0].stamp.tip);
    try testing.expectEqual(src_snapshot_gen, arena.indices[0].stamp.generation);
}

test "undo_window: consecutive fork-after-fork with select_fork generation re-tagging" {
    const arena = try testing.allocator.create(RegtestArena);
    defer testing.allocator.destroy(arena);
    arena.work.init();

    var side: u1 = 0;
    try init_bank(&arena.mem[0], &arena.indices[0], &arena.heads[0], &arena.win[0]);

    // Grow main chain 0 -> 10.
    var h: u32 = 1;
    while (h <= 10) : (h += 1) {
        const len = try make_regtest_block(&arena.heads[side], h, &arena.blocks_buf[h]);
        arena.block_lens[h] = len;
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[side],
            &arena.heads[side],
            &arena.win[side],
            arena.blocks_buf[h][0..len],
        );
    }

    // Fork 1 from height 4, extend 4 -> 12', then simulate node.select_fork re-tagging.
    const next_side: u1 = side ^ 1;
    arena.indices[next_side] = arena.mem[next_side].init(c.zero);
    try testing.expect(arena.win[side].rewind_into(
        &arena.indices[side],
        &arena.heads[side],
        4,
        &arena.indices[next_side],
        &arena.heads[next_side],
        &arena.win[next_side],
    ));
    try testing.expectEqual(@as(u32, 4), arena.win[next_side].retained_blocks());

    const parent_gen = arena.indices[side].stamp.generation;
    h = 5;
    while (h <= 12) : (h += 1) {
        const len = try make_regtest_block(
            &arena.heads[next_side],
            1000 + h,
            &arena.blocks_buf[h],
        );
        arena.block_lens[h] = len;
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[next_side],
            &arena.heads[next_side],
            &arena.win[next_side],
            arena.blocks_buf[h][0..len],
        );
    }
    // Simulate `node.select_fork`: swap bank, re-tag generation arbitrarily, reset to `.idle`.
    side = next_side;
    arena.indices[side].stamp.generation = parent_gen + 1;
    arena.indices[side].state = .idle;
    arena.indices[side].changed = 0;

    // Immediately open Fork 2 at height 7 (while index.state == .idle and generation re-tagged!).
    const f2_side: u1 = side ^ 1;
    arena.indices[f2_side] = arena.mem[f2_side].init(c.zero);
    try testing.expect(arena.win[side].rewind_into(
        &arena.indices[side],
        &arena.heads[side],
        7,
        &arena.indices[f2_side],
        &arena.heads[f2_side],
        &arena.win[f2_side],
    ));
    var ref_idx: idx.Index = undefined;
    try replay_blocks_into(
        &arena.work,
        &arena.ref_mem,
        &ref_idx,
        &arena.ref_head,
        &arena.blocks_buf,
        &arena.block_lens,
        7,
    );
    try expect_exact_state_match(
        &arena.indices[f2_side],
        &arena.heads[f2_side],
        &ref_idx,
        &arena.ref_head,
        &arena.storage,
        &arena.ref_storage,
    );

    // Accept 2 more blocks on selected Fork 1 (12' -> 14') AFTER the generation re-tag.
    h = 13;
    while (h <= 14) : (h += 1) {
        const len = try make_regtest_block(&arena.heads[side], 2000 + h, &arena.blocks_buf[h]);
        arena.block_lens[h] = len;
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[side],
            &arena.heads[side],
            &arena.win[side],
            arena.blocks_buf[h][0..len],
        );
    }

    // Fork 3 rewinds PAST Fork 1's branch point (height 4) down to shared ancestor height 2!
    arena.indices[f2_side] = arena.mem[f2_side].init(c.zero);
    try testing.expect(arena.win[side].rewind_into(
        &arena.indices[side],
        &arena.heads[side],
        2,
        &arena.indices[f2_side],
        &arena.heads[f2_side],
        &arena.win[f2_side],
    ));
    try testing.expectEqual(@as(u32, 2), arena.win[f2_side].retained_blocks());
    try replay_blocks_into(
        &arena.work,
        &arena.ref_mem,
        &ref_idx,
        &arena.ref_head,
        &arena.blocks_buf,
        &arena.block_lens,
        2,
    );
    try expect_exact_state_match(
        &arena.indices[f2_side],
        &arena.heads[f2_side],
        &ref_idx,
        &arena.ref_head,
        &arena.storage,
        &arena.ref_storage,
    );
}

test "undo_window: exact 100-block depth boundary and ring eviction at height 105" {
    const arena = try testing.allocator.create(RegtestArena);
    defer testing.allocator.destroy(arena);
    arena.work.init();

    try init_bank(&arena.mem[0], &arena.indices[0], &arena.heads[0], &arena.win[0]);

    var h: u32 = 1;
    while (h <= 100) : (h += 1) {
        const len = try make_regtest_block(&arena.heads[0], 5000 + h, &arena.blocks_buf[h]);
        arena.block_lens[h] = len;
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[0],
            &arena.heads[0],
            &arena.win[0],
            arena.blocks_buf[h][0..len],
        );
    }
    try testing.expectEqual(@as(u32, depth_max), arena.win[0].retained_blocks());

    // Exact 100-block rewind from height 100 back to genesis (height 0) succeeds.
    arena.indices[1] = arena.mem[1].init(c.zero);
    try testing.expect(arena.win[0].rewind_into(
        &arena.indices[0],
        &arena.heads[0],
        0,
        &arena.indices[1],
        &arena.heads[1],
        &arena.win[1],
    ));
    try testing.expectEqual(@as(u32, 0), arena.win[1].retained_blocks());
    var ref_idx: idx.Index = undefined;
    try replay_blocks_into(
        &arena.work,
        &arena.ref_mem,
        &ref_idx,
        &arena.ref_head,
        &arena.blocks_buf,
        &arena.block_lens,
        0,
    );
    try expect_exact_state_match(
        &arena.indices[1],
        &arena.heads[1],
        &ref_idx,
        &arena.ref_head,
        &arena.storage,
        &arena.ref_storage,
    );

    // Advance 5 more blocks (101..105); oldest retained ancestor becomes height 5.
    while (h <= 105) : (h += 1) {
        const len = try make_regtest_block(&arena.heads[0], 5000 + h, &arena.blocks_buf[h]);
        arena.block_lens[h] = len;
        try apply_block_with_capture(
            &arena.work,
            &arena.indices[0],
            &arena.heads[0],
            &arena.win[0],
            arena.blocks_buf[h][0..len],
        );
    }
    try testing.expectEqual(@as(u32, depth_max), arena.win[0].retained_blocks());

    // Depth 101 (height 4) fails closed; depth 100 (height 5) and mid-point (height 50) succeed.
    arena.indices[1] = arena.mem[1].init(c.zero);
    try testing.expect(!arena.win[0].rewind_into(
        &arena.indices[0],
        &arena.heads[0],
        4,
        &arena.indices[1],
        &arena.heads[1],
        &arena.win[1],
    ));

    for ([_]u32{ 5, 50 }) |target| {
        arena.indices[1] = arena.mem[1].init(c.zero);
        try testing.expect(arena.win[0].rewind_into(
            &arena.indices[0],
            &arena.heads[0],
            target,
            &arena.indices[1],
            &arena.heads[1],
            &arena.win[1],
        ));
        try testing.expectEqual(target - 5, arena.win[1].retained_blocks());
        try replay_blocks_into(
            &arena.work,
            &arena.ref_mem,
            &ref_idx,
            &arena.ref_head,
            &arena.blocks_buf,
            &arena.block_lens,
            target,
        );
        try expect_exact_state_match(
            &arena.indices[1],
            &arena.heads[1],
            &ref_idx,
            &arena.ref_head,
            &arena.storage,
            &arena.ref_storage,
        );
    }
}

fn apply_synthetic_step(
    index: *idx.Index,
    head: *ledger.State,
    win: anytype,
    step_height: u32,
    write_count: u32,
) !void {
    assert(step_height > 0);
    assert(write_count <= 32);
    var next_tip: c.Hash = @splat(0);
    std.mem.writeInt(u32, next_tip[0..4], step_height, .little);
    next_tip[31] = 0x5a;

    try index.begin(index.stamp);
    var j: u32 = 0;
    while (j < write_count) : (j += 1) {
        var txid: c.Hash = @splat(@intCast((step_height + j) & 0xff));
        std.mem.writeInt(u32, txid[0..4], step_height * 100 + j, .little);
        try index.insert(idx.outpoint(txid, j), .{
            .amount = @intCast(100 + j),
            .height = step_height,
            .coinbase = j == 0,
            .script = &.{ 0x51, @intCast(j & 0xff) },
        });
    }
    index.publish(next_tip);
    win.capture(head, index);
    head.chain.height = step_height;
    head.chain.tip = next_tip;
    head.balances[0] += @intCast(write_count);
}

test "undo_window: tight write-limit wrap-around, zero-write blocks, and overflow reset" {
    const SmallWin = Window(12);
    const small_limits: idx.Limits = .{
        .cells = 128,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 512,
    };
    const mem_a = try testing.allocator.create(idx.Memory(small_limits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(idx.Memory(small_limits));
    defer testing.allocator.destroy(mem_b);
    const win_a = try testing.allocator.create(SmallWin);
    defer testing.allocator.destroy(win_a);
    const win_b = try testing.allocator.create(SmallWin);
    defer testing.allocator.destroy(win_b);
    const head_a = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_a);
    const head_b = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_b);
    const snap_head = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(snap_head);

    const genesis = try block.Parsed.parse(block.genesis(.regtest), .regtest);
    var idx_a = mem_a.init(genesis.header.hash);
    head_a.* = try ledger.State.init(.regtest, &idx_a);
    win_a.reset();

    // Steps 1..6: write counts [4, 0, 5, 3, 4, 2] -> forces wrap-around & eviction of steps 1..3.
    const counts = [_]u32{ 4, 0, 5, 3, 4, 2 };
    var snap_live: u32 = 0;
    var snap_used: u32 = 0;
    for (counts, 1..) |wc, h| {
        if (h == 4) {
            snap_head.* = head_a.*;
            snap_live = idx_a.live;
            snap_used = idx_a.used;
        }
        try apply_synthetic_step(&idx_a, head_a, win_a, @intCast(h), wc);
    }
    // After step 6: retained blocks are steps 4(3), 5(4), 6(2) => 3 blocks, 9 writes.
    try testing.expectEqual(@as(u32, 3), win_a.retained_blocks());
    try testing.expectEqual(@as(u32, 9), win_a.retained_writes());

    // Height 2 (evicted) fails closed; height 3 (oldest retained prior) succeeds!
    var idx_b = mem_b.init(c.zero);
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 2, &idx_b, head_b, win_b));
    try testing.expect(win_a.rewind_into(&idx_a, head_a, 3, &idx_b, head_b, win_b));
    try testing.expectEqual(snap_live, idx_b.live);
    try testing.expectEqual(snap_used, idx_b.used);
    try testing.expectEqual(snap_head.chain.tip, idx_b.stamp.tip);
    try testing.expectEqual(snap_head.balances, head_b.balances);
    try testing.expectEqual(@as(u32, 0), win_b.retained_blocks());

    // Fill write ring to exact limit (12) with step 7(3) and add a 0-write step 8(0).
    try apply_synthetic_step(&idx_a, head_a, win_a, 7, 3);
    try testing.expectEqual(@as(u32, 12), win_a.retained_writes());
    try apply_synthetic_step(&idx_a, head_a, win_a, 8, 0);
    try testing.expectEqual(@as(u32, 5), win_a.retained_blocks());
    try testing.expectEqual(@as(u32, 12), win_a.retained_writes());

    idx_b = mem_b.init(c.zero);
    try testing.expect(win_a.rewind_into(&idx_a, head_a, 7, &idx_b, head_b, win_b));
    try testing.expectEqual(@as(u32, 4), win_b.retained_blocks());
    try testing.expectEqual(@as(u32, 12), win_b.retained_writes());

    // Single block exceeding `limit` (13 > 12) resets the ring cleanly.
    try apply_synthetic_step(&idx_a, head_a, win_a, 9, 13);
    try testing.expectEqual(@as(u32, 0), win_a.retained_blocks());
    try testing.expectEqual(@as(u32, 0), win_a.retained_writes());
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 8, &idx_b, head_b, win_b));

    // Subsequent block <= limit resumes clean capture.
    try apply_synthetic_step(&idx_a, head_a, win_a, 10, 2);
    try testing.expectEqual(@as(u32, 1), win_a.retained_blocks());
    try testing.expect(win_a.rewind_into(&idx_a, head_a, 9, &idx_b, head_b, win_b));
}

test "undo_window: fail-closed validation on invalid states and corrupted ring frames" {
    const SmallWin = Window(64);
    const small_limits: idx.Limits = .{
        .cells = 64,
        .changes = 16,
        .scripts = 1024,
        .added_scripts = 256,
    };
    const mem_a = try testing.allocator.create(idx.Memory(small_limits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(idx.Memory(small_limits));
    defer testing.allocator.destroy(mem_b);
    const win_a = try testing.allocator.create(SmallWin);
    defer testing.allocator.destroy(win_a);
    const win_b = try testing.allocator.create(SmallWin);
    defer testing.allocator.destroy(win_b);
    const head_a = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_a);
    const head_b = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_b);

    const genesis = try block.Parsed.parse(block.genesis(.regtest), .regtest);
    var idx_a = mem_a.init(genesis.header.hash);
    var idx_b = mem_b.init(c.zero);
    head_a.* = try ledger.State.init(.regtest, &idx_a);
    win_a.reset();

    // Empty window fails closed.
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 0, &idx_b, head_b, win_b));

    try apply_synthetic_step(&idx_a, head_a, win_a, 1, 2);
    try apply_synthetic_step(&idx_a, head_a, win_a, 2, 2);

    // height >= selected.chain.height fails closed.
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 2, &idx_b, head_b, win_b));
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 3, &idx_b, head_b, win_b));

    // `.preparing` overlay fails closed.
    try idx_a.begin(idx_a.stamp);
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    idx_a.discard();

    // Tip mismatch fails closed.
    head_a.chain.tip[0] ^= 0xff;
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    head_a.chain.tip[0] ^= 0xff;

    // Live count mismatch fails closed.
    idx_a.live += 1;
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    idx_a.live -= 1;

    // Out-of-bounds slot in retained write fails closed.
    const saved_slot = win_a.writes[0].slot;
    win_a.writes[0].slot = small_limits.cells;
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    win_a.writes[0].slot = saved_slot;

    // Generation maxInt(u64) fails closed.
    const saved_gen = win_a.meta[1].prior_stamp.generation;
    win_a.meta[1].prior_stamp.generation = std.math.maxInt(u64);
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    win_a.meta[1].prior_stamp.generation = saved_gen;

    // Corrupted write_start contiguity fails closed.
    const saved_ws = win_a.meta[1].write_start;
    win_a.meta[1].write_start = (saved_ws + 1) % SmallWin.write_limit;
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 1, &idx_b, head_b, win_b));
    win_a.meta[1].write_start = saved_ws;

    // Compile-time instantiation check for `Window(production_limit)` (1 << 18).
    if (false) {
        const prod_w: *Window(production_limit) = undefined;
        prod_w.reset();
        prod_w.capture(head_a, &idx_a);
        _ = prod_w.rewind_into(&idx_a, head_a, 0, &idx_b, head_b, prod_w);
    }

    // Discontinuity on capture resets stale history and retains only the new transition.
    head_a.chain.height = 50;
    try apply_synthetic_step(&idx_a, head_a, win_a, 51, 1);
    try testing.expectEqual(@as(u32, 1), win_a.retained_blocks());
    try testing.expect(win_a.rewind_into(&idx_a, head_a, 50, &idx_b, head_b, win_b));
    try testing.expect(!win_a.rewind_into(&idx_a, head_a, 49, &idx_b, head_b, win_b));
}

fn apply_mainnet_tx_index_ops(
    index: *idx.Index,
    parsed: *const block.Parsed,
    height: u32,
) !void {
    assert(index.state == .preparing);
    assert(parsed.count > 0);
    var reader = try c.Reader.init(parsed.transactions);
    var t_idx: u32 = 0;
    while (t_idx < parsed.count) : (t_idx += 1) {
        const parsed_tx = try tx.Tx.read(&reader);
        const txid = digest.ids(&parsed_tx).txid;
        var out_r = try c.Reader.init(parsed_tx.outputs);
        var out_i: u32 = 0;
        while (out_i < parsed_tx.output_count) : (out_i += 1) {
            const out = try tx.Output.read(&out_r);
            index.insert(idx.outpoint(txid, out_i), .{
                .amount = out.value,
                .height = height,
                .coinbase = t_idx == 0,
                .script = out.script,
            }) catch |err| switch (err) {
                error.AlreadyPresent => {},
                else => return err,
            };
        }
        var in_r = try c.Reader.init(parsed_tx.inputs);
        var in_i: u32 = 0;
        while (in_i < parsed_tx.input_count) : (in_i += 1) {
            const inp = try tx.Input.read(&in_r);
            if (t_idx > 0) {
                const key = idx.outpoint(inp.prev.hash, inp.prev.index);
                _ = index.spend(key) catch |err| switch (err) {
                    error.MissingCoin => {},
                    else => return err,
                };
            }
        }
        var act: u32 = 0;
        while (act < parsed_tx.orchard.count) : (act += 1) {
            const nf = parsed_tx.orchard.items[act * 820 + 32 ..][0..32].*;
            try index.mark(idx.nullifier(.orchard, nf), height);
        }
    }
}

test "undo_window: real Mainnet transactions from fixtures/nu7.zref loaded at runtime" {
    const zref_bytes = std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    ) catch return error.SkipZigTest;
    defer testing.allocator.free(zref_bytes);

    var zref = try reference.Reader.init(zref_bytes);
    const z_limits: idx.Limits = .{
        .cells = 4096,
        .changes = 512,
        .scripts = 256 * 1024,
        .added_scripts = 65536,
    };
    const mem_a = try testing.allocator.create(idx.Memory(z_limits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(idx.Memory(z_limits));
    defer testing.allocator.destroy(mem_b);
    const mem_snap = try testing.allocator.create(idx.Memory(z_limits));
    defer testing.allocator.destroy(mem_snap);
    const win_a = try testing.allocator.create(Window(4096));
    defer testing.allocator.destroy(win_a);
    const win_b = try testing.allocator.create(Window(4096));
    defer testing.allocator.destroy(win_b);
    const head_a = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_a);
    const head_b = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_b);
    const snap_head = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(snap_head);

    const genesis = try block.Parsed.parse(block.genesis(.mainnet), .mainnet);
    var idx_a = mem_a.init(genesis.header.hash);
    head_a.* = try ledger.State.init(.mainnet, &idx_a);
    win_a.reset();

    // Seed real pre-existing coins from nu7.zref so real Mainnet inputs spend them cleanly.
    var coin_r = try c.Reader.init(zref.coins);
    try idx_a.begin(idx_a.stamp);
    while (coin_r.left() > 0) {
        const coin = try reference.Coin.read(&coin_r);
        try idx_a.insert(idx.outpoint(coin.id, coin.index), .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
            .script = coin.script,
        });
    }
    idx_a.publish(head_a.chain.tip);

    var snap_idx = mem_snap.init(c.zero);
    // Apply 12 real Mainnet blocks from fixtures/nu7.zref; snapshot at step 4 and rewind to it.
    var step: u32 = 1;
    while (step <= 12) : (step += 1) {
        const rec = try zref.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        try idx_a.begin(idx_a.stamp);
        try apply_mainnet_tx_index_ops(&idx_a, &parsed, rec.height);
        for (rec.roots, 0..) |root, p| {
            try idx_a.mark(idx.anchor(@enumFromInt(p), root), rec.height);
        }
        idx_a.publish(rec.hash);
        win_a.capture(head_a, &idx_a);
        head_a.chain.height = step;
        head_a.chain.tip = rec.hash;
        head_a.balances = rec.balances;

        if (step == 4) {
            @memcpy(snap_idx.table, idx_a.table);
            @memcpy(snap_idx.scripts[0..idx_a.used], idx_a.scripts[0..idx_a.used]);
            snap_idx.stamp = idx_a.stamp;
            snap_idx.live = idx_a.live;
            snap_idx.used = idx_a.used;
            snap_head.* = head_a.*;
        }
    }

    var idx_b = mem_b.init(c.zero);
    try testing.expect(win_a.rewind_into(&idx_a, head_a, 4, &idx_b, head_b, win_b));
    try testing.expectEqual(@as(u32, 4), win_b.retained_blocks());
    const storage_a = try testing.allocator.alloc(u32, z_limits.cells);
    defer testing.allocator.free(storage_a);
    const storage_b = try testing.allocator.alloc(u32, z_limits.cells);
    defer testing.allocator.free(storage_b);
    try expect_exact_state_match(&idx_b, head_b, &snap_idx, snap_head, storage_a, storage_b);
}

fn seeded_insert_coin(
    rng: std.Random,
    index: *idx.Index,
    height: u32,
    op: usize,
    pq: bool,
    live_keys: *[64]idx.Key,
    live_count: *u32,
) !void {
    assert(live_count.* < live_keys.len);
    assert(height > 0);
    var h: c.Hash = undefined;
    rng.bytes(&h);
    if (pq) {
        const k = v7_pq.pq_outpoint(h, @intCast(op));
        const lock = v7_pq.encode_pq_lock(.{ .format = 0, .scheme = 1, .commitment = h });
        try index.insert(k, .{
            .amount = @intCast(rng.uintLessThan(u64, 500_000)),
            .height = height,
            .coinbase = false,
            .script = &lock,
        });
        live_keys[live_count.*] = k;
    } else {
        const k = idx.outpoint(h, @intCast(op));
        var script: [16]u8 = undefined;
        rng.bytes(&script);
        try index.insert(k, .{
            .amount = @intCast(rng.uintLessThan(u64, 1_000_000)),
            .height = height,
            .coinbase = rng.boolean(),
            .script = script[0..rng.uintLessThan(u8, 16)],
        });
        live_keys[live_count.*] = k;
    }
    live_count.* += 1;
}

fn seeded_block_ops(
    rng: std.Random,
    index: *idx.Index,
    head: *ledger.State,
    win: *Window(512),
    height: u32,
    live_keys: *[64]idx.Key,
    live_count: *u32,
) !void {
    assert(height > 0);
    assert(live_count.* <= live_keys.len);
    var next_tip: c.Hash = undefined;
    rng.bytes(&next_tip);
    var next_sprout = head.sprout_tree;
    var frontier_buf: [sprout_tree.legacy_max_bytes]u8 = undefined;

    try index.begin(index.stamp);
    const ops = rng.uintLessThan(u8, 6);
    for (0..ops) |op| {
        const kind = rng.uintLessThan(u8, 5);
        if (kind == 0 and live_count.* > 0) {
            const pick = rng.uintLessThan(u32, live_count.*);
            _ = try index.spend(live_keys[pick]);
            live_count.* -= 1;
            live_keys[pick] = live_keys[live_count.*];
        } else if ((kind == 1 or kind == 2) and live_count.* < live_keys.len) {
            try seeded_insert_coin(rng, index, height, op, kind == 2, live_keys, live_count);
        } else if (kind == 3) {
            var h: c.Hash = undefined;
            rng.bytes(&h);
            try index.mark(idx.sprout_nullifier(h), height);
        } else {
            var cm: c.Hash = undefined;
            rng.bytes(&cm);
            try next_sprout.append(cm);
            const encoded = try next_sprout.to_legacy(&frontier_buf);
            try index.insert_sprout_anchor(next_sprout.root(), height, encoded);
        }
    }
    index.publish(next_tip);
    win.capture(head, index);
    head.sprout_tree = next_sprout;
    head.chain.height = height;
    head.chain.tip = next_tip;
    head.fdldf += @as(i64, ops);
}

test "undo_window: deterministic seeded property test across mixed tags 0..=9 and rewinds" {
    const p_limits: idx.Limits = .{
        .cells = 256,
        .changes = 64,
        .scripts = 8192,
        .added_scripts = 2048,
    };
    const mem_a = try testing.allocator.create(idx.Memory(p_limits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(idx.Memory(p_limits));
    defer testing.allocator.destroy(mem_b);
    const mem_snap = try testing.allocator.create(idx.Memory(p_limits));
    defer testing.allocator.destroy(mem_snap);
    const win_a = try testing.allocator.create(Window(512));
    defer testing.allocator.destroy(win_a);
    const win_b = try testing.allocator.create(Window(512));
    defer testing.allocator.destroy(win_b);
    const head_a = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_a);
    const head_b = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(head_b);
    const snap_head = try testing.allocator.create(ledger.State);
    defer testing.allocator.destroy(snap_head);

    var prng = std.Random.DefaultPrng.init(0x554e_444f_5749_4e31);
    const rng = prng.random();
    var storage_a: [p_limits.cells]u32 = undefined;
    var storage_b: [p_limits.cells]u32 = undefined;

    for (0..25) |_| {
        const genesis = try block.Parsed.parse(block.genesis(.regtest), .regtest);
        var idx_a = mem_a.init(genesis.header.hash);
        head_a.* = try ledger.State.init(.regtest, &idx_a);
        win_a.reset();

        const total_steps: u32 = rng.uintLessThan(u32, 14) + 4;
        const snap_at: u32 = rng.uintLessThan(u32, total_steps);
        var snap_idx = mem_snap.init(c.zero);
        var live_keys: [64]idx.Key = undefined;
        var live_count: u32 = 0;

        if (snap_at == 0) {
            @memcpy(snap_idx.table, idx_a.table);
            snap_idx.stamp = idx_a.stamp;
            snap_idx.live = idx_a.live;
            snap_idx.used = idx_a.used;
            snap_head.* = head_a.*;
        }
        var h: u32 = 1;
        while (h <= total_steps) : (h += 1) {
            try seeded_block_ops(rng, &idx_a, head_a, win_a, h, &live_keys, &live_count);
            if (h == snap_at) {
                @memcpy(snap_idx.table, idx_a.table);
                @memcpy(snap_idx.scripts[0..idx_a.used], idx_a.scripts[0..idx_a.used]);
                snap_idx.stamp = idx_a.stamp;
                snap_idx.live = idx_a.live;
                snap_idx.used = idx_a.used;
                snap_head.* = head_a.*;
            }
        }
        // Simulate arbitrary post-select_fork generation jump & idle state on even trials.
        if (rng.boolean()) {
            idx_a.stamp.generation += 5;
            idx_a.state = .idle;
            idx_a.changed = 0;
        }

        var idx_b = mem_b.init(c.zero);
        try testing.expect(win_a.rewind_into(&idx_a, head_a, snap_at, &idx_b, head_b, win_b));
        try testing.expectEqual(snap_at, win_b.retained_blocks());
        try expect_exact_state_match(&idx_b, head_b, &snap_idx, snap_head, &storage_a, &storage_b);
    }
}
