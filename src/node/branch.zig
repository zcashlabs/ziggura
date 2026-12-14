//! Candidate state stays isolated from the selected branch. A checked parent stamp
//! and a lease identify the only peer allowed to finish this candidate. Populate
//! the inactive bank first, commit once, then swap views without copying a block.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const index = @import("../state/root.zig").index;
const book = @import("../storage/root.zig").catalog;
const ledger = @import("../state/root.zig").ledger;
const block = @import("../consensus/root.zig").block;
const journal = @import("../storage/root.zig").journal;
const compact = @import("../state/root.zig").index_compact;
const resize = @import("../state/root.zig").index_resize;
pub const depth_max: u32 = 100;
pub const Error = ledger.Error || book.Error || journal.Error || error{
    CandidateTooLong,
    ForkTooDeep,
    InsufficientWork,
    StaleLease,
    SameChain,
};

pub const Lease = struct {
    session: journal.JournalId,
    parent: index.Stamp,
    sequence: u64,
};

/// A capacity retry cannot expand the table indefinitely on an invalid block.
/// Require 1/8 occupancy in published state and at most one retry per transition.
pub fn prepare(
    work: *ledger.Workspace,
    coins: *index.Index,
    head: *const ledger.State,
    parsed: *const block.Parsed,
    now: u64,
    buffers: anytype,
) Error!void {
    assert(coins.state != .preparing);
    work.prepare(coins, head, parsed, now) catch |err| {
        if (err != error.IndexCapacity or coins.live * 8 < coins.table.len) return err;
        assert(coins.state != .preparing);
        const limit: u32 = @intCast(buffers.active.table.len);
        const cells = resize.on_probe_limit(coins, limit) orelse return err;
        try resize.resize_in_place(coins, buffers.active, buffers.spare, cells);
        buffers.undo.reset();
        try work.prepare(coins, head, parsed, now);
    };
    assert(coins.state == .preparing);
}

/// Deterministic maintenance touches only the active prefix of the reservation.
/// An existing stamp never changes. A rebuild invalidates slot-based undo history.
pub fn after_publish(
    prior: *const ledger.State,
    coins: *index.Index,
    buffers: anytype,
) void {
    assert(coins.state == .published);
    assert(std.mem.eql(u8, &prior.chain.tip, &coins.prior.tip));
    buffers.undo.capture(prior, coins);
    const height = prior.chain.height + 1;
    const free = coins.scripts.len - coins.used;
    const size: u32 = @intCast(coins.table.len);
    const limit: u32 = @intCast(buffers.active.table.len);
    const stamp = coins.stamp;
    if (resize.target_cells_for_load(size, coins.live, limit)) |cells| {
        resize.resize_in_place(coins, buffers.active, buffers.spare, cells) catch {
            assert(coins.stamp.same(stamp));
            return;
        };
    } else {
        if (height % 4096 != 0 and free >= coins.added_scripts.len) return;
        if (!compact.recommended(coins)) return;
        var spare = resize.init_prefix(buffers.spare, stamp.tip, size) catch unreachable;
        compact.compact(coins, &spare) catch {
            assert(coins.stamp.same(stamp));
            return;
        };
    }
    buffers.undo.reset();
    assert(coins.stamp.same(stamp));
}

pub const Candidate = struct {
    base: u32,
    catalog: book.Catalog,
    coins: index.Index,
    head: ledger.State,

    pub fn derive(
        self: *Candidate,
        work: *ledger.Workspace,
        selected: *const book.Catalog,
        height: u32,
        now: u64,
        modern: bool,
        buffers: anytype,
    ) Error!void {
        if (height >= selected.height) return error.InvalidRollback;
        if (selected.height - height > depth_max) return error.ForkTooDeep;
        self.base = height;
        assert(self.catalog.height == 0);
        assert(self.coins.live == 0);
        self.head = try ledger.State.init_profile(selected.network, &self.coins, modern);
        for (1..height + 1) |h| {
            const bytes = try selected.at(@intCast(h));
            const start = if (self.catalog.is_mapped()) selected.entries[h].start else null;
            try self.apply(work, bytes, now, start, buffers);
        }
        assert(self.head.chain.height == height);
        assert(std.mem.eql(u8, &self.head.chain.tip, &selected.entries[height].hash));
    }

    pub fn extend(
        self: *Candidate,
        work: *ledger.Workspace,
        selected: *const book.Catalog,
        bytes: []const u8,
        now: u64,
        buffers: anytype,
    ) Error!void {
        assert(self.base < selected.height);
        assert(self.catalog.height >= self.base);
        if (self.catalog.height - self.base >= journal.replacement_max) {
            return error.CandidateTooLong;
        }
        if (self.catalog.height == self.base) {
            const parsed = try block.Parsed.parse(bytes, self.catalog.network);
            const old = &selected.entries[self.base + 1].hash;
            if (std.mem.eql(u8, old, &parsed.header.hash)) return error.SameChain;
        }
        try self.apply(work, bytes, now, null, buffers);
        assert(self.catalog.height - self.base <= journal.replacement_max);
    }

    /// Offline extension shares the current tip. An ordinary fork must still select
    /// a strictly older ancestor and supply a distinct first block.
    pub fn extend_tip(
        self: *Candidate,
        work: *ledger.Workspace,
        bytes: []const u8,
        now: u64,
        buffers: anytype,
    ) Error!void {
        assert(self.base <= self.catalog.height);
        assert(self.catalog.height - self.base < journal.replacement_max);
        try self.apply(work, bytes, now, null, buffers);
        assert(self.head.chain.height == self.catalog.height);
    }

    fn apply(
        self: *Candidate,
        work: *ledger.Workspace,
        bytes: []const u8,
        now: u64,
        mapped_prefix: ?u64,
        buffers: anytype,
    ) Error!void {
        const parsed = try block.Parsed.parse(bytes, self.catalog.network);
        if (mapped_prefix) |offset|
            try self.catalog.reserve_mapped(&parsed, bytes.len, offset)
        else
            try self.catalog.reserve(&parsed, bytes.len);
        try prepare(work, &self.coins, &self.head, &parsed, now, buffers);
        assert(work.next.chain.height == self.head.chain.height + 1);
        if (mapped_prefix) |offset|
            self.catalog.publish_mapped(&parsed, offset, bytes.len)
        else
            self.catalog.publish(&parsed, bytes);
        self.coins.publish(parsed.header.hash);
        after_publish(&self.head, &self.coins, buffers);
        self.head = work.next;
        assert(std.mem.eql(u8, &self.head.chain.tip, &self.coins.stamp.tip));
    }

    pub fn replacement(
        self: *const Candidate,
        work_to_beat: u256,
        out: *[journal.replacement_max]journal.Replacement,
    ) Error![]const journal.Replacement {
        if (self.head.chain.work <= work_to_beat) return error.InsufficientWork;
        const count = self.catalog.height - self.base;
        assert(count > 0);
        assert(count <= journal.replacement_max);
        for (out[0..count], self.base + 1..) |*item, height| {
            item.* = .{
                .hash = self.catalog.entries[height].hash,
                .body = try self.catalog.at(@intCast(height)),
            };
        }
        return out[0..count];
    }
};
