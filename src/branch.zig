//! Candidate state stays isolated from the selected branch. A checked parent stamp
//! and a lease identify the only peer allowed to finish this candidate. Populate
//! the inactive bank first, commit once, then swap views without copying a block.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const index = @import("index.zig");
const book = @import("catalog.zig");
const ledger = @import("ledger.zig");
const block = @import("block.zig");
const journal = @import("journal.zig");
const compact = @import("index_compact.zig");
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

/// Keep maintenance deterministic across direct append, recovery and branch
/// execution. Rehashing is optional and cannot fail the durable publication.
/// A successful compaction invalidates all prior slot positions in this bank.
pub fn after_publish(
    prior: *const ledger.State,
    coins: *index.Index,
    undo: anytype,
    scratch: anytype,
) void {
    assert(coins.state == .published);
    assert(std.mem.eql(u8, &prior.chain.tip, &coins.prior.tip));
    undo.capture(prior, coins);
    const height = prior.chain.height + 1;
    const free = coins.scripts.len - coins.used;
    if (height % 4096 != 0 and free >= coins.added_scripts.len) return;
    if (!compact.recommended(coins)) return;
    var spare = scratch.init(coins.stamp.tip);
    const stamp = coins.stamp;
    compact.compact(coins, &spare) catch {
        assert(coins.stamp.same(stamp));
        return;
    };
    undo.reset();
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
        undo: anytype,
        scratch: anytype,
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
            try self.apply(work, bytes, now, start, undo, scratch);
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
        undo: anytype,
        scratch: anytype,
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
        try self.apply(work, bytes, now, null, undo, scratch);
        assert(self.catalog.height - self.base <= journal.replacement_max);
    }

    fn apply(
        self: *Candidate,
        work: *ledger.Workspace,
        bytes: []const u8,
        now: u64,
        mapped_prefix: ?u64,
        undo: anytype,
        scratch: anytype,
    ) Error!void {
        const parsed = try block.Parsed.parse(bytes, self.catalog.network);
        if (mapped_prefix) |offset|
            try self.catalog.reserve_mapped(&parsed, bytes.len, offset)
        else
            try self.catalog.reserve(&parsed, bytes.len);
        try work.prepare(&self.coins, &self.head, &parsed, now);
        assert(work.next.chain.height == self.head.chain.height + 1);
        if (mapped_prefix) |offset|
            self.catalog.publish_mapped(&parsed, offset, bytes.len)
        else
            self.catalog.publish(&parsed, bytes);
        self.coins.publish(parsed.header.hash);
        after_publish(&self.head, &self.coins, undo, scratch);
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
