//! Deterministic, bounded reorg mempool replay for disconnected losing-branch transactions.
//!
//! When `node.Node.select_fork(lease)` switches from a losing branch `(base + 1 ..= old_height)`
//! to a strictly heavier branch, `service.Service.refresh()` clears the stale mempool and
//! rebuilds `tx_lookup.Index` on the new canonical chain. This module deterministically replays
//! the losing branch's **non-coinbase** transactions (v1..v6 and NU8 v7) in ascending
//! `(height, tx_index)` ancestor-before-descendant order strictly through `Service.submit()` —
//! never bypassing consensus, script/proof, PQ, conflict, expiry, or fee-policy validation.
//!
//! Hardware & bank-swap memory analysis (`src/node/host.zig` + `src/storage/catalog.zig`):
//! - Before `host.select_fork(lease)`, the active chain's `Catalog` lives in `banks[old_side]`
//!   (entries + buffer bytes in `.buffer` mode, or entries + immutable journal offsets in
//!   `.mapped` mode), while the winning candidate is staged in `banks[old_side ^ 1]`.
//! - On a heavier fork switch, `select_fork` commits the journal, flips `host.side ^= 1`,
//!   assigns `host.catalog = fork.catalog`, bumps `host.index.stamp.generation` by 1, and leaves
//!   `host.competing = false`. Crucially, `banks[old_side]` (now the inactive bank
//!   `banks[host.side ^ 1]`) stays untouched in memory until the next `open_fork` or `recover`,
//!   though `host.catalog` itself is overwritten by the swap.
//! - Therefore, capturing a small value copy of `host.catalog` plus an active-bank `Binding`
//!   (`session`, `lease_sequence`, `old_side`, `old_stamp`, `base_height`, `old_height`,
//!   `ancestor_hash`, `losing_tip`) BEFORE `select_fork` enables zero-copy replay directly from
//!   the inactive bank — provided replay verifies that the bank flipped once, generation bumped
//!   by 1, `!host.competing`, `host.lease == lease_sequence`, and `entries[base_height]` matches
//!   `ancestor_hash`. If any later `open_fork`, `select_fork`, `rollback`, or `recover` runs,
//!   or if `select_fork` rejected an equal/lighter branch (`host.index.stamp.same(old_stamp)`),
//!   replay fails closed (`error.NoForkSelected` / `error.StaleSnapshot`) without reading stale
//!   memory.
//!
//! Integration options (all revalidate strictly via `svc.submit(raw, now)`):
//! 1. **Option 1 — Atomic helper (`select_fork_and_replay`)**: Single call that captures a
//!    zero-copy `Snapshot` before `svc.host.select_fork(lease)`, aborts with no replay on
//!    `error.InsufficientWork` or any fork-selection error, and immediately replays the losing
//!    branch's non-coinbase transactions through `svc.submit`. Ideal for `driver.zig` /
//!    `p2p/v2/link/sync.zig` where `Service` is in scope at fork selection time.
//! 2. **Option 2 — Split zero-copy (`Snapshot.capture` + `select_fork` + `replay_snapshot`)**:
//!    Captures a ~176-byte `Snapshot` before `host.select_fork(lease)` without copying any block
//!    bytes, lets the caller commit `select_fork` separately, and replays immediately afterward
//!    while the inactive bank is verified intact.
//! 3. **Option 3 — Caller-owned bounded `Buffer(limits)` (`capture_from_host` /
//!    `capture_raw_blocks` + `replay`)**: Startup-allocated bounded buffer that copies losing
//!    non-coinbase transaction bytes BEFORE `select_fork` (or from caller-supplied raw removed
//!    blocks). Safe even if another `open_fork` will touch the inactive bank, while still
//!    enforcing strict `Binding` checks against the active switched branch before replaying.
//!
//! Provenance and licensing:
//! - Zcash block/transaction ordering, ZIP 203 expiry, ZIP 239 `WtxId`, ZIP 248/273/280 NU8 v7
//!   transactions: Zcash Protocol Specification (CC-BY-SA-4.0 / Zcash ZIPs MIT).
//! - Bank-swap, lease, catalog, and service invariants aligned with local `src/node/host.zig`,
//!   `src/node/branch.zig`, `src/storage/catalog.zig`, `src/node/service.zig`,
//!   `src/mempool/pool.zig`, and
//!   `src/consensus/block_transaction.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const idx = @import("../state/root.zig").index;
const book = @import("../storage/root.zig").catalog;
const branch = @import("branch.zig");
const journal = @import("../storage/root.zig").journal;
const node = @import("host.zig");
const txpool = @import("../mempool/root.zig").pool;
const block_tx = @import("../consensus/root.zig").block_transaction;

/// Explicit fail-closed error set for reorg capture and replay coordination.
pub const Error = error{
    NodeStopped,
    StaleLease,
    StaleParent,
    InvalidForkRange,
    ForkTooDeep,
    NoForkSelected,
    StaleSnapshot,
    SnapshotConsumed,
    MalformedBlock,
    QueryIndexUnavailable,
    RecoveryRequired,
};

/// Combined error set returned by atomic `select_fork_and_replay`.
pub const SelectError = node.Error || Error;

/// Explicit caller-configurable bounds capping reorg replay work per fork switch.
pub const Limits = struct {
    max_blocks: u32 = branch.depth_max,
    max_txs: u32 = (txpool.Limits{}).max_txs,
    max_bytes: u32 = (txpool.Limits{}).max_bytes,

    pub fn assert_valid(self: Limits) void {
        assert(self.max_blocks >= 1 and self.max_blocks <= branch.depth_max);
        assert(self.max_txs >= 1);
        assert(self.max_bytes >= 60);
    }
};

comptime {
    assert(branch.depth_max == 100);
    assert(c.max_block <= std.math.maxInt(u32) / 2);
}

/// Active-bank and fork-switch identity binding captured BEFORE `host.select_fork(lease)`.
pub const Binding = struct {
    session: journal.JournalId,
    lease_sequence: u64,
    old_side: u1,
    old_stamp: idx.Stamp,
    base_height: u32,
    old_height: u32,
    ancestor_hash: c.Hash,
    losing_tip: c.Hash,

    /// Captures and validates a binding for an open, active fork `lease` on `host`.
    pub fn from_host(host: anytype, lease: branch.Lease) Error!Binding {
        if (host.stopped) return error.NodeStopped;
        if (!host.competing or host.lease != lease.sequence) return error.StaleLease;
        if (!std.mem.eql(u8, &lease.session, &host.session)) return error.StaleLease;
        if (!host.index.stamp.same(lease.parent)) return error.StaleParent;

        const base = host.memory.candidate.base;
        const old_height = host.catalog.height;
        if (base >= old_height) return error.InvalidForkRange;
        if (old_height - base > branch.depth_max) return error.ForkTooDeep;

        const ancestor_hash = host.catalog.entries[base].hash;
        const losing_tip = host.catalog.tip();
        assert(std.mem.eql(u8, &losing_tip, &host.index.stamp.tip));
        assert(old_height - base >= 1);
        return .{
            .session = host.session,
            .lease_sequence = lease.sequence,
            .old_side = host.side,
            .old_stamp = host.index.stamp,
            .base_height = base,
            .old_height = old_height,
            .ancestor_hash = ancestor_hash,
            .losing_tip = losing_tip,
        };
    }

    pub fn removed_blocks(self: *const Binding) u32 {
        assert(self.old_height > self.base_height);
        const count = self.old_height - self.base_height;
        assert(count <= branch.depth_max);
        return count;
    }
};

/// Deterministic receipt returned by `Buffer.capture_from_host` / `Buffer.capture_raw_blocks`.
pub const CollectReport = struct {
    blocks_removed: u32 = 0,
    blocks_scanned: u32 = 0,
    coinbases_skipped: u32 = 0,
    txs_captured: u32 = 0,
    bytes_captured: u32 = 0,
    skipped_budget_blocks: u32 = 0,
    skipped_budget_txs: u32 = 0,
    truncated: bool = false,
};

/// Deterministic receipt returned by every reorg replay path.
/// Accounting invariant:
/// `examined == admitted + already_confirmed + already_present + conflicted + expired +
///              capacity_dropped + rejected`.
pub const ReplayReport = struct {
    base_height: u32 = 0,
    old_height: u32 = 0,
    new_height: u32 = 0,
    old_tip: c.Hash = c.zero,
    new_tip: c.Hash = c.zero,
    blocks_removed: u32 = 0,
    blocks_scanned: u32 = 0,
    coinbases_skipped: u32 = 0,
    examined: u32 = 0,
    examined_bytes: u32 = 0,
    admitted: u32 = 0,
    admitted_v7: u32 = 0,
    already_confirmed: u32 = 0,
    already_present: u32 = 0,
    conflicted: u32 = 0,
    expired: u32 = 0,
    capacity_dropped: u32 = 0,
    rejected: u32 = 0,
    skipped_budget_blocks: u32 = 0,
    skipped_budget_txs: u32 = 0,
    truncated: bool = false,

    pub fn assert_consistent(self: *const ReplayReport) void {
        const sum: u64 = @as(u64, self.admitted) +
            @as(u64, self.already_confirmed) +
            @as(u64, self.already_present) +
            @as(u64, self.conflicted) +
            @as(u64, self.expired) +
            @as(u64, self.capacity_dropped) +
            @as(u64, self.rejected);
        assert(sum == self.examined);
        assert(self.admitted_v7 <= self.admitted);
        assert(self.blocks_scanned + self.skipped_budget_blocks == self.blocks_removed);
    }
};

/// Zero-copy, bank-bound pre-switch snapshot referencing the old active `Catalog`.
/// Valid only for a single `replay_snapshot` immediately after `host.select_fork(lease)`
/// switches away from `binding.old_side`, before any subsequent `open_fork` / `recover`.
pub const Snapshot = struct {
    binding: Binding,
    old_catalog: book.Catalog,
    network: rules.Network,
    consumed: bool = false,

    /// Captures the losing branch's `Catalog` handle and active-bank binding BEFORE `select_fork`.
    pub fn capture(host: anytype, lease: branch.Lease) Error!Snapshot {
        const binding = try Binding.from_host(host, lease);
        assert(host.catalog.height == binding.old_height);
        assert(host.catalog.network == host.network);
        return .{
            .binding = binding,
            .old_catalog = host.catalog,
            .network = host.network,
            .consumed = false,
        };
    }

    pub fn removed_blocks(self: *const Snapshot) u32 {
        assert(self.old_catalog.height == self.binding.old_height);
        assert(self.binding.old_height > self.binding.base_height);
        return self.binding.removed_blocks();
    }
};

/// Atomically captures a zero-copy `Snapshot`, executes `svc.host.select_fork(lease)`, and
/// replays the losing branch's non-coinbase transactions strictly via `svc.submit()`.
/// On equal/insufficient work (`error.InsufficientWork`), returns immediately with no replay.
pub fn select_fork_and_replay(
    svc: anytype,
    lease: branch.Lease,
    now: u32,
    limits: Limits,
) SelectError!ReplayReport {
    limits.assert_valid();
    var snap = try Snapshot.capture(svc.host, lease);
    const removed = try svc.host.select_fork(lease);
    assert(removed == snap.removed_blocks());
    return try replay_snapshot(&snap, svc, now, limits);
}

/// Replays a pre-captured zero-copy `Snapshot` after `host.select_fork(lease)` succeeds.
/// Verifies the active bank switched exactly once and the inactive bank is untouched before
/// reading `snap.old_catalog`, then revalidates every non-coinbase tx via `svc.submit()`.
pub fn replay_snapshot(
    snap: *Snapshot,
    svc: anytype,
    now: u32,
    limits: Limits,
) Error!ReplayReport {
    limits.assert_valid();
    if (snap.consumed) return error.SnapshotConsumed;
    try validate_switched_bank(&snap.binding, svc.host, true);
    try refresh_service(svc);
    snap.consumed = true;

    const removed = snap.binding.removed_blocks();
    const scan_blocks = @min(removed, limits.max_blocks);
    var report = init_report(&snap.binding, svc.host);
    report.skipped_budget_blocks = removed - scan_blocks;
    if (report.skipped_budget_blocks > 0) report.truncated = true;

    for (0..scan_blocks) |step| {
        const height = snap.binding.base_height + 1 + @as(u32, @intCast(step));
        const raw_block = snap.old_catalog.at(height) catch return error.MalformedBlock;
        try replay_block_txs(snap.network, raw_block, svc, now, limits, &report);
        report.blocks_scanned += 1;
    }
    report.assert_consistent();
    assert(snap.consumed);
    return report;
}

const StoredTx = struct {
    offset: u32 = 0,
    len: u32 = 0,
    is_v7: bool = false,
};

/// Startup-allocated bounded buffer storing losing-branch non-coinbase transaction bytes
/// before a fork switch (or from raw removed blocks). Survives subsequent `open_fork` calls
/// on the inactive bank while still enforcing active-bank fork binding on `replay`.
pub fn Buffer(comptime limits: Limits) type {
    comptime limits.assert_valid();
    return struct {
        const Self = @This();

        has_binding: bool = false,
        consumed: bool = false,
        binding: Binding = undefined,
        collect_report: CollectReport = .{},
        count: u32 = 0,
        used_bytes: u32 = 0,
        entries: [limits.max_txs]StoredTx = undefined,
        bytes: [limits.max_bytes]u8 = undefined,

        pub fn reset(self: *Self) void {
            self.has_binding = false;
            self.consumed = false;
            self.collect_report = .{};
            self.count = 0;
            self.used_bytes = 0;
            assert(self.count == 0);
            assert(self.used_bytes == 0);
        }

        /// Copies losing-branch non-coinbase txs from `host.catalog` BEFORE `select_fork`.
        pub fn capture_from_host(
            self: *Self,
            host: anytype,
            lease: branch.Lease,
        ) Error!CollectReport {
            const binding = try Binding.from_host(host, lease);
            self.reset();
            const removed = binding.removed_blocks();
            const scan_blocks = @min(removed, limits.max_blocks);
            var report: CollectReport = .{
                .blocks_removed = removed,
                .skipped_budget_blocks = removed - scan_blocks,
                .truncated = removed > limits.max_blocks,
            };
            for (0..scan_blocks) |step| {
                const height = binding.base_height + 1 + @as(u32, @intCast(step));
                const raw_block = host.catalog.at(height) catch return error.MalformedBlock;
                try self.append_block_txs(host.network, raw_block, &report);
                report.blocks_scanned += 1;
            }
            self.binding = binding;
            self.collect_report = report;
            self.has_binding = true;
            assert(self.count == report.txs_captured);
            assert(self.used_bytes == report.bytes_captured);
            return report;
        }

        /// Validates and copies non-coinbase txs from caller-supplied raw removed blocks in
        /// ascending height order `(base_height + 1 ..= old_height)`. Fails closed without
        /// leaving a partial buffer if any block is malformed.
        pub fn capture_raw_blocks(
            self: *Self,
            network: rules.Network,
            removed_blocks: []const []const u8,
            binding: Binding,
        ) Error!CollectReport {
            if (binding.old_height <= binding.base_height) return error.InvalidForkRange;
            const removed = binding.removed_blocks();
            if (removed_blocks.len != removed) return error.InvalidForkRange;

            // Validate every block before mutating buffer state (fail closed).
            for (removed_blocks) |raw_block| {
                try validate_raw_block(network, raw_block);
            }
            self.reset();
            const scan_blocks = @min(removed, limits.max_blocks);
            var report: CollectReport = .{
                .blocks_removed = removed,
                .skipped_budget_blocks = removed - scan_blocks,
                .truncated = removed > limits.max_blocks,
            };
            for (removed_blocks[0..scan_blocks]) |raw_block| {
                try self.append_block_txs(network, raw_block, &report);
                report.blocks_scanned += 1;
            }
            self.binding = binding;
            self.collect_report = report;
            self.has_binding = true;
            assert(self.count == report.txs_captured);
            assert(self.used_bytes == report.bytes_captured);
            return report;
        }

        /// Replays all captured non-coinbase txs through `svc.submit()` after `select_fork`.
        /// Requires the active bank to have switched from `binding.old_side` and refuses
        /// equal-work/unswitched or stale fork bindings.
        pub fn replay(self: *Self, svc: anytype, now: u32) Error!ReplayReport {
            if (!self.has_binding) return error.StaleSnapshot;
            if (self.consumed) return error.SnapshotConsumed;
            try validate_switched_bank(&self.binding, svc.host, false);
            try refresh_service(svc);
            self.consumed = true;

            var report = init_report(&self.binding, svc.host);
            report.blocks_scanned = self.collect_report.blocks_scanned;
            report.coinbases_skipped = self.collect_report.coinbases_skipped;
            report.skipped_budget_blocks = self.collect_report.skipped_budget_blocks;
            report.skipped_budget_txs = self.collect_report.skipped_budget_txs;
            report.truncated = self.collect_report.truncated;

            for (self.entries[0..self.count]) |entry| {
                assert(entry.offset + entry.len <= self.used_bytes);
                const raw_tx = self.bytes[entry.offset..][0..entry.len];
                try submit_and_record(svc, raw_tx, entry.is_v7, now, &report);
            }
            report.assert_consistent();
            assert(report.examined == self.count);
            return report;
        }

        fn append_tx(
            self: *Self,
            raw: []const u8,
            is_v7: bool,
            report: *CollectReport,
        ) void {
            assert(raw.len > 0 and raw.len <= c.max_block);
            assert(self.used_bytes <= limits.max_bytes);
            const size: u32 = @intCast(raw.len);
            if (self.count >= limits.max_txs or size > limits.max_bytes - self.used_bytes) {
                report.skipped_budget_txs += 1;
                report.truncated = true;
                return;
            }
            const off = self.used_bytes;
            @memcpy(self.bytes[off..][0..size], raw);
            self.entries[self.count] = .{ .offset = off, .len = size, .is_v7 = is_v7 };
            self.count += 1;
            self.used_bytes += size;
            report.txs_captured += 1;
            report.bytes_captured += size;
        }

        fn append_block_txs(
            self: *Self,
            network: rules.Network,
            raw_block: []const u8,
            report: *CollectReport,
        ) Error!void {
            const parsed = block.Parsed.parse(raw_block, network) catch return error.MalformedBlock;
            var reader = c.Reader.init(parsed.transactions) catch return error.MalformedBlock;
            for (0..parsed.count) |tx_idx| {
                const btx = block_tx.BlockTx.read(&reader) catch return error.MalformedBlock;
                if (tx_idx == 0 or is_block_tx_coinbase(&btx)) {
                    report.coinbases_skipped += 1;
                    continue;
                }
                self.append_tx(btx.raw_bytes(), btx.is_v7(), report);
            }
            if (reader.left() != 0) return error.MalformedBlock;
            assert(self.used_bytes <= limits.max_bytes);
            assert(self.count <= limits.max_txs);
        }
    };
}

/// Keep one bounded replay job per node. A second successful fork supersedes
/// unfinished work. A failed fork never disturbs the previous job. Candidates
/// get fresh validation against the current tip, including any intervening blocks.
pub const Queue = struct {
    const pool_limits = txpool.Limits{};
    const Batch = Buffer(.{});
    saved: Batch,
    order: [pool_limits.max_txs]c.Hash,
    report: ReplayReport,
    previous_pool: u32,
    cursor: u32,

    pub fn reset(self: *Queue) void {
        self.saved.reset();
        self.report = .{};
        self.cursor = 0;
        self.previous_pool = 0;
        assert(!self.active());
        const saved = &self.saved;
        assert(saved.used_bytes == 0);
    }

    pub fn active(self: *const Queue) bool {
        const saved = &self.saved;
        assert(self.cursor <= saved.count);
        assert(saved.count <= pool_limits.max_txs);
        return self.cursor != saved.count;
    }

    /// The caller holds the exclusive owner through the bank change and this copy.
    /// The old pool and losing block bytes are still available until refresh().
    pub fn start(self: *Queue, snap: *Snapshot, svc: anytype) Error!void {
        if (snap.consumed) return error.SnapshotConsumed;
        try validate_switched_bank(&snap.binding, svc.host, true);
        snap.consumed = true;
        self.reset();
        errdefer self.reset();
        const saved = &self.saved;
        var col: CollectReport = .{ .blocks_removed = snap.removed_blocks() };
        for (0..col.blocks_removed) |i| {
            const h = snap.binding.base_height + 1 + @as(u32, @intCast(i));
            const raw = snap.old_catalog.at(h) catch return error.MalformedBlock;
            try saved.append_block_txs(snap.network, raw, &col);
            col.blocks_scanned += 1;
        }
        // Removed parents precede the transactions which previously spent them.
        const pool = &svc.pending.pool;
        const ordered = pool.ordered_txids(&self.order) catch unreachable;
        self.previous_pool = @intCast(ordered.len);
        for (ordered) |id| {
            const entry = pool.get(id).?;
            saved.append_tx(entry.raw, entry.version == 7, &col);
        }
        self.report = init_report(&snap.binding, svc.host);
        self.report.blocks_scanned = col.blocks_scanned;
        self.report.coinbases_skipped = col.coinbases_skipped;
        self.report.skipped_budget_txs = col.skipped_budget_txs;
        self.report.truncated = col.truncated;
        assert(saved.count == col.txs_captured);
        assert(saved.used_bytes == col.bytes_captured);
    }

    /// One validation per poll turn. Never hold a reference across I/O.
    pub fn step(self: *Queue, svc: anytype, now: u32) Error!void {
        if (!self.active()) return;
        const saved = &self.saved;
        const entry = saved.entries[self.cursor];
        assert(entry.offset + entry.len <= saved.used_bytes);
        const raw = saved.bytes[entry.offset..][0..entry.len];
        try submit_and_record(svc, raw, entry.is_v7, now, &self.report);
        self.cursor += 1;
        assert(self.report.examined == self.cursor);
        self.report.assert_consistent();
    }
};

fn validate_switched_bank(
    binding: *const Binding,
    host: anytype,
    require_inactive_bank_intact: bool,
) Error!void {
    if (host.stopped) return error.NodeStopped;
    if (!std.mem.eql(u8, &host.session, &binding.session)) return error.StaleSnapshot;
    if (host.index.stamp.same(binding.old_stamp)) return error.NoForkSelected;
    if (host.side != (binding.old_side ^ 1)) return error.StaleSnapshot;
    if (host.index.stamp.generation != binding.old_stamp.generation + 1) {
        return error.StaleSnapshot;
    }
    if (host.catalog.height < binding.base_height) return error.StaleSnapshot;
    if (!std.mem.eql(u8, &host.catalog.entries[binding.base_height].hash, &binding.ancestor_hash)) {
        return error.StaleSnapshot;
    }
    if (require_inactive_bank_intact) {
        if (host.competing or host.lease != binding.lease_sequence) return error.StaleSnapshot;
    }
    assert(!host.stopped);
    assert(host.side == (binding.old_side ^ 1));
}

fn refresh_service(svc: anytype) Error!void {
    svc.refresh() catch |err| return switch (err) {
        error.RecoveryRequired => error.RecoveryRequired,
        else => error.MalformedBlock,
    };
    if (!svc.indexed) return error.QueryIndexUnavailable;
    assert(svc.pending.stamp.same(svc.host.index.stamp));
    assert(svc.indexed);
}

fn init_report(binding: *const Binding, host: anytype) ReplayReport {
    assert(binding.old_height > binding.base_height);
    assert(host.catalog.height >= binding.base_height);
    return .{
        .base_height = binding.base_height,
        .old_height = binding.old_height,
        .new_height = host.catalog.height,
        .old_tip = binding.losing_tip,
        .new_tip = host.catalog.tip(),
        .blocks_removed = binding.removed_blocks(),
    };
}

fn validate_raw_block(network: rules.Network, raw_block: []const u8) Error!void {
    const parsed = block.Parsed.parse(raw_block, network) catch return error.MalformedBlock;
    if (parsed.count == 0) return error.MalformedBlock;
    var reader = c.Reader.init(parsed.transactions) catch return error.MalformedBlock;
    for (0..parsed.count) |_| {
        _ = block_tx.BlockTx.read(&reader) catch return error.MalformedBlock;
    }
    if (reader.left() != 0) return error.MalformedBlock;
    assert(parsed.count >= 1);
    assert(reader.left() == 0);
}

fn replay_block_txs(
    network: rules.Network,
    raw_block: []const u8,
    svc: anytype,
    now: u32,
    limits: Limits,
    report: *ReplayReport,
) Error!void {
    const parsed = block.Parsed.parse(raw_block, network) catch return error.MalformedBlock;
    var reader = c.Reader.init(parsed.transactions) catch return error.MalformedBlock;
    for (0..parsed.count) |tx_idx| {
        const btx = block_tx.BlockTx.read(&reader) catch return error.MalformedBlock;
        if (tx_idx == 0 or is_block_tx_coinbase(&btx)) {
            report.coinbases_skipped += 1;
            continue;
        }
        const raw_tx = btx.raw_bytes();
        const tx_len: u32 = @intCast(raw_tx.len);
        if (report.examined >= limits.max_txs or
            tx_len > limits.max_bytes - report.examined_bytes)
        {
            report.skipped_budget_txs += 1;
            report.truncated = true;
            continue;
        }
        try submit_and_record(svc, raw_tx, btx.is_v7(), now, report);
    }
    if (reader.left() != 0) return error.MalformedBlock;
    assert(report.examined <= limits.max_txs);
    assert(report.examined_bytes <= limits.max_bytes);
}

fn submit_and_record(
    svc: anytype,
    raw_tx: []const u8,
    is_v7: bool,
    now: u32,
    report: *ReplayReport,
) Error!void {
    assert(raw_tx.len >= 10 and raw_tx.len <= c.max_block);
    const tx_len: u32 = @intCast(raw_tx.len);
    const res = svc.submit(raw_tx, now);
    if (res) |_| {
        report.examined += 1;
        report.examined_bytes += tx_len;
        report.admitted += 1;
        if (is_v7) report.admitted_v7 += 1;
        assert(report.admitted_v7 <= report.admitted);
        return;
    } else |err| {
        switch (err) {
            error.RecoveryRequired => return error.RecoveryRequired,
            error.QueryIndexUnavailable => return error.QueryIndexUnavailable,
            error.AlreadyConfirmed => report.already_confirmed += 1,
            error.AlreadyPresent => report.already_present += 1,
            error.Expired, error.Expiry => report.expired += 1,
            error.MissingCoin,
            error.InputConflict,
            error.NullifierConflict,
            error.DuplicateNullifier,
            error.DuplicateConflict,
            error.DifferentAuth,
            error.SpendKindMismatch,
            error.InvalidParentOutput,
            => report.conflicted += 1,
            error.TxCapacity,
            error.ByteCapacity,
            error.ConflictCapacity,
            error.EdgeCapacity,
            => report.capacity_dropped += 1,
            else => report.rejected += 1,
        }
        report.examined += 1;
        report.examined_bytes += tx_len;
    }
}

fn is_block_tx_coinbase(btx: *const block_tx.BlockTx) bool {
    const flag = switch (btx.*) {
        .legacy => |*l| l.is_coinbase(),
        .v7 => |*v| v.view.is_coinbase(),
    };
    assert(btx.raw_bytes().len <= c.max_block);
    assert(btx.standard_tx().version >= 1);
    return flag;
}

test {
    _ = @import("reorg_test.zig");
}
