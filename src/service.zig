//! Single owner of the ephemeral services derived from the committed tip.
//! A lookup failure disables transaction lookups. A successful durable block
//! remains successful even if a derived index reaches its memory limit.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const block = @import("block.zig");
const bridge = @import("v7_bridge.zig");
const typed_admission = @import("v7_admission.zig");
const node = @import("node.zig");
const book = @import("catalog.zig");
const reorg = @import("txpool_reorg.zig");
const txpool = @import("txpool.zig");
const admission = @import("admission.zig");
const tx_lookup = @import("tx_lookup_service.zig");
const regtest = @import("regtest.zig");

pub const Error = node.Error || tx_lookup.Error || regtest.Error || admission.Error ||
    typed_admission.Error || bridge.Error || error{
    AlreadyConfirmed,
    QueryIndexUnavailable,
    GenerateLimit,
};
pub const max_generated = 256;
pub const Memory = struct {
    lookup: tx_lookup.Memory(.{}),
    storage: txpool.Memory(.{}),
    validation: admission.Workspace,
    typed: typed_admission.Workspace,
    assembly: regtest.Workspace,
    raw: [c.max_block]u8,
    generated: [max_generated]c.Hash,
    replay: reorg.Queue,
    announcements: [(txpool.Limits{}).max_txs]txpool.Ids,
};

pub fn Service(comptime Host: type) type {
    return struct {
        const Self = @This();
        host: *Host,
        memory: *Memory,
        pending: admission.Pending,
        lookup: tx_lookup.QueryIndex,
        indexed: bool,
        salt: u64,
        event_count: u32,
        changes: u64,
        replay_failures: u64,

        pub fn init(self: *Self, host: *Host, memory: *Memory, seed: u64) Error!void {
            if (host.stopped) return error.RecoveryRequired;
            self.host = host;
            self.memory = memory;
            self.salt = seed;
            self.changes = 0;
            self.replay_failures = 0;
            memory.replay.reset();
            self.event_count = 0;
            self.pending = admission.Pending.init(
                memory.storage.init(),
                &host.head,
                host.index.stamp,
            );
            self.lookup = memory.lookup.init(seed);
            self.rebuild();
            assert(self.pending.pool.count == 0);
            assert(self.pending.stamp.same(host.index.stamp));
        }

        fn rebuild(self: *Self) void {
            assert(!self.host.stopped);
            self.indexed = false;
            self.lookup.rebuild_from_catalog(&self.host.catalog) catch return;
            // The archive filter can exclude old confirmations without a chain
            // scan during admission. Fill it once from the verified catalog.
            const remaining = self.lookup.seed_archive_step(
                &self.host.catalog,
                self.lookup.base_height(),
            ) catch return;
            if (remaining != 0) return;
            self.indexed = true;
            assert(self.lookup.archive_covers_prefix());
            assert(self.lookup.tip_height().? == self.host.catalog.height);
        }

        // Call after a network, RPC or mining operation. The common path for
        // one new block is incremental. Rebuild only on a fork or a gap.
        pub fn refresh(self: *Self) Error!void {
            const h = self.host;
            if (h.stopped) return error.RecoveryRequired;
            if (self.pending.stamp.same(h.index.stamp)) return;
            const height = h.catalog.height;
            const raw = try h.catalog.at(height);
            const parsed = try block.Parsed.parse(raw, h.network);
            const previous = self.pending.stamp.tip;
            const linear = std.mem.eql(u8, &previous, &parsed.header.parent);
            self.pending.update(&h.head, h.index.stamp, &parsed);
            self.retain_pending();
            self.changes +|= 1;
            if (!linear) {
                self.rebuild();
            } else if (self.indexed) {
                self.lookup.append_from_catalog(&h.catalog, height) catch {
                    self.indexed = false;
                };
            }
            assert(self.pending.stamp.same(h.index.stamp));
            assert(!self.indexed or self.lookup.tip_height().? == height);
        }

        /// One publish per admission. Borrow expires at the next submission or refresh.
        pub fn drain_announcements(self: *Self) []const txpool.Ids {
            const events = &self.memory.announcements;
            assert(self.event_count <= events.len);
            assert(self.event_count <= self.pending.pool.count);
            const batch = events[0..self.event_count];
            self.event_count = 0;
            return batch;
        }

        fn retain_pending(self: *Self) void {
            const events = &self.memory.announcements;
            assert(self.event_count <= events.len);
            var keep: u32 = 0;
            for (events[0..self.event_count]) |ids| {
                if (!self.pending.pool.contains_wtxid(ids)) continue;
                events[keep] = ids;
                keep += 1;
            }
            assert(keep <= self.pending.pool.count);
            self.event_count = keep;
        }

        pub fn submit(self: *Self, bytes: []const u8, now: u32) Error!admission.Receipt {
            try self.refresh();
            const h = self.host;
            if (!self.indexed) return error.QueryIndexUnavailable;
            const t = try bridge.LedgerTx.decode(bytes);
            try self.lookup.ensure_not_confirmed(t.ids().txid);
            const receipt: admission.Receipt = if (t == .legacy)
                try self.memory.validation.submit(
                    &self.pending.pool,
                    &h.index,
                    &h.head,
                    &h.memory.work,
                    bytes,
                    now,
                )
            else typed: {
                const approved = try self.memory.typed.submit(
                    &self.pending.pool,
                    &h.index,
                    &h.head,
                    &h.memory.work.typed_mem,
                    bytes,
                    now,
                );
                break :typed .{ .ids = approved.ids, .pricing = approved.pricing };
            };
            const events = &self.memory.announcements;
            assert(self.event_count < events.len);
            events[self.event_count] = receipt.ids;
            self.event_count += 1;
            assert(self.pending.pool.contains_wtxid(receipt.ids));
            assert(self.pending.stamp.same(h.index.stamp));
            return receipt;
        }

        /// Publication is irreversible once select_fork returns. Failure to
        /// rebuild optional mempool state cannot change this consensus result.
        pub fn select_fork(self: *Self, lease: @import("branch.zig").Lease) node.Error!u32 {
            if (comptime !@hasField(Host, "competing")) return error.UnsupportedRule;
            var snap = reorg.Snapshot.capture(self.host, lease) catch return error.StaleLease;
            const removed = try self.host.select_fork(lease);
            const replay = &self.memory.replay;
            replay.start(&snap, self) catch {
                replay.reset();
                self.replay_failures +|= 1;
            };
            assert(removed == snap.removed_blocks());
            assert(!self.host.competing);
            return removed;
        }

        pub fn requeue_pending(self: *Self, now: u32) Error!void {
            const replay = &self.memory.replay;
            try self.refresh();
            if (!replay.active()) return;
            const before = replay.cursor;
            replay.step(self, now) catch |err| {
                replay.reset();
                self.replay_failures +|= 1;
                if (err == error.RecoveryRequired) return error.RecoveryRequired;
                return;
            };
            assert(replay.cursor == before + 1);
            assert(self.pending.stamp.same(self.host.index.stamp));
        }

        pub fn accept(self: *Self, raw: []const u8, now: u32) Error!void {
            const h = self.host;
            const before = h.catalog.height;
            _ = try h.accept(raw, now);
            try self.refresh();
            assert(h.catalog.height == before + 1);
            assert(self.pending.stamp.same(h.index.stamp));
        }

        // A read-only template can borrow the same assembly buffers as generate.
        // Only a generation request advances the salt. The block is validated
        // through the normal owner again when a client submits it.
        pub fn candidate(self: *Self) Error![]const u8 {
            const h = self.host;
            if (h.network != .regtest) return error.PrivateNetworkOnly;
            try self.refresh();
            const mem = self.memory;
            const params = regtest.Params{
                .tag = self.salt,
                .nonce = self.salt ^ 0xb727aab5d9a1df90,
            };
            const template = if (h.head.modern) &regtest.modern_template else &regtest.template;
            const bytes = try template(
                &h.head,
                params,
                &self.pending.pool,
                &mem.assembly,
                &mem.raw,
            );
            assert(bytes.len <= mem.raw.len);
            assert(self.pending.stamp.same(h.index.stamp));
            return bytes;
        }

        pub fn generate(self: *Self, count: u32, now: u32) Error![]const c.Hash {
            const h = self.host;
            if (h.network != .regtest) return error.PrivateNetworkOnly;
            if (count == 0 or count > max_generated) return error.GenerateLimit;
            const before = h.catalog.height;
            if (before + count >= h.catalog.entries.len) return error.GenerateLimit;
            try self.refresh();
            const memory = self.memory;
            for (memory.generated[0..count]) |*id| {
                self.salt +%= 0x9e3779b97f4a7c15;
                const bytes = try self.candidate();
                try self.accept(bytes, now);
                id.* = h.catalog.tip();
            }
            assert(h.catalog.height == before + count);
            assert(std.mem.eql(u8, &memory.generated[count - 1], &h.catalog.tip()));
            return memory.generated[0..count];
        }

        pub fn raw_transaction(self: *Self, hash: c.Hash) ?txpool.EntryView {
            assert(!self.host.stopped);
            assert(self.pending.stamp.same(self.host.index.stamp));
            return self.pending.pool.get(hash);
        }
    };
}

pub const Production = Service(node.Production);
pub const Trial = Service(node.Trial);
