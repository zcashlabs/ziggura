//! Single owner of the ephemeral services derived from the committed tip.
//! A lookup failure disables transaction lookups. A successful durable block
//! remains successful even if a derived index reaches its memory limit.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const bridge = @import("../state/root.zig").v7_bridge;
const typed_admission = @import("../mempool/root.zig").v7_admission;
const node = @import("host.zig");
const book = @import("../storage/root.zig").catalog;
const reorg = @import("reorg.zig");
const txpool = @import("../mempool/root.zig").pool;
const admission = @import("../mempool/root.zig").admission;
const tx_lookup = @import("../storage/root.zig").tx_query;
const Archive = @import("../storage/root.zig").tx_archive.Archive;
const transparent_mod = @import("../storage/root.zig").transparent;
const Utxos = @import("../state/root.zig").utxo_stats.Stats;
const mining = @import("mining.zig");
const regtest = @import("regtest/root.zig");

pub const Error = node.Error || tx_lookup.Error || regtest.CandidateError || mining.Error ||
    admission.Error || typed_admission.Error || bridge.Error || error{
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
    public_assembly: mining.Workspace,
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
        template_source: ?regtest.TemplateSource,
        mining_payout: ?mining.Payout,
        utxos: ?*Utxos,
        transparent: ?*transparent_mod.TransparentIndex,
        transparent_store: ?*transparent_mod.FsDirStore,
        transparent_io: []u8,

        pub fn init(self: *Self, host: *Host, memory: *Memory, seed: u64) Error!void {
            try self.init_with_history(host, memory, seed, null);
            assert(self.lookup.full == null);
            assert(self.pending.pool.count == 0);
        }

        pub fn init_with_history(
            self: *Self,
            host: *Host,
            memory: *Memory,
            seed: u64,
            full: ?*Archive,
        ) Error!void {
            if (host.stopped) return error.RecoveryRequired;
            self.host = host;
            self.memory = memory;
            self.salt = seed;
            self.changes = 0;
            self.replay_failures = 0;
            self.template_source = null;
            self.mining_payout = null;
            self.utxos = null;
            self.transparent = null;
            self.transparent_store = null;
            self.transparent_io = &.{};
            memory.replay.reset();
            self.event_count = 0;
            self.pending = admission.Pending.init(
                memory.storage.init(),
                &host.head,
                host.index.stamp,
            );
            self.lookup = memory.lookup.init(seed);
            self.lookup.full = full;
            self.rebuild();
            assert(self.pending.pool.count == 0);
            assert(self.pending.stamp.same(host.index.stamp));
        }

        /// This projection is optional. Its capacity must never affect validation.
        pub fn attach_utxos(self: *Self, cache: *Utxos) void {
            assert(!self.host.stopped);
            assert(self.pending.stamp.same(self.host.index.stamp));
            self.utxos = cache;
            self.update_utxos(false);
        }

        /// Attaches an optional transparent address/spent index. Any failure poisons
        /// the transparent index only and never affects consensus validation.
        pub fn attach_transparent(
            self: *Self,
            index: *transparent_mod.TransparentIndex,
            store: ?*transparent_mod.FsDirStore,
            io_buf: []u8,
        ) void {
            assert(!self.host.stopped);
            assert(self.pending.stamp.same(self.host.index.stamp));
            self.transparent = index;
            self.transparent_store = store;
            self.transparent_io = io_buf;
            self.sync_transparent(true);
        }

        pub fn sync_transparent(self: *Self, initial_open: bool) void {
            const tr = self.transparent orelse return;
            // Stay fail-closed once poisoned during live operation so a persistent disk or
            // capacity failure never triggers a synchronous full-chain rebuild storm per block.
            if (!initial_open and tr.status == .poisoned) return;
            const h = self.host;
            const jid: @import("../storage/root.zig").journal.JournalId =
                if (comptime @hasField(Host, "log")) h.log.journal_id() else @splat(0);
            if (self.transparent_store) |store| {
                const res = if (initial_open)
                    tr.open_and_sync(&h.catalog, jid, store, self.transparent_io)
                else
                    tr.sync_from_catalog(&h.catalog, jid, store, self.transparent_io);
                _ = res catch {
                    tr.status = .poisoned;
                    return;
                };
            } else {
                _ = tr.sync_from_catalog(&h.catalog, jid, null, self.transparent_io) catch {
                    tr.status = .poisoned;
                    return;
                };
            }
            assert(tr.is_synced_with(&h.catalog));
            assert(tr.status == .ready);
        }

        pub fn flush_transparent(self: *Self) void {
            const tr = self.transparent orelse return;
            const store = self.transparent_store orelse return;
            assert(!self.host.stopped);
            tr.flush_finalized(&self.host.catalog, store, self.transparent_io) catch {
                tr.status = .poisoned;
                return;
            };
            assert(tr.is_synced_with(&self.host.catalog));
        }

        fn update_utxos(self: *Self, linear: bool) void {
            const cache = self.utxos orelse return;
            const h = self.host;
            // Do not repeatedly scan a full index. A branch switch or compaction
            // gives a failed projection another opportunity to rebuild.
            if (linear and cache.poisoned and h.index.state == .published) return;
            cache.sync(&h.head, &h.index) catch {
                assert(cache.poisoned);
                return;
            };
            assert(cache.stamp.same(h.index.stamp));
            assert(cache.height == h.catalog.height);
        }

        fn rebuild(self: *Self) void {
            assert(!self.host.stopped);
            self.indexed = false;
            self.lookup.rebuild_from_catalog(&self.host.catalog) catch return;
            if (self.lookup.full) |full| {
                _ = full.sync_from_catalog(&self.host.catalog) catch return;
                assert(full.tip_height().? == self.host.catalog.height);
                assert(std.mem.eql(u8, &full.tip_hash().?, &self.host.catalog.tip()));
            } else {
                const remaining = self.lookup.seed_archive_step(
                    &self.host.catalog,
                    self.lookup.base_height(),
                ) catch return;
                if (remaining != 0) return;
                assert(self.lookup.archive_covers_prefix());
            }
            self.indexed = true;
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
            self.update_utxos(linear);
            self.pending.update(&h.head, h.index.stamp, &parsed);
            self.retain_pending();
            self.changes +|= 1;
            if (!linear) {
                self.rebuild();
            } else if (self.indexed) {
                self.append_index(height) catch {
                    self.indexed = false;
                };
            }
            self.sync_transparent(false);
            assert(self.pending.stamp.same(h.index.stamp));
            assert(!self.indexed or self.lookup.tip_height().? == height);
        }

        fn append_index(self: *Self, height: u32) tx_lookup.Error!void {
            const cat = &self.host.catalog;
            assert(self.indexed and height == cat.height);
            try self.lookup.append_from_catalog(cat, height);
            if (self.lookup.full) |full| {
                try full.append_from_window(cat, &self.lookup.window, height);
                assert(full.tip_height().? == height);
            }
            assert(self.lookup.tip_height().? == height);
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
            try self.lookup.require_unconfirmed(&h.catalog, t.ids().txid);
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
            return self.candidate_at(0);
        }

        /// Builds a read-only block template at timestamp `now` for Regtest, Testnet, or Mainnet.
        pub fn candidate_at(self: *Self, now: u32) Error![]const u8 {
            const h = self.host;
            try self.refresh();
            const mem = self.memory;
            const pool = &self.pending.pool;
            if (h.network != .regtest) {
                const payout = self.mining_payout orelse return error.MiningAddressRequired;
                var nonce: [32]u8 = @splat(0);
                std.mem.writeInt(u64, nonce[0..8], self.salt ^ 0xb727aab5d9a1df90, .little);
                const bytes = try mining.candidate(
                    &h.head,
                    payout,
                    now,
                    self.salt,
                    nonce,
                    pool,
                    &h.index,
                    &mem.public_assembly,
                    &mem.raw,
                );
                assert(bytes.len <= mem.raw.len);
                assert(self.pending.stamp.same(h.index.stamp));
                return bytes;
            }
            const params = regtest.Params{
                .tag = self.salt,
                .nonce = self.salt ^ 0xb727aab5d9a1df90,
            };
            const template = if (h.head.modern) &regtest.modern_template else &regtest.template;
            const bytes = if (self.template_source) |source|
                try source.build(source.context, &h.head, params, pool, &mem.assembly)
            else
                try template(&h.head, params, pool, &mem.assembly, &mem.raw);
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

test "a full transaction archive cannot roll back a publication or admit a stale transaction" {
    const testing = std.testing;
    const journal = @import("../storage/root.zig").journal;
    const archive = @import("../storage/root.zig").tx_archive;
    const alloc = testing.allocator;
    const memory = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(memory);
    const data = try alloc.create(Memory);
    defer alloc.destroy(data);
    var raw: [2 * 65536]u8 = undefined;
    var disk = journal.FaultStore.init(raw[0..65536], raw[65536..]);
    var host: node.Trial = undefined;
    const now = 1_900_000_000;
    try host.open(memory, &disk, .regtest, @splat(1), now);
    var backing: [1024]u8 = undefined;
    const storage = try archive.bind(&backing, .{ .buckets = 8, .entries = 4, .blocks = 8 });
    var history = try Archive.init(storage, 65);
    var owner: Trial = undefined;
    try owner.init_with_history(&host, data, 66, &history);
    _ = try owner.generate(3, now);
    try testing.expect(owner.indexed);
    try testing.expectEqual(@as(?u32, 3), history.tip_height());
    const txid = owner.lookup.block_entry(3, 0).?.txid;
    const coin = try owner.lookup.lookup_with_block(&host.catalog, txid, null);
    try testing.expectError(error.AlreadyConfirmed, owner.submit(coin.bytes, now));

    _ = try owner.generate(1, now);
    try testing.expect(!owner.indexed);
    try testing.expectEqual(@as(u32, 4), host.log.tip().height);
    try testing.expectEqual(@as(?u32, 3), history.tip_height());
    try testing.expectError(error.CatalogMismatch, history.lookup_raw(&host.catalog, txid));
    try testing.expectError(error.QueryIndexUnavailable, owner.submit(coin.bytes, now));

    disk.crash_drop_unflushed();
    try host.open(memory, &disk, .regtest, @splat(2), now);
    try testing.expectEqual(@as(u32, 4), host.head.chain.height);
    try owner.init_with_history(&host, data, 77, &history);
    try testing.expect(!owner.indexed);
    try host.rollback(1, now);
    try owner.refresh();
    try testing.expect(owner.indexed);
    try testing.expectEqual(@as(?u32, 1), history.tip_height());
    try testing.expect(try history.lookup_raw(&host.catalog, txid) == null);
    _ = try owner.generate(2, now);
    try testing.expect(owner.indexed);
    try testing.expectEqual(host.catalog.tip(), history.tip_hash().?);
    try testing.expect(try history.lookup_raw(&host.catalog, txid) == null);
    history.check_invariants();
}

test "optional UTXO counts stop at capacity without disabling admission or block validation" {
    const testing = std.testing;
    const journal = @import("../storage/root.zig").journal;
    const memory = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(memory);
    const data = try testing.allocator.create(Memory);
    defer testing.allocator.destroy(data);
    var raw: [2 * 65536]u8 = undefined;
    var disk = journal.FaultStore.init(raw[0..65536], raw[65536..]);
    var host: node.Trial = undefined;
    const now = 1_900_000_000;
    try host.open(memory, &disk, .regtest, @splat(1), now);
    var owner: Trial = undefined;
    try owner.init(&host, data, 66);
    var heads: [8]u32 = undefined;
    var cells: [3]@import("../state/root.zig").utxo_stats.Entry = undefined;
    var projection: Utxos = undefined;
    try projection.init(&heads, &cells, 987);
    owner.attach_utxos(&projection);
    _ = try owner.generate(3, now);
    const previous = try projection.get(&host.head, &host.index);
    try testing.expectEqual(3, previous.transactions);
    try testing.expectEqual(3, projection.incremental_updates);
    try testing.expectEqual(1, projection.rebuilds);

    _ = try owner.generate(2, now);
    try testing.expectEqual(5, host.log.tip().height);
    try testing.expectError(error.Poisoned, projection.get(&host.head, &host.index));
    try testing.expect(owner.indexed);
    const txid = owner.lookup.block_entry(5, 0).?.txid;
    const coin = try owner.lookup.lookup_with_block(&host.catalog, txid, null);
    try testing.expectError(error.AlreadyConfirmed, owner.submit(coin.bytes, now));

    try host.rollback(3, now);
    try owner.refresh();
    const restored = try projection.get(&host.head, &host.index);
    try testing.expectEqualDeep(previous, restored);
    try testing.expectEqual(2, projection.rebuilds);
    try testing.expect(owner.indexed);
}

test "a detached template source leaves the same candidate and no partial publication" {
    const testing = std.testing;
    const journal = @import("../storage/root.zig").journal;
    const Source = struct {
        attempts: u32 = 0,

        fn fail(
            context: *anyopaque,
            head: *const @import("../state/root.zig").ledger.State,
            params: regtest.Params,
            pending: *const txpool.Pool,
            _: *regtest.Workspace,
        ) regtest.CandidateError![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context));
            assert(head.chain.height == 0);
            assert(pending.count == 0);
            assert(params.nonce == params.tag ^ 0xb727aab5d9a1df90);
            self.attempts += 1;
            return error.CandidateChanged;
        }
    };
    const alloc = testing.allocator;
    const memory = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(memory);
    const data = try alloc.create(Memory);
    defer alloc.destroy(data);
    var raw: [2 * 65536]u8 = undefined;
    var disk = journal.FaultStore.init(raw[0..65536], raw[65536..]);
    var host: node.Trial = undefined;
    const now = 1_900_000_000;
    try host.open(memory, &disk, .regtest, @splat(1), now);
    var owner: Trial = undefined;
    try owner.init(&host, data, 66);
    const before = try alloc.dupe(u8, try owner.candidate());
    defer alloc.free(before);
    const stamp = host.index.stamp;
    const records = host.log.record_count();
    var source = Source{};
    owner.template_source = .{ .context = &source, .build = Source.fail };
    try testing.expectError(error.CandidateChanged, owner.candidate());
    owner.template_source = null;
    try testing.expectEqualSlices(u8, before, try owner.candidate());
    owner.template_source = .{ .context = &source, .build = Source.fail };
    try testing.expectError(error.CandidateChanged, owner.generate(1, now));
    try testing.expectEqual(2, source.attempts);
    try testing.expectEqual(records, host.log.record_count());
    try testing.expect(host.index.stamp.same(stamp));
    try testing.expectEqual(0, host.head.chain.height);
    owner.template_source = null;
    _ = try owner.generate(1, now);
    try testing.expectEqual(1, host.head.chain.height);
}
