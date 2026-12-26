//! Single owner of the verified branch. Opening an existing log verifies seals and
//! then re-executes only the selected ancestry from genesis. The serving catalog,
//! coin index and commitment state are derived, never trusted on restart.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const ledger = @import("../state/root.zig").ledger;
const idx = @import("../state/root.zig").index;
const book = @import("../storage/root.zig").catalog;
const block = @import("../consensus/root.zig").block;
const checkpoints = @import("../consensus/root.zig").checkpoints;
const journal = @import("../storage/root.zig").journal;
const branch = @import("branch.zig");
const checkpoint = @import("state_checkpoint.zig");
const window = @import("undo_window.zig");
const resize = @import("../state/root.zig").index_resize;
const subtrees = @import("../state/root.zig").subtree_index;

pub const Error = branch.Error || error{
    InconsistentLog,
    RecoveryRequired,
    ForkInProgress,
    InvalidGroupSize,
};

pub const Limits = struct {
    index: idx.Limits = .{},
    start_cells: u32 = resize.default_initial_cells,
    reserved: bool = false,
    undo_writes: u32 = window.production_limit,
    blocks: u32 = 16_384,
    bytes: u32 = 64 * 1024 * 1024,
};
pub const small: Limits = .{
    .index = .{ .cells = 1024, .changes = 128, .scripts = 65536, .added_scripts = 4096 },
    .blocks = 512,
    .undo_writes = window.trial_limit,
    .bytes = 256 * 1024,
};
// Address space is reserved at startup. The canonical chain uses mapped bodies.
// Only provisional fork blocks consume anonymous body storage.
pub const production: Limits = .{
    .reserved = true,
    .index = .{
        .cells = resize.max_reserved_cells,
        .changes = 1 << 18,
        .scripts = resize.default_scripts_bytes,
    },
    .blocks = 1 << 23,
    .bytes = journal.replacement_max * c.max_block,
};
pub const Production = Node(journal.FileStore, production);
pub const Trial = Node(*journal.FaultStore, small);

pub fn Node(comptime Store: type, comptime limits: Limits) type {
    const start_cells = @min(limits.index.cells, limits.start_cells);
    comptime {
        assert(resize.is_valid_cells(start_cells, limits.index.cells));
        assert(limits.blocks > 1);
        assert(limits.blocks <= journal.max_records);
        assert(limits.bytes >= 2048);
    }
    const Backing = if (limits.reserved) idx.Reservation else idx.Memory(limits.index);
    const Journal = journal.Journal(Store);
    return struct {
        const Self = @This();
        const Bank = struct {
            index: Backing,
            undo: window.Window(limits.undo_writes),
            entries: [limits.blocks]book.Entry,
            bytes: [limits.bytes]u8,
        };
        const Buffers = struct {
            undo: *window.Window(limits.undo_writes),
            active: *Backing,
            spare: *Backing,
        };

        fn buffers(self: *Self, bank: *Bank) Buffers {
            assert(bank == &self.memory.banks[0] or bank == &self.memory.banks[1]);
            assert(&bank.index != &self.memory.compaction);
            return .{ .undo = &bank.undo, .active = &bank.index, .spare = &self.memory.compaction };
        }

        pub const Memory = struct {
            banks: [2]Bank,
            candidate: branch.Candidate,
            compaction: Backing,
            offsets: [limits.blocks]u64,
            subtrees: subtrees.Store(limits.blocks),
            scratch: [c.max_block]u8,
            work: ledger.Workspace,
            checkpoint_window: checkpoints.Window,
        };

        memory: *Memory,
        mapping: ?[]const u8,
        log: Journal,
        network: rules.Network,
        modern: bool,
        fast_sync: bool,
        catalog: book.Catalog,
        index: idx.Index,
        head: ledger.State,
        stopped: bool,
        side: u1,
        session: journal.JournalId,
        lease: u64,
        competing: bool,
        fork_parent: idx.Stamp = undefined,
        fork_cache_hits: u64,
        fork_replays: u64,
        checkpoint_dir: ?std.fs.Dir,
        checkpoint_saved: bool,
        checkpoint_restored: bool,
        checkpoint_seq: u64,
        provenance: checkpoint.Provenance,
        pending_skip_auth: bool,

        pub fn open(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
        ) Error!void {
            try self.open_profile(memory, store, network, id, now, false);
            assert(!self.modern);
            assert(!self.stopped);
        }

        pub fn open_profile(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
            modern: bool,
        ) Error!void {
            try self.open_mapped(memory, store, network, id, now, modern, null);
            assert(self.mapping == null);
            assert(!self.stopped);
        }

        // If provided, mapping must be a coherent mirror of the same exclusively
        // locked store for the entire lifetime of this owner, including appends.
        pub fn open_mapped(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
            modern: bool,
            mapping: ?[]const u8,
        ) Error!void {
            try self.open_with_workers(memory, store, network, id, now, modern, mapping, null);
            const scratch = &self.memory.work;
            assert(scratch.workers == null);
            assert(!self.stopped);
        }

        pub fn open_with_workers(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
            modern: bool,
            mapping: ?[]const u8,
            workers: ?*ledger.Workers,
        ) Error!void {
            try self.open_configured(
                memory,
                store,
                network,
                id,
                now,
                modern,
                mapping,
                workers,
                false,
            );
            assert(!self.fast_sync);
            assert(!self.stopped);
        }

        pub fn open_configured(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
            modern: bool,
            mapping: ?[]const u8,
            workers: ?*ledger.Workers,
            fast_sync: bool,
        ) Error!void {
            try self.open_with_checkpoint(
                memory,
                store,
                network,
                id,
                now,
                modern,
                mapping,
                workers,
                fast_sync,
                null,
            );
            assert(self.checkpoint_dir == null);
            assert(!self.stopped);
        }

        pub fn open_with_checkpoint(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
            modern: bool,
            mapping: ?[]const u8,
            workers: ?*ledger.Workers,
            fast_sync: bool,
            checkpoint_dir: ?std.fs.Dir,
        ) Error!void {
            if (modern and network != .regtest) return error.NetworkMismatch;
            self.mapping = mapping;
            self.modern = modern;
            self.fast_sync = fast_sync and checkpoints.max_height(network) > 0;
            self.stopped = true;
            self.memory = memory;
            // The caller supplies a unique nonce for this open. For a new file
            // this also initializes the journal id. Recovery keeps the durable
            // journal id and uses the fresh nonce only for ephemeral fork leases.
            self.session = id;
            self.lease = 0;
            self.fork_cache_hits = 0;
            self.fork_replays = 0;
            self.checkpoint_dir = checkpoint_dir;
            self.checkpoint_saved = false;
            self.checkpoint_restored = false;
            self.checkpoint_seq = 0;
            self.provenance = .full;
            self.pending_skip_auth = false;
            memory.work.init();
            memory.work.workers = workers;
            memory.checkpoint_window.reset();
            self.network = network;
            const net: journal.Network = switch (network) {
                .mainnet => .mainnet,
                .testnet => .testnet,
                .regtest => if (modern) .modern else .regtest,
            };
            self.log = if (try store.size() == 0)
                try Journal.init(store, .{ .network = net, .journal_id = id })
            else
                try Journal.open(store, .{ .network = net });
            if (!self.log.tip().has_genesis) {
                const bytes = block.genesis(network);
                const genesis = try block.Parsed.parse(bytes, network);
                _ = try self.log.append(0, genesis.header.hash, c.zero, bytes);
            }
            assert(self.log.network() == net);
            try self.recover(now, 0);
            assert(!self.stopped);
        }

        fn checkpoint_binding(self: *const Self, tip: journal.Tip) checkpoint.Binding {
            assert(tip.has_genesis);
            assert(self.log.committed_tail() >= journal.records_start_offset);
            return .{
                .network = self.network,
                .modern = self.modern,
                .journal_id = self.log.journal_id(),
                .tip_height = tip.height,
                .tip_hash = tip.hash,
                .tip_block_offset = tip.block_offset,
                .committed_tail = self.log.committed_tail(),
                .record_count = self.log.record_count(),
                .journal_generation = self.log.generation(),
            };
        }

        /// Atomically saves a verified durable checkpoint sidecar if `checkpoint_dir` is set.
        pub fn save_checkpoint(self: *Self) checkpoint.Error!void {
            if (self.stopped or self.log.is_poisoned()) return error.NotQuiescent;
            const dir = self.checkpoint_dir orelse return;
            if (self.checkpoint_saved) return;
            const tip = self.log.tip();
            assert(tip.has_genesis);
            assert(tip.height == self.catalog.height);
            const binding = self.checkpoint_binding(tip);
            const bank = &self.memory.banks[self.side];
            try checkpoint.save(
                dir,
                binding,
                self.provenance,
                &self.head,
                &self.memory.subtrees,
                &self.index,
                &bank.undo,
                self.session,
                self.checkpoint_seq,
            );
            self.checkpoint_seq +|= 1;
            self.checkpoint_saved = true;
        }

        /// Marks the cached checkpoint dirty and unlinks any stale sidecar on disk.
        pub fn invalidate_checkpoint(self: *Self) void {
            assert(self.log.generation() >= 1);
            self.checkpoint_saved = false;
            if (self.checkpoint_dir) |dir| {
                checkpoint.remove(dir, self.log.journal_id());
            }
            assert(!self.checkpoint_saved);
        }

        /// Authenticates a contiguous header window against pinned checkpoints.
        /// No-op returning `0` when fast sync is disabled.
        pub fn authenticate_checkpoints(
            self: *Self,
            base_height: u32,
            base_hash: c.Hash,
            parents: []const c.Hash,
            hashes: []const c.Hash,
        ) checkpoints.Error!u32 {
            assert(parents.len == hashes.len);
            assert(hashes.len <= checkpoints.max_window);
            if (!self.fast_sync) return 0;
            return self.memory.checkpoint_window.authenticate(
                self.network,
                base_height,
                base_hash,
                parents,
                hashes,
            );
        }

        pub const checkpoint_max_window: u32 = checkpoints.max_window;

        /// Returns the highest height covered by pinned checkpoints for this network.
        pub fn checkpoint_max_height(self: *const Self) u32 {
            const h = checkpoints.max_height(self.network);
            assert(h == 0 or self.network == .mainnet);
            return h;
        }

        /// Returns the highest height currently authenticated in `checkpoint_window`
        /// if it covers `base_height + 1`, or `0` otherwise.
        pub fn checkpoint_authenticated_until(self: *const Self, base_height: u32) u32 {
            const cw = &self.memory.checkpoint_window;
            assert(cw.len <= checkpoints.max_window);
            if (!self.fast_sync or cw.len == 0 or cw.network != self.network) return 0;
            const end = cw.base_height + cw.len;
            if (base_height < cw.base_height or base_height >= end) return 0;
            assert(end <= checkpoints.max_height(self.network));
            return end;
        }

        fn skip_auth_for(self: *const Self, height: u32, hash: c.Hash) Error!bool {
            assert(height > 0);
            if (!self.fast_sync) return false;
            try checkpoints.check(self.network, height, hash);
            const ok = self.memory.checkpoint_window.is_authenticated(self.network, height, hash);
            assert(!ok or height <= checkpoints.max_height(self.network));
            return ok;
        }

        fn authenticate_recovery_span(
            self: *Self,
            positions: []const u64,
            start: usize,
        ) Error!void {
            assert(self.fast_sync and start < positions.len);
            const mem = self.memory;
            const n = @min(positions.len - start, checkpoints.host_window);
            var parents: [checkpoints.host_window]c.Hash = undefined;
            var hashes: [checkpoints.host_window]c.Hash = undefined;
            for (0..n) |i| {
                const rec = try self.log.read_at(positions[start + i], &mem.scratch);
                var reader = try c.Reader.init(rec.body);
                const hdr = try block.Header.read(&reader, self.network);
                if (!std.mem.eql(u8, &hdr.hash, &rec.meta.hash)) return error.InconsistentLog;
                parents[i] = hdr.parent;
                hashes[i] = hdr.hash;
            }
            _ = try self.authenticate_checkpoints(
                self.head.chain.height,
                self.head.chain.tip,
                parents[0..n],
                hashes[0..n],
            );
        }

        fn rebuild_catalog(self: *Self, bank: *Bank, tip: journal.Tip) Error!void {
            assert(self.stopped and !self.competing);
            self.catalog = try self.start_catalog(bank);
            const mem = self.memory;
            if (self.mapping) |mapping| {
                const hdr_len: usize = if (self.network == .regtest) 177 else 1487;
                for (1..tip.height + 1) |i| {
                    const height: u32 = @intCast(i);
                    const body_offset = self.record_offset(height) + journal.record_header_bytes;
                    const entry = &self.catalog.entries[height];
                    const body_len = entry.len;
                    const meta_hash = entry.hash;
                    if (body_len <= hdr_len or body_len > c.max_block) return error.InconsistentLog;
                    const end = body_offset + @as(u64, body_len);
                    if (end > self.log.committed_tail() or end > mapping.len) {
                        return error.InconsistentLog;
                    }
                    var reader = try c.Reader.init(mapping[@intCast(body_offset)..][0..hdr_len]);
                    const hdr = try block.Header.read(&reader, self.network);
                    if (!std.mem.eql(u8, &hdr.hash, &meta_hash)) return error.InconsistentLog;
                    const parsed: block.Parsed = .{
                        .header = hdr,
                        .count = 1,
                        .transactions = &.{},
                    };
                    try self.catalog.reserve_mapped(&parsed, body_len, body_offset);
                    self.catalog.publish_mapped(&parsed, body_offset, body_len);
                }
            } else {
                for (1..tip.height + 1) |i| {
                    const height: u32 = @intCast(i);
                    const rec = try self.log.read_at(self.record_offset(height), &mem.scratch);
                    const parsed = try block.Parsed.parse(rec.body, self.network);
                    if (!std.mem.eql(u8, &parsed.header.hash, &rec.meta.hash)) {
                        return error.InconsistentLog;
                    }
                    try self.catalog.reserve(&parsed, rec.body.len);
                    self.catalog.publish(&parsed, rec.body);
                }
            }
            if (!std.mem.eql(u8, &self.catalog.tip(), &tip.hash)) return error.InconsistentLog;
            assert(self.catalog.height == tip.height);
        }

        fn try_restore_checkpoint(
            self: *Self,
            bank: *Bank,
            tip: journal.Tip,
            generation: u64,
        ) bool {
            assert(self.stopped and !self.competing);
            const dir = self.checkpoint_dir orelse return false;
            const binding = self.checkpoint_binding(tip);
            const prov = checkpoint.load(
                dir,
                binding,
                self.fast_sync,
                &self.head,
                &self.memory.subtrees,
                &bank.index,
                &self.index,
                &bank.undo,
                generation,
            ) catch return false;
            self.rebuild_catalog(bank, tip) catch return false;
            self.provenance = prov;
            self.pending_skip_auth = false;
            assert(self.catalog.height == tip.height);
            assert(self.fast_sync or self.provenance == .full);
            return true;
        }

        fn recover(self: *Self, now: u64, generation: u64) Error!void {
            self.stopped = true;
            self.checkpoint_restored = false;
            self.checkpoint_saved = false;
            self.provenance = .full;
            self.pending_skip_auth = false;
            const mem = self.memory;
            self.side = 0;
            self.competing = false;
            mem.subtrees.reset();
            const bank = &mem.banks[self.side];
            const tip = self.log.tip();
            if (tip.height >= mem.offsets.len) return error.CatalogFull;
            var offset = tip.block_offset;
            const entries = &bank.entries;
            // Chase only the selected parent links. A rollback must never cause us
            // to validate the discarded suffix again for each replayed record.
            for (0..tip.height + 1) |back| {
                const height = tip.height - @as(u32, @intCast(back));
                const meta = try self.log.read_meta_at(offset);
                if (meta.kind != .block or meta.height != height) return error.InconsistentLog;
                mem.offsets[height] = offset;
                entries[height].len = meta.body_bytes;
                entries[height].hash = meta.hash;
                offset = meta.parent_offset;
            }
            if (offset != 0) return error.InconsistentLog;
            const first = try self.log.read_at(self.record_offset(0), &mem.scratch);
            if (!std.mem.eql(u8, first.body, block.genesis(self.network))) {
                return error.WrongGenesis;
            }
            if (self.try_restore_checkpoint(bank, tip, generation)) {
                self.stopped = false;
                self.checkpoint_restored = true;
                self.checkpoint_saved = true;
                self.check();
                assert(self.catalog.height == tip.height);
                return;
            }
            mem.subtrees.reset();
            self.provenance = .full;
            self.pending_skip_auth = false;
            self.catalog = try self.start_catalog(bank);
            if (!std.mem.eql(u8, &first.meta.hash, &self.catalog.tip())) return error.WrongGenesis;
            bank.undo.reset();
            self.index = try resize.init_prefix(&bank.index, self.catalog.tip(), start_cells);
            self.index.stamp.generation = generation;
            self.head = try ledger.State.init_profile(self.network, &self.index, self.modern);
            const work = &mem.work;
            const workers = work.workers;
            if (workers) |pool| pool.begin_group();
            const result = self.replay_selected(mem.offsets[1 .. tip.height + 1], now);
            if (workers) |pool| try pool.finish();
            try result;
            if (!std.mem.eql(u8, &self.catalog.tip(), &tip.hash)) return error.InconsistentLog;
            self.stopped = false;
            self.check();
            assert(self.catalog.height == tip.height);
        }

        fn replay_selected(self: *Self, positions: []const u64, now: u64) Error!void {
            assert(self.stopped and !self.competing);
            assert(self.catalog.height == 0);
            const mem = self.memory;
            mem.checkpoint_window.clear();
            for (positions, 0..) |position, i| {
                const next_h: u32 = @intCast(i + 1);
                if (self.fast_sync and next_h <= checkpoints.max_height(self.network) and
                    !mem.checkpoint_window.covers(self.network, next_h))
                {
                    try self.authenticate_recovery_span(positions, i);
                }
                const record = try self.log.read_at(position, &mem.scratch);
                const raw = try self.hold_block(record.body);
                const parsed = try block.Parsed.parse(raw, self.network);
                if (!std.mem.eql(u8, &parsed.header.hash, &record.meta.hash)) {
                    return error.InconsistentLog;
                }
                try self.prepare(&parsed, raw.len, position, now);
                self.publish(&parsed, raw);
            }
            mem.checkpoint_window.clear();
            assert(self.catalog.height == positions.len);
        }

        fn hold_block(self: *Self, raw: []const u8) Error![]const u8 {
            assert(self.stopped);
            assert(!self.competing);
            const work = &self.memory.work;
            if (work.workers) |pool| return pool.retain(raw);
            return raw;
        }

        fn record_offset(self: *const Self, height: u32) u64 {
            const positions = &self.memory.offsets;
            assert(height < positions.len);
            const position = positions[height];
            assert(position >= journal.records_start_offset);
            return position;
        }

        fn start_catalog(self: *const Self, bank: *Bank) Error!book.Catalog {
            if (self.mapping) |mapping| {
                const first = self.record_offset(0);
                assert(first == journal.records_start_offset);
                const offset = first + journal.record_header_bytes;
                assert(offset + block.genesis(self.network).len <= self.log.committed_tail());
                return book.Catalog.init_mapped(self.network, &bank.entries, mapping, offset);
            }
            return book.Catalog.init(self.network, &bank.entries, &bank.bytes);
        }

        fn check(self: *const Self) void {
            assert(!self.stopped);
            assert(!self.log.is_poisoned());
            const tip = self.log.tip();
            assert(tip.has_genesis);
            assert(tip.height == self.catalog.height);
            assert(self.record_offset(tip.height) == tip.block_offset);
            assert(self.catalog.is_mapped() == (self.mapping != null));
            assert(tip.height == self.head.chain.height);
            assert(std.mem.eql(u8, &tip.hash, &self.catalog.tip()));
            assert(std.mem.eql(u8, &tip.hash, &self.index.stamp.tip));
            assert(std.mem.eql(u8, &tip.hash, &self.head.chain.tip));
            assert(self.index.state != .preparing);
        }

        fn prepare(
            self: *Self,
            parsed: *const block.Parsed,
            size: usize,
            position: u64,
            now: u64,
        ) Error!void {
            if (self.mapping != null) {
                const offset = position + journal.record_header_bytes;
                try self.catalog.reserve_mapped(parsed, size, offset);
            } else {
                try self.catalog.reserve(parsed, size);
            }
            assert(self.head.chain.height == self.catalog.height);
            assert(self.index.state != .preparing);
            const bank = &self.memory.banks[self.side];
            const skip_auth = try self.skip_auth_for(
                self.head.chain.height + 1,
                parsed.header.hash,
            );
            try branch.prepare_authenticated(
                &self.memory.work,
                &self.index,
                &self.head,
                parsed,
                now,
                self.buffers(bank),
                skip_auth,
            );
            self.pending_skip_auth = skip_auth;
            assert(self.index.state == .preparing);
        }

        fn publish(self: *Self, parsed: *const block.Parsed, bytes: []const u8) void {
            const work = &self.memory.work;
            assert(work.next.chain.height == self.head.chain.height + 1);
            assert(std.mem.eql(u8, &work.next.chain.tip, &parsed.header.hash));
            if (self.mapping != null) {
                const position = self.record_offset(work.next.chain.height);
                const start = position + journal.record_header_bytes;
                assert(start + bytes.len <= self.log.committed_tail());
                self.catalog.publish_mapped(parsed, start, bytes.len);
            } else {
                self.catalog.publish(parsed, bytes);
            }
            self.index.publish(parsed.header.hash);
            self.memory.subtrees.publish(work.next.chain.height, &work.next.notes.completed);
            const bank = &self.memory.banks[self.side];
            branch.after_publish(&self.head, &self.index, self.buffers(bank));
            self.head = work.next;
            if (self.pending_skip_auth) self.provenance = .fast_sync;
            self.pending_skip_auth = false;
            assert(self.index.state != .preparing);
        }

        pub fn accept(self: *Self, bytes: []const u8, now: u64) Error!ledger.Stats {
            if (self.stopped) return error.RecoveryRequired;
            self.check();
            const parsed = try block.Parsed.parse(bytes, self.network);
            const stamp = self.index.stamp;
            try self.prepare(&parsed, bytes.len, self.log.committed_tail(), now);
            assert(stamp.same(self.index.stamp));
            const height = self.head.chain.height + 1;
            const hash = parsed.header.hash;
            const meta = self.log.append(height, hash, stamp.tip, bytes) catch |err| {
                self.index.discard();
                self.stopped = self.log.is_poisoned();
                assert(self.index.stamp.same(stamp));
                return err;
            };
            // No fallible work after acknowledgement by the store.
            self.memory.offsets[height] = meta.offset;
            self.publish(&parsed, bytes);
            self.checkpoint_saved = false;
            self.check();
            assert(self.head.chain.height == height);
            const work = &self.memory.work;
            return work.stats;
        }

        /// Offline only. No live readers, concurrent calls, or outstanding references to
        /// the selected bank. A source may use only the parent and scratch it receives.
        /// Each group is one journal decision. On validation failure, reconstruct the
        /// original bank from the confirmed log. A disk fault requires a fresh open.
        pub fn append_offline(self: *Self, source: anytype, limit: u32, now: u64) !u32 {
            if (self.stopped) return error.RecoveryRequired;
            if (self.has_live_fork()) return error.ForkInProgress;
            if (limit == 0 or limit > journal.replacement_max) return error.InvalidGroupSize;
            self.check();
            const mem = self.memory;
            const first = try source.next(&self.head, &mem.scratch) orelse return 0;
            if (limit == 1) {
                _ = try self.accept(first, now);
                return 1;
            }

            // Borrow the active bank exclusively. This avoids copying the whole UTXO
            // set and block catalog once per group. No uncommitted draft may escape.
            self.competing = false;
            const published = self.index.stamp;
            const draft = &mem.candidate;
            draft.base = self.catalog.height;
            draft.catalog = self.catalog;
            draft.head = self.head;
            draft.coins = self.index;
            const bank = &mem.banks[self.side];
            if (self.mapping != null) try draft.catalog.begin_staging(&bank.bytes);
            self.stopped = true;
            const count = self.write_group(source, first, limit, now) catch |err| {
                if (self.log.is_poisoned()) return err;
                try self.recover(now, 0);
                assert(std.mem.eql(u8, &self.index.stamp.tip, &published.tip));
                self.index.stamp.generation = published.generation;
                self.check();
                return err;
            };
            self.catalog = draft.catalog;
            self.head = draft.head;
            self.index = draft.coins;
            self.stopped = false;
            self.checkpoint_saved = false;
            self.check();
            assert(self.catalog.height == draft.base + count);
            assert(self.index.stamp.generation == published.generation + count);
            return count;
        }

        fn write_group(
            self: *Self,
            source: anytype,
            first: []const u8,
            limit: u32,
            now: u64,
        ) !u32 {
            assert(self.stopped and !self.competing);
            assert(limit >= 2 and limit <= journal.replacement_max);
            const mem = self.memory;
            const draft = &mem.candidate;
            const work = &mem.work;
            const workers = work.workers;
            if (workers) |pool| pool.begin_group();
            const result = self.stage_group(source, first, limit, now);
            // Join even on a failed read or ledger error. No journal mutation
            // and no rollback may reuse draft memory until every worker returns.
            if (workers) |pool| try pool.finish();
            const skipped = try result;
            var records: [journal.replacement_max]journal.Replacement = undefined;
            const blocks = try draft.replacement(self.head.chain.work, &records);
            var offsets: [journal.replacement_max]u64 = undefined;
            const bodies = try self.log.replacement_offsets(blocks, &offsets);
            if (self.mapping != null) try draft.catalog.check_staging(bodies);
            try self.log.append_group(blocks);
            self.finish_records(draft, bodies);
            if (skipped) self.provenance = .fast_sync;
            return @intCast(blocks.len);
        }

        fn stage_group(
            self: *Self,
            source: anytype,
            first: []const u8,
            limit: u32,
            now: u64,
        ) !bool {
            assert(self.stopped and !self.competing);
            assert(limit >= 2 and limit <= journal.replacement_max);
            const mem = self.memory;
            const draft = &mem.candidate;
            const bank = &mem.banks[self.side];
            var skipped = false;
            for (0..limit) |i| {
                const bytes = if (i == 0) first else try source.next(
                    &draft.head,
                    &mem.scratch,
                ) orelse break;
                const raw = try self.hold_block(bytes);
                var hdr_reader = try c.Reader.init(raw);
                const hdr = try block.Header.read(&hdr_reader, self.network);
                const skip_auth = try self.skip_auth_for(draft.head.chain.height + 1, hdr.hash);
                try draft.extend_tip_authenticated(
                    &mem.work,
                    raw,
                    now,
                    self.buffers(bank),
                    skip_auth,
                );
                if (skip_auth) skipped = true;
                assert(draft.catalog.height == draft.base + i + 1);
                mem.subtrees.stage(@intCast(i + 1), &draft.head.notes.completed);
            }
            return skipped;
        }

        // All fallible catalog validation must precede the durable decision.
        fn finish_records(
            self: *Self,
            next: *branch.Candidate,
            bodies: []const u64,
        ) void {
            assert(bodies.len == next.catalog.height - next.base);
            assert(bodies.len > 0 and bodies.len <= journal.replacement_max);
            const last = &next.catalog.entries[next.catalog.height];
            assert(bodies[bodies.len - 1] + last.len <= self.log.committed_tail());
            for (bodies, next.base + 1..) |start, height| {
                self.memory.offsets[height] = start - journal.record_header_bytes;
            }
            if (self.mapping != null) next.catalog.finish_staging(bodies);
            self.memory.subtrees.select(next.base, @intCast(bodies.len));
        }

        pub fn open_fork(self: *Self, height: u32, now: u64) Error!branch.Lease {
            if (self.stopped) return error.RecoveryRequired;
            self.check();
            if (self.lease == std.math.maxInt(u64)) return error.GenerationExhausted;
            self.lease += 1;
            self.competing = false;
            if (height >= self.catalog.height) return error.InvalidRollback;
            if (self.fast_sync and
                height < checkpoints.last_at_or_below(self.network, self.catalog.height))
            {
                return error.CheckpointMismatch;
            }
            if (self.catalog.height - height > branch.depth_max) return error.ForkTooDeep;
            const source = &self.memory.banks[self.side];
            const bank = &self.memory.banks[self.side ^ 1];
            const fork = &self.memory.candidate;
            fork.catalog = try self.start_catalog(bank);
            fork.coins = try resize.init_prefix(
                &bank.index,
                fork.catalog.tip(),
                @intCast(self.index.table.len),
            );
            if (source.undo.rewind_into(
                &self.index,
                &self.head,
                height,
                &fork.coins,
                &fork.head,
                &bank.undo,
            )) {
                fork.base = height;
                fork.catalog.clone_prefix(&self.catalog, height);
                self.fork_cache_hits +|= 1;
            } else {
                // A compacted index or a wide block can evict the cache.
                // Always retain a checked path from the durable ancestry.
                try fork.derive(
                    &self.memory.work,
                    &self.catalog,
                    height,
                    now,
                    self.modern,
                    self.buffers(bank),
                );
                self.fork_replays +|= 1;
            }
            assert(std.mem.eql(u8, &fork.catalog.tip(), &fork.coins.stamp.tip));
            assert(std.mem.eql(u8, &fork.catalog.tip(), &fork.head.chain.tip));
            if (self.mapping != null) try fork.catalog.begin_staging(&bank.bytes);
            self.fork_parent = self.index.stamp;
            self.competing = true;
            assert(fork.base == height);
            assert(self.index.table.ptr != fork.coins.table.ptr);
            return .{
                .session = self.session,
                .parent = self.index.stamp,
                .sequence = self.lease,
            };
        }

        // A competing publication can invalidate the parent while a peer still
        // owns the old lease. Never let a late disconnect drop a successor's work.
        pub fn owns_fork(self: *const Self, lease: branch.Lease) bool {
            if (!self.competing or self.lease != lease.sequence) return false;
            if (!std.mem.eql(u8, &lease.session, &self.session)) return false;
            assert(self.lease != 0);
            assert(self.memory.candidate.catalog.network == self.network);
            return self.fork_parent.same(lease.parent);
        }

        pub fn has_live_fork(self: *const Self) bool {
            if (!self.competing) return false;
            assert(self.lease != 0);
            assert(self.memory.candidate.catalog.network == self.network);
            return self.fork_parent.same(self.index.stamp);
        }

        pub fn cancel_fork(self: *Self, lease: branch.Lease) bool {
            if (!self.owns_fork(lease)) return false;
            assert(self.competing);
            self.competing = false;
            assert(!self.owns_fork(lease));
            return true;
        }

        pub fn candidate(self: *Self, lease: branch.Lease) Error!*branch.Candidate {
            if (self.stopped) return error.RecoveryRequired;
            if (!self.competing or self.lease != lease.sequence) return error.StaleLease;
            if (!std.mem.eql(u8, &lease.session, &self.session)) return error.StaleLease;
            if (!self.fork_parent.same(lease.parent) or !self.has_live_fork()) {
                return error.StaleParent;
            }
            assert(self.memory.candidate.base < self.catalog.height);
            assert(self.memory.candidate.catalog.network == self.network);
            return &self.memory.candidate;
        }

        pub fn extend_fork(
            self: *Self,
            lease: branch.Lease,
            bytes: []const u8,
            now: u64,
        ) Error!void {
            const fork = try self.candidate(lease);
            const height = fork.catalog.height;
            const bank = &self.memory.banks[self.side ^ 1];
            try fork.extend(
                &self.memory.work,
                &self.catalog,
                bytes,
                now,
                self.buffers(bank),
            );
            assert(fork.catalog.height == height + 1);
            self.memory.subtrees.stage(fork.catalog.height - fork.base, &fork.head.notes.completed);
            assert(self.index.stamp.same(lease.parent));
        }

        pub fn select_fork(self: *Self, lease: branch.Lease) Error!u32 {
            const fork = try self.candidate(lease);
            const removed = self.catalog.height - fork.base;
            if (self.index.stamp.generation == std.math.maxInt(u64)) {
                return error.GenerationExhausted;
            }
            var records: [journal.replacement_max]journal.Replacement = undefined;
            const blocks = try fork.replacement(self.head.chain.work, &records);
            var offsets: [journal.replacement_max]u64 = undefined;
            const bodies = try self.log.replacement_offsets(blocks, &offsets);
            if (self.mapping != null) try fork.catalog.check_staging(bodies);
            const ancestor = self.catalog.entries[fork.base].hash;
            self.check();
            self.log.replace(fork.base, ancestor, blocks) catch |err| {
                self.stopped = self.log.is_poisoned();
                return err;
            };
            self.finish_records(fork, bodies);
            self.side ^= 1;
            self.competing = false;
            self.catalog = fork.catalog;
            self.head = fork.head;
            self.index = fork.coins;
            self.index.stamp.generation = lease.parent.generation + 1;
            self.index.state = .idle;
            self.index.changed = 0;
            self.checkpoint_saved = false;
            self.check();
            assert(removed >= 1);
            assert(!self.index.stamp.same(lease.parent));
            return removed;
        }

        pub fn rollback(self: *Self, height: u32, now: u64) Error!void {
            if (self.stopped) return error.RecoveryRequired;
            self.check();
            if (height >= self.catalog.height) return error.InvalidRollback;
            const hash = self.catalog.entries[height].hash;
            const generation = self.index.stamp.generation;
            const end = std.math.maxInt(u64) - @as(u64, height);
            if (generation >= end) return error.GenerationExhausted;
            _ = self.log.rollback(height, hash) catch |err| {
                self.stopped = self.log.is_poisoned();
                return err;
            };
            self.invalidate_checkpoint();
            try self.recover(now, generation);
            assert(self.index.stamp.generation > generation);
            assert(self.catalog.height == height);
            self.check();
        }
    };
}

const testing = std.testing;
const reg1 = @embedFile("../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../testdata/regtest/regtest-3.bin");
const never = std.math.maxInt(u32);
const known_id: journal.JournalId = @splat(1);

test "node restart and rollback rebuild only the durable ancestry" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    const snapshot = node.head.balances;
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    const expected = node.catalog.tip();
    const stamp = node.index.stamp;
    try node.rollback(1, never);
    try testing.expectEqual(snapshot, node.head.balances);
    try testing.expect(node.index.stamp.generation > stamp.generation);
    disk.crash_drop_unflushed();
    try node.open(mem, &disk, .regtest, known_id, never);
    try testing.expectEqual(1, node.catalog.height);
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    try testing.expectEqual(expected, node.catalog.tip());
    const wrong = node.open(mem, &disk, .mainnet, known_id, never);
    try testing.expectError(error.NetworkMismatch, wrong);
}

test "node failed sync never publishes and poisoned writer needs recovery" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    for (0..2) |stage| {
        const stamp = node.index.stamp;
        disk.fail_sync_countdown = @intCast(stage);
        try testing.expectError(error.IoError, node.accept(reg2, never));
        try testing.expect(node.index.stamp.same(stamp));
        try testing.expectEqual(1, node.catalog.height);
        try testing.expectError(error.RecoveryRequired, node.accept(reg2, never));
        disk.crash_drop_unflushed();
        disk.clear_faults();
        try node.open(mem, &disk, .regtest, known_id, never);
        try testing.expectEqual(1, node.catalog.height);
    }
    _ = try node.accept(reg2, never);
    try testing.expectEqual(2, node.catalog.height);
}

test "node rejection during late commitment verification leaves no change" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    const stamp = node.index.stamp;
    const balances = node.head.balances;
    const calls = disk.write_calls;
    const count = node.index.live;
    var candidate = reg2.*;
    candidate[69] ^= 0x40;
    try testing.expectError(error.WrongCommitment, node.accept(&candidate, never));
    try testing.expect(node.index.stamp.same(stamp));
    try testing.expectEqual(balances, node.head.balances);
    try testing.expectEqual(calls, disk.write_calls);
    try testing.expectEqual(count, node.index.live);
    _ = try node.accept(reg2, never);
    try testing.expectEqual(2, node.catalog.height);
}

fn divergent(node: anytype, lease: branch.Lease, tag: u64) !void {
    const fork = try node.candidate(lease);
    const old = node.index.stamp;
    var buffer: [512]u8 = undefined;
    const bytes = try @import("regtest/root.zig").candidate(
        &fork.head,
        .{ .tag = tag, .nonce = 123 },
        &buffer,
    );
    try node.extend_fork(lease, bytes, never);
    assert(old.same(node.index.stamp));
    assert(node.catalog.height == node.head.chain.height);
}

test "competing branches cannot steal another lease or publish an equal-work replacement" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    _ = try node.accept(reg2, never);
    const stale = try node.open_fork(1, never);
    try divergent(&node, stale, 1);
    _ = try node.accept(reg3, never);
    try testing.expectError(error.StaleParent, node.select_fork(stale));
    const first = try node.open_fork(1, never);
    try testing.expectError(error.SameChain, node.extend_fork(first, reg2, never));
    const second = try node.open_fork(1, never);
    try testing.expectError(error.StaleLease, node.select_fork(first));
    const count = node.log.record_count();
    const old_stamp = node.index.stamp;
    try divergent(&node, second, 2);
    try testing.expectError(error.InsufficientWork, node.select_fork(second));
    try divergent(&node, second, 3);
    try testing.expectError(error.InsufficientWork, node.select_fork(second));
    try testing.expectEqual(count, node.log.record_count());
    try divergent(&node, second, 4);
    try testing.expect(node.index.stamp.same(old_stamp));
    try testing.expectEqual(2, try node.select_fork(second));
    try testing.expectError(error.StaleLease, node.select_fork(second));
    try testing.expectEqual(count + 4, node.log.record_count());
    const changed = node.catalog.tip();
    const balances = node.head.balances;
    disk.crash_drop_unflushed();
    try node.open(mem, &disk, .regtest, known_id, never);
    try testing.expectEqual(4, node.catalog.height);
    try testing.expectEqual(changed, node.catalog.tip());
    try testing.expectEqual(balances, node.head.balances);
}

test "branch switch sync failure leaves selected memory and durable parent unchanged" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    _ = try node.accept(reg2, never);
    const old = node.catalog.tip();
    const coins = node.index.live;
    for (0..3) |failed| {
        const lease = try node.open_fork(1, never);
        try divergent(&node, lease, 77);
        try divergent(&node, lease, 88);
        disk.fail_sync_countdown = @intCast(failed);
        try testing.expectError(error.IoError, node.select_fork(lease));
        try testing.expect(node.stopped);
        try testing.expectEqual(old, node.catalog.tip());
        try testing.expectEqual(coins, node.index.live);
        disk.crash_drop_unflushed();
        disk.clear_faults();
        try node.open(mem, &disk, .regtest, known_id, never);
        try testing.expectEqual(old, node.catalog.tip());
        try testing.expectEqual(coins, node.index.live);
    }
}

// Generated by stock zakurad with python3 -m tools.interop.stock --modern --mine 33 --export.
// Each block has a four-byte little-endian length. Use the independent last
// block hash to bind all parents. These fixtures use no wallet or live funds.
test "modern Regtest moves through NU8, rejects profile confusion and replays a fork" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [128 * 1024]u8 = undefined;
    var stable: [128 * 1024]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var chain: Trial = undefined;
    try chain.open_profile(mem, &disk, .regtest, known_id, never, true);
    var source = try c.Reader.init(@embedFile("../testdata/regtest/regtest-nu8.bin"));
    for (1..34) |height| {
        const raw = try source.take(try source.int(u32));
        const stats = try chain.accept(raw, never);
        try testing.expectEqual(height, chain.catalog.height);
        try testing.expectEqual(height < 25, stats.legacy_coinbase);
        try testing.expectEqual(if (height < 25) rules.Epoch.nu7 else .nu8, chain.head.epoch(
            @intCast(height),
        ));
        try testing.expectEqual(
            if (height < 25) height else height - 24,
            chain.head.tree.leaf_count,
        );
    }
    try testing.expectEqual(0, source.left());
    try testing.expectEqualStrings(
        "4729e6a1f09ef83440c9d74dbbd750191d8bbd3cd443267e7c1c7aa061ce4f0a",
        &c.display(chain.catalog.tip()),
    );
    const balances = chain.head.balances;
    disk.crash_drop_unflushed();
    try testing.expectError(
        error.NetworkMismatch,
        chain.open(mem, &disk, .regtest, known_id, never),
    );
    try chain.open_profile(mem, &disk, .regtest, known_id, never, true);
    try testing.expectEqual(balances, chain.head.balances);
    const lease = try chain.open_fork(23, never);
    const candidate = try chain.candidate(lease);
    const regtest = @import("regtest/root.zig");
    const assembly = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(assembly);
    var out: [512]u8 = undefined;
    for (24..35) |h| {
        const raw = try regtest.modern_candidate(
            &candidate.head,
            .{ .tag = h, .nonce = h + 18 },
            assembly,
            &out,
        );
        try chain.extend_fork(lease, raw, never);
    }
    try testing.expectEqual(10, try chain.select_fork(lease));
    const chosen = chain.catalog.tip();
    disk.crash_drop_unflushed();
    try chain.open_profile(mem, &disk, .regtest, known_id, never, true);
    try testing.expectEqual(34, chain.catalog.height);
    try testing.expectEqual(chosen, chain.catalog.tip());
    try testing.expectEqual(10, chain.head.tree.leaf_count);
}

test "modern Regtest authenticates shielded miner payouts on recovery" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var chain: Trial = undefined;
    try chain.open_profile(mem, &disk, .regtest, known_id, never, true);
    _ = try chain.accept(@embedFile("../testdata/regtest/modern-shielded-1.bin"), never);
    _ = try chain.accept(@embedFile("../testdata/regtest/modern-shielded-2.bin"), never);
    const notes = chain.head.notes.roots;
    const balances = chain.head.balances;
    try testing.expect(balances[4] > 0);
    disk.crash_drop_unflushed();
    try chain.open_profile(mem, &disk, .regtest, known_id, never, true);
    try testing.expectEqual(balances, chain.head.balances);
    try testing.expectEqual(notes, chain.head.notes.roots);
    try testing.expectEqual(2, chain.catalog.height);
}

fn expect_mapped(node: *const Trial, disk: *const journal.FaultStore) !void {
    assert(!node.stopped);
    assert(node.catalog.is_mapped());
    for (0..node.catalog.height + 1) |height| {
        const bytes = try node.catalog.at(@intCast(height));
        const start = node.memory.offsets[height] + journal.record_header_bytes;
        try testing.expect(bytes.ptr == disk.staged[start..].ptr);
        try testing.expect(start + bytes.len <= disk.durable_size);
        try testing.expectEqualSlices(u8, bytes, disk.durable[start..][0..bytes.len]);
        const parsed = try block.Parsed.parse(bytes, node.network);
        try testing.expectEqual(node.catalog.entries[height].hash, parsed.header.hash);
        try testing.expectEqual(height, node.catalog.height_of(parsed.header.hash).?);
    }
}

test "mapped bodies track only committed ancestry over selection, restart and rollback" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
    _ = try node.accept(reg1, never);
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    try expect_mapped(&node, &disk);
    const old = node.catalog.tip();
    const lease = try node.open_fork(1, never);
    try divergent(&node, lease, 91);
    try divergent(&node, lease, 92);
    try testing.expectError(error.InsufficientWork, node.select_fork(lease));
    try testing.expectEqual(old, node.catalog.tip());
    try divergent(&node, lease, 93);
    const fork = try node.candidate(lease);
    try testing.expect(fork.catalog.is_staged());
    try testing.expectEqual(3, fork.catalog.staged_count());
    try testing.expectEqual(2, try node.select_fork(lease));
    try testing.expect(node.catalog.height_of(old) == null);
    try expect_mapped(&node, &disk);
    const new = node.catalog.tip();
    disk.crash_drop_unflushed();
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
    try testing.expectEqual(new, node.catalog.tip());
    try expect_mapped(&node, &disk);
    try node.rollback(1, never);
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    try testing.expectEqual(old, node.catalog.tip());
    try testing.expect(node.catalog.height_of(new) == null);
    try expect_mapped(&node, &disk);
}

test "insufficient mapping fails before block or branch acknowledgement" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
    _ = try node.accept(reg1, never);
    const stop = node.log.committed_tail();
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, volatile_bytes[0..stop]);
    const tip = node.catalog.tip();
    const calls = disk.write_calls;
    try testing.expectError(error.BodyCapacity, node.accept(reg2, never));
    const lease = try node.open_fork(0, never);
    try divergent(&node, lease, 94);
    try divergent(&node, lease, 95);
    try testing.expectError(error.BodyCapacity, node.select_fork(lease));
    try testing.expectEqual(tip, node.catalog.tip());
    try testing.expectEqual(calls, disk.write_calls);
    try expect_mapped(&node, &disk);
}

test "a lease from a crashed owner cannot publish a different fork after recovery" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var host: Trial = undefined;
    try host.open(mem, &disk, .regtest, known_id, never);
    _ = try host.accept(reg1, never);
    const old = try host.open_fork(0, never);
    disk.fail_sync_countdown = 0;
    try testing.expectError(error.IoError, host.accept(reg2, never));
    disk.crash_drop_unflushed();
    disk.clear_faults();
    try host.open(mem, &disk, .regtest, @splat(2), never);
    const current = try host.open_fork(0, never);
    try testing.expectEqual(old.sequence, current.sequence);
    try testing.expect(old.parent.same(current.parent));
    try testing.expectError(error.StaleLease, host.extend_fork(old, reg2, never));
    try divergent(&host, current, 381);
    try divergent(&host, current, 382);
    const before = disk.write_calls;
    try testing.expectError(error.StaleLease, host.select_fork(old));
    try testing.expectEqual(before, disk.write_calls);
    try testing.expectEqual(1, try host.select_fork(current));
}

test "candidate from retained undo and full replay match across two branch switches" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var host: Trial = undefined;
    try host.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
    _ = try host.accept(reg1, never);
    _ = try host.accept(reg2, never);
    _ = try host.accept(reg3, never);
    const cached = try host.open_fork(1, never);
    try testing.expectEqual(1, host.fork_cache_hits);
    for (1..4) |i| try divergent(&host, cached, 100 + i);
    const c1 = try host.candidate(cached);
    const best = c1.catalog.tip();
    const balances = c1.head.balances;
    const live = c1.coins.live;
    // Eviction is normal after a compaction. Force that boundary without
    // changing any consensus state and derive exactly the same branch again.
    const bank = &mem.banks[host.side];
    bank.undo.reset();
    const replay = try host.open_fork(1, never);
    try testing.expectEqual(1, host.fork_replays);
    for (1..4) |i| try divergent(&host, replay, 100 + i);
    const c2 = try host.candidate(replay);
    try testing.expectEqual(best, c2.catalog.tip());
    try testing.expectEqual(balances, c2.head.balances);
    try testing.expectEqual(live, c2.coins.live);
    try testing.expectEqual(2, try host.select_fork(replay));
    try expect_mapped(&host, &disk);
    const again = try host.open_fork(0, never);
    try testing.expectEqual(2, host.fork_cache_hits);
    try testing.expectEqual(1, host.fork_replays);
    for (1..6) |i| try divergent(&host, again, 200 + i);
    try testing.expectEqual(4, try host.select_fork(again));
    try expect_mapped(&host, &disk);
    var storage: [small.index.cells]u32 = undefined;
    const fingerprint = @import("diagnostics/digest.zig").compute;
    const before = try fingerprint(&host, &storage);
    disk.crash_drop_unflushed();
    try host.open_mapped(mem, &disk, .regtest, @splat(2), never, false, &volatile_bytes);
    try testing.expectEqual(before, try fingerprint(&host, &storage));
    try expect_mapped(&host, &disk);
}

test "reserved index grows on ordinary append, branch replacement and full recovery" {
    const limits = Limits{
        .index = .{ .cells = 128, .changes = 16, .scripts = 8192, .added_scripts = 2048 },
        .reserved = true,
        .start_cells = 8,
        .blocks = 128,
        .bytes = 65536,
        .undo_writes = 128,
    };
    const Host = Node(*journal.FaultStore, limits);
    const mem = try testing.allocator.create(Host.Memory);
    defer testing.allocator.destroy(mem);
    const reserve = idx.Reservation;
    const stride = comptime reserve.size(limits.index);
    var banks: [3][stride]u8 align(reserve.alignment) = undefined;
    for (&banks) |*bank| @memset(bank, 0x5a);
    for (&mem.banks, 0..) |*bank, i| bank.index = reserve.bind(limits.index, &banks[i]);
    mem.compaction = reserve.bind(limits.index, &banks[2]);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var host: Host = undefined;
    try host.open(mem, &disk, .regtest, known_id, never);
    try testing.expectEqual(8, host.index.table.len);
    _ = try host.accept(reg1, never);
    try testing.expectEqual(16, host.index.table.len);
    _ = try host.accept(reg2, never);
    _ = try host.accept(reg3, never);
    const old = host.index.stamp;
    const lease = try host.open_fork(1, never);
    for (1..5) |i| try divergent(&host, lease, i + 1127);
    try testing.expectEqual(16, host.index.table.len);
    try testing.expect(old.same(host.index.stamp));
    const fork = try host.candidate(lease);
    try testing.expectEqual(32, fork.coins.table.len);
    try testing.expectEqual(2, try host.select_fork(lease));
    try testing.expectEqual(32, host.index.table.len);
    const hash = host.catalog.tip();
    var slots: [128]u32 = undefined;
    const digest = @import("diagnostics/digest.zig");
    const id = try digest.compute(&host, &slots);
    disk.crash_drop_unflushed();
    try host.open(mem, &disk, .regtest, @splat(22), never);
    try testing.expectEqual(5, host.catalog.height);
    try testing.expectEqual(hash, host.catalog.tip());
    try testing.expectEqual(32, host.index.table.len);
    try testing.expectEqual(id, try digest.compute(&host, &slots));
    for (&banks) |*bank| {
        // The unexposed prefix tail of each reserved table must stay untouched.
        const last = @sizeOf(@TypeOf(host.index.table[0])) * limits.index.cells - 1;
        try testing.expectEqual(0x5a, bank[last]);
    }
}

const OfflineSample = struct {
    records: []const []const u8,
    read: u32 = 0,
    base: u32 = 0,

    pub fn next(
        self: *OfflineSample,
        parent: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(parent.chain.height == self.base + self.read);
        assert(self.read <= self.records.len);
        if (self.read == self.records.len) return null;
        const raw = self.records[self.read];
        self.read += 1;
        if (raw.len == 0) return error.InjectedSourceFailure;
        @memcpy(scratch[0..raw.len], raw);
        return scratch[0..raw.len];
    }
};

test "offline group never confirms a partial prefix on source or late consensus error" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
    const before = node.index.stamp;
    const writes = disk.write_calls;
    const generation = node.log.generation();
    var slots: [small.index.cells]u32 = undefined;
    const digest = @import("diagnostics/digest.zig");
    const id = try digest.compute(&node, &slots);
    var bad = reg3.*;
    bad[69] ^= 0x40;
    var sample = OfflineSample{ .records = &.{ reg1, reg2, &bad } };
    try testing.expectError(error.InvalidGroupSize, node.append_offline(&sample, 0, never));
    try testing.expectError(error.InvalidGroupSize, node.append_offline(&sample, 161, never));
    try testing.expectEqual(0, sample.read);
    try testing.expectError(error.WrongCommitment, node.append_offline(&sample, 3, never));
    try testing.expectEqual(3, sample.read);
    try testing.expectEqual(id, try digest.compute(&node, &slots));
    try testing.expect(node.index.stamp.same(before));
    sample = .{ .records = &.{ reg1, reg2, "" } };
    try testing.expectError(error.InjectedSourceFailure, node.append_offline(&sample, 4, never));
    try testing.expectEqual(id, try digest.compute(&node, &slots));
    try testing.expectEqual(writes, disk.write_calls);
    try testing.expectEqual(generation, node.log.generation());
    try expect_mapped(&node, &disk);

    sample = .{ .records = &.{ reg1, reg2, reg3 } };
    try testing.expectEqual(3, try node.append_offline(&sample, 160, never));
    try testing.expectEqual(0, try node.append_offline(&sample, 160, never));
    try testing.expectEqual(generation + 1, node.log.generation());
    try testing.expectEqual(5, node.log.record_count());
    try expect_mapped(&node, &disk);
    const ok = try digest.compute(&node, &slots);
    const lease = try node.open_fork(1, never);
    try testing.expectError(error.ForkInProgress, node.append_offline(&sample, 2, never));
    try divergent(&node, lease, 37);
    disk.crash_drop_unflushed();
    try node.open_mapped(mem, &disk, .regtest, @splat(22), never, false, &volatile_bytes);
    try testing.expectEqual(ok, try digest.compute(&node, &slots));
    try expect_mapped(&node, &disk);
}

test "offline grouped mapping capacity, sync failures and rollback into a group" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    const stop = node.log.committed_tail() + 1024;
    try node.open_mapped(mem, &disk, .regtest, known_id, never, false, volatile_bytes[0..stop]);
    const calls = disk.write_calls;
    var sample = OfflineSample{ .records = &.{ reg1, reg2, reg3 } };
    try testing.expectError(error.BodyCapacity, node.append_offline(&sample, 3, never));
    try testing.expectEqual(calls, disk.write_calls);
    try testing.expectEqual(0, node.catalog.height);
    for (0..3) |stage| {
        try node.open_mapped(mem, &disk, .regtest, known_id, never, false, &volatile_bytes);
        sample.read = 0;
        disk.fail_sync_countdown = @intCast(stage);
        try testing.expectError(error.IoError, node.append_offline(&sample, 3, never));
        try testing.expect(node.stopped and node.log.is_poisoned());
        try testing.expectError(error.RecoveryRequired, node.append_offline(&sample, 3, never));
        disk.crash_drop_unflushed();
        disk.clear_faults();
        try node.open(mem, &disk, .regtest, known_id, never);
        try testing.expectEqual(0, node.catalog.height);
    }
    sample.read = 0;
    try testing.expectEqual(3, try node.append_offline(&sample, 3, never));
    const hash = node.catalog.tip();
    try node.rollback(1, never);
    sample = .{ .records = &.{ reg2, reg3 }, .base = 1 };
    try testing.expectEqual(2, try node.append_offline(&sample, 2, never));
    try testing.expectEqual(hash, node.catalog.tip());
    const lease = try node.open_fork(1, never);
    for (1..4) |i| try divergent(&node, lease, 19 + i);
    try testing.expectEqual(2, try node.select_fork(lease));
    const chosen = node.catalog.tip();
    disk.crash_drop_unflushed();
    try node.open_mapped(mem, &disk, .regtest, @splat(2), never, false, &volatile_bytes);
    try testing.expectEqual(4, node.catalog.height);
    try testing.expectEqual(chosen, node.catalog.tip());
    try expect_mapped(&node, &disk);
}

test "Regtest picks more work even at lower height and rejects the longer return fork" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    const genesis_work = node.head.chain.work;
    _ = try node.accept(reg1, never);
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    try testing.expectEqual(genesis_work + 3 * 17, node.head.chain.work);

    // Stock Zakura accepts this alternate target at height one on Regtest.
    var harder: [reg1.len]u8 = reg1.*;
    std.mem.writeInt(u32, harder[104..108], 0x1f07_ffff, .little);
    const lease = try node.open_fork(0, never);
    try node.extend_fork(lease, &harder, never);
    try testing.expectEqual(3, try node.select_fork(lease));
    try testing.expectEqual(1, node.catalog.height);
    try testing.expectEqual(genesis_work + 8192, node.head.chain.work);
    const tip = node.catalog.tip();
    const generation = node.log.generation();
    const back = try node.open_fork(0, never);
    try node.extend_fork(back, reg1, never);
    try node.extend_fork(back, reg2, never);
    try node.extend_fork(back, reg3, never);
    try testing.expectError(error.InsufficientWork, node.select_fork(back));
    try testing.expectEqual(generation, node.log.generation());
    try testing.expectEqual(tip, node.catalog.tip());

    disk.crash_drop_unflushed();
    try node.open(mem, &disk, .regtest, @splat(75), never);
    try testing.expectEqual(tip, node.catalog.tip());
    try testing.expectEqual(genesis_work + 8192, node.head.chain.work);
    try testing.expectEqualSlices(u8, &harder, try node.catalog.at(1));
}

test "Mainnet fast sync authenticates checkpoints, recovers, and blocks old forks" {
    const a = testing.allocator;
    const data = try std.fs.cwd().readFileAlloc(a, "fixtures/main-400.bin", c.max_block);
    defer a.free(data);
    var reader = try c.Reader.init(data);
    var bodies: [129][]const u8 = undefined;
    var parents: [128]c.Hash = undefined;
    var hashes: [128]c.Hash = undefined;
    for (&bodies, 0..) |*body, i| {
        body.* = try reader.take(try reader.int(u32));
        if (i < 128) {
            var hr = try c.Reader.init(body.*);
            const hdr = try block.Header.read(&hr, .mainnet);
            parents[i] = hdr.parent;
            hashes[i] = hdr.hash;
        }
    }
    const mem = try a.create(Trial.Memory);
    defer a.destroy(mem);
    const vbuf = try a.alloc(u8, 512 * 1024);
    defer a.free(vbuf);
    const sbuf = try a.alloc(u8, 512 * 1024);
    defer a.free(sbuf);
    var disk = journal.FaultStore.init(vbuf, sbuf);
    var node: Trial = undefined;
    try node.open_configured(mem, &disk, .mainnet, known_id, never, false, null, null, true);
    try testing.expect(node.fast_sync);
    try testing.expectEqual(@as(u32, 0), node.checkpoint_authenticated_until(0));
    try testing.expectEqual(
        @as(u32, 128),
        try node.authenticate_checkpoints(0, node.catalog.tip(), &parents, &hashes),
    );
    try testing.expectEqual(@as(u32, 128), node.checkpoint_authenticated_until(0));
    try testing.expectEqual(@as(u32, 128), node.checkpoint_authenticated_until(64));
    for (bodies) |raw| _ = try node.accept(raw, never);
    try testing.expectEqual(@as(u32, 129), node.catalog.height);
    const tip = node.catalog.tip();
    const roots = node.head.notes.roots;
    const balances = node.head.balances;
    try testing.expectError(error.CheckpointMismatch, node.open_fork(127, never));
    const lease = try node.open_fork(128, never);
    try testing.expect(node.cancel_fork(lease));

    // Reopen with fast sync and with full verify; both must recover identical state.
    try node.open_configured(mem, &disk, .mainnet, @splat(9), never, false, null, null, true);
    try testing.expectEqual(tip, node.catalog.tip());
    try testing.expectEqual(roots, node.head.notes.roots);
    try testing.expectEqual(balances, node.head.balances);
    try node.open(mem, &disk, .mainnet, @splat(10), never);
    try testing.expectEqual(tip, node.catalog.tip());
    try testing.expectEqual(roots, node.head.notes.roots);
    try testing.expectEqual(balances, node.head.balances);
}
