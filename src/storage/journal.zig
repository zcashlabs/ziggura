//! Crash-consistent append-only binary record journal for raw Zcash blocks and rollbacks.
//!
//! On-disk layout (all integers little-endian, every record aligned to `sector_bytes`):
//!   - `[0 .. 512)`: Superblock Slot 0 (padded to 4096 bytes)
//!   - `[4096 .. 4608)`: Superblock Slot 1 (padded to 4096 bytes)
//!   - `[8192 .. committed_tail)`: Sequential, parent-linked, BLAKE2b-256 checksummed records
//!
//! Commit protocol (two sync barriers per append or rollback):
//!   1. Write RecordHeader + Body + ZeroPadding + RecordSeal at `committed_tail`, then `sync()`.
//!   2. Write the alternating Superblock slot (`generation + 1`) committing the new tail, then
//!      `sync()`.
//!
//! For a branch switch (`replace`) or contiguous prefix extension (`append_group`), first
//! sync the intent record (`ZIGFORK1` on `.rollback` or `ZIGAPPD1` on `.extension`) with
//! the length and count of the group. Write and sync all staged blocks, then publish ONE
//! superblock generation. An interruption can expose only the old tip or the full group.
//!
//! Guarantees:
//!   - Confirmed interior and tail records are verified end-to-end on `open()`. Any checksum,
//!     seal, padding, sequence, offset, network, journal-id, or parent/ancestor mismatch stops
//!     recovery with an explicit error (no silent data loss).
//!   - Uncommitted/unsealed tail writes past `committed_tail` (including torn writes before,
//!     during, or after the record seal and reordered sector durability) are truncated cleanly
//!     back to `committed_tail` on `open()`.
//!   - Any failed write or sync poisons the writer handle (`error.Poisoned`) until reopened
//!     with full verification checks.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const store_mod = @import("journal_store.zig");

pub const StoreError = store_mod.StoreError;
pub const FileStore = store_mod.FileStore;
pub const FaultStore = store_mod.FaultStore;
pub const sector_bytes: u32 = store_mod.sector_bytes;

pub const format_version: u32 = 1;
pub const superblock_slot_bytes: u32 = 4096;
pub const superblock_bytes: u32 = 512;
pub const records_start_offset: u64 = 2 * @as(u64, superblock_slot_bytes);
pub const record_header_bytes: u32 = 256;
pub const record_seal_bytes: u32 = 64;
pub const max_body_bytes: u32 = c.max_block;
pub const max_record_bytes: u32 = record_total_bytes(max_body_bytes);
pub const max_records: u64 = 16_000_000;
pub const replacement_max: u32 = 160;
pub const Replacement = struct { hash: Hash, body: []const u8 };
const intent_bytes: u32 = 24;
const fork_intent_magic = [8]u8{ 'Z', 'I', 'G', 'F', 'O', 'R', 'K', '1' };
const append_intent_magic = [8]u8{ 'Z', 'I', 'G', 'A', 'P', 'P', 'D', '1' };

const Intent = struct {
    count: u32,
    end: u64,

    fn from_blocks(start: u64, blocks: []const Replacement) Error!Intent {
        if (blocks.len == 0 or blocks.len > replacement_max) return error.InvalidRollback;
        var end = std.math.add(u64, start, record_total_bytes(intent_bytes)) catch
            return error.OffsetOverflow;
        for (blocks) |item| {
            if (item.body.len == 0 or item.body.len > max_body_bytes) return error.BodyTooLarge;
            const size = record_total_bytes(@intCast(item.body.len));
            end = std.math.add(u64, end, size) catch return error.OffsetOverflow;
        }
        assert(end % sector_bytes == 0);
        assert(end > start);
        return .{ .count = @intCast(blocks.len), .end = end };
    }

    fn encode(self: Intent, magic: *const [8]u8) [intent_bytes]u8 {
        assert(self.count >= 1 and self.count <= replacement_max);
        assert(self.end % sector_bytes == 0);
        var bytes: [intent_bytes]u8 = @splat(0);
        @memcpy(bytes[0..8], magic);
        std.mem.writeInt(u32, bytes[8..12], self.count, .little);
        std.mem.writeInt(u64, bytes[16..24], self.end, .little);
        return bytes;
    }

    fn decode(
        start: u64,
        expected_magic: *const [8]u8,
        bytes: *const [intent_bytes]u8,
    ) Error!Intent {
        if (!std.mem.eql(u8, bytes[0..8], expected_magic)) return error.CorruptRecord;
        if (std.mem.readInt(u32, bytes[12..16], .little) != 0) return error.CorruptRecord;
        const count = std.mem.readInt(u32, bytes[8..12], .little);
        const end = std.mem.readInt(u64, bytes[16..24], .little);
        if (count < 1 or count > replacement_max or end <= start) return error.CorruptRecord;
        if (end % sector_bytes != 0) return error.CorruptRecord;
        const prefix = record_total_bytes(intent_bytes);
        if (end - start < prefix + @as(u64, count) * sector_bytes) return error.CorruptRecord;
        if (end - start > prefix + @as(u64, count) * max_record_bytes) return error.CorruptRecord;
        assert(end > start);
        assert(end >= records_start_offset);
        return .{ .count = count, .end = end };
    }
};

fn intent_magic(kind: RecordKind) *const [8]u8 {
    assert(kind == .rollback or kind == .extension);
    const magic: *const [8]u8 = switch (kind) {
        .rollback => &fork_intent_magic,
        .extension => &append_intent_magic,
        .block => unreachable,
    };
    assert(magic.len == 8);
    return magic;
}

fn is_group_intent(kind: RecordKind, body_bytes: u32) bool {
    const is_intent = switch (kind) {
        .block => false,
        .rollback => body_bytes == intent_bytes,
        .extension => blk: {
            assert(body_bytes == intent_bytes);
            break :blk true;
        },
    };
    assert(!is_intent or body_bytes == intent_bytes);
    return is_intent;
}

pub const Hash = c.Hash;
pub const zero_hash: Hash = c.zero;
pub const JournalId = [16]u8;

const superblock_magic = [8]u8{ 'Z', 'K', 'R', 'J', 'R', 'N', '0', '1' };
const record_magic = [8]u8{ 'Z', 'K', 'R', 'R', 'E', 'C', '0', '1' };
const seal_magic = [8]u8{ 'Z', 'K', 'R', 'S', 'E', 'L', '0', '1' };

const personal_superblock: [16]u8 = "ZakuraJrnSup0001".*;
const personal_header: [16]u8 = "ZakuraJrnHdr0001".*;
const personal_body: [16]u8 = "ZakuraJrnBdy0001".*;
const personal_seal: [16]u8 = "ZakuraJrnSel0001".*;
const stream_chunk_bytes: u32 = 4096;

/// Explicit Zcash network identity persisted in the superblock and every record header.
pub const Network = enum(u32) {
    mainnet = 0x6427e924,
    testnet = 0xbff91afa,
    regtest = 0x5f3fe8aa,
    // Same wire magic and genesis, different rules. Refuse a different profile.
    modern = 0x38554e52,
};

/// Record payload kind. Zero is reserved invalid so unwritten sectors never parse.
pub const RecordKind = enum(u8) {
    block = 1,
    rollback = 2,
    extension = 3,
};

/// Active canonical chain tip tracked by the journal.
pub const Tip = struct {
    has_genesis: bool = false,
    height: u32 = 0,
    hash: Hash = zero_hash,
    block_offset: u64 = 0,
};

/// Verified metadata of a single committed record.
pub const RecordMeta = struct {
    kind: RecordKind,
    seq: u64,
    offset: u64,
    total_bytes: u32,
    height: u32,
    body_bytes: u32,
    hash: Hash,
    parent: Hash,
    parent_offset: u64,
    target_offset: u64,
    prev_seal_digest: Hash,
    body_digest: Hash,
    seal_digest: Hash,
};

/// Verified record metadata paired with raw body slice backed by caller scratch memory.
pub const RecordView = struct {
    meta: RecordMeta,
    body: []const u8,
};

/// Required options for initializing a brand-new empty journal.
pub const InitOptions = struct {
    network: Network,
    journal_id: JournalId,
};

/// Verification options for opening an existing journal.
pub const OpenOptions = struct {
    network: Network,
    expected_journal_id: ?JournalId = null,
    min_generation: u64 = 0,
};

/// Pull cursor for sequential replay over committed records without heap allocation.
pub const ScanCursor = struct {
    next_offset: u64,
    next_seq: u64,
    expected_prev_seal: Hash,
    records_end: u64,
    records_total: u64,
};

pub const Error = StoreError || error{
    AlreadyInitialized,
    Poisoned,
    InvalidFormat,
    WrongFile,
    NetworkMismatch,
    CorruptSuperblock,
    StaleGeneration,
    TruncatedConfirmedLog,
    CorruptHeader,
    CorruptSeal,
    CorruptRecord,
    CorruptTail,
    ChecksumMismatch,
    SuperblockMismatch,
    InvalidGenesis,
    ParentMismatch,
    HeightMismatch,
    HeightOverflow,
    InvalidRollback,
    UnknownAncestor,
    EmptyJournal,
    BodyTooLarge,
    BufferTooSmall,
    JournalFull,
    OffsetOverflow,
    UnexpectedEof,
};

pub const FileJournal = Journal(FileStore);
pub const FaultJournal = Journal(*FaultStore);

comptime {
    assert(superblock_slot_bytes == 4096);
    assert(superblock_slot_bytes % sector_bytes == 0);
    assert(superblock_bytes == sector_bytes);
    assert(records_start_offset == 8192);
    assert(records_start_offset % superblock_slot_bytes == 0);
    assert(record_header_bytes == 256);
    assert(record_seal_bytes == 64);
    assert(record_header_bytes + record_seal_bytes <= sector_bytes);
    assert(max_body_bytes == 2_000_000);
    assert(max_record_bytes == 2_000_384);
    assert(max_record_bytes % sector_bytes == 0);
    assert(stream_chunk_bytes % sector_bytes == 0);
    assert(@intFromEnum(RecordKind.block) == 1);
    assert(@intFromEnum(RecordKind.rollback) == 2);
    assert(@intFromEnum(RecordKind.extension) == 3);
}

/// Computes the padded on-disk byte length of a record. Caller must ensure
/// `body_bytes <= max_body_bytes`.
pub fn record_total_bytes(body_bytes: u32) u32 {
    assert(body_bytes <= max_body_bytes);
    const raw: u32 = record_header_bytes + body_bytes + record_seal_bytes;
    const rem: u32 = raw % sector_bytes;
    const total: u32 = if (rem == 0) raw else raw + (sector_bytes - rem);
    assert(total >= sector_bytes);
    assert(total % sector_bytes == 0);
    return total;
}

/// Computes the zero-padding byte count between body and seal for a given `body_bytes`.
pub fn record_pad_bytes(body_bytes: u32) u32 {
    assert(body_bytes <= max_body_bytes);
    const total = record_total_bytes(body_bytes);
    const pad = total - record_header_bytes - body_bytes - record_seal_bytes;
    assert(pad < sector_bytes);
    return pad;
}

/// Single-writer crash-consistent append-only journal parameterized by fixed-offset `Store`.
pub fn Journal(comptime Store: type) type {
    return struct {
        store: Store,
        net: Network,
        id: JournalId,
        gen: u64,
        count: u64,
        tail_offset: u64,
        active_tip: Tip,
        last_seal: Hash,
        recovered_bytes: u64,
        poisoned: bool,
        staging: bool = false,

        const Self = @This();

        /// Initializes a brand-new empty journal on an empty store (`size == 0`) and syncs.
        pub fn init(store: Store, options: InitOptions) Error!Self {
            var self: Self = .{
                .store = store,
                .net = options.network,
                .id = options.journal_id,
                .gen = 1,
                .count = 0,
                .tail_offset = records_start_offset,
                .active_tip = .{},
                .last_seal = zero_hash,
                .recovered_bytes = 0,
                .poisoned = false,
            };
            const existing = try self.store.size();
            if (existing != 0) return error.AlreadyInitialized;

            const super = self.current_superblock();
            var slot_zero: [superblock_bytes]u8 = undefined;
            encode_superblock(&super, &slot_zero);

            const pad_slot_zero = superblock_slot_bytes - superblock_bytes;
            var zero_chunk: [stream_chunk_bytes]u8 = @splat(0);
            try self.write_all(0, &slot_zero);
            try self.write_all(superblock_bytes, zero_chunk[0..pad_slot_zero]);
            try self.write_all(superblock_slot_bytes, &zero_chunk);
            try self.store.sync();
            self.assert_invariants();
            return self;
        }

        /// Opens an existing journal, verifies superblock slots, replays and validates every
        /// confirmed record up to `committed_tail`, and recovers any uncommitted tail bytes.
        pub fn open(store: Store, options: OpenOptions) Error!Self {
            var self: Self = .{
                .store = store,
                .net = options.network,
                .id = @splat(0),
                .gen = 1,
                .count = 0,
                .tail_offset = records_start_offset,
                .active_tip = .{},
                .last_seal = zero_hash,
                .recovered_bytes = 0,
                .poisoned = false,
            };
            const file_size = try self.store.size();
            if (file_size < records_start_offset) return error.InvalidFormat;

            const active = try self.load_and_select_superblock(options);
            if (file_size < active.committed_tail) return error.TruncatedConfirmedLog;

            self.net = active.network;
            self.id = active.journal_id;
            self.gen = active.generation;
            self.count = active.record_count;
            self.tail_offset = active.committed_tail;
            self.active_tip = active.tip;
            self.last_seal = active.last_seal_digest;

            try self.verify_confirmed_log();
            if (file_size > self.tail_offset) {
                self.recovered_bytes = try self.inspect_and_recover_tail(file_size);
            }
            self.assert_invariants();
            return self;
        }

        /// Appends a raw block record and syncs both record and superblock before returning.
        /// Record 0 must be genesis (`height == 0`, `parent == zero_hash`). Any write or sync
        /// failure poisons this handle until reopened with `open()`.
        pub fn append(
            self: *Self,
            height: u32,
            hash: Hash,
            parent: Hash,
            body: []const u8,
        ) Error!RecordMeta {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (body.len > max_body_bytes) return error.BodyTooLarge;
            if (self.count >= max_records) return error.JournalFull;

            var parent_offset: u64 = 0;
            if (!self.active_tip.has_genesis) {
                if (height != 0) return error.InvalidGenesis;
                if (!std.mem.eql(u8, &parent, &zero_hash)) return error.ParentMismatch;
            } else {
                const expected_height = std.math.add(u32, self.active_tip.height, 1) catch {
                    return error.HeightOverflow;
                };
                if (height != expected_height) return error.HeightMismatch;
                if (!std.mem.eql(u8, &parent, &self.active_tip.hash)) {
                    return error.ParentMismatch;
                }
                parent_offset = self.active_tip.block_offset;
            }

            const new_tip: Tip = .{
                .has_genesis = true,
                .height = height,
                .hash = hash,
                .block_offset = self.tail_offset,
            };
            return self.commit_record(
                .block,
                height,
                hash,
                parent,
                parent_offset,
                0,
                body,
                new_tip,
            );
        }

        /// Rolls back the active chain tip to an existing strict ancestor by appending an
        /// immutable rollback record (never edits earlier records in place) and syncing.
        pub fn rollback(self: *Self, target_height: u32, target_hash: Hash) Error!RecordMeta {
            assert(!self.staging);
            assert(self.gen <= self.count + 1);
            return self.rewind(target_height, target_hash, &.{});
        }

        fn rewind(
            self: *Self,
            target_height: u32,
            target_hash: Hash,
            intent: []const u8,
        ) Error!RecordMeta {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (!self.active_tip.has_genesis) return error.EmptyJournal;
            if (self.count >= max_records) return error.JournalFull;
            if (target_height >= self.active_tip.height) return error.InvalidRollback;

            const ancestor_offset = try self.find_ancestor(
                self.active_tip,
                target_height,
                target_hash,
                null,
            );
            const new_tip: Tip = .{
                .has_genesis = true,
                .height = target_height,
                .hash = target_hash,
                .block_offset = ancestor_offset,
            };
            return self.commit_record(
                .rollback,
                target_height,
                target_hash,
                self.active_tip.hash,
                self.active_tip.block_offset,
                ancestor_offset,
                intent,
                new_tip,
            );
        }

        /// Write a verified replacement branch as one durable decision. During staging
        /// the original handle and both committed slots remain untouched.
        pub fn replace(
            self: *Self,
            height: u32,
            ancestor: Hash,
            blocks: []const Replacement,
        ) Error!void {
            assert(!self.staging);
            assert(self.gen <= self.count + 1);
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (!self.active_tip.has_genesis) return error.EmptyJournal;
            const intent = try Intent.from_blocks(self.tail_offset, blocks);
            if (self.count + 1 + blocks.len > max_records) return error.JournalFull;
            if (height >= self.active_tip.height) return error.InvalidRollback;
            if (height > std.math.maxInt(u32) - intent.count) return error.HeightOverflow;
            var draft = self.*;
            draft.staging = true;
            const bytes = intent.encode(&fork_intent_magic);
            _ = draft.rewind(height, ancestor, &bytes) catch |err| {
                self.poisoned = draft.poisoned;
                return err;
            };
            try self.finish_group(&draft, intent, blocks);
        }

        /// Durably extends the current tip with `blocks` (`1..=replacement_max`) as one
        /// atomic superblock decision using a synced `.extension` (`ZIGAPPD1`) intent.
        /// Requires existing genesis; shares exact on-disk layout with `replacement_offsets`.
        pub fn append_group(self: *Self, blocks: []const Replacement) Error!void {
            assert(!self.staging);
            assert(self.gen <= self.count + 1);
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (!self.active_tip.has_genesis) return error.EmptyJournal;
            const intent = try Intent.from_blocks(self.tail_offset, blocks);
            if (self.count + 1 + blocks.len > max_records) return error.JournalFull;
            const base_height = self.active_tip.height;
            if (base_height > std.math.maxInt(u32) - intent.count) return error.HeightOverflow;
            var draft = self.*;
            draft.staging = true;
            const bytes = intent.encode(&append_intent_magic);
            _ = draft.commit_record(
                .extension,
                base_height,
                draft.active_tip.hash,
                draft.active_tip.hash,
                draft.active_tip.block_offset,
                draft.active_tip.block_offset,
                &bytes,
                draft.active_tip,
            ) catch |err| {
                self.poisoned = draft.poisoned;
                return err;
            };
            try self.finish_group(&draft, intent, blocks);
        }

        fn finish_group(
            self: *Self,
            draft: *Self,
            intent: Intent,
            blocks: []const Replacement,
        ) Error!void {
            assert(draft.staging);
            assert(draft.gen == self.gen);
            const base_height = draft.active_tip.height;
            errdefer self.poisoned = true;
            try draft.store.sync();
            for (blocks) |item| {
                const tip_before = draft.active_tip;
                _ = try draft.append(tip_before.height + 1, item.hash, tip_before.hash, item.body);
            }
            assert(draft.active_tip.height == base_height + intent.count);
            assert(draft.tail_offset == intent.end);
            assert(draft.gen == self.gen);
            try draft.store.sync();
            draft.gen += 1;
            draft.staging = false;
            const next = draft.current_superblock();
            var out: [superblock_bytes]u8 = undefined;
            encode_superblock(&next, &out);
            try draft.write_all(superblock_slot_offset(next.slot_index), &out);
            try draft.store.sync();
            draft.assert_invariants();
            self.* = draft.*;
        }

        fn read_intent(self: *Self, start: u64, kind: RecordKind, digest: Hash) Error!Intent {
            assert(start >= records_start_offset);
            assert(start % sector_bytes == 0);
            var bytes: [intent_bytes]u8 = undefined;
            try self.read_exact(start + record_header_bytes, &bytes);
            if (!std.mem.eql(u8, &digest, &compute_body_digest(&bytes))) {
                return error.ChecksumMismatch;
            }
            return Intent.decode(start, intent_magic(kind), &bytes);
        }

        /// Reads and fully verifies the committed record at `offset` into caller `scratch`.
        pub fn read_at(self: *Self, offset: u64, scratch: []u8) Error!RecordView {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (offset < records_start_offset or offset >= self.tail_offset) {
                return error.InvalidOffset;
            }
            if (offset % sector_bytes != 0) return error.InvalidOffset;

            const header = try self.read_verified_header(offset);
            const total = record_total_bytes(header.body_bytes);
            const end = std.math.add(u64, offset, total) catch return error.CorruptRecord;
            if (end > self.tail_offset) return error.TruncatedConfirmedLog;
            if (scratch.len < header.body_bytes) return error.BufferTooSmall;

            const body_slice = scratch[0..header.body_bytes];
            if (header.body_bytes > 0) {
                try self.read_exact(offset + record_header_bytes, body_slice);
            }
            const actual_body_digest = compute_body_digest(body_slice);
            if (!std.mem.eql(u8, &actual_body_digest, &header.body_digest)) {
                return error.ChecksumMismatch;
            }
            const seal_digest = try self.read_and_verify_seal(&header, true);
            return .{
                .meta = header.to_meta(seal_digest),
                .body = body_slice,
            };
        }

        /// Reads and verifies header and seal metadata at `offset` without a body scratch buffer.
        pub fn read_meta_at(self: *Self, offset: u64) Error!RecordMeta {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            if (offset < records_start_offset or offset >= self.tail_offset) {
                return error.InvalidOffset;
            }
            if (offset % sector_bytes != 0) return error.InvalidOffset;

            const header = try self.read_verified_header(offset);
            const total = record_total_bytes(header.body_bytes);
            const end = std.math.add(u64, offset, total) catch return error.CorruptRecord;
            if (end > self.tail_offset) return error.TruncatedConfirmedLog;
            const seal_digest = try self.read_and_verify_seal(&header, false);
            return header.to_meta(seal_digest);
        }

        /// Creates a sequential replay cursor positioned at record 0 for the current tail.
        pub fn scan_cursor(self: *const Self) Error!ScanCursor {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            return .{
                .next_offset = records_start_offset,
                .next_seq = 0,
                .expected_prev_seal = zero_hash,
                .records_end = self.tail_offset,
                .records_total = self.count,
            };
        }

        /// Advances `cursor` by one committed record, reading its body into `scratch`.
        /// Returns `null` once all records in the cursor's snapshot have been yielded.
        pub fn scan(self: *Self, cursor: *ScanCursor, scratch: []u8) Error!?RecordView {
            if (self.poisoned) return error.Poisoned;
            self.assert_invariants();
            assert(cursor.records_end <= self.tail_offset);
            assert(cursor.next_offset <= cursor.records_end);
            assert(cursor.next_seq <= cursor.records_total);

            if (cursor.next_seq == cursor.records_total) {
                if (cursor.next_offset != cursor.records_end) return error.CorruptRecord;
                return null;
            }
            if (cursor.next_offset == cursor.records_end) return error.TruncatedConfirmedLog;

            const view = try self.read_at(cursor.next_offset, scratch);
            if (view.meta.seq != cursor.next_seq) return error.CorruptHeader;
            if (!std.mem.eql(u8, &view.meta.prev_seal_digest, &cursor.expected_prev_seal)) {
                return error.CorruptRecord;
            }
            const next_offset = cursor.next_offset + view.meta.total_bytes;
            if (next_offset > cursor.records_end) return error.TruncatedConfirmedLog;

            cursor.next_offset = next_offset;
            cursor.next_seq += 1;
            cursor.expected_prev_seal = view.meta.seal_digest;
            return view;
        }

        pub fn tip(self: *const Self) Tip {
            assert(self.gen >= 1);
            assert(self.tail_offset >= records_start_offset);
            return self.active_tip;
        }

        pub fn is_poisoned(self: *const Self) bool {
            assert(self.gen >= 1);
            assert(self.tail_offset >= records_start_offset);
            return self.poisoned;
        }

        pub fn record_count(self: *const Self) u64 {
            assert(self.gen <= self.count + 1);
            assert(self.count <= max_records);
            return self.count;
        }

        pub fn committed_tail(self: *const Self) u64 {
            assert(self.tail_offset >= records_start_offset);
            assert(self.tail_offset % sector_bytes == 0);
            return self.tail_offset;
        }

        /// Derive the same record positions as replace() before making any
        /// durable change. Includes the preceding aligned rollback intent.
        pub fn replacement_offsets(
            self: *const Self,
            blocks: []const Replacement,
            out: *[replacement_max]u64,
        ) Error![]const u64 {
            const intent = try Intent.from_blocks(self.tail_offset, blocks);
            var position = self.tail_offset + record_total_bytes(intent_bytes);
            const offsets = out[0..blocks.len];
            for (blocks, offsets) |item, *offset| {
                offset.* = position + record_header_bytes;
                position += record_total_bytes(@intCast(item.body.len));
            }
            assert(position == intent.end);
            assert(offsets.len == intent.count);
            return offsets;
        }

        pub fn generation(self: *const Self) u64 {
            assert(self.gen >= 1);
            assert(self.gen <= self.count + 1);
            return self.gen;
        }

        pub fn journal_id(self: *const Self) JournalId {
            assert(self.gen >= 1);
            assert(self.tail_offset >= records_start_offset);
            return self.id;
        }

        pub fn network(self: *const Self) Network {
            assert(self.gen >= 1);
            assert(self.tail_offset >= records_start_offset);
            return self.net;
        }

        pub fn recovered_tail_bytes(self: *const Self) u64 {
            assert(self.gen >= 1);
            assert(self.tail_offset >= records_start_offset);
            return self.recovered_bytes;
        }

        fn assert_invariants(self: *const Self) void {
            assert(self.gen >= 1);
            assert(self.count <= max_records);
            assert(self.gen <= self.count + 1);
            assert(self.tail_offset >= records_start_offset);
            assert(self.tail_offset % sector_bytes == 0);
            assert(self.active_tip.has_genesis == (self.count > 0));
            if (!self.active_tip.has_genesis) {
                assert(self.tail_offset == records_start_offset);
                assert(self.active_tip.block_offset == 0);
                assert(self.active_tip.height == 0);
            } else {
                assert(self.active_tip.block_offset >= records_start_offset);
                assert(self.active_tip.block_offset < self.tail_offset);
                assert(self.active_tip.block_offset % sector_bytes == 0);
            }
        }

        fn current_superblock(self: *const Self) Superblock {
            assert(self.gen >= 1);
            assert(self.gen <= self.count + 1);
            return .{
                .network = self.net,
                .slot_index = superblock_slot_for_generation(self.gen),
                .journal_id = self.id,
                .generation = self.gen,
                .record_count = self.count,
                .committed_tail = self.tail_offset,
                .tip = self.active_tip,
                .last_seal_digest = self.last_seal,
            };
        }

        fn encode_next_superblock(
            self: *const Self,
            next_tail: u64,
            new_tip: Tip,
            seal_digest: Hash,
            out: *[superblock_bytes]u8,
        ) u32 {
            assert(next_tail > self.tail_offset);
            assert(next_tail % sector_bytes == 0);
            const next_gen = self.gen + 1;
            const next_slot = superblock_slot_for_generation(next_gen);
            const next_super: Superblock = .{
                .network = self.net,
                .slot_index = next_slot,
                .journal_id = self.id,
                .generation = next_gen,
                .record_count = self.count + 1,
                .committed_tail = next_tail,
                .tip = new_tip,
                .last_seal_digest = seal_digest,
            };
            encode_superblock(&next_super, out);
            return next_slot;
        }

        fn commit_record(
            self: *Self,
            kind: RecordKind,
            height: u32,
            hash: Hash,
            parent: Hash,
            parent_offset: u64,
            target_offset: u64,
            body: []const u8,
            new_tip: Tip,
        ) Error!RecordMeta {
            assert(!self.poisoned);
            assert(body.len <= max_body_bytes);
            if (kind == .rollback) assert(body.len == 0 or body.len == intent_bytes);
            if (kind == .extension) {
                assert(body.len == intent_bytes);
                assert(parent_offset == target_offset);
                assert(std.mem.eql(u8, &hash, &parent));
            }

            const body_len: u32 = @intCast(body.len);
            const next_tail = std.math.add(
                u64,
                self.tail_offset,
                record_total_bytes(body_len),
            ) catch return error.OffsetOverflow;
            const header = build_record_header(.{
                .kind = kind,
                .network = self.net,
                .journal_id = self.id,
                .seq = self.count,
                .record_offset = self.tail_offset,
                .parent_offset = parent_offset,
                .target_offset = target_offset,
                .height = height,
                .body_bytes = body_len,
                .hash = hash,
                .parent = parent,
                .prev_seal_digest = self.last_seal,
                .body_digest = compute_body_digest(body),
            });
            var seal_buf: [record_seal_bytes]u8 = undefined;
            const seal_digest = encode_record_seal(&header, &seal_buf);
            // Poison on uncertainty. A staged branch syncs once at the group boundary.
            errdefer self.poisoned = true;
            try self.write_record_bytes(&header, body, &seal_buf);
            if (!self.staging) {
                var out: [superblock_bytes]u8 = undefined;
                const slot = self.encode_next_superblock(next_tail, new_tip, seal_digest, &out);
                try self.store.sync();
                try self.write_all(superblock_slot_offset(slot), &out);
                try self.store.sync();
                self.gen += 1;
            }
            self.count += 1;
            self.tail_offset = next_tail;
            self.active_tip = new_tip;
            self.last_seal = seal_digest;
            self.assert_invariants();
            return header.to_meta(seal_digest);
        }

        fn write_record_bytes(
            self: *Self,
            header: *const RecordHeader,
            body: []const u8,
            seal_buf: *const [record_seal_bytes]u8,
        ) Error!void {
            assert(header.body_bytes == body.len);
            assert(header.record_offset % sector_bytes == 0);
            var header_buf: [record_header_bytes]u8 = undefined;
            encode_record_header(header, &header_buf);
            try self.write_all(header.record_offset, &header_buf);
            if (body.len > 0) {
                try self.write_all(header.record_offset + record_header_bytes, body);
            }

            const pad_len = record_pad_bytes(header.body_bytes);
            var tail_buf: [sector_bytes + record_seal_bytes]u8 = undefined;
            @memset(tail_buf[0..pad_len], 0);
            @memcpy(tail_buf[pad_len .. pad_len + record_seal_bytes], seal_buf);
            const tail_offset = header.record_offset + record_header_bytes + header.body_bytes;
            try self.write_all(tail_offset, tail_buf[0 .. pad_len + record_seal_bytes]);
        }

        fn load_and_select_superblock(self: *Self, options: OpenOptions) Error!Superblock {
            assert(superblock_slot_offset(0) == 0);
            assert(superblock_slot_offset(1) == superblock_slot_bytes);
            var raw0: [superblock_bytes]u8 = undefined;
            var raw1: [superblock_bytes]u8 = undefined;
            try self.read_exact(superblock_slot_offset(0), &raw0);
            try self.read_exact(superblock_slot_offset(1), &raw1);

            const active = try select_superblock(
                decode_superblock(&raw0, 0),
                decode_superblock(&raw1, 1),
            );
            if (active.network != options.network) return error.NetworkMismatch;
            if (options.expected_journal_id) |expected_id| {
                if (!std.mem.eql(u8, &active.journal_id, &expected_id)) return error.WrongFile;
            }
            if (active.generation < options.min_generation) return error.StaleGeneration;
            return active;
        }

        fn verify_confirmed_log(self: *Self) Error!void {
            assert(self.tail_offset >= records_start_offset);
            assert(self.count <= max_records);
            var offset: u64 = records_start_offset;
            var seq: u64 = 0;
            var prev_seal: Hash = zero_hash;
            var replay_tip: Tip = .{};
            var generations: u64 = 1;
            var group = Intent{ .count = 0, .end = 0 };

            for (0..max_records) |_| {
                if (offset == self.tail_offset) break;
                const meta = try self.verify_record_at_replay(
                    offset,
                    seq,
                    prev_seal,
                    &replay_tip,
                );
                if (group.count != 0) {
                    if (meta.kind != .block) return error.CorruptRecord;
                    group.count -= 1;
                    if (group.count == 0 and offset + meta.total_bytes != group.end) {
                        return error.CorruptRecord;
                    }
                } else {
                    generations += 1;
                    if (is_group_intent(meta.kind, meta.body_bytes)) {
                        group = try self.read_intent(offset, meta.kind, meta.body_digest);
                    }
                }
                offset += meta.total_bytes;
                seq += 1;
                prev_seal = meta.seal_digest;
            }
            if (offset != self.tail_offset) return error.CorruptRecord;
            if (group.count != 0 or generations != self.gen) return error.SuperblockMismatch;
            if (seq != self.count) return error.SuperblockMismatch;
            if (replay_tip.has_genesis != self.active_tip.has_genesis) {
                return error.SuperblockMismatch;
            }
            if (replay_tip.height != self.active_tip.height) return error.SuperblockMismatch;
            if (replay_tip.block_offset != self.active_tip.block_offset) {
                return error.SuperblockMismatch;
            }
            if (!std.mem.eql(u8, &replay_tip.hash, &self.active_tip.hash)) {
                return error.SuperblockMismatch;
            }
            if (!std.mem.eql(u8, &prev_seal, &self.last_seal)) return error.SuperblockMismatch;
        }

        fn verify_record_at_replay(
            self: *Self,
            offset: u64,
            expected_seq: u64,
            expected_prev_seal: Hash,
            replay_tip: *Tip,
        ) Error!RecordMeta {
            assert(offset >= records_start_offset);
            assert(offset % sector_bytes == 0);
            const header = try self.read_verified_header(offset);
            if (header.seq != expected_seq) return error.CorruptHeader;
            if (!std.mem.eql(u8, &header.prev_seal_digest, &expected_prev_seal)) {
                return error.CorruptRecord;
            }
            const total = record_total_bytes(header.body_bytes);
            const end = std.math.add(u64, offset, total) catch return error.CorruptRecord;
            if (end > self.tail_offset) return error.TruncatedConfirmedLog;

            try self.verify_body_streamed(
                offset + record_header_bytes,
                header.body_bytes,
                header.body_digest,
            );
            const seal_digest = try self.read_and_verify_seal(&header, true);
            try self.apply_replay_link(&header, offset, replay_tip);
            return header.to_meta(seal_digest);
        }

        fn apply_replay_link(
            self: *Self,
            header: *const RecordHeader,
            offset: u64,
            replay_tip: *Tip,
        ) Error!void {
            assert(header.record_offset == offset);
            assert(offset >= records_start_offset);
            if (header.seq == 0) {
                if (header.kind != .block or header.height != 0) return error.InvalidGenesis;
                if (!std.mem.eql(u8, &header.parent, &zero_hash)) return error.InvalidGenesis;
                if (header.parent_offset != 0) return error.InvalidGenesis;
                replay_tip.* = .{
                    .has_genesis = true,
                    .height = 0,
                    .hash = header.hash,
                    .block_offset = offset,
                };
                return;
            }
            if (!replay_tip.has_genesis) return error.InvalidGenesis;
            if (!std.mem.eql(u8, &header.parent, &replay_tip.hash)) return error.ParentMismatch;
            if (header.parent_offset != replay_tip.block_offset) return error.ParentMismatch;

            switch (header.kind) {
                .block => {
                    const expected_height = std.math.add(u32, replay_tip.height, 1) catch {
                        return error.HeightOverflow;
                    };
                    if (header.height != expected_height) return error.HeightMismatch;
                    replay_tip.* = .{
                        .has_genesis = true,
                        .height = header.height,
                        .hash = header.hash,
                        .block_offset = offset,
                    };
                },
                .rollback => {
                    if (header.height >= replay_tip.height) return error.InvalidRollback;
                    const verified_offset = try self.find_ancestor(
                        replay_tip.*,
                        header.height,
                        header.hash,
                        header.target_offset,
                    );
                    replay_tip.* = .{
                        .has_genesis = true,
                        .height = header.height,
                        .hash = header.hash,
                        .block_offset = verified_offset,
                    };
                },
                .extension => {
                    if (header.height != replay_tip.height) return error.HeightMismatch;
                    if (!std.mem.eql(u8, &header.hash, &replay_tip.hash)) {
                        return error.ParentMismatch;
                    }
                    if (header.target_offset != replay_tip.block_offset) {
                        return error.ParentMismatch;
                    }
                },
            }
        }

        fn inspect_and_recover_tail(self: *Self, file_size: u64) Error!u64 {
            assert(file_size > self.tail_offset);
            assert(self.tail_offset % sector_bytes == 0);
            const tail_len = file_size - self.tail_offset;

            if (tail_len >= record_header_bytes) {
                var raw_hdr: [record_header_bytes]u8 = undefined;
                try self.read_exact(self.tail_offset, &raw_hdr);
                if (decode_record_header(&raw_hdr)) |hdr| {
                    if (hdr.network == self.net and std.mem.eql(u8, &hdr.journal_id, &self.id)) {
                        if (hdr.seq != self.count or hdr.record_offset != self.tail_offset) {
                            return error.StaleGeneration;
                        }
                        if (!std.mem.eql(u8, &hdr.prev_seal_digest, &self.last_seal)) {
                            return error.StaleGeneration;
                        }
                        const rec_end = std.math.add(
                            u64,
                            self.tail_offset,
                            record_total_bytes(hdr.body_bytes),
                        ) catch return error.StaleGeneration;
                        if (file_size > rec_end) {
                            if (!is_group_intent(hdr.kind, hdr.body_bytes)) {
                                return error.StaleGeneration;
                            }
                            const intent = try self.read_intent(
                                self.tail_offset,
                                hdr.kind,
                                hdr.body_digest,
                            );
                            if (file_size > intent.end) return error.StaleGeneration;
                        }
                    } else if (tail_len > max_record_bytes) {
                        return error.CorruptTail;
                    }
                } else |_| {
                    if (tail_len > max_record_bytes) return error.CorruptTail;
                }
            }

            try self.store.truncate(self.tail_offset);
            try self.store.sync();
            return tail_len;
        }

        fn find_ancestor(
            self: *Self,
            start_tip: Tip,
            target_height: u32,
            target_hash: Hash,
            expected_target_offset: ?u64,
        ) Error!u64 {
            assert(start_tip.has_genesis);
            assert(target_height < start_tip.height);
            const hops: u32 = start_tip.height - target_height;
            if (hops > max_records) return error.UnknownAncestor;

            var cursor_offset: u64 = start_tip.block_offset;
            var expected_height: u32 = start_tip.height;
            var expected_hash: Hash = start_tip.hash;

            for (0..hops) |_| {
                const header = try self.read_verified_header(cursor_offset);
                if (header.kind != .block) return error.CorruptRecord;
                if (header.height != expected_height) return error.ParentMismatch;
                if (!std.mem.eql(u8, &header.hash, &expected_hash)) return error.ParentMismatch;
                if (header.parent_offset < records_start_offset or
                    header.parent_offset >= cursor_offset)
                {
                    return error.CorruptRecord;
                }
                cursor_offset = header.parent_offset;
                expected_hash = header.parent;
                expected_height -= 1;
            }
            assert(expected_height == target_height);

            const target_header = try self.read_verified_header(cursor_offset);
            if (target_header.kind != .block) return error.CorruptRecord;
            if (target_header.height != target_height) return error.ParentMismatch;
            if (!std.mem.eql(u8, &target_header.hash, &expected_hash)) {
                return error.ParentMismatch;
            }
            if (!std.mem.eql(u8, &target_header.hash, &target_hash)) return error.UnknownAncestor;
            if (expected_target_offset) |want_offset| {
                if (cursor_offset != want_offset) return error.UnknownAncestor;
            }
            _ = try self.read_and_verify_seal(&target_header, false);
            return cursor_offset;
        }

        fn read_verified_header(self: *Self, offset: u64) Error!RecordHeader {
            assert(offset >= records_start_offset);
            assert(offset % sector_bytes == 0);
            var raw: [record_header_bytes]u8 = undefined;
            try self.read_exact(offset, &raw);
            const header = try decode_record_header(&raw);
            if (header.network != self.net) return error.NetworkMismatch;
            if (!std.mem.eql(u8, &header.journal_id, &self.id)) return error.WrongFile;
            if (header.record_offset != offset) return error.CorruptHeader;
            return header;
        }

        fn read_and_verify_seal(
            self: *Self,
            header: *const RecordHeader,
            verify_pad: bool,
        ) Error!Hash {
            assert(header.body_bytes <= max_body_bytes);
            assert(header.record_offset % sector_bytes == 0);
            const pad_len = record_pad_bytes(header.body_bytes);
            const tail_start = header.record_offset + record_header_bytes + header.body_bytes;
            if (verify_pad and pad_len > 0) {
                var tail_buf: [sector_bytes + record_seal_bytes]u8 = undefined;
                const read_len = pad_len + record_seal_bytes;
                try self.read_exact(tail_start, tail_buf[0..read_len]);
                if (!is_all_zero(tail_buf[0..pad_len])) return error.CorruptRecord;
                return decode_record_seal(tail_buf[pad_len..][0..record_seal_bytes], header);
            }
            var seal_buf: [record_seal_bytes]u8 = undefined;
            try self.read_exact(tail_start + pad_len, &seal_buf);
            return decode_record_seal(&seal_buf, header);
        }

        fn verify_body_streamed(
            self: *Self,
            offset: u64,
            body_bytes: u32,
            expected_digest: Hash,
        ) Error!void {
            assert(body_bytes <= max_body_bytes);
            assert(offset >= records_start_offset + record_header_bytes);
            var hasher = c.hash_init(personal_body);
            var chunk: [stream_chunk_bytes]u8 = undefined;
            var done: u32 = 0;
            const max_chunks: u32 = (body_bytes / stream_chunk_bytes) + 1;
            for (0..max_chunks) |_| {
                if (done == body_bytes) break;
                const take: u32 = @min(body_bytes - done, stream_chunk_bytes);
                try self.read_exact(offset + done, chunk[0..take]);
                hasher.update(chunk[0..take]);
                done += take;
            }
            assert(done == body_bytes);
            var actual: Hash = undefined;
            hasher.final(&actual);
            if (!std.mem.eql(u8, &actual, &expected_digest)) return error.ChecksumMismatch;
        }

        fn read_exact(self: *Self, offset: u64, buffer: []u8) Error!void {
            assert(buffer.len <= max_record_bytes);
            var done: u32 = 0;
            const total: u32 = @intCast(buffer.len);
            for (0..total) |_| {
                if (done == total) break;
                const got = try self.store.read_at(offset + done, buffer[done..total]);
                if (got == 0) return error.UnexpectedEof;
                if (got > total - done) return error.IoError;
                done += got;
            }
            if (done != total) return error.IoError;
            assert(done == total);
        }

        fn write_all(self: *Self, offset: u64, data: []const u8) Error!void {
            assert(data.len <= max_record_bytes);
            var done: u32 = 0;
            const total: u32 = @intCast(data.len);
            for (0..total) |_| {
                if (done == total) break;
                const put = try self.store.write_at(offset + done, data[done..total]);
                if (put == 0) return error.IoError;
                if (put > total - done) return error.IoError;
                done += put;
            }
            if (done != total) return error.IoError;
            assert(done == total);
        }
    };
}

const Superblock = struct {
    network: Network,
    slot_index: u32,
    journal_id: JournalId,
    generation: u64,
    record_count: u64,
    committed_tail: u64,
    tip: Tip,
    last_seal_digest: Hash,
};

const SlotParse = union(enum) {
    valid: Superblock,
    bad_magic,
    corrupt,
};

const RecordHeader = struct {
    kind: RecordKind,
    network: Network,
    journal_id: JournalId,
    seq: u64,
    record_offset: u64,
    parent_offset: u64,
    target_offset: u64,
    height: u32,
    body_bytes: u32,
    hash: Hash,
    parent: Hash,
    prev_seal_digest: Hash,
    body_digest: Hash,
    header_digest: Hash,

    fn to_meta(self: *const RecordHeader, seal_digest: Hash) RecordMeta {
        assert(self.body_bytes <= max_body_bytes);
        assert(self.record_offset % sector_bytes == 0);
        return .{
            .kind = self.kind,
            .seq = self.seq,
            .offset = self.record_offset,
            .total_bytes = record_total_bytes(self.body_bytes),
            .height = self.height,
            .body_bytes = self.body_bytes,
            .hash = self.hash,
            .parent = self.parent,
            .parent_offset = self.parent_offset,
            .target_offset = self.target_offset,
            .prev_seal_digest = self.prev_seal_digest,
            .body_digest = self.body_digest,
            .seal_digest = seal_digest,
        };
    }
};

const HeaderInit = struct {
    kind: RecordKind,
    network: Network,
    journal_id: JournalId,
    seq: u64,
    record_offset: u64,
    parent_offset: u64,
    target_offset: u64,
    height: u32,
    body_bytes: u32,
    hash: Hash,
    parent: Hash,
    prev_seal_digest: Hash,
    body_digest: Hash,
};

fn superblock_slot_offset(slot_index: u32) u64 {
    assert(slot_index <= 1);
    const offset: u64 = @as(u64, slot_index) * superblock_slot_bytes;
    assert(offset < records_start_offset);
    return offset;
}

fn superblock_slot_for_generation(gen: u64) u32 {
    assert(gen >= 1);
    const slot: u32 = @intCast((gen - 1) & 1);
    assert(slot <= 1);
    return slot;
}

fn encode_superblock(sb: *const Superblock, out: *[superblock_bytes]u8) void {
    assert(sb.generation >= 1);
    assert(sb.generation <= sb.record_count + 1);
    assert(sb.slot_index == superblock_slot_for_generation(sb.generation));
    assert(sb.committed_tail >= records_start_offset);
    assert(sb.committed_tail % sector_bytes == 0);
    assert(sb.tip.has_genesis == (sb.record_count > 0));

    @memset(out, 0);
    @memcpy(out[0..8], &superblock_magic);
    std.mem.writeInt(u32, out[8..12], format_version, .little);
    std.mem.writeInt(u32, out[12..16], @intFromEnum(sb.network), .little);
    std.mem.writeInt(u32, out[16..20], sb.slot_index, .little);
    std.mem.writeInt(u32, out[20..24], 0, .little);
    @memcpy(out[24..40], &sb.journal_id);
    std.mem.writeInt(u64, out[40..48], sb.generation, .little);
    std.mem.writeInt(u64, out[48..56], sb.record_count, .little);
    std.mem.writeInt(u64, out[56..64], sb.committed_tail, .little);
    std.mem.writeInt(u64, out[64..72], sb.tip.block_offset, .little);
    std.mem.writeInt(u32, out[72..76], sb.tip.height, .little);
    std.mem.writeInt(u32, out[76..80], @intFromBool(sb.tip.has_genesis), .little);
    @memcpy(out[80..112], &sb.tip.hash);
    @memcpy(out[112..144], &sb.last_seal_digest);

    const checksum = c.digest(&personal_superblock, .{out[0..480]});
    @memcpy(out[480..512], &checksum);
}

fn decode_superblock(raw: *const [superblock_bytes]u8, expected_slot: u32) SlotParse {
    assert(expected_slot <= 1);
    if (!std.mem.eql(u8, raw[0..8], &superblock_magic)) return .bad_magic;

    const expected_checksum = c.digest(&personal_superblock, .{raw[0..480]});
    if (!std.mem.eql(u8, raw[480..512], &expected_checksum)) return .corrupt;

    const version = std.mem.readInt(u32, raw[8..12], .little);
    if (version != format_version) return .corrupt;
    const net = decode_network(std.mem.readInt(u32, raw[12..16], .little)) orelse return .corrupt;
    const slot_index = std.mem.readInt(u32, raw[16..20], .little);
    if (slot_index != expected_slot) return .corrupt;
    if (std.mem.readInt(u32, raw[20..24], .little) != 0) return .corrupt;
    if (!is_all_zero(raw[144..480])) return .corrupt;

    const gen = std.mem.readInt(u64, raw[40..48], .little);
    const count = std.mem.readInt(u64, raw[48..56], .little);
    const tail = std.mem.readInt(u64, raw[56..64], .little);
    const tip_offset = std.mem.readInt(u64, raw[64..72], .little);
    const tip_height = std.mem.readInt(u32, raw[72..76], .little);
    const has_genesis_raw = std.mem.readInt(u32, raw[76..80], .little);

    const sb: Superblock = .{
        .network = net,
        .slot_index = slot_index,
        .journal_id = raw[24..40].*,
        .generation = gen,
        .record_count = count,
        .committed_tail = tail,
        .tip = .{
            .has_genesis = has_genesis_raw == 1,
            .height = tip_height,
            .hash = raw[80..112].*,
            .block_offset = tip_offset,
        },
        .last_seal_digest = raw[112..144].*,
    };
    if (!validate_superblock_fields(&sb, has_genesis_raw)) return .corrupt;
    assert(sb.generation <= sb.record_count + 1);
    return .{ .valid = sb };
}

fn validate_superblock_fields(sb: *const Superblock, has_genesis_raw: u32) bool {
    assert(sb.slot_index <= 1);
    if (sb.generation == 0) return false;
    if (sb.record_count > max_records) return false;
    if (sb.generation > sb.record_count + 1) return false;
    if ((sb.generation == 1) != (sb.record_count == 0)) return false;
    if (superblock_slot_for_generation(sb.generation) != sb.slot_index) return false;
    if (sb.committed_tail < records_start_offset) return false;
    if (sb.committed_tail % sector_bytes != 0) return false;
    if (has_genesis_raw > 1) return false;

    if (sb.record_count == 0) {
        if (has_genesis_raw != 0) return false;
        if (sb.committed_tail != records_start_offset) return false;
        if (sb.tip.block_offset != 0 or sb.tip.height != 0) return false;
        if (!std.mem.eql(u8, &sb.tip.hash, &zero_hash)) return false;
        if (!std.mem.eql(u8, &sb.last_seal_digest, &zero_hash)) return false;
    } else {
        if (has_genesis_raw != 1) return false;
        if (sb.committed_tail <= records_start_offset) return false;
        if (sb.tip.block_offset < records_start_offset) return false;
        if (sb.tip.block_offset >= sb.committed_tail) return false;
        if (sb.tip.block_offset % sector_bytes != 0) return false;
    }
    assert(sb.tip.has_genesis == (sb.record_count > 0));
    return true;
}

fn select_superblock(slot0: SlotParse, slot1: SlotParse) Error!Superblock {
    switch (slot0) {
        .valid => |s0| switch (slot1) {
            .valid => |s1| {
                if (s0.network != s1.network) return error.CorruptSuperblock;
                if (!std.mem.eql(u8, &s0.journal_id, &s1.journal_id)) {
                    return error.CorruptSuperblock;
                }
                assert(s0.generation != s1.generation);
                const high = if (s0.generation > s1.generation) s0 else s1;
                const low = if (s0.generation > s1.generation) s1 else s0;
                if (high.generation != low.generation + 1) return error.StaleGeneration;
                if (high.committed_tail <= low.committed_tail) return error.CorruptSuperblock;
                if (high.record_count <= low.record_count) return error.CorruptSuperblock;
                return high;
            },
            else => {
                assert(s0.slot_index == 0);
                return s0;
            },
        },
        .bad_magic => switch (slot1) {
            .valid => |s1| {
                assert(s1.slot_index == 1);
                return s1;
            },
            .bad_magic => return error.InvalidFormat,
            .corrupt => return error.CorruptSuperblock,
        },
        .corrupt => switch (slot1) {
            .valid => |s1| {
                assert(s1.slot_index == 1);
                return s1;
            },
            else => return error.CorruptSuperblock,
        },
    }
}

fn build_record_header(init_args: HeaderInit) RecordHeader {
    assert(init_args.body_bytes <= max_body_bytes);
    assert(init_args.record_offset >= records_start_offset);
    assert(init_args.record_offset % sector_bytes == 0);

    var header: RecordHeader = .{
        .kind = init_args.kind,
        .network = init_args.network,
        .journal_id = init_args.journal_id,
        .seq = init_args.seq,
        .record_offset = init_args.record_offset,
        .parent_offset = init_args.parent_offset,
        .target_offset = init_args.target_offset,
        .height = init_args.height,
        .body_bytes = init_args.body_bytes,
        .hash = init_args.hash,
        .parent = init_args.parent,
        .prev_seal_digest = init_args.prev_seal_digest,
        .body_digest = init_args.body_digest,
        .header_digest = zero_hash,
    };
    var buf: [record_header_bytes]u8 = undefined;
    encode_record_header_body(&header, &buf);
    header.header_digest = c.digest(&personal_header, .{buf[0..224]});
    return header;
}

fn encode_record_header_body(header: *const RecordHeader, out: *[record_header_bytes]u8) void {
    assert(header.body_bytes <= max_body_bytes);
    assert(header.record_offset >= records_start_offset);
    assert(header.record_offset % sector_bytes == 0);
    if (header.kind == .rollback) {
        assert(header.body_bytes == 0 or header.body_bytes == intent_bytes);
    }
    if (header.kind == .extension) {
        assert(header.body_bytes == intent_bytes);
    }

    @memset(out, 0);
    @memcpy(out[0..8], &record_magic);
    out[8] = @intFromEnum(header.kind);
    std.mem.writeInt(u32, out[12..16], @intFromEnum(header.network), .little);
    @memcpy(out[16..32], &header.journal_id);
    std.mem.writeInt(u64, out[32..40], header.seq, .little);
    std.mem.writeInt(u64, out[40..48], header.record_offset, .little);
    std.mem.writeInt(u64, out[48..56], header.parent_offset, .little);
    std.mem.writeInt(u64, out[56..64], header.target_offset, .little);
    std.mem.writeInt(u32, out[64..68], header.height, .little);
    std.mem.writeInt(u32, out[68..72], header.body_bytes, .little);
    @memcpy(out[72..104], &header.hash);
    @memcpy(out[104..136], &header.parent);
    @memcpy(out[136..168], &header.prev_seal_digest);
    @memcpy(out[168..200], &header.body_digest);
}

fn encode_record_header(header: *const RecordHeader, out: *[record_header_bytes]u8) void {
    encode_record_header_body(header, out);
    const expected = c.digest(&personal_header, .{out[0..224]});
    assert(std.mem.eql(u8, &expected, &header.header_digest));
    @memcpy(out[224..256], &header.header_digest);
    assert(std.mem.eql(u8, out[0..8], &record_magic));
}

fn decode_record_header(raw: *const [record_header_bytes]u8) Error!RecordHeader {
    comptime assert(record_header_bytes == 256);
    if (!std.mem.eql(u8, raw[0..8], &record_magic)) return error.CorruptHeader;

    const expected_digest = c.digest(&personal_header, .{raw[0..224]});
    if (!std.mem.eql(u8, raw[224..256], &expected_digest)) return error.CorruptHeader;

    const kind = decode_kind(raw[8]) orelse return error.CorruptHeader;
    if (!is_all_zero(raw[9..12]) or !is_all_zero(raw[200..224])) return error.CorruptHeader;
    const net = decode_network(std.mem.readInt(u32, raw[12..16], .little)) orelse {
        return error.CorruptHeader;
    };

    const header: RecordHeader = .{
        .kind = kind,
        .network = net,
        .journal_id = raw[16..32].*,
        .seq = std.mem.readInt(u64, raw[32..40], .little),
        .record_offset = std.mem.readInt(u64, raw[40..48], .little),
        .parent_offset = std.mem.readInt(u64, raw[48..56], .little),
        .target_offset = std.mem.readInt(u64, raw[56..64], .little),
        .height = std.mem.readInt(u32, raw[64..68], .little),
        .body_bytes = std.mem.readInt(u32, raw[68..72], .little),
        .hash = raw[72..104].*,
        .parent = raw[104..136].*,
        .prev_seal_digest = raw[136..168].*,
        .body_digest = raw[168..200].*,
        .header_digest = raw[224..256].*,
    };
    try validate_record_header_fields(&header);
    assert(header.body_bytes <= max_body_bytes);
    return header;
}

fn validate_record_header_fields(header: *const RecordHeader) Error!void {
    if (header.body_bytes > max_body_bytes) return error.CorruptHeader;
    if (header.record_offset < records_start_offset) return error.CorruptHeader;
    if (header.record_offset % sector_bytes != 0) return error.CorruptHeader;

    switch (header.kind) {
        .block => {
            if (header.target_offset != 0) return error.CorruptRecord;
            if (header.seq == 0) {
                if (header.parent_offset != 0) return error.InvalidGenesis;
            } else {
                if (header.parent_offset < records_start_offset) return error.CorruptRecord;
                if (header.parent_offset >= header.record_offset) return error.CorruptRecord;
                if (header.parent_offset % sector_bytes != 0) return error.CorruptRecord;
            }
        },
        .rollback => {
            if (header.seq == 0) return error.InvalidGenesis;
            if (header.body_bytes != 0 and header.body_bytes != intent_bytes) {
                return error.CorruptRecord;
            }
            if (header.parent_offset < records_start_offset) return error.CorruptRecord;
            if (header.parent_offset >= header.record_offset) return error.CorruptRecord;
            if (header.parent_offset % sector_bytes != 0) return error.CorruptRecord;
            if (header.target_offset < records_start_offset) return error.CorruptRecord;
            if (header.target_offset >= header.record_offset) return error.CorruptRecord;
            if (header.target_offset % sector_bytes != 0) return error.CorruptRecord;
        },
        .extension => {
            if (header.seq == 0) return error.InvalidGenesis;
            if (header.body_bytes != intent_bytes) return error.CorruptRecord;
            if (header.parent_offset < records_start_offset) return error.CorruptRecord;
            if (header.parent_offset >= header.record_offset) return error.CorruptRecord;
            if (header.parent_offset % sector_bytes != 0) return error.CorruptRecord;
            if (header.target_offset != header.parent_offset) return error.CorruptRecord;
            if (!std.mem.eql(u8, &header.hash, &header.parent)) return error.CorruptRecord;
        },
    }
    assert(header.record_offset >= records_start_offset);
    assert(header.record_offset % sector_bytes == 0);
}

fn encode_record_seal(header: *const RecordHeader, out: *[record_seal_bytes]u8) Hash {
    assert(header.body_bytes <= max_body_bytes);
    assert(header.record_offset % sector_bytes == 0);
    const total = record_total_bytes(header.body_bytes);

    @memset(out, 0);
    @memcpy(out[0..8], &seal_magic);
    std.mem.writeInt(u64, out[8..16], header.seq, .little);
    std.mem.writeInt(u64, out[16..24], header.record_offset, .little);
    std.mem.writeInt(u32, out[24..28], total, .little);
    std.mem.writeInt(u32, out[28..32], 0, .little);

    const seal_digest = c.digest(&personal_seal, .{
        out[0..32],
        &header.header_digest,
        &header.body_digest,
    });
    @memcpy(out[32..64], &seal_digest);
    return seal_digest;
}

fn decode_record_seal(raw: *const [record_seal_bytes]u8, header: *const RecordHeader) Error!Hash {
    assert(header.body_bytes <= max_body_bytes);
    if (!std.mem.eql(u8, raw[0..8], &seal_magic)) return error.CorruptSeal;
    if (std.mem.readInt(u64, raw[8..16], .little) != header.seq) return error.CorruptSeal;
    if (std.mem.readInt(u64, raw[16..24], .little) != header.record_offset) {
        return error.CorruptSeal;
    }
    const total = record_total_bytes(header.body_bytes);
    if (std.mem.readInt(u32, raw[24..28], .little) != total) return error.CorruptSeal;
    if (std.mem.readInt(u32, raw[28..32], .little) != 0) return error.CorruptSeal;

    const expected = c.digest(&personal_seal, .{
        raw[0..32],
        &header.header_digest,
        &header.body_digest,
    });
    if (!std.mem.eql(u8, raw[32..64], &expected)) return error.CorruptSeal;
    assert(total >= sector_bytes);
    assert(total % sector_bytes == 0);
    return expected;
}

fn compute_body_digest(body: []const u8) Hash {
    assert(body.len <= max_body_bytes);
    const result = c.digest(&personal_body, .{body});
    assert(result.len == @sizeOf(Hash));
    return result;
}

fn is_all_zero(bytes: []const u8) bool {
    assert(bytes.len <= max_record_bytes);
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    assert(bytes.len == 0 or bytes[0] == 0);
    return true;
}

fn decode_network(raw: u32) ?Network {
    comptime assert(@sizeOf(Network) == @sizeOf(u32));
    const result: ?Network = switch (raw) {
        @intFromEnum(Network.mainnet) => .mainnet,
        @intFromEnum(Network.testnet) => .testnet,
        @intFromEnum(Network.regtest) => .regtest,
        @intFromEnum(Network.modern) => .modern,
        else => null,
    };
    if (result) |net| assert(@intFromEnum(net) == raw);
    return result;
}

fn decode_kind(raw: u8) ?RecordKind {
    comptime assert(@sizeOf(RecordKind) == 1);
    const result: ?RecordKind = switch (raw) {
        @intFromEnum(RecordKind.block) => .block,
        @intFromEnum(RecordKind.rollback) => .rollback,
        @intFromEnum(RecordKind.extension) => .extension,
        else => null,
    };
    if (result) |kind| assert(@intFromEnum(kind) == raw);
    return result;
}

// ============================================================================
// Tests: Known Answers, Boundaries, Fault Injection, Crash Recovery & Property
// ============================================================================

test {
    _ = store_mod;
}

const RealBlock = struct {
    height: u32,
    hash: Hash,
    parent: Hash,
    raw: []const u8,
};

fn parse_real_block(raw: []const u8, height: u32, is_regtest: bool) RealBlock {
    const header_len: usize = if (is_regtest) 177 else 1487;
    assert(raw.len >= header_len);
    const hash = c.sha256d(raw[0..header_len]);
    const parent: Hash = raw[4..36].*;
    return .{
        .height = height,
        .hash = hash,
        .parent = parent,
        .raw = raw,
    };
}

fn load_mainnet_blocks_0_to_9() [10]RealBlock {
    const raw_blocks = [10][]const u8{
        @embedFile("../testdata/mainnet/main-0.bin"),
        @embedFile("../testdata/mainnet/main-1.bin"),
        @embedFile("../testdata/mainnet/main-2.bin"),
        @embedFile("../testdata/mainnet/main-3.bin"),
        @embedFile("../testdata/mainnet/main-4.bin"),
        @embedFile("../testdata/mainnet/main-5.bin"),
        @embedFile("../testdata/mainnet/main-6.bin"),
        @embedFile("../testdata/mainnet/main-7.bin"),
        @embedFile("../testdata/mainnet/main-8.bin"),
        @embedFile("../testdata/mainnet/main-9.bin"),
    };
    var blocks: [10]RealBlock = undefined;
    for (raw_blocks, 0..) |raw, i| {
        blocks[i] = parse_real_block(raw, @intCast(i), false);
    }
    return blocks;
}

fn make_synthetic_hash(tag: u32, fork: u32) Hash {
    var input: [8]u8 = undefined;
    std.mem.writeInt(u32, input[0..4], tag, .little);
    std.mem.writeInt(u32, input[4..8], fork, .little);
    return c.sha256d(&input);
}

test "known answer: real mainnet blocks 0-9 round-trip in FileJournal and FaultJournal" {
    const blocks = load_mainnet_blocks_0_to_9();
    const expected_genesis = try c.parse_hash(
        "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
    );
    try std.testing.expectEqual(expected_genesis, blocks[0].hash);
    try std.testing.expectEqual(zero_hash, blocks[0].parent);
    for (1..10) |i| {
        try std.testing.expectEqual(blocks[i - 1].hash, blocks[i].parent);
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const id: JournalId = "main-0-9-test-id".*;

    var offsets: [10]u64 = undefined;
    {
        const file = try tmp.dir.createFile("main.jrn", .{ .read = true, .truncate = true });
        defer file.close();
        var j = try FileJournal.init(FileStore.init(file), .{
            .network = .mainnet,
            .journal_id = id,
        });
        for (blocks, 0..) |blk, i| {
            const meta = try j.append(blk.height, blk.hash, blk.parent, blk.raw);
            offsets[i] = meta.offset;
            try std.testing.expectEqual(@as(u64, i), meta.seq);
            try std.testing.expectEqual(blk.height, j.tip().height);
            try std.testing.expectEqual(blk.hash, j.tip().hash);
        }
        try std.testing.expectEqual(@as(u64, 10), j.record_count());
        try std.testing.expectEqual(@as(u64, 11), j.generation());
    }

    {
        const file = try tmp.dir.openFile("main.jrn", .{ .mode = .read_write });
        defer file.close();
        var j = try FileJournal.open(FileStore.init(file), .{
            .network = .mainnet,
            .expected_journal_id = id,
            .min_generation = 11,
        });
        try std.testing.expectEqual(@as(u64, 10), j.record_count());
        try std.testing.expectEqual(blocks[9].hash, j.tip().hash);

        var scratch: [4096]u8 = undefined;
        for (blocks, 0..) |blk, i| {
            const view = try j.read_at(offsets[i], &scratch);
            try std.testing.expectEqual(RecordKind.block, view.meta.kind);
            try std.testing.expectEqual(blk.height, view.meta.height);
            try std.testing.expectEqual(blk.hash, view.meta.hash);
            try std.testing.expectEqualSlices(u8, blk.raw, view.body);
        }

        var cursor = try j.scan_cursor();
        var seen: usize = 0;
        while (try j.scan(&cursor, &scratch)) |view| {
            try std.testing.expectEqual(blocks[seen].hash, view.meta.hash);
            try std.testing.expectEqualSlices(u8, blocks[seen].raw, view.body);
            seen += 1;
        }
        try std.testing.expectEqual(@as(usize, 10), seen);
    }

    // Verify testnet and regtest genesis blocks bind strictly to their own networks.
    const alt_cases = .{
        .{ Network.testnet, parse_real_block(@embedFile(
            "../testdata/testnet/test-0.bin",
        ), 0, false) },
        .{ Network.regtest, parse_real_block(@embedFile(
            "../testdata/regtest/regtest-0.bin",
        ), 0, true) },
    };
    inline for (alt_cases) |case| {
        var staged: [16 * 1024]u8 = undefined;
        var durable: [16 * 1024]u8 = undefined;
        var store = FaultStore.init(&staged, &durable);
        var j = try FaultJournal.init(&store, .{ .network = case[0], .journal_id = id });
        _ = try j.append(0, case[1].hash, case[1].parent, case[1].raw);
        try std.testing.expectError(error.NetworkMismatch, FaultJournal.open(&store, .{
            .network = .mainnet,
        }));
        var reopened = try FaultJournal.open(&store, .{ .network = case[0] });
        try std.testing.expectEqual(case[1].hash, reopened.tip().hash);
    }
}

test "body size boundaries: 0, 192, 193, 2_000_000 accepted; 2_000_001 rejected cleanly" {
    const alloc = std.testing.allocator;
    const disk_bytes = 3 * 1024 * 1024;
    const staged = try alloc.alloc(u8, disk_bytes);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, disk_bytes);
    defer alloc.free(durable);
    const max_body = try alloc.alloc(u8, max_body_bytes + 1);
    defer alloc.free(max_body);
    const scratch = try alloc.alloc(u8, max_body_bytes);
    defer alloc.free(scratch);

    for (max_body, 0..) |*byte, i| {
        byte.* = @truncate(i *% 131 +% 17);
    }

    var store = FaultStore.init(staged, durable);
    const id: JournalId = "boundary-size-id".*;
    var j = try FaultJournal.init(&store, .{ .network = .regtest, .journal_id = id });

    const h0 = make_synthetic_hash(0, 0);
    const h1 = make_synthetic_hash(1, 0);
    const h2 = make_synthetic_hash(2, 0);
    const h3 = make_synthetic_hash(3, 0);
    const h4 = make_synthetic_hash(4, 0);

    const m0 = try j.append(0, h0, zero_hash, &.{});
    try std.testing.expectEqual(@as(u32, 512), m0.total_bytes);

    const m1 = try j.append(1, h1, h0, max_body[0..192]);
    try std.testing.expectEqual(@as(u32, 512), m1.total_bytes);

    const m2 = try j.append(2, h2, h1, max_body[0..193]);
    try std.testing.expectEqual(@as(u32, 1024), m2.total_bytes);

    try std.testing.expectError(
        error.BodyTooLarge,
        j.append(3, h3, h2, max_body[0 .. max_body_bytes + 1]),
    );
    try std.testing.expect(!j.is_poisoned());

    const m3 = try j.append(3, h3, h2, max_body[0..max_body_bytes]);
    try std.testing.expectEqual(max_record_bytes, m3.total_bytes);
    try std.testing.expectEqual(@as(u32, max_body_bytes), m3.body_bytes);

    try std.testing.expectError(
        error.BufferTooSmall,
        j.read_at(m3.offset, scratch[0 .. max_body_bytes - 1]),
    );
    const view = try j.read_at(m3.offset, scratch);
    try std.testing.expectEqualSlices(u8, max_body[0..max_body_bytes], view.body);

    var reopened = try FaultJournal.open(&store, .{
        .network = .regtest,
        .expected_journal_id = id,
    });
    const m4 = try reopened.append(4, h4, h3, "after-2mb");
    try std.testing.expectEqual(@as(u32, 4), m4.height);

    // Also verify 2_000_000-byte body round-trips on a real std.fs.File in tmpDir.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile("max_body.jrn", .{ .read = true, .truncate = true });
    defer file.close();
    var fj = try FileJournal.init(FileStore.init(file), .{ .network = .mainnet, .journal_id = id });
    const fm0 = try fj.append(0, h0, zero_hash, max_body[0..max_body_bytes]);
    var freopened = try FileJournal.open(FileStore.init(file), .{ .network = .mainnet });
    const fview = try freopened.read_at(fm0.offset, scratch);
    try std.testing.expectEqualSlices(u8, max_body[0..max_body_bytes], fview.body);
}

test "rollbacks append immutable records, support multi-reorg and reject orphan targets" {
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var store = FaultStore.init(&staged, &durable);
    const id: JournalId = "rollback-test-id".*;
    var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });

    try std.testing.expectError(error.EmptyJournal, j.rollback(0, zero_hash));
    try std.testing.expect(!j.is_poisoned());

    const blocks = load_mainnet_blocks_0_to_9();
    var block_offsets: [6]u64 = undefined;
    for (0..6) |i| {
        const blk = blocks[i];
        const meta = try j.append(blk.height, blk.hash, blk.parent, blk.raw);
        block_offsets[i] = meta.offset;
    }

    try std.testing.expectError(error.InvalidRollback, j.rollback(5, blocks[5].hash));
    try std.testing.expectError(error.InvalidRollback, j.rollback(6, blocks[5].hash));
    try std.testing.expectError(
        error.UnknownAncestor,
        j.rollback(2, make_synthetic_hash(99, 99)),
    );
    try std.testing.expect(!j.is_poisoned());

    // Roll back height 5 -> height 2; verify prior records and active Slot 0 are untouched.
    const before_len = store.durable_bytes().len;
    var snapshot: [64 * 1024]u8 = undefined;
    @memcpy(snapshot[0..before_len], store.durable_bytes());

    const rb1 = try j.rollback(2, blocks[2].hash);
    try std.testing.expectEqual(RecordKind.rollback, rb1.kind);
    try std.testing.expectEqual(@as(u32, 2), rb1.height);
    try std.testing.expectEqual(block_offsets[2], rb1.target_offset);
    try std.testing.expectEqual(blocks[5].hash, rb1.parent);
    try std.testing.expectEqualSlices(
        u8,
        snapshot[records_start_offset..before_len],
        store.durable_bytes()[records_start_offset..before_len],
    );
    try std.testing.expectEqualSlices(
        u8,
        snapshot[0..superblock_bytes],
        store.durable_bytes()[0..superblock_bytes],
    );

    // Append an alternate fork at heights 3 and 4.
    const fork3 = make_synthetic_hash(3, 1);
    const fork4 = make_synthetic_hash(4, 1);
    _ = try j.append(3, fork3, blocks[2].hash, "fork-block-3");
    _ = try j.append(4, fork4, fork3, "fork-block-4");

    // Attempting to roll back to orphaned block 3 from the old branch must fail.
    try std.testing.expectError(error.UnknownAncestor, j.rollback(3, blocks[3].hash));
    try std.testing.expect(!j.is_poisoned());

    // Consecutive rollback all the way to genesis, then re-append original block 1.
    const rb2 = try j.rollback(3, fork3);
    try std.testing.expectEqual(@as(u32, 3), rb2.height);
    const rb3 = try j.rollback(0, blocks[0].hash);
    try std.testing.expectEqual(@as(u32, 0), rb3.height);
    try std.testing.expectEqual(block_offsets[0], rb3.target_offset);

    _ = try j.append(1, blocks[1].hash, blocks[0].hash, blocks[1].raw);

    // Reopen and verify full replay yields exact sequence of blocks and rollbacks.
    var reopened = try FaultJournal.open(&store, .{
        .network = .mainnet,
        .expected_journal_id = id,
    });
    try std.testing.expectEqual(@as(u64, 12), reopened.record_count());
    try std.testing.expectEqual(@as(u32, 1), reopened.tip().height);
    try std.testing.expectEqual(blocks[1].hash, reopened.tip().hash);

    var scratch: [4096]u8 = undefined;
    var cursor = try reopened.scan_cursor();
    var rb_count: u32 = 0;
    var blk_count: u32 = 0;
    while (try reopened.scan(&cursor, &scratch)) |view| {
        switch (view.meta.kind) {
            .block => blk_count += 1,
            .rollback => rb_count += 1,
            .extension => unreachable,
        }
    }
    try std.testing.expectEqual(@as(u32, 9), blk_count);
    try std.testing.expectEqual(@as(u32, 3), rb_count);
}

test "wrong file, network mismatch, interior corruption and forged parent stop cleanly" {
    const blocks = load_mainnet_blocks_0_to_9();
    const id_a: JournalId = "journal-identity".*;
    const id_b: JournalId = "different-file!!".*;

    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var store = FaultStore.init(&staged, &durable);

    // Empty file and non-journal file must fail closed.
    try std.testing.expectError(error.InvalidFormat, FaultJournal.open(&store, .{
        .network = .mainnet,
    }));
    store.overwrite_raw(0, blocks[0].raw);
    store.force_size(records_start_offset + 1024);
    try std.testing.expectError(error.InvalidFormat, FaultJournal.open(&store, .{
        .network = .mainnet,
    }));

    // Build a valid 4-block journal and snapshot its good bytes.
    store = FaultStore.init(&staged, &durable);
    var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id_a });
    var offsets: [4]u64 = undefined;
    for (0..4) |i| {
        const blk = blocks[i];
        const meta = try j.append(blk.height, blk.hash, blk.parent, blk.raw);
        offsets[i] = meta.offset;
    }
    try std.testing.expectError(error.AlreadyInitialized, FaultJournal.init(&store, .{
        .network = .mainnet,
        .journal_id = id_a,
    }));
    try std.testing.expectError(error.NetworkMismatch, FaultJournal.open(&store, .{
        .network = .testnet,
    }));
    try std.testing.expectError(error.WrongFile, FaultJournal.open(&store, .{
        .network = .mainnet,
        .expected_journal_id = id_b,
    }));

    const good_len = store.durable_bytes().len;
    var good_snapshot: [64 * 1024]u8 = undefined;
    @memcpy(good_snapshot[0..good_len], store.durable_bytes());

    // Interior record 1 header, body, padding, seal corruptions + confirmed tail truncation.
    const r1_off = offsets[1];
    const r1_total = record_total_bytes(@intCast(blocks[1].raw.len));
    const corrupt_cases = .{
        .{ r1_off + 10, error.CorruptHeader },
        .{ r1_off + record_header_bytes + 50, error.ChecksumMismatch },
        .{ r1_off + record_header_bytes + blocks[1].raw.len, error.CorruptRecord },
        .{ r1_off + r1_total - 8, error.CorruptSeal },
        .{ offsets[3] + record_header_bytes + 12, error.ChecksumMismatch },
    };
    inline for (corrupt_cases) |case| {
        store = FaultStore.init(&staged, &durable);
        store.overwrite_raw(0, good_snapshot[0..good_len]);
        store.corrupt_byte(case[0], 0x40);
        try std.testing.expectError(case[1], FaultJournal.open(&store, .{ .network = .mainnet }));
    }

    // Truncating below committed_tail must stop with TruncatedConfirmedLog.
    store = FaultStore.init(&staged, &durable);
    store.overwrite_raw(0, good_snapshot[0..good_len]);
    store.force_size(good_len - 1);
    try std.testing.expectError(
        error.TruncatedConfirmedLog,
        FaultJournal.open(&store, .{ .network = .mainnet }),
    );

    // Forged checksum-valid record 1 with a mismatched parent hash + valid superblock must stop.
    store = FaultStore.init(&staged, &durable);
    store.overwrite_raw(0, good_snapshot[0..good_len]);
    const meta0 = try j.read_meta_at(offsets[0]);
    const bad_parent = make_synthetic_hash(777, 1);
    const forged_hdr = build_record_header(.{
        .kind = .block,
        .network = .mainnet,
        .journal_id = id_a,
        .seq = 1,
        .record_offset = offsets[1],
        .parent_offset = offsets[0],
        .target_offset = 0,
        .height = 1,
        .body_bytes = @intCast(blocks[1].raw.len),
        .hash = blocks[1].hash,
        .parent = bad_parent,
        .prev_seal_digest = meta0.seal_digest,
        .body_digest = compute_body_digest(blocks[1].raw),
    });
    var forged_hdr_raw: [record_header_bytes]u8 = undefined;
    encode_record_header(&forged_hdr, &forged_hdr_raw);
    var forged_seal_raw: [record_seal_bytes]u8 = undefined;
    const forged_seal = encode_record_seal(&forged_hdr, &forged_seal_raw);
    const forged_end = offsets[1] + r1_total;
    const forged_sb: Superblock = .{
        .network = .mainnet,
        .slot_index = superblock_slot_for_generation(3),
        .journal_id = id_a,
        .generation = 3,
        .record_count = 2,
        .committed_tail = forged_end,
        .tip = .{
            .has_genesis = true,
            .height = 1,
            .hash = blocks[1].hash,
            .block_offset = offsets[1],
        },
        .last_seal_digest = forged_seal,
    };
    var forged_sb_raw: [superblock_bytes]u8 = undefined;
    encode_superblock(&forged_sb, &forged_sb_raw);
    store.overwrite_raw(offsets[1], &forged_hdr_raw);
    store.overwrite_raw(forged_end - record_seal_bytes, &forged_seal_raw);
    store.overwrite_raw(superblock_slot_offset(0), &forged_sb_raw);
    store.overwrite_raw(superblock_slot_offset(1), &@as([superblock_bytes]u8, @splat(0)));
    store.force_size(forged_end);
    try std.testing.expectError(
        error.ParentMismatch,
        FaultJournal.open(&store, .{ .network = .mainnet }),
    );
}

test "stale generation faults detected via slot gap, trailing sealed records and min_generation" {
    const blocks = load_mainnet_blocks_0_to_9();
    const id: JournalId = "stale-gen-test!!".*;
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var store = FaultStore.init(&staged, &durable);

    var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
    _ = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw); // gen 2 (slot 1)
    var slot1_gen2: [superblock_bytes]u8 = undefined;
    var slot0_gen1: [superblock_bytes]u8 = undefined;
    @memcpy(&slot0_gen1, store.durable_bytes()[0..superblock_bytes]);
    @memcpy(&slot1_gen2, store.durable_bytes()[superblock_slot_bytes..][0..superblock_bytes]);

    _ = try j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw); // gen 3 (slot 0)
    _ = try j.append(2, blocks[2].hash, blocks[2].parent, blocks[2].raw); // gen 4 (slot 1)
    _ = try j.append(3, blocks[3].hash, blocks[3].parent, blocks[3].raw); // gen 5 (slot 0)

    const good_len = store.durable_bytes().len;
    var snap_gen5: [64 * 1024]u8 = undefined;
    @memcpy(snap_gen5[0..good_len], store.durable_bytes());

    // Case 1: Reopen expecting a higher min_generation fails with StaleGeneration.
    try std.testing.expectError(error.StaleGeneration, FaultJournal.open(&store, .{
        .network = .mainnet,
        .min_generation = 6,
    }));

    // Case 2: Slot 1 reverted to gen 2 while Slot 0 is gen 5 (gap = 3 != 1).
    store.overwrite_raw(superblock_slot_offset(1), &slot1_gen2);
    try std.testing.expectError(error.StaleGeneration, FaultJournal.open(&store, .{
        .network = .mainnet,
    }));

    // Case 3: Both superblock slots rolled back to gen 1/2 while records 1..3 remain on disk.
    store = FaultStore.init(&staged, &durable);
    store.overwrite_raw(0, snap_gen5[0..good_len]);
    store.overwrite_raw(superblock_slot_offset(0), &slot0_gen1);
    store.overwrite_raw(superblock_slot_offset(1), &slot1_gen2);
    try std.testing.expectError(error.StaleGeneration, FaultJournal.open(&store, .{
        .network = .mainnet,
    }));
}

test "torn writes before/during/after seal and superblock poison writer and recover cleanly" {
    const blocks = load_mainnet_blocks_0_to_9();
    const id: JournalId = "torn-write-sweep".*;
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var scratch: [4096]u8 = undefined;

    const r1_total = record_total_bytes(@intCast(blocks[1].raw.len));
    const cut_points = [_]u64{
        0,
        1,
        128, // Mid-header (before body/seal).
        record_header_bytes, // Right after header.
        record_header_bytes + 500, // Mid-body (before seal).
        r1_total - record_seal_bytes - 1, // Right before seal.
        r1_total - record_seal_bytes + 1, // Torn 1 byte into seal.
        r1_total - 17, // Mid-seal.
        r1_total - 1, // Last byte of seal missing.
        r1_total, // Full record written, before superblock write.
        r1_total + 1, // Torn 1 byte into superblock.
        r1_total + 250, // Mid-superblock.
        r1_total + superblock_bytes - 1, // Last byte of superblock missing.
    };

    for (cut_points) |cut| {
        var store = FaultStore.init(&staged, &durable);
        var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
        const m0 = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);

        store.fail_write_after_bytes = cut;
        store.write_fault_error = error.IoError;
        try std.testing.expectError(
            error.IoError,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        // Failed write MUST poison the handle for every subsequent operation.
        try std.testing.expect(j.is_poisoned());
        try std.testing.expectError(
            error.Poisoned,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        try std.testing.expectError(error.Poisoned, j.rollback(0, blocks[0].hash));
        try std.testing.expectError(error.Poisoned, j.read_at(m0.offset, &scratch));
        try std.testing.expectError(error.Poisoned, j.scan_cursor());

        // Make torn staged bytes durable and verify recovery restores exact pre-append state.
        store.clear_faults();
        try store.sync();
        var reopened = try FaultJournal.open(&store, .{
            .network = .mainnet,
            .expected_journal_id = id,
            .min_generation = j.generation(),
        });
        try std.testing.expect(!reopened.is_poisoned());
        try std.testing.expectEqual(@as(u64, 1), reopened.record_count());
        try std.testing.expectEqual(blocks[0].hash, reopened.tip().hash);
        if (cut > 0) try std.testing.expect(reopened.recovered_tail_bytes() > 0);

        // Retrying block 1 after recovery must commit cleanly.
        _ = try reopened.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw);
        try std.testing.expectEqual(@as(u64, 2), reopened.record_count());
    }

    // Also test sync failure after Step 2 (record durable) and after Step 4 (superblock written).
    for ([_]u32{ 0, 1 }) |sync_fail_idx| {
        var store = FaultStore.init(&staged, &durable);
        var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
        _ = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);

        store.fail_sync_countdown = sync_fail_idx;
        try std.testing.expectError(
            error.IoError,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        try std.testing.expect(j.is_poisoned());

        store.clear_faults();
        store.crash_drop_unflushed();
        var reopened = try FaultJournal.open(&store, .{
            .network = .mainnet,
            .expected_journal_id = id,
            .min_generation = 2,
        });
        try std.testing.expectEqual(@as(u64, 1), reopened.record_count());
        try std.testing.expectEqual(blocks[0].hash, reopened.tip().hash);
    }
}

test "reordered sector durability, ENOSPC and partial reads/writes recover cleanly" {
    const blocks = load_mainnet_blocks_0_to_9();
    const id: JournalId = "reorder-enospc!!".*;
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var scratch: [4096]u8 = undefined;

    // Reordered sectors: record 1 spans 4 sectors; persist ONLY header + seal sectors (drop body).
    {
        var store = FaultStore.init(&staged, &durable);
        var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
        const m0 = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);
        const r1_start = j.committed_tail();
        const r1_total = record_total_bytes(@intCast(blocks[1].raw.len));
        const r1_sectors: u6 = @intCast(r1_total / sector_bytes);
        try std.testing.expect(r1_sectors >= 4);

        store.fail_sync_countdown = 0; // Fail at Step 2 sync after all record sectors are staged.
        try std.testing.expectError(
            error.IoError,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        try std.testing.expect(j.is_poisoned());

        // Keep only first sector (header) and last sector (seal); drop middle body sectors!
        const mask: u64 = (@as(u64, 1) << 0) | (@as(u64, 1) << (r1_sectors - 1));
        store.crash_with_sector_mask(
            r1_start / sector_bytes,
            r1_sectors,
            mask,
            r1_start + r1_total,
        );
        store.clear_faults();

        var reopened = try FaultJournal.open(&store, .{ .network = .mainnet });
        try std.testing.expectEqual(@as(u64, 1), reopened.record_count());
        try std.testing.expectEqual(@as(u64, r1_total), reopened.recovered_tail_bytes());
        const view0 = try reopened.read_at(m0.offset, &scratch);
        try std.testing.expectEqualSlices(u8, blocks[0].raw, view0.body);
    }

    // ENOSPC mid-record poisons writer; expanding space and reopening recovers and commits.
    {
        var store = FaultStore.init(&staged, &durable);
        var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
        _ = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);

        store.space_limit_bytes = j.committed_tail() + 700;
        try std.testing.expectError(
            error.NoSpace,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        try std.testing.expect(j.is_poisoned());

        store.clear_faults();
        var reopened = try FaultJournal.open(&store, .{ .network = .mainnet });
        try std.testing.expectEqual(@as(u64, 1), reopened.record_count());
        try std.testing.expectEqual(@as(u64, 700), reopened.recovered_tail_bytes());
        _ = try reopened.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw);
        try std.testing.expectEqual(@as(u64, 2), reopened.record_count());
    }

    // Severe partial reads (7 bytes/call) and partial writes (13 bytes/call) across full cycle.
    {
        var store = FaultStore.init(&staged, &durable);
        store.partial_read_max = 7;
        store.partial_write_max = 13;
        var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
        for (0..4) |i| {
            _ = try j.append(blocks[i].height, blocks[i].hash, blocks[i].parent, blocks[i].raw);
        }
        _ = try j.rollback(1, blocks[1].hash);
        const before_reads = store.read_calls;
        var reopened = try FaultJournal.open(&store, .{ .network = .mainnet });
        try std.testing.expect(store.read_calls - before_reads > 500);
        try std.testing.expectEqual(@as(u32, 1), reopened.tip().height);

        var cursor = try reopened.scan_cursor();
        var seen: u64 = 0;
        while (try reopened.scan(&cursor, &scratch)) |_| seen += 1;
        try std.testing.expectEqual(@as(u64, 5), seen);
    }
}

test "FileJournal real filesystem recovery of truncated tail and interior corruption in tmpDir" {
    const blocks = load_mainnet_blocks_0_to_9();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const id: JournalId = "file-recover-id!".*;

    var tail_after_3: u64 = 0;
    {
        const file = try tmp.dir.createFile("recover.jrn", .{ .read = true, .truncate = true });
        defer file.close();
        var j = try FileJournal.init(FileStore.init(file), .{
            .network = .mainnet,
            .journal_id = id,
        });
        for (0..3) |i| {
            _ = try j.append(blocks[i].height, blocks[i].hash, blocks[i].parent, blocks[i].raw);
        }
        tail_after_3 = j.committed_tail();
        // Simulate an unsealed truncated tail write directly on the OS file.
        _ = try file.pwrite("truncated-unsealed-tail-bytes", tail_after_3);
        try file.sync();
    }

    {
        const file = try tmp.dir.openFile("recover.jrn", .{ .mode = .read_write });
        defer file.close();
        var j = try FileJournal.open(FileStore.init(file), .{
            .network = .mainnet,
            .expected_journal_id = id,
        });
        try std.testing.expectEqual(@as(u64, 3), j.record_count());
        try std.testing.expectEqual(@as(u64, 29), j.recovered_tail_bytes());
        try std.testing.expectEqual(tail_after_3, try file.getEndPos());
        _ = try j.append(3, blocks[3].hash, blocks[3].parent, blocks[3].raw);

        // Corrupt an interior confirmed byte directly on disk; reopen MUST fail.
        var one_byte: [1]u8 = undefined;
        _ = try file.pread(&one_byte, records_start_offset + record_header_bytes + 5);
        one_byte[0] ^= 0xff;
        _ = try file.pwrite(&one_byte, records_start_offset + record_header_bytes + 5);
        try file.sync();
        try std.testing.expectError(
            error.ChecksumMismatch,
            FileJournal.open(FileStore.init(file), .{ .network = .mainnet }),
        );
    }
}

const RefRecord = struct {
    kind: RecordKind,
    height: u32,
    hash: Hash,
    parent: Hash,
    offset: u64,
    body_len: u32,
    body_seed: u64,
};

const RefModel = struct {
    records: [256]RefRecord = undefined,
    record_count: u32 = 0,
    chain_hashes: [256]Hash = undefined,
    has_genesis: bool = false,
    tip_height: u32 = 0,

    fn push_block(
        self: *RefModel,
        height: u32,
        hash: Hash,
        parent: Hash,
        offset: u64,
        len: u32,
        seed: u64,
    ) void {
        assert(self.record_count < self.records.len);
        assert(height < self.chain_hashes.len);
        self.records[self.record_count] = .{
            .kind = .block,
            .height = height,
            .hash = hash,
            .parent = parent,
            .offset = offset,
            .body_len = len,
            .body_seed = seed,
        };
        self.record_count += 1;
        self.chain_hashes[height] = hash;
        self.has_genesis = true;
        self.tip_height = height;
    }

    fn push_rollback(self: *RefModel, target_height: u32, offset: u64) void {
        assert(self.has_genesis);
        assert(target_height < self.tip_height);
        assert(self.record_count < self.records.len);
        const prev_hash = self.chain_hashes[self.tip_height];
        const target_hash = self.chain_hashes[target_height];
        self.records[self.record_count] = .{
            .kind = .rollback,
            .height = target_height,
            .hash = target_hash,
            .parent = prev_hash,
            .offset = offset,
            .body_len = 0,
            .body_seed = 0,
        };
        self.record_count += 1;
        self.tip_height = target_height;
    }
};

fn fill_seeded_body(seed: u64, out: []u8) void {
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(out);
}

fn verify_journal_matches_model(
    j: *FaultJournal,
    model: *const RefModel,
    scratch: []u8,
    expected_body: []u8,
) !void {
    try std.testing.expectEqual(@as(u64, model.record_count), j.record_count());
    try std.testing.expectEqual(model.has_genesis, j.tip().has_genesis);
    if (model.has_genesis) {
        try std.testing.expectEqual(model.tip_height, j.tip().height);
        try std.testing.expectEqual(model.chain_hashes[model.tip_height], j.tip().hash);
    }

    var cursor = try j.scan_cursor();
    var idx: u32 = 0;
    while (try j.scan(&cursor, scratch)) |view| {
        const ref = model.records[idx];
        try std.testing.expectEqual(ref.kind, view.meta.kind);
        try std.testing.expectEqual(ref.offset, view.meta.offset);
        try std.testing.expectEqual(ref.height, view.meta.height);
        try std.testing.expectEqual(ref.hash, view.meta.hash);
        try std.testing.expectEqual(ref.parent, view.meta.parent);
        try std.testing.expectEqual(ref.body_len, view.meta.body_bytes);
        if (ref.kind == .block) {
            fill_seeded_body(ref.body_seed, expected_body[0..ref.body_len]);
            try std.testing.expectEqualSlices(u8, expected_body[0..ref.body_len], view.body);
        }
        // Also cross-check direct offset query `read_at` for every record.
        const direct = try j.read_at(ref.offset, scratch);
        try std.testing.expectEqual(ref.hash, direct.meta.hash);
        try std.testing.expectEqual(ref.body_len, direct.meta.body_bytes);
        idx += 1;
    }
    try std.testing.expectEqual(model.record_count, idx);
}

test "forged orphan rollback on disk, spliced journal_id, sync barriers and double slot tear" {
    const blocks = load_mainnet_blocks_0_to_9();
    const id_a: JournalId = "forged-rb-id-aaa".*;
    const id_b: JournalId = "forged-rb-id-bbb".*;
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;

    // Verify sync barriers: init = 1 sync, append = 2 syncs, rollback = 2 syncs.
    var store = FaultStore.init(&staged, &durable);
    var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id_a });
    try std.testing.expectEqual(@as(u64, 1), store.sync_calls);

    const m0 = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);
    try std.testing.expectEqual(@as(u64, 3), store.sync_calls);
    const m1 = try j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw);
    const m2 = try j.append(2, blocks[2].hash, blocks[2].parent, blocks[2].raw);
    _ = try j.rollback(0, blocks[0].hash);
    try std.testing.expectEqual(@as(u64, 9), store.sync_calls);

    // Fork at height 1 and 2, then forge a checksum-valid rollback on disk to orphaned m1!
    const f1 = make_synthetic_hash(1, 7);
    const f2 = make_synthetic_hash(2, 7);
    _ = try j.append(1, f1, blocks[0].hash, "alt-1");
    const mf2 = try j.append(2, f2, f1, "alt-2");

    const forged_off = j.committed_tail();
    const forged_rb = build_record_header(.{
        .kind = .rollback,
        .network = .mainnet,
        .journal_id = id_a,
        .seq = j.record_count(),
        .record_offset = forged_off,
        .parent_offset = mf2.offset,
        .target_offset = m1.offset, // Orphaned block from rolled-back branch!
        .height = 1,
        .body_bytes = 0,
        .hash = blocks[1].hash,
        .parent = f2,
        .prev_seal_digest = mf2.seal_digest,
        .body_digest = compute_body_digest(&.{}),
    });
    var rb_raw: [sector_bytes]u8 = @splat(0);
    encode_record_header(&forged_rb, rb_raw[0..record_header_bytes]);
    const rb_seal = encode_record_seal(
        &forged_rb,
        rb_raw[sector_bytes - record_seal_bytes ..][0..record_seal_bytes],
    );
    const next_gen = j.generation() + 1;
    const next_slot = superblock_slot_for_generation(next_gen);
    const forged_sb: Superblock = .{
        .network = .mainnet,
        .slot_index = next_slot,
        .journal_id = id_a,
        .generation = next_gen,
        .record_count = j.record_count() + 1,
        .committed_tail = forged_off + sector_bytes,
        .tip = .{
            .has_genesis = true,
            .height = 1,
            .hash = blocks[1].hash,
            .block_offset = m1.offset,
        },
        .last_seal_digest = rb_seal,
    };
    var sb_raw: [superblock_bytes]u8 = undefined;
    encode_superblock(&forged_sb, &sb_raw);
    store.overwrite_raw(forged_off, &rb_raw);
    store.overwrite_raw(superblock_slot_offset(next_slot), &sb_raw);
    try std.testing.expectError(
        error.UnknownAncestor,
        FaultJournal.open(&store, .{ .network = .mainnet }),
    );
    _ = m0;
    _ = m2;

    // Splicing a valid record from journal B into journal A must fail with WrongFile.
    var staged_b: [32 * 1024]u8 = undefined;
    var durable_b: [32 * 1024]u8 = undefined;
    var store_a = FaultStore.init(&staged, &durable);
    var store_b = FaultStore.init(&staged_b, &durable_b);
    var ja = try FaultJournal.init(&store_a, .{ .network = .mainnet, .journal_id = id_a });
    var jb = try FaultJournal.init(&store_b, .{ .network = .mainnet, .journal_id = id_b });
    _ = try ja.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);
    _ = try jb.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw);
    const rec0_len = record_total_bytes(@intCast(blocks[0].raw.len));
    store_a.overwrite_raw(
        records_start_offset,
        store_b.durable_bytes()[records_start_offset .. records_start_offset + rec0_len],
    );
    try std.testing.expectError(
        error.WrongFile,
        FaultJournal.open(&store_a, .{ .network = .mainnet }),
    );

    // Consecutive torn writes on the same superblock slot never threaten the active slot.
    store = FaultStore.init(&staged, &durable);
    j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id_a });
    _ = try j.append(0, blocks[0].hash, blocks[0].parent, blocks[0].raw); // Slot 1 active (gen 2).
    const r1_total = record_total_bytes(@intCast(blocks[1].raw.len));
    for (0..2) |_| {
        store.fail_write_after_bytes = r1_total + 120; // Tears Slot 0 mid-superblock.
        try std.testing.expectError(
            error.IoError,
            j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw),
        );
        try std.testing.expect(j.is_poisoned());
        store.clear_faults();
        try store.sync();
        j = try FaultJournal.open(&store, .{ .network = .mainnet, .expected_journal_id = id_a });
        try std.testing.expectEqual(@as(u64, 1), j.record_count());
        try std.testing.expectEqual(@as(u64, 2), j.generation());
    }
    _ = try j.append(1, blocks[1].hash, blocks[1].parent, blocks[1].raw);
    try std.testing.expectEqual(@as(u64, 2), j.record_count());
    try std.testing.expectEqual(@as(u64, 3), j.generation());
}

fn sim_step_rollback(
    store: *FaultStore,
    j: *FaultJournal,
    model: *RefModel,
    id: JournalId,
    rng: std.Random,
    inject_fault: bool,
) !void {
    assert(model.has_genesis);
    assert(model.tip_height > 0);
    const pre_gen = j.generation();
    const pre_tail = j.committed_tail();
    const target_h = rng.uintLessThan(u32, model.tip_height);
    const target_hash = model.chain_hashes[target_h];

    if (inject_fault) {
        if (rng.boolean()) {
            store.fail_write_after_bytes = rng.intRangeAtMost(u64, 0, 900);
        } else {
            store.fail_sync_countdown = rng.intRangeAtMost(u32, 0, 1);
        }
    }
    if (j.rollback(target_h, target_hash)) |meta| {
        model.push_rollback(target_h, meta.offset);
    } else |_| {
        try std.testing.expect(j.is_poisoned());
        store.crash_reordered(rng);
        store.clear_faults();
        j.* = try FaultJournal.open(store, .{
            .network = .mainnet,
            .expected_journal_id = id,
            .min_generation = pre_gen,
        });
        if (j.record_count() == model.record_count + 1) {
            model.push_rollback(target_h, pre_tail);
        }
    }
}

fn sim_step_append(
    store: *FaultStore,
    j: *FaultJournal,
    model: *RefModel,
    id: JournalId,
    step: u32,
    rng: std.Random,
    inject_fault: bool,
    body_buf: *[2048]u8,
) !void {
    assert(model.record_count < model.records.len);
    assert(body_buf.len == 2048);
    const pre_gen = j.generation();
    const pre_tail = j.committed_tail();
    const next_h: u32 = if (model.has_genesis) model.tip_height + 1 else 0;
    const parent = if (model.has_genesis) model.chain_hashes[model.tip_height] else zero_hash;
    const hash = make_synthetic_hash(step + 1, model.record_count + 1);
    const body_len: u32 = rng.intRangeAtMost(u32, 0, 1800);
    const body_seed = rng.int(u64);
    fill_seeded_body(body_seed, body_buf[0..body_len]);

    if (inject_fault) {
        switch (rng.uintLessThan(u8, 3)) {
            0 => {
                const max_cut = record_total_bytes(body_len) + superblock_bytes;
                store.fail_write_after_bytes = rng.intRangeAtMost(u64, 0, max_cut);
            },
            1 => store.fail_sync_countdown = rng.intRangeAtMost(u32, 0, 1),
            else => {
                store.space_limit_bytes = pre_tail +
                    rng.intRangeAtMost(u64, 0, record_total_bytes(body_len));
            },
        }
    }
    if (j.append(next_h, hash, parent, body_buf[0..body_len])) |meta| {
        model.push_block(next_h, hash, parent, meta.offset, body_len, body_seed);
    } else |_| {
        try std.testing.expect(j.is_poisoned());
        store.crash_reordered(rng);
        store.clear_faults();
        j.* = try FaultJournal.open(store, .{
            .network = .mainnet,
            .expected_journal_id = id,
            .min_generation = pre_gen,
        });
        if (j.record_count() == model.record_count + 1) {
            model.push_block(next_h, hash, parent, pre_tail, body_len, body_seed);
        }
    }
}

fn sim_reopen_and_check(
    store: *FaultStore,
    j: *FaultJournal,
    model: *const RefModel,
    id: JournalId,
    scratch: []u8,
    expected_body: []u8,
) !void {
    assert(scratch.len >= 2048);
    assert(expected_body.len >= 2048);
    store.clear_faults();
    j.* = try FaultJournal.open(store, .{
        .network = .mainnet,
        .expected_journal_id = id,
        .min_generation = j.generation(),
    });
    try verify_journal_matches_model(j, model, scratch, expected_body);
}

fn run_seeded_property_sim(seed: u64, staged: []u8, durable: []u8) !void {
    assert(staged.len == durable.len);
    assert(staged.len >= 64 * 1024);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    var id: JournalId = undefined;
    rng.bytes(&id);

    var store = FaultStore.init(staged, durable);
    var j = try FaultJournal.init(&store, .{ .network = .mainnet, .journal_id = id });
    var model: RefModel = .{};

    var body_buf: [2048]u8 = undefined;
    var scratch: [2048]u8 = undefined;
    var expected_body: [2048]u8 = undefined;

    for (0..120) |step| {
        if (model.record_count >= 180) break;
        store.partial_read_max = if (rng.uintLessThan(u8, 4) == 0)
            rng.intRangeAtMost(u32, 17, 193)
        else
            0;
        store.partial_write_max = if (rng.uintLessThan(u8, 4) == 0)
            rng.intRangeAtMost(u32, 19, 251)
        else
            0;

        if (model.has_genesis and rng.uintLessThan(u8, 8) == 0) {
            const bad_parent = make_synthetic_hash(@intCast(step), 0xdead);
            const bad_hash = make_synthetic_hash(@intCast(step), 1);
            try std.testing.expectError(
                error.ParentMismatch,
                j.append(model.tip_height + 1, bad_hash, bad_parent, "x"),
            );
            try std.testing.expect(!j.is_poisoned());
            continue;
        }

        const do_rb = model.has_genesis and model.tip_height > 0 and rng.uintLessThan(u8, 4) == 0;
        const fault = rng.uintLessThan(u8, 3) == 0;
        if (do_rb) {
            try sim_step_rollback(&store, &j, &model, id, rng, fault);
        } else {
            try sim_step_append(&store, &j, &model, id, @intCast(step), rng, fault, &body_buf);
        }

        if (step % 15 == 0) {
            try sim_reopen_and_check(&store, &j, &model, id, &scratch, &expected_body);
        }
    }
    try sim_reopen_and_check(&store, &j, &model, id, &scratch, &expected_body);
}

test "seeded property tests: random appends, rollbacks, torn/reordered crashes and partial IO" {
    const alloc = std.testing.allocator;
    const disk_cap = 512 * 1024;
    const staged = try alloc.alloc(u8, disk_cap);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, disk_cap);
    defer alloc.free(durable);

    for ([_]u64{ 0x5a61_6b75_7261_2026, 0x1337_c0de_cafe_beef, 0x9e37_79b9_7f4a_7c15 }) |seed| {
        try run_seeded_property_sim(seed, staged, durable);
    }
}

fn replacement_history(disk: *FaultStore) Error!FaultJournal {
    var log = try FaultJournal.init(disk, .{ .network = .regtest, .journal_id = @splat(22) });
    _ = try log.append(0, @splat(1), zero_hash, "one");
    _ = try log.append(1, @splat(2), @splat(1), "two");
    _ = try log.append(2, @splat(3), @splat(2), "three");
    assert(log.record_count() == 3);
    assert(log.tip().height == 2);
    return log;
}

const replacement_blocks = [_]Replacement{
    .{ .hash = @splat(4), .body = "new two" },
    .{ .hash = @splat(5), .body = "new three" },
    .{ .hash = @splat(6), .body = "new four" },
};

test "replacement exposes one generation across rollback and all new blocks" {
    var staged: [16384]u8 = undefined;
    var stable: [16384]u8 = undefined;
    var disk = FaultStore.init(&staged, &stable);
    var log = try replacement_history(&disk);
    const before = log.generation();
    const wrong = log.replace(0, @splat(9), &replacement_blocks);
    try std.testing.expectError(error.UnknownAncestor, wrong);
    try std.testing.expect(!log.is_poisoned());
    try log.replace(0, @splat(1), &replacement_blocks);
    try std.testing.expectEqual(before + 1, log.generation());
    try std.testing.expectEqual(7, log.record_count());
    disk.crash_drop_unflushed();
    var next = try FaultJournal.open(&disk, .{ .network = .regtest });
    try std.testing.expectEqual(log.tip(), next.tip());
    try std.testing.expectEqual(3, next.tip().height);
    try std.testing.expectEqual(@as(Hash, @splat(6)), next.tip().hash);
    _ = try next.append(4, @splat(7), @splat(6), "next");
    _ = try next.rollback(2, @splat(5));
    const last = try FaultJournal.open(&disk, .{ .network = .regtest });
    try std.testing.expectEqual(before + 3, last.generation());
    try std.testing.expectEqual(9, last.record_count());
    try std.testing.expectEqual(2, last.tip().height);
}

test "replacement all byte cuts and all three sync failures expose only complete tips" {
    var staged: [16384]u8 = undefined;
    var stable: [16384]u8 = undefined;
    // The intent, three short blocks and superblock occupy exactly five sectors.
    const writes = 5 * sector_bytes;
    var updated: u32 = 0;
    for (0..writes + 4) |cut| {
        var disk = FaultStore.init(&staged, &stable);
        var log = try replacement_history(&disk);
        if (cut <= writes) {
            disk.fail_write_after_bytes = cut;
        } else {
            disk.fail_sync_countdown = @intCast(cut - writes - 1);
        }
        try std.testing.expectError(error.IoError, log.replace(0, @splat(1), &replacement_blocks));
        try std.testing.expect(log.is_poisoned());
        try std.testing.expectEqual(2, log.tip().height);
        var random = std.Random.DefaultPrng.init(0x7000 + cut);
        disk.crash_reordered(random.random());
        disk.clear_faults();
        const recovered = try FaultJournal.open(&disk, .{ .network = .regtest });
        if (recovered.tip().height == 3) {
            updated += 1;
            try std.testing.expectEqual(@as(Hash, @splat(6)), recovered.tip().hash);
            try std.testing.expectEqual(7, recovered.record_count());
        } else {
            try std.testing.expectEqual(2, recovered.tip().height);
            try std.testing.expectEqual(@as(Hash, @splat(3)), recovered.tip().hash);
            try std.testing.expectEqual(3, recovered.record_count());
        }
    }
    try std.testing.expect(updated < writes);
}

test {
    _ = @import("journal_group_test.zig");
}
