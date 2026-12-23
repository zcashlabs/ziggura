//! Canonical deterministic diagnostic state fingerprinting for Zakura Zig nodes.
//!
//! Compares consensus-relevant tip state across two independent nodes (such as
//! `node.Trial` and `node.Production`, or nodes with different index capacities and
//! insertion histories) at the same trusted tip.
//!
//! Diagnostic only: this digest is never a trusted consensus commitment and must never
//! be used to skip validation or substitute for block verification.
//!
//! Provenance and specifications:
//! - Original Zakura Zig diagnostic format (no external dependencies).
//! - Zcash ZIP 221 / ZIP 244 / ZIP 258 history tree node encoding (`history.zig`).
//! - Zcash draft ZIP 273 namespace-9 PQ transparent UTXO representation
//!   (`state/v7/post_quantum.zig`).
//! - Canonical little-endian primitives and BLAKE2b-256 personalization (`codec.zig`).
//!
//! Core guarantees:
//! - Zero heap allocation, zero recursion, zero hidden I/O.
//! - Uses a caller-provided fixed startup buffer `storage: []u32` of length at least
//!   `host.index.table.len`, sorting occupied slot indices in place via `std.sort.heap`.
//! - No raw struct hashing or struct-padding reads: every field is encoded explicitly
//!   through `codec.Writer` in canonical little-endian byte order with domain separators
//!   and `CompactSize` length prefixes.
//! - Ignores implementation metadata and unused storage (`stamp.generation`, `side`,
//!   `lease`, `competing`, `notes.dirty`, hash-table slot positions, `.erased` tombstones,
//!   `scripts` arena offsets, unused `samples[count..]`, unused `scripts[used..]`, and
//!   inactive `history.Tree.peaks` slots).
//!
//! Canonical Hash Transcript (`format_version = 1`):
//! - Hash function: BLAKE2b-256 (`codec.hash_init("ZakuraStateDg_v1")`).
//! - Section 1 (Meta):
//!   `"ZSD:META"` || `u32_le(1)` || `u8(network_code)` || `u8(modern)`
//!   where `network_code`: `0 = mainnet`, `1 = testnet`, `2 = regtest`,
//!   and `modern`: `0 = legacy profile`, `1 = modern activation profile`.
//! - Section 2 (Chain & Difficulty Context):
//!   `"ZSD:CHAN"` || `u32_le(height)` || `tip[32]` || `u256_le(work)` ||
//!   `u32_le(sample_count)` || `sample_count` entries of `(u32_le(time) || u32_le(bits))`.
//! - Section 3 (History Tree):
//!   `"ZSD:HIST"` || `u8(version)` || `u32_le(branch_id)` || `u32_le(leaf_count)` ||
//!   `u32_le(start_height)` || `u64_le(sapling_tx_total)` || `u64_le(orchard_tx_total)` ||
//!   `u64_le(ironwood_tx_total)` || (`u8(0)` if empty else `u8(1) || root[32]`) ||
//!   `u32_le(peak_count)` || `peak_count` active peaks in descending altitude order, each
//!   encoded as `u8(altitude) || CompactSize(len) || zip221_node_bytes[len]`.
//! - Section 4 (Value Balances, FDLDF, Reserve, and Note Trees):
//!   `"ZSD:POOL"` || `u8(6)` || `6 * i64_le(balances[k])` || `i64_le(fdldf)` ||
//!   (`u8(0)` if `reserve == null` else `u8(1) || u64_le(reserve.balance)`) ||
//!   4 pool note trees in fixed order `(0=sprout, 1=sapling, 2=orchard, 3=ironwood)`,
//!   each encoded as `u8(pool_id) || root[32] || u64_le(tree_size)`.
//! - Section 5 (Sorted Consensus Index):
//!   `"ZSD:INDX"` || `CompactSize(occupied_count)` || `occupied_count` entries sorted in
//!   strictly ascending lexicographical order of 37-byte `cell.key`:
//!   each entry is `"ZSD:E"` || `key[37]` || kind-specific payload:
//!   - tag `0` (Transparent UTXO):
//!     `"T0"` || `i64_le(amount)` || `u32_le(height)` || `u8(coinbase)` ||
//!     `CompactSize(script.len)` || `script`
//!   - tags `1..=3` (Sapling/Orchard/Ironwood nullifier):
//!     `"NF"` || `u32_le(height)`
//!   - tags `4..=6` (Sapling/Orchard/Ironwood anchor):
//!     `"AN"` || `u32_le(height)`
//!   - tag `7` (Sprout nullifier):
//!     `"S7"` || `u32_le(height)`
//!   - tag `8` (Sprout anchor + legacy frontier):
//!     `"S8"` || `u32_le(height)` || `CompactSize(frontier.len)` || `frontier`
//!   - tag `9` (PQ transparent UTXO, ZIP 273):
//!     `"P9"` || `i64_le(amount)` || `u32_le(height)` || `u8(coinbase)` ||
//!     `CompactSize(lock.len)` || `lock`
//! - Trailer:
//!   `"ZSD:END!"`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const pools = @import("../../state/root.zig").pools;
const funding = @import("../../consensus/root.zig").funding;
const sprout = @import("../../consensus/root.zig").sprout;

/// Current canonical diagnostic fingerprint format version.
pub const format_version: u32 = 1;

/// BLAKE2b-256 16-byte personalization string for Zakura state fingerprints.
pub const personalization: [16]u8 = "ZakuraStateDg_v1".*;

const tag_meta: []const u8 = "ZSD:META";
const tag_chain: []const u8 = "ZSD:CHAN";
const tag_history: []const u8 = "ZSD:HIST";
const tag_pools: []const u8 = "ZSD:POOL";
const tag_index: []const u8 = "ZSD:INDX";
const tag_entry: []const u8 = "ZSD:E";
const tag_end: []const u8 = "ZSD:END!";

const kind_transparent: []const u8 = "T0";
const kind_nullifier: []const u8 = "NF";
const kind_anchor: []const u8 = "AN";
const kind_sprout_nf: []const u8 = "S7";
const kind_sprout_anchor: []const u8 = "S8";
const kind_pq_utxo: []const u8 = "P9";

const key_tag_transparent: u8 = 0;
const key_tag_sprout_nf: u8 = 7;
const key_tag_sprout_anchor: u8 = 8;
const key_tag_pq_utxo: u8 = 9;

comptime {
    assert(format_version == 1);
    assert(personalization.len == 16);
    assert(tag_meta.len == 8);
    assert(tag_chain.len == 8);
    assert(tag_history.len == 8);
    assert(tag_pools.len == 8);
    assert(tag_index.len == 8);
    assert(tag_entry.len == 5);
    assert(tag_end.len == 8);
    assert(@sizeOf(idx.Key) == 37);
    assert(@sizeOf(c.Hash) == 32);
    assert(difficulty.need_history == 113);
}

/// Explicit fail-closed error set for diagnostic state fingerprinting.
pub const Error = error{
    HostStopped,
    IndexPreparing,
    StorageTooSmall,
    NetworkMismatch,
    TipMismatch,
    InvalidChainSamples,
    InvalidHistoryTree,
    InconsistentNoteRoots,
    CorruptIndex,
    UnknownKeyTag,
};

/// Returns the minimum `u32` element count required in `storage` for `host`.
pub fn required_storage(host: anytype) usize {
    comptime validate_host_shape(@TypeOf(host));
    const len = host.index.table.len;
    assert(len <= std.math.maxInt(u32));
    assert(len == 0 or std.math.isPowerOfTwo(len));
    return len;
}

/// Computes the canonical 32-byte deterministic diagnostic fingerprint of `host`'s
/// consensus state at its current tip using caller-owned scratch `storage`.
pub fn compute(host: anytype, storage: []u32) Error![32]u8 {
    comptime validate_host_shape(@TypeOf(host));
    try validate_host(host, storage);

    var hasher = CanonicalHasher.init();
    hash_meta(&hasher, host.network, host.head.modern);
    try hash_chain(&hasher, &host.head.chain);
    try hash_history(&hasher, &host.head.tree);
    try hash_pools(&hasher, &host.head);
    try hash_index(&hasher, &host.index, storage);
    hasher.update_tag(tag_end);

    const out = hasher.finish();
    assert(out.len == 32);
    assert(storage.len >= host.index.table.len);
    return out;
}

fn validate_host_shape(comptime HostType: type) void {
    const Base = switch (@typeInfo(HostType)) {
        .pointer => |ptr| blk: {
            assert(ptr.size == .one);
            break :blk ptr.child;
        },
        .@"struct" => HostType,
        else => @compileError("state_digest.compute expects a Node or pointer to Node"),
    };
    comptime {
        assert(@hasField(Base, "network"));
        assert(@hasField(Base, "index"));
        assert(@hasField(Base, "head"));
        assert(@hasField(Base, "stopped"));
        assert(@FieldType(Base, "network") == rules.Network);
        assert(@FieldType(Base, "index") == idx.Index);
        assert(@FieldType(Base, "head") == ledger.State);
        assert(@FieldType(Base, "stopped") == bool);
    }
}

fn validate_host(host: anytype, storage: []u32) Error!void {
    if (host.stopped) return error.HostStopped;
    if (host.index.state == .preparing) return error.IndexPreparing;
    if (host.index.table.len == 0 or host.index.table.len > std.math.maxInt(u32)) {
        return error.CorruptIndex;
    }
    if (storage.len < host.index.table.len) return error.StorageTooSmall;
    if (host.network != host.head.chain.network) return error.NetworkMismatch;
    if (!std.mem.eql(u8, &host.head.chain.tip, &host.index.stamp.tip)) {
        return error.TipMismatch;
    }
    if (host.index.used > host.index.scripts.len) return error.CorruptIndex;
    if (host.index.live > host.index.table.len) return error.CorruptIndex;
    assert(!host.stopped);
    assert(storage.len >= host.index.table.len);
}

const CanonicalHasher = struct {
    blake: c.Blake,

    fn init() CanonicalHasher {
        const blake = c.hash_init(personalization);
        assert(blake.buf_len == 0);
        assert(c.Blake.digest_length == 32);
        return .{ .blake = blake };
    }

    fn update_bytes(self: *CanonicalHasher, bytes: []const u8) void {
        assert(c.Blake.digest_length == 32);
        if (bytes.len == 0) return;
        self.blake.update(bytes);
        assert(bytes.len > 0);
    }

    fn update_tag(self: *CanonicalHasher, tag: []const u8) void {
        assert(tag.len > 0 and tag.len <= 16);
        var buf: [16]u8 = undefined;
        var writer: c.Writer = .{ .bytes = &buf };
        writer.put(tag) catch unreachable;
        assert(writer.pos == tag.len);
        self.blake.update(writer.written());
    }

    fn update_int(self: *CanonicalHasher, comptime T: type, value: T) void {
        comptime assert(@bitSizeOf(T) == 8 * @sizeOf(T));
        comptime assert(@sizeOf(T) <= 32);
        var buf: [@sizeOf(T)]u8 = undefined;
        var writer: c.Writer = .{ .bytes = &buf };
        writer.int(T, value) catch unreachable;
        assert(writer.pos == @sizeOf(T));
        self.blake.update(writer.written());
    }

    fn update_compact(self: *CanonicalHasher, value: u64) void {
        var buf: [9]u8 = undefined;
        var writer: c.Writer = .{ .bytes = &buf };
        writer.compact(value) catch unreachable;
        assert(writer.pos == c.compact_len(value));
        assert(writer.pos <= 9);
        self.blake.update(writer.written());
    }

    fn update_length_prefixed(self: *CanonicalHasher, payload: []const u8) void {
        assert(payload.len <= std.math.maxInt(u32));
        self.update_compact(payload.len);
        self.update_bytes(payload);
        assert(c.compact_len(payload.len) >= 1);
    }

    fn finish(self: *CanonicalHasher) [32]u8 {
        var out: [32]u8 = undefined;
        self.blake.final(&out);
        assert(out.len == 32);
        assert(c.Blake.digest_length == out.len);
        return out;
    }
};

fn network_code(network: rules.Network) u8 {
    const code: u8 = switch (network) {
        .mainnet => 0,
        .testnet => 1,
        .regtest => 2,
    };
    assert(code <= 2);
    assert((code == 0) == (network == .mainnet));
    return code;
}

fn history_version_code(version: history.Version) u8 {
    const code: u8 = switch (version) {
        .v1 => 1,
        .v2 => 2,
        .v3 => 3,
    };
    assert(code >= 1 and code <= 3);
    assert(code == @intFromEnum(version));
    return code;
}

fn hash_meta(h: *CanonicalHasher, network: rules.Network, modern: bool) void {
    const code = network_code(network);
    const profile: u8 = @intFromBool(modern);
    assert(code <= 2);
    assert(profile <= 1);
    h.update_tag(tag_meta);
    h.update_int(u32, format_version);
    h.update_int(u8, code);
    h.update_int(u8, profile);
    assert(format_version == 1);
}

fn hash_chain(h: *CanonicalHasher, chain: *const headers.Chain) Error!void {
    if (chain.count == 0 or chain.count > difficulty.need_history) {
        return error.InvalidChainSamples;
    }
    assert(chain.count >= 1 and chain.count <= difficulty.need_history);

    h.update_tag(tag_chain);
    h.update_int(u32, chain.height);
    h.update_bytes(&chain.tip);
    h.update_int(u256, chain.work);
    h.update_int(u32, chain.count);

    // Strictly hash only the live prefix `samples[0..count]`; ignore uninitialized tail.
    var i: u32 = 0;
    while (i < chain.count) : (i += 1) {
        const sample = chain.samples[@as(usize, i)];
        h.update_int(u32, sample.time);
        h.update_int(u32, sample.bits);
    }
    assert(i == chain.count);
}

fn collect_active_peaks(
    tree: *const history.Tree,
    out_peaks: *[history.peaks_max]history.Node,
    out_altitudes: *[history.peaks_max]u8,
) u32 {
    var count: u32 = 0;
    var step: u32 = 0;
    while (step < history.peaks_max) : (step += 1) {
        const altitude: u5 = @intCast(history.peaks_max - 1 - step);
        const bit = @as(u32, 1) << altitude;
        if ((tree.leaf_count & bit) != 0) {
            out_peaks[@as(usize, count)] = tree.peaks[@as(usize, altitude)];
            out_altitudes[@as(usize, count)] = @intCast(altitude);
            count += 1;
        }
    }
    assert(count == @popCount(tree.leaf_count));
    assert(count <= history.peaks_max);
    return count;
}

fn hash_history(h: *CanonicalHasher, tree: *const history.Tree) Error!void {
    var active_peaks: [history.peaks_max]history.Node = undefined;
    var altitudes: [history.peaks_max]u8 = undefined;
    const peak_count = collect_active_peaks(tree, &active_peaks, &altitudes);

    // Reconstruct a clean tree from active peaks only (ignoring inactive peak slots)
    // to validate ZIP 221 invariants fail-closed before computing `root()`.
    const clean = history.Tree.init_from_peaks(
        tree.version,
        tree.branch_id,
        active_peaks[0..@as(usize, peak_count)],
    ) catch return error.InvalidHistoryTree;
    if (clean.leaf_count != tree.leaf_count or
        clean.start_height != tree.start_height or
        clean.sapling_tx_total != tree.sapling_tx_total or
        clean.orchard_tx_total != tree.orchard_tx_total or
        clean.ironwood_tx_total != tree.ironwood_tx_total)
    {
        return error.InvalidHistoryTree;
    }

    h.update_tag(tag_history);
    h.update_int(u8, history_version_code(tree.version));
    h.update_int(u32, tree.branch_id);
    h.update_int(u32, tree.leaf_count);
    h.update_int(u32, tree.start_height);
    h.update_int(u64, tree.sapling_tx_total);
    h.update_int(u64, tree.orchard_tx_total);
    h.update_int(u64, tree.ironwood_tx_total);

    if (clean.root()) |digest_root| {
        assert(tree.leaf_count > 0);
        h.update_int(u8, 1);
        h.update_bytes(&digest_root);
    } else {
        assert(tree.leaf_count == 0);
        h.update_int(u8, 0);
    }

    h.update_int(u32, peak_count);
    var encoded_buf: [history.node_bytes_max]u8 = undefined;
    var i: u32 = 0;
    while (i < peak_count) : (i += 1) {
        const encoded = active_peaks[@as(usize, i)].serialize(
            tree.version,
            &encoded_buf,
        ) catch return error.InvalidHistoryTree;
        h.update_int(u8, altitudes[@as(usize, i)]);
        h.update_length_prefixed(encoded);
    }
    assert(i == peak_count);
}

fn hash_pools(h: *CanonicalHasher, head: *const ledger.State) Error!void {
    const sapling_root = head.notes.s.root();
    const orchard_root = head.notes.o.root();
    const ironwood_root = head.notes.i.root();
    if (!std.mem.eql(u8, &head.notes.roots[0], &sapling_root) or
        !std.mem.eql(u8, &head.notes.roots[1], &orchard_root) or
        !std.mem.eql(u8, &head.notes.roots[2], &ironwood_root))
    {
        return error.InconsistentNoteRoots;
    }
    const sprout_root = head.sprout_tree.root();

    h.update_tag(tag_pools);
    h.update_int(u8, @intCast(head.balances.len));
    for (head.balances) |balance| {
        h.update_int(i64, balance);
    }
    h.update_int(i64, head.fdldf);
    if (head.reserve) |reserve| {
        h.update_int(u8, 1);
        h.update_int(u64, reserve.balance);
    } else {
        h.update_int(u8, 0);
    }

    // Hash all four note commitment tree roots and leaf counts in fixed pool order,
    // ignoring implementation-only `notes.dirty` flags.
    const roots = [4][32]u8{ sprout_root, sapling_root, orchard_root, ironwood_root };
    const sizes = [4]u64{
        head.sprout_tree.size(),
        head.notes.s.size(),
        head.notes.o.size(),
        head.notes.i.size(),
    };
    var pool_id: u8 = 0;
    while (pool_id < 4) : (pool_id += 1) {
        h.update_int(u8, pool_id);
        h.update_bytes(&roots[pool_id]);
        h.update_int(u64, sizes[pool_id]);
    }
    assert(pool_id == 4);
    assert(head.balances.len == 6);
}

fn collect_occupied_slots(index: *const idx.Index, storage: []u32) Error!u32 {
    assert(index.table.len <= std.math.maxInt(u32));
    assert(storage.len >= index.table.len);

    var occupied: u32 = 0;
    var slot: u32 = 0;
    const table_len: u32 = @intCast(index.table.len);
    while (slot < table_len) : (slot += 1) {
        if (index.table[@as(usize, slot)].tag == .present) {
            storage[@as(usize, occupied)] = slot;
            occupied += 1;
        }
    }
    if (occupied != index.live) return error.CorruptIndex;
    assert(slot == table_len);
    assert(occupied == index.live);
    return occupied;
}

fn slot_key_less(index: *const idx.Index, lhs: u32, rhs: u32) bool {
    assert(lhs < index.table.len);
    assert(rhs < index.table.len);
    return std.mem.lessThan(
        u8,
        &index.table[@as(usize, lhs)].key,
        &index.table[@as(usize, rhs)].key,
    );
}

fn payload_slice(index: *const idx.Index, start: u32, size: u32) Error![]const u8 {
    assert(index.used <= index.scripts.len);
    const end_u64: u64 = @as(u64, start) + @as(u64, size);
    if (end_u64 > @as(u64, index.used)) return error.CorruptIndex;
    const end: usize = @intCast(end_u64);
    const slice = index.scripts[@as(usize, start)..end];
    assert(slice.len == @as(usize, size));
    return slice;
}

fn hash_coin_payload(
    h: *CanonicalHasher,
    index: *const idx.Index,
    kind: []const u8,
    value: anytype,
    require_nonempty_payload: bool,
) Error!void {
    if (value.amount < 0 or value.amount > c.max_money) return error.CorruptIndex;
    if (require_nonempty_payload and value.size == 0) return error.CorruptIndex;
    const payload = try payload_slice(index, value.start, value.size);
    assert(payload.len == value.size);
    assert(kind.len == 2);

    h.update_tag(kind);
    h.update_int(i64, value.amount);
    h.update_int(u32, value.height);
    h.update_int(u8, @intFromBool(value.coinbase));
    h.update_length_prefixed(payload);
}

fn hash_height_only(h: *CanonicalHasher, kind: []const u8, value: anytype) Error!void {
    if (value.amount != 0 or value.coinbase or value.size != 0) {
        return error.CorruptIndex;
    }
    assert(kind.len == 2);
    assert(value.size == 0);
    h.update_tag(kind);
    h.update_int(u32, value.height);
}

fn hash_index_entry(h: *CanonicalHasher, index: *const idx.Index, slot: u32) Error!void {
    assert(slot < index.table.len);
    const cell = &index.table[@as(usize, slot)];
    assert(cell.tag == .present);

    h.update_tag(tag_entry);
    h.update_bytes(&cell.key);

    switch (cell.key[0]) {
        key_tag_transparent => {
            try hash_coin_payload(h, index, kind_transparent, cell.value, false);
        },
        1, 2, 3 => {
            try hash_height_only(h, kind_nullifier, cell.value);
        },
        4, 5, 6 => {
            try hash_height_only(h, kind_anchor, cell.value);
        },
        key_tag_sprout_nf => {
            try hash_height_only(h, kind_sprout_nf, cell.value);
        },
        key_tag_sprout_anchor => {
            if (cell.value.amount != 0 or cell.value.coinbase or cell.value.size == 0) {
                return error.CorruptIndex;
            }
            const frontier = try payload_slice(index, cell.value.start, cell.value.size);
            h.update_tag(kind_sprout_anchor);
            h.update_int(u32, cell.value.height);
            h.update_length_prefixed(frontier);
        },
        key_tag_pq_utxo => {
            try hash_coin_payload(h, index, kind_pq_utxo, cell.value, true);
        },
        else => return error.UnknownKeyTag,
    }
}

fn hash_index(h: *CanonicalHasher, index: *const idx.Index, storage: []u32) Error!void {
    const occupied = try collect_occupied_slots(index, storage);
    const slots = storage[0..@as(usize, occupied)];
    std.sort.heap(u32, slots, index, slot_key_less);

    h.update_tag(tag_index);
    h.update_compact(occupied);

    var i: u32 = 0;
    while (i < occupied) : (i += 1) {
        const slot = slots[@as(usize, i)];
        if (i > 0) {
            const prev_slot = slots[@as(usize, i - 1)];
            const prev_key = &index.table[@as(usize, prev_slot)].key;
            const curr_key = &index.table[@as(usize, slot)].key;
            if (!std.mem.lessThan(u8, prev_key, curr_key)) {
                return error.CorruptIndex;
            }
        }
        try hash_index_entry(h, index, slot);
    }
    assert(i == occupied);
    assert(occupied == index.live);
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const node = @import("../host.zig");
const journal = @import("../../storage/root.zig").journal;
const branch = @import("../branch.zig");
const regtest = @import("../regtest/root.zig");
const v7_pq = @import("../../state/root.zig").v7_pq;
const sprout_tree = @import("../../consensus/root.zig").sprout_tree;

const reg1 = @embedFile("../../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../../testdata/regtest/regtest-3.bin");
const reg4 = @embedFile("../../testdata/regtest/regtest-4.bin");
const reg5 = @embedFile("../../testdata/regtest/regtest-5.bin");
const reg6 = @embedFile("../../testdata/regtest/regtest-6.bin");
const reg_blocks = [_][]const u8{ reg1, reg2, reg3, reg4, reg5, reg6 };

const never: u64 = std.math.maxInt(u32);
const test_id_a: journal.JournalId = @splat(0x11);
const test_id_b: journal.JournalId = @splat(0x22);

fn SyntheticHost(comptime limits: idx.Limits) type {
    return struct {
        const Self = @This();
        memory: idx.Memory(limits),
        network: rules.Network,
        index: idx.Index,
        head: ledger.State,
        stopped: bool = false,

        fn init(self: *Self, network: rules.Network) !void {
            self.network = network;
            self.stopped = false;
            const chain = try headers.Chain.init(network);
            self.index = self.memory.init(chain.tip);
            self.head = try ledger.State.init(network, &self.index);
            assert(self.index.live == 3);
            assert(self.network == self.head.chain.network);
        }
    };
}

fn extend_divergent_fork(host: *node.Trial, lease: branch.Lease, tag: u64) !void {
    const fork = try host.candidate(lease);
    const before = fork.catalog.height;
    var buffer: [512]u8 = undefined;
    const bytes = try regtest.candidate(
        &fork.head,
        .{ .tag = tag, .nonce = 123 },
        &buffer,
    );
    try host.extend_fork(lease, bytes, never);
    assert(fork.catalog.height == before + 1);
    assert(bytes.len > 0);
}

fn populate_index_tags(
    index: *idx.Index,
    tip: c.Hash,
    s_root: c.Hash,
    frontier: []const u8,
    reverse_order: bool,
) !void {
    assert(frontier.len > 0);
    const pq_lock = v7_pq.encode_pq_lock(.{
        .format = 0,
        .scheme = 1,
        .commitment = @splat(0x7c),
    });
    const coin_a_key = idx.outpoint(@splat(0x01), 0);
    const coin_a: idx.Coin = .{
        .amount = 500_000_000,
        .height = 1,
        .coinbase = true,
        .script = &.{ 0x76, 0xa9, 0x14, 0xaa, 0x88, 0xac },
    };
    const coin_b_key = idx.outpoint(@splat(0x02), 3);
    const coin_b: idx.Coin = .{ .amount = 42, .height = 2, .coinbase = false, .script = &.{} };
    const pq_key = v7_pq.pq_outpoint(@splat(0x99), 7);
    const pq_coin: idx.Coin = .{
        .amount = 123_456,
        .height = 6,
        .coinbase = false,
        .script = &pq_lock,
    };
    const nf_s = idx.nullifier(.sapling, @splat(0x11));
    const nf_o = idx.nullifier(.orchard, @splat(0x22));
    const nf_i = idx.nullifier(.ironwood, @splat(0x33));
    const an_s = idx.anchor(.sapling, @splat(0x44));
    const an_o = idx.anchor(.orchard, @splat(0x55));
    const an_i = idx.anchor(.ironwood, @splat(0x66));
    const nf_sp = idx.sprout_nullifier(@splat(0x77));

    try index.begin(index.stamp);
    if (!reverse_order) {
        try index.insert(coin_a_key, coin_a);
        try index.insert(coin_b_key, coin_b);
        try index.mark(nf_s, 2);
        try index.mark(nf_o, 3);
        try index.mark(nf_i, 4);
        try index.mark(an_s, 2);
        try index.mark(an_o, 3);
        try index.mark(an_i, 4);
        try index.mark(nf_sp, 5);
        try index.insert_sprout_anchor(s_root, 5, frontier);
        try index.insert(pq_key, pq_coin);
    } else {
        try index.insert(pq_key, pq_coin);
        try index.insert_sprout_anchor(s_root, 5, frontier);
        try index.mark(nf_sp, 5);
        try index.mark(an_i, 4);
        try index.mark(an_o, 3);
        try index.mark(an_s, 2);
        try index.mark(nf_i, 4);
        try index.mark(nf_o, 3);
        try index.mark(nf_s, 2);
        try index.insert(coin_b_key, coin_b);
        try index.insert(coin_a_key, coin_a);
    }
    index.publish(tip);
    assert(index.live >= 11);
}

fn populate_all_tags(
    host: anytype,
    reverse_order: bool,
    with_decoy_tombstones: bool,
) !void {
    const tip = host.head.chain.tip;
    var frontier_buf: [sprout_tree.legacy_max_bytes]u8 = undefined;
    var s_tree = sprout.Tree.init();
    try s_tree.append(@splat(0x31));
    try s_tree.append(@splat(0x32));
    const frontier = try s_tree.to_legacy(&frontier_buf);
    const s_root = s_tree.root();
    host.head.sprout_tree = s_tree;

    if (with_decoy_tombstones) {
        try host.index.begin(host.index.stamp);
        try host.index.insert(idx.outpoint(@splat(0xee), 0), .{
            .amount = 100,
            .height = 1,
            .coinbase = false,
            .script = "decoy-script-padding-bytes-0123456789",
        });
        host.index.publish(tip);
        try host.index.begin(host.index.stamp);
        _ = try host.index.spend(idx.outpoint(@splat(0xee), 0));
        host.index.publish(tip);
    }

    try populate_index_tags(&host.index, tip, s_root, frontier, reverse_order);

    host.head.modern = true;
    host.head.fdldf = 98_765;
    host.head.balances = .{ 1000, 200, 300, 400, 500, 600 };
    host.head.reserve = .{ .balance = 777_777 };
    host.head.tree = history.Tree.init(.v3, history.BranchId.nu7);
    try host.head.tree.append(&.{
        .block_hash = @splat(0xab),
        .timestamp = 1_700_000_000,
        .target_bits = 0x200f_0f0f,
        .height = 1,
        .sapling = .{ .root = host.head.notes.roots[0], .tx_count = 1 },
        .orchard = .{ .root = host.head.notes.roots[1], .tx_count = 2 },
        .ironwood = .{ .root = host.head.notes.roots[2], .tx_count = 3 },
    });
    assert(host.head.tree.leaf_count == 1);
    assert(host.index.live == 14);
}

test "state_digest: differential node.Trial restart, rollback, crash, and independent match" {
    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_b);

    var vol_a: [65536]u8 = undefined;
    var stab_a: [65536]u8 = undefined;
    var disk_a = journal.FaultStore.init(&vol_a, &stab_a);
    var host_a: node.Trial = undefined;
    try host_a.open(mem_a, &disk_a, .regtest, test_id_a, never);

    var storage_a: [node.small.index.cells]u32 = undefined;
    var storage_b: [node.small.index.cells]u32 = undefined;
    try testing.expectEqual(@as(usize, node.small.index.cells), required_storage(&host_a));

    const d0 = try compute(&host_a, &storage_a);
    _ = try host_a.accept(reg1, never);
    const d1 = try compute(&host_a, &storage_a);
    _ = try host_a.accept(reg2, never);
    _ = try host_a.accept(reg3, never);
    const d3 = try compute(&host_a, &storage_a);
    try testing.expect(!std.mem.eql(u8, &d0, &d1));
    try testing.expect(!std.mem.eql(u8, &d1, &d3));

    // A rejected candidate block must leave the fingerprint unchanged.
    var bad_reg4 = reg4.*;
    bad_reg4[69] ^= 0x40;
    try testing.expectError(error.WrongCommitment, host_a.accept(&bad_reg4, never));
    try testing.expectEqual(d3, try compute(&host_a, &storage_a));

    // Rollback to height 1, crash-drop unflushed writes, reopen, and re-accept reg2..reg3.
    try host_a.rollback(1, never);
    try testing.expectEqual(d1, try compute(&host_a, &storage_a));
    disk_a.crash_drop_unflushed();
    try host_a.open(mem_a, &disk_a, .regtest, test_id_a, never);
    try testing.expectEqual(d1, try compute(&host_a, &storage_a));
    _ = try host_a.accept(reg2, never);
    _ = try host_a.accept(reg3, never);
    try testing.expectEqual(d3, try compute(&host_a, &storage_a));

    // Second independent node with a distinct journal ID reaches identical digest at height 3.
    var vol_b: [65536]u8 = undefined;
    var stab_b: [65536]u8 = undefined;
    var disk_b = journal.FaultStore.init(&vol_b, &stab_b);
    var host_b: node.Trial = undefined;
    try host_b.open(mem_b, &disk_b, .regtest, test_id_b, never);
    try testing.expectEqual(d0, try compute(&host_b, &storage_b));
    _ = try host_b.accept(reg1, never);
    _ = try host_b.accept(reg2, never);
    _ = try host_b.accept(reg3, never);
    try testing.expectEqual(d3, try compute(&host_b, &storage_b));
}

test "state_digest: differential fork selection diverges and survives crash restart" {
    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_b);

    var vol_a: [65536]u8 = undefined;
    var stab_a: [65536]u8 = undefined;
    var disk_a = journal.FaultStore.init(&vol_a, &stab_a);
    var host_a: node.Trial = undefined;
    try host_a.open(mem_a, &disk_a, .regtest, test_id_a, never);

    var vol_b: [65536]u8 = undefined;
    var stab_b: [65536]u8 = undefined;
    var disk_b = journal.FaultStore.init(&vol_b, &stab_b);
    var host_b: node.Trial = undefined;
    try host_b.open(mem_b, &disk_b, .regtest, test_id_b, never);

    for (reg_blocks[0..4]) |blk| _ = try host_a.accept(blk, never);
    for (reg_blocks[0..3]) |blk| _ = try host_b.accept(blk, never);

    var storage: [node.small.index.cells]u32 = undefined;
    const d_main_h4 = try compute(&host_a, &storage);

    const lease = try host_b.open_fork(1, never);
    try extend_divergent_fork(&host_b, lease, 10);
    try extend_divergent_fork(&host_b, lease, 11);
    try extend_divergent_fork(&host_b, lease, 12);
    _ = try host_b.select_fork(lease);
    try testing.expectEqual(@as(u32, 4), host_b.head.chain.height);

    const d_fork_h4 = try compute(&host_b, &storage);
    try testing.expect(!std.mem.eql(u8, &d_main_h4, &d_fork_h4));

    disk_b.crash_drop_unflushed();
    try host_b.open(mem_b, &disk_b, .regtest, test_id_b, never);
    try testing.expectEqual(d_fork_h4, try compute(&host_b, &storage));
}

test "state_digest: independent capacity across real node.Node instantiations" {
    const alt_limits: node.Limits = .{
        .index = .{ .cells = 256, .changes = 64, .scripts = 32768, .added_scripts = 4096 },
        .blocks = 256,
        .bytes = 128 * 1024,
    };
    const AltNode = node.Node(*journal.FaultStore, alt_limits);

    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(AltNode.Memory);
    defer testing.allocator.destroy(mem_b);

    var vol_a: [65536]u8 = undefined;
    var stab_a: [65536]u8 = undefined;
    var disk_a = journal.FaultStore.init(&vol_a, &stab_a);
    var host_a: node.Trial = undefined;
    try host_a.open(mem_a, &disk_a, .regtest, test_id_a, never);

    var vol_b: [65536]u8 = undefined;
    var stab_b: [65536]u8 = undefined;
    var disk_b = journal.FaultStore.init(&vol_b, &stab_b);
    var host_b: AltNode = undefined;
    try host_b.open(mem_b, &disk_b, .regtest, test_id_b, never);

    var storage_a: [node.small.index.cells]u32 = undefined;
    var storage_b: [alt_limits.index.cells]u32 = undefined;
    try testing.expectEqual(
        try compute(&host_a, &storage_a),
        try compute(&host_b, &storage_b),
    );
    for (reg_blocks) |blk| {
        _ = try host_a.accept(blk, never);
        _ = try host_b.accept(blk, never);
        try testing.expectEqual(
            try compute(&host_a, &storage_a),
            try compute(&host_b, &storage_b),
        );
    }
}

test "state_digest: capacity, insertion-order, tombstone, and metadata invariance" {
    const SmallHost = SyntheticHost(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const LargeHost = SyntheticHost(.{
        .cells = 256,
        .changes = 64,
        .scripts = 4096,
        .added_scripts = 1024,
    });

    const host_a = try testing.allocator.create(SmallHost);
    defer testing.allocator.destroy(host_a);
    const host_b = try testing.allocator.create(LargeHost);
    defer testing.allocator.destroy(host_b);

    try host_a.init(.regtest);
    try host_b.init(.regtest);
    try populate_all_tags(host_a, false, true);
    try populate_all_tags(host_b, true, false);

    // Perturb implementation-only metadata and unused storage on both hosts differently.
    host_a.index.stamp.generation = 999;
    host_b.index.stamp.generation = 1;
    host_a.head.notes.dirty = .{ true, true, true };
    host_b.head.notes.dirty = .{ false, false, false };
    @memset(host_a.index.scripts[host_a.index.used..], 0xa5);
    @memset(host_b.index.scripts[host_b.index.used..], 0x5a);
    for (host_a.head.chain.samples[host_a.head.chain.count..]) |*s| {
        s.* = .{ .time = 0xaaaa_aaaa, .bits = 0xbbbb_bbbb };
    }
    for (host_b.head.chain.samples[host_b.head.chain.count..]) |*s| {
        s.* = .{ .time = 0x1111_1111, .bits = 0x2222_2222 };
    }
    // Perturb an inactive peak slot in `history.Tree.peaks` (altitude 5 is inactive).
    host_a.head.tree.peaks[5].earliest_timestamp = 0xdead_beef;
    host_b.head.tree.peaks[5].earliest_timestamp = 0x1234_5678;

    try testing.expect(host_a.index.used != host_b.index.used);
    try testing.expectEqual(host_a.index.live, host_b.index.live);

    var storage_a: [32]u32 = undefined;
    var storage_b: [256]u32 = undefined;
    const da = try compute(host_a, &storage_a);
    const db = try compute(host_b, &storage_b);
    try testing.expectEqual(da, db);
}

test "state_digest: negative mutations on chain, history, balances, reserve, and trees" {
    const Host = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 512,
    });
    const base = try testing.allocator.create(Host);
    defer testing.allocator.destroy(base);
    const mut = try testing.allocator.create(Host);
    defer testing.allocator.destroy(mut);

    try base.init(.regtest);
    try populate_all_tags(base, false, false);
    var storage: [64]u32 = undefined;
    const base_digest = try compute(base, &storage);

    // 1. Network
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    mut.network = .testnet;
    mut.head.chain.network = .testnet;
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    // 2. Chain height, tip, work, difficulty samples, sample count
    inline for (0..5) |case_idx| {
        try mut.init(.regtest);
        try populate_all_tags(mut, false, false);
        switch (case_idx) {
            0 => mut.head.chain.height += 1,
            1 => {
                mut.head.chain.tip[0] ^= 1;
                mut.index.stamp.tip = mut.head.chain.tip;
            },
            2 => mut.head.chain.work += 1,
            3 => mut.head.chain.samples[0].time += 1,
            4 => mut.head.chain.samples[0].bits ^= 1,
            else => unreachable,
        }
        try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
    }
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    mut.head.chain.samples[1] = .{ .time = 123, .bits = 456 };
    mut.head.chain.count = 2;
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    // 3. History tree (branch_id, leaf append)
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    mut.head.tree.branch_id ^= 1;
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    try mut.head.tree.append(&.{
        .block_hash = @splat(0xcd),
        .timestamp = 1_700_000_075,
        .target_bits = 0x200f_0f0f,
        .height = 2,
        .sapling = .{ .root = mut.head.notes.roots[0], .tx_count = 0 },
        .orchard = .{ .root = mut.head.notes.roots[1], .tx_count = 0 },
        .ironwood = .{ .root = mut.head.notes.roots[2], .tx_count = 0 },
    });
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    // 4. Each of the 6 pool balances, plus `.modern` profile flag and `.fdldf` balance
    for (0..6) |pool_idx| {
        try mut.init(.regtest);
        try populate_all_tags(mut, false, false);
        mut.head.balances[pool_idx] += 1;
        try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
    }
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    mut.head.modern = !mut.head.modern;
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    for ([_]i64{ 0, -1, 98_766 }) |alt_fdldf| {
        try mut.init(.regtest);
        try populate_all_tags(mut, false, false);
        mut.head.fdldf = alt_fdldf;
        try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
    }

    // 5. Reserve (null vs zero vs balance+1)
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    mut.head.reserve = null;
    const d_null_res = try compute(mut, &storage);
    mut.head.reserve = .{ .balance = 0 };
    const d_zero_res = try compute(mut, &storage);
    mut.head.reserve = .{ .balance = 777_778 };
    const d_inc_res = try compute(mut, &storage);
    try testing.expect(!std.mem.eql(u8, &base_digest, &d_null_res));
    try testing.expect(!std.mem.eql(u8, &base_digest, &d_zero_res));
    try testing.expect(!std.mem.eql(u8, &d_null_res, &d_zero_res));
    try testing.expect(!std.mem.eql(u8, &base_digest, &d_inc_res));

    // 6. All four note commitment trees (Sprout, Sapling, Orchard, Ironwood)
    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    try mut.head.sprout_tree.append(@splat(0x55));
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    var valid_cm: [32]u8 = @splat(0);
    valid_cm[0] = 7;
    try mut.head.notes.s.append(valid_cm);
    mut.head.notes.roots[0] = mut.head.notes.s.root();
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    try mut.head.notes.o.append(valid_cm);
    mut.head.notes.roots[1] = mut.head.notes.o.root();
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    try mut.head.notes.i.append(valid_cm);
    mut.head.notes.roots[2] = mut.head.notes.i.root();
    try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
}

test "state_digest: negative mutations on index entries across tags 0..=9" {
    const Host = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 512,
    });
    const mut = try testing.allocator.create(Host);
    defer testing.allocator.destroy(mut);

    try mut.init(.regtest);
    try populate_all_tags(mut, false, false);
    var storage: [64]u32 = undefined;
    const base_digest = try compute(mut, &storage);

    const target_tags = [_]u8{ 0, 1, 4, 7, 8, 9 };
    for (target_tags) |tag| {
        // Mutate height on each representative tag.
        try mut.init(.regtest);
        try populate_all_tags(mut, false, false);
        var found = false;
        for (mut.index.table) |*cell| {
            if (cell.tag == .present and cell.key[0] == tag and
                (tag != 0 or cell.value.size > 0))
            {
                cell.value.height += 1;
                found = true;
                break;
            }
        }
        try testing.expect(found);
        try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));

        // Mutate payload / coin fields on tags 0, 8, and 9.
        if (tag == 0 or tag == 8 or tag == 9) {
            try mut.init(.regtest);
            try populate_all_tags(mut, false, false);
            for (mut.index.table) |*cell| {
                if (cell.tag == .present and cell.key[0] == tag and cell.value.size > 0) {
                    mut.index.scripts[cell.value.start] ^= 0x01;
                    break;
                }
            }
            try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
        }
        if (tag == 0 or tag == 9) {
            for ([_]u8{ 0, 1 }) |field_kind| {
                try mut.init(.regtest);
                try populate_all_tags(mut, false, false);
                for (mut.index.table) |*cell| {
                    if (cell.tag == .present and cell.key[0] == tag and cell.value.size > 0) {
                        if (field_kind == 0) {
                            cell.value.amount += 1;
                        } else {
                            cell.value.coinbase = !cell.value.coinbase;
                        }
                        break;
                    }
                }
                try testing.expect(!std.mem.eql(u8, &base_digest, &try compute(mut, &storage)));
            }
        }
    }
}

test "state_digest: fail-closed error handling on invalid host and index conditions" {
    const Host = SyntheticHost(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const host = try testing.allocator.create(Host);
    defer testing.allocator.destroy(host);
    var storage: [32]u32 = undefined;

    try host.init(.regtest);
    try testing.expectError(error.StorageTooSmall, compute(host, storage[0..31]));

    host.stopped = true;
    try testing.expectError(error.HostStopped, compute(host, &storage));
    host.stopped = false;

    try host.index.begin(host.index.stamp);
    try testing.expectError(error.IndexPreparing, compute(host, &storage));
    host.index.discard();

    host.network = .mainnet;
    try testing.expectError(error.NetworkMismatch, compute(host, &storage));
    host.network = .regtest;

    host.index.stamp.tip[0] ^= 0xff;
    try testing.expectError(error.TipMismatch, compute(host, &storage));
    host.index.stamp.tip = host.head.chain.tip;

    host.head.chain.count = 0;
    try testing.expectError(error.InvalidChainSamples, compute(host, &storage));
    host.head.chain.count = difficulty.need_history + 1;
    try testing.expectError(error.InvalidChainSamples, compute(host, &storage));
    host.head.chain.count = 1;

    host.head.tree.start_height = 5;
    try testing.expectError(error.InvalidHistoryTree, compute(host, &storage));
    host.head.tree.start_height = 0;

    host.head.notes.roots[0][0] ^= 1;
    try testing.expectError(error.InconsistentNoteRoots, compute(host, &storage));
    host.head.notes.roots[0][0] ^= 1;

    // CorruptIndex: live count mismatch
    host.index.live += 1;
    try testing.expectError(error.CorruptIndex, compute(host, &storage));
    host.index.live -= 1;

    // UnknownKeyTag: tag 10 (insert valid PQ tag 9 via index.insert, then corrupt tag byte)
    try host.index.begin(host.index.stamp);
    try host.index.insert(v7_pq.pq_outpoint(@splat(0x42), 0), .{
        .amount = 10,
        .height = 1,
        .coinbase = false,
        .script = "1234",
    });
    host.index.publish(host.head.chain.tip);
    for (host.index.table) |*cell| {
        if (cell.tag == .present and cell.key[0] == 9) {
            cell.key[0] = 10;
            break;
        }
    }
    try testing.expectError(error.UnknownKeyTag, compute(host, &storage));

    // CorruptIndex: tag 9 with empty payload, negative amount, or out-of-bounds slice
    for (host.index.table) |*cell| {
        if (cell.tag == .present and cell.key[0] == 10) {
            cell.key[0] = 9;
            cell.value.size = 0;
            try testing.expectError(error.CorruptIndex, compute(host, &storage));
            cell.value.size = 4;
            cell.value.amount = -1;
            try testing.expectError(error.CorruptIndex, compute(host, &storage));
            cell.value.amount = 10;
            cell.value.start = host.index.used;
            try testing.expectError(error.CorruptIndex, compute(host, &storage));
            break;
        }
    }

    // CorruptIndex: duplicate keys in table
    try host.init(.regtest);
    host.index.table[0] = .{
        .key = idx.outpoint(@splat(0xaa), 1),
        .tag = .present,
        .value = .{ .amount = 5, .height = 1 },
    };
    host.index.table[1] = host.index.table[0];
    host.index.live += 2;
    try testing.expectError(error.CorruptIndex, compute(host, &storage));
}

test "state_digest: independent format oracle and pinned known-answer digests" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_id_a, never);
    var storage: [node.small.index.cells]u32 = undefined;

    const d0 = try compute(&host, &storage);

    // Independently construct the exact documented canonical byte transcript for regtest genesis.
    var ref = std.crypto.hash.blake2.Blake2b256.init(.{ .context = "ZakuraStateDg_v1".* });
    var tmp: [64]u8 = undefined;
    ref.update("ZSD:META");
    std.mem.writeInt(u32, tmp[0..4], 1, .little);
    tmp[4] = 2; // regtest
    tmp[5] = 0; // modern = false
    ref.update(tmp[0..6]);

    ref.update("ZSD:CHAN");
    std.mem.writeInt(u32, tmp[0..4], host.head.chain.height, .little);
    ref.update(tmp[0..4]);
    ref.update(&host.head.chain.tip);
    std.mem.writeInt(u256, tmp[0..32], host.head.chain.work, .little);
    ref.update(tmp[0..32]);
    std.mem.writeInt(u32, tmp[0..4], 1, .little);
    std.mem.writeInt(u32, tmp[4..8], host.head.chain.samples[0].time, .little);
    std.mem.writeInt(u32, tmp[8..12], host.head.chain.samples[0].bits, .little);
    ref.update(tmp[0..12]);

    ref.update("ZSD:HIST");
    tmp[0] = 1; // v1
    std.mem.writeInt(u32, tmp[1..5], history.BranchId.heartwood, .little);
    @memset(tmp[5..37], 0); // leaf_count, start_height, 3x tx totals
    tmp[37] = 0; // no root
    std.mem.writeInt(u32, tmp[38..42], 0, .little); // 0 peaks
    ref.update(tmp[0..42]);

    ref.update("ZSD:POOL");
    tmp[0] = 6;
    ref.update(tmp[0..1]);
    @memset(tmp[0..48], 0); // 6 zero balances
    ref.update(tmp[0..48]);
    @memset(tmp[0..8], 0); // fdldf = 0
    ref.update(tmp[0..8]);
    tmp[0] = 0; // null reserve
    ref.update(tmp[0..1]);
    const empty_roots = [4][32]u8{
        host.head.sprout_tree.root(),
        host.head.notes.s.root(),
        host.head.notes.o.root(),
        host.head.notes.i.root(),
    };
    for (empty_roots, 0..) |root, pid| {
        tmp[0] = @intCast(pid);
        ref.update(tmp[0..1]);
        ref.update(&root);
        @memset(tmp[0..8], 0); // size 0
        ref.update(tmp[0..8]);
    }

    // Genesis index contains exactly the 3 empty anchors (tags 4, 5, 6), sorted by tag 4 < 5 < 6.
    ref.update("ZSD:INDX");
    tmp[0] = 3;
    ref.update(tmp[0..1]);
    const genesis_keys = [3]idx.Key{
        idx.anchor(.sapling, host.head.notes.roots[0]),
        idx.anchor(.orchard, host.head.notes.roots[1]),
        idx.anchor(.ironwood, host.head.notes.roots[2]),
    };
    for (genesis_keys) |key| {
        ref.update("ZSD:E");
        ref.update(&key);
        ref.update("AN");
        @memset(tmp[0..4], 0); // height 0
        ref.update(tmp[0..4]);
    }
    ref.update("ZSD:END!");

    var expected_d0: [32]u8 = undefined;
    ref.final(&expected_d0);
    try testing.expectEqual(expected_d0, d0);

    // Advance regtest blocks 1..6 and verify deterministic known answers.
    for (reg_blocks[0..3]) |blk| _ = try host.accept(blk, never);
    const d3 = try compute(&host, &storage);
    for (reg_blocks[3..6]) |blk| _ = try host.accept(blk, never);
    const d6 = try compute(&host, &storage);
    try testing.expect(!std.mem.eql(u8, &d0, &d3));
    try testing.expect(!std.mem.eql(u8, &d3, &d6));

    // Also compute deterministic synthetic all-tags-0..9 digest.
    const Synth = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 512,
    });
    const synth = try testing.allocator.create(Synth);
    defer testing.allocator.destroy(synth);
    try synth.init(.regtest);
    try populate_all_tags(synth, false, false);
    var synth_storage: [64]u32 = undefined;
    const d_all = try compute(synth, &synth_storage);

    try testing.expectEqualStrings(
        "83223d5399cdb021def916c81d1d24eaa8403f2ea4a74ab52bff51a55e2533a4",
        &std.fmt.bytesToHex(d0, .lower),
    );
    try testing.expectEqualStrings(
        "61ab55adb4af31dc867da18f6ad564fff221a874a13ee2822981b619233d5baa",
        &std.fmt.bytesToHex(d3, .lower),
    );
    try testing.expectEqualStrings(
        "dc3efb0c1d1bdc6274f1c710449461fa103950ed43225b8616a0d3a70e43fc9f",
        &std.fmt.bytesToHex(d6, .lower),
    );
    try testing.expectEqualStrings(
        "cd0a3c5ef0fd78fda6068f623207676c618df90c21cc5cebabc869cca580e14a",
        &std.fmt.bytesToHex(d_all, .lower),
    );
}

test "state_digest: multi-peak history v1/v2/v3, script framing, oversized storage, Production" {
    // Compile-time instantiation check for `*const node.Production`.
    if (false) {
        const prod: *const node.Production = undefined;
        _ = required_storage(prod);
        _ = try compute(prod, &.{});
    }

    const Host = SyntheticHost(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const host_a = try testing.allocator.create(Host);
    defer testing.allocator.destroy(host_a);
    const host_b = try testing.allocator.create(Host);
    defer testing.allocator.destroy(host_b);

    // Script boundary non-collision: ("ab", "c") vs ("a", "bc").
    try host_a.init(.regtest);
    try host_b.init(.regtest);
    const k1 = idx.outpoint(@splat(0x10), 0);
    const k2 = idx.outpoint(@splat(0x10), 1);
    try host_a.index.begin(host_a.index.stamp);
    try host_a.index.insert(k1, .{ .amount = 1, .height = 1, .coinbase = false, .script = "ab" });
    try host_a.index.insert(k2, .{ .amount = 1, .height = 1, .coinbase = false, .script = "c" });
    host_a.index.publish(host_a.head.chain.tip);

    try host_b.index.begin(host_b.index.stamp);
    try host_b.index.insert(k1, .{ .amount = 1, .height = 1, .coinbase = false, .script = "a" });
    try host_b.index.insert(k2, .{ .amount = 1, .height = 1, .coinbase = false, .script = "bc" });
    host_b.index.publish(host_b.head.chain.tip);

    var exact_storage: [32]u32 = undefined;
    var extra_storage: [49]u32 = undefined;
    const da = try compute(host_a, &exact_storage);
    const da_extra = try compute(host_a, &extra_storage);
    const db = try compute(host_b, &exact_storage);
    try testing.expectEqual(da, da_extra);
    try testing.expect(!std.mem.eql(u8, &da, &db));

    // Multi-peak history trees across v1, v2, v3 (leaf_count = 5 => altitudes 2 and 0).
    var prev_digest = da;
    const versions = [_]struct { ver: history.Version, branch: u32 }{
        .{ .ver = .v1, .branch = history.BranchId.heartwood },
        .{ .ver = .v2, .branch = history.BranchId.nu5 },
        .{ .ver = .v3, .branch = history.BranchId.nu7 },
    };
    for (versions) |spec| {
        var tree = history.Tree.init(spec.ver, spec.branch);
        for (1..6) |h| {
            var bh: [32]u8 = @splat(@intCast(h));
            bh[31] = @intFromEnum(spec.ver);
            try tree.append(&.{
                .block_hash = bh,
                .timestamp = 1_700_000_000 + @as(u32, @intCast(h)) * 75,
                .target_bits = 0x200f_0f0f,
                .height = @intCast(h),
                .sapling = .{ .root = host_a.head.notes.roots[0], .tx_count = h },
                .orchard = if (spec.ver == .v1) null else .{
                    .root = host_a.head.notes.roots[1],
                    .tx_count = h + 1,
                },
                .ironwood = if (spec.ver != .v3) null else .{
                    .root = host_a.head.notes.roots[2],
                    .tx_count = h + 2,
                },
            });
        }
        try testing.expectEqual(@as(u32, 2), tree.peak_count());
        host_a.head.tree = tree;
        const dv = try compute(host_a, &exact_storage);
        try testing.expect(!std.mem.eql(u8, &prev_digest, &dv));
        prev_digest = dv;

        // Corrupting sapling_tx_total fails closed with InvalidHistoryTree.
        host_a.head.tree.sapling_tx_total += 1;
        try testing.expectError(error.InvalidHistoryTree, compute(host_a, &exact_storage));
        host_a.head.tree.sapling_tx_total -= 1;
    }
}

const SeedEntry = struct {
    kind: u8,
    hash: c.Hash,
    out_idx: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    payload_len: u8,
    payload: [48]u8,
};

fn apply_seed_entry(host: anytype, entry: *const SeedEntry) !void {
    assert(entry.kind <= key_tag_pq_utxo);
    assert(entry.payload_len <= entry.payload.len);
    const bytes = entry.payload[0..entry.payload_len];
    switch (entry.kind) {
        0 => try host.index.insert(idx.outpoint(entry.hash, entry.out_idx), .{
            .amount = entry.amount,
            .height = entry.height,
            .coinbase = entry.coinbase,
            .script = bytes,
        }),
        1 => try host.index.mark(idx.nullifier(.sapling, entry.hash), entry.height),
        2 => try host.index.mark(idx.nullifier(.orchard, entry.hash), entry.height),
        3 => try host.index.mark(idx.nullifier(.ironwood, entry.hash), entry.height),
        4 => try host.index.mark(idx.anchor(.sapling, entry.hash), entry.height),
        5 => try host.index.mark(idx.anchor(.orchard, entry.hash), entry.height),
        6 => try host.index.mark(idx.anchor(.ironwood, entry.hash), entry.height),
        7 => try host.index.mark(idx.sprout_nullifier(entry.hash), entry.height),
        8 => try host.index.insert_sprout_anchor(entry.hash, entry.height, bytes),
        9 => try host.index.insert(v7_pq.pq_outpoint(entry.hash, entry.out_idx), .{
            .amount = entry.amount,
            .height = entry.height,
            .coinbase = entry.coinbase,
            .script = bytes,
        }),
        else => unreachable,
    }
}

test "state_digest: deterministic seeded property test across capacities and permutations" {
    const SmallHost = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 1024,
    });
    const BigHost = SyntheticHost(.{
        .cells = 512,
        .changes = 64,
        .scripts = 8192,
        .added_scripts = 2048,
    });
    const host_a = try testing.allocator.create(SmallHost);
    defer testing.allocator.destroy(host_a);
    const host_b = try testing.allocator.create(BigHost);
    defer testing.allocator.destroy(host_b);

    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_5344);
    const rng = prng.random();
    var storage_a: [64]u32 = undefined;
    var storage_b: [512]u32 = undefined;

    for (0..25) |trial| {
        try host_a.init(.regtest);
        try host_b.init(.regtest);
        const tip = host_a.head.chain.tip;

        // Add random decoy coin + spend on host_a only to shift arena offsets and add tombstones.
        const decoys = rng.uintLessThan(u8, 4);
        for (0..decoys) |d| {
            var dk: c.Hash = @splat(0);
            rng.bytes(&dk);
            var dscript: [24]u8 = undefined;
            rng.bytes(&dscript);
            const dlen = rng.uintLessThan(u8, 24) + 1;
            try host_a.index.begin(host_a.index.stamp);
            try host_a.index.insert(idx.outpoint(dk, @intCast(d)), .{
                .amount = 10,
                .height = 1,
                .coinbase = false,
                .script = dscript[0..dlen],
            });
            host_a.index.publish(tip);
            try host_a.index.begin(host_a.index.stamp);
            _ = try host_a.index.spend(idx.outpoint(dk, @intCast(d)));
            host_a.index.publish(tip);
        }

        const count: usize = 16;
        var entries: [count]SeedEntry = undefined;
        var order_a: [count]usize = undefined;
        var order_b: [count]usize = undefined;
        for (0..count) |i| {
            var h: c.Hash = undefined;
            rng.bytes(&h);
            h[0] = @intCast(i + 1); // guarantee uniqueness
            const kind: u8 = @intCast((i + trial) % 10);
            var payload: [48]u8 = @splat(0);
            rng.bytes(&payload);
            const plen: u8 = switch (kind) {
                0 => rng.uintLessThan(u8, 32),
                8 => rng.uintLessThan(u8, 40) + 3,
                9 => 34,
                else => 0,
            };
            entries[i] = .{
                .kind = kind,
                .hash = h,
                .out_idx = rng.int(u32),
                .amount = @intCast(rng.uintLessThan(u64, 1_000_000_000)),
                .height = rng.uintLessThan(u32, 100_000),
                .coinbase = rng.boolean(),
                .payload_len = plen,
                .payload = payload,
            };
            order_a[i] = i;
            order_b[i] = i;
        }
        rng.shuffle(usize, &order_a);
        rng.shuffle(usize, &order_b);

        try host_a.index.begin(host_a.index.stamp);
        for (order_a) |pos| try apply_seed_entry(host_a, &entries[pos]);
        host_a.index.publish(tip);

        try host_b.index.begin(host_b.index.stamp);
        for (order_b) |pos| try apply_seed_entry(host_b, &entries[pos]);
        host_b.index.publish(tip);

        const is_modern = rng.boolean();
        const fdldf_val: i64 = @intCast(rng.uintLessThan(u64, 1_000_000_000));
        host_a.head.modern = is_modern;
        host_b.head.modern = is_modern;
        host_a.head.fdldf = fdldf_val;
        host_b.head.fdldf = fdldf_val;

        host_a.index.stamp.generation = rng.int(u64);
        host_b.index.stamp.generation = rng.int(u64);
        host_a.head.notes.dirty = .{ rng.boolean(), rng.boolean(), rng.boolean() };
        host_b.head.notes.dirty = .{ rng.boolean(), rng.boolean(), rng.boolean() };
        rng.bytes(host_a.index.scripts[host_a.index.used..]);
        rng.bytes(host_b.index.scripts[host_b.index.used..]);

        const da = try compute(host_a, &storage_a);
        const db = try compute(host_b, &storage_b);
        try testing.expectEqual(da, db);

        // Mutate one consensus field (balances, modern, or fdldf) on host_b and verify divergence.
        switch (trial % 3) {
            0 => host_b.head.balances[trial % 6] += 1,
            1 => host_b.head.modern = !host_b.head.modern,
            2 => host_b.head.fdldf += 1,
            else => unreachable,
        }
        const db_mut = try compute(host_b, &storage_b);
        try testing.expect(!std.mem.eql(u8, &da, &db_mut));
    }
}
