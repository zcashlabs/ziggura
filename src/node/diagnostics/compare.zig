//! Deterministic first-divergence diagnostic for `state_digest` disagreements.
//!
//! Compares two independent Zakura Zig node hosts (e.g., `node.Trial`, `node.Production`,
//! or custom `node.Node` instantiations with different index capacities) using caller-owned
//! fixed `[]u32` scratch workspaces. Produces a compact, allocation-free `Report` pinpointing:
//! - Both canonical state digests (`state_digest.compute`) and equality status.
//! - Earliest divergent canonical block height and block hashes across the active catalog
//!   prefixes `0..=height` (ignoring unreachable reorg/rollback entries beyond `height`).
//! - Section-level mismatch indicators (network/profile meta, chain/difficulty samples,
//!   active history tree peaks, and the four note commitment trees).
//! - Differing value pool balances (`balances[0..6]`, `fdldf`, and `reserve`).
//! - Sorted merge-join over occupied index keys (`tag == .present` only, ignoring `.erased`
//!   tombstones, arena offsets, insertion orders, capacities, and hash-table slot layouts/salts):
//!   counts of keys missing from each side, counts of changed logical coins/anchors/nullifiers,
//!   and the lexicographically first differing 37-byte key.
//!
//! Provenance and specifications:
//! - Original Zakura Zig diagnostic library paired with `src/node/diagnostics/digest.zig`.
//! - Consensus index namespace layout: `src/state/index/root.zig` (tags `0..=8`) and draft ZIP
//!   273 /
//!   `src/state/v7/post_quantum.zig` (PQ transparent UTXO tag `9`).
//! - History tree canonical node encoding: ZIP 221 / `src/consensus/history.zig`.
//!
//! Core guarantees:
//! - Zero heap allocation, zero printing, zero hidden I/O, zero recursion.
//! - Strictly bounded loops; fails closed on stopped hosts, `.preparing` overlays, undersized
//!   workspaces, corrupt catalogs, or corrupt indices.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const book = @import("../../storage/root.zig").catalog;
const headers = @import("../../consensus/root.zig").headers;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const pools = @import("../../state/root.zig").pools;
const funding = @import("../../consensus/root.zig").funding;
const state_digest = @import("digest.zig");

/// Explicit fail-closed error set for diagnostic state comparison.
pub const Error = state_digest.Error || error{
    CatalogCorrupt,
};

/// Earliest height where the canonical block catalogs disagree.
/// When one chain is a strict prefix of the other, the shorter side's hash is `null`.
pub const BlockDivergence = struct {
    height: u32,
    left_hash: ?c.Hash,
    right_hash: ?c.Hash,
};

/// Classification of a key difference in lexicographical 37-byte key order.
pub const KeyDiffKind = enum(u8) {
    only_left = 0,
    only_right = 1,
    value_mismatch = 2,
};

/// Lexicographically smallest differing consensus index key between the two hosts.
pub const KeyDiff = struct {
    key: idx.Key,
    tag: u8,
    kind: KeyDiffKind,
};

/// Pool balance, FDLDF, and reserve comparison summary.
/// `mask` bits: `0..5` = `balances[0..6]`, `6` = `fdldf`, `7` = `reserve`.
pub const BalanceDiff = struct {
    mask: u8 = 0,
    left_balances: pools.Balances = @splat(0),
    right_balances: pools.Balances = @splat(0),
    left_fdldf: i64 = 0,
    right_fdldf: i64 = 0,
    left_reserve: ?funding.ReserveState = null,
    right_reserve: ?funding.ReserveState = null,

    pub fn any(self: *const BalanceDiff) bool {
        assert(self.mask <= 0xff);
        assert((self.mask == 0) == (self.mask & 0xff == 0));
        return self.mask != 0;
    }

    pub fn pool_differs(self: *const BalanceDiff, pool_index: u3) bool {
        assert(pool_index < 6);
        const bit = @as(u8, 1) << pool_index;
        assert(bit <= 0x20);
        return (self.mask & bit) != 0;
    }

    pub fn fdldf_differs(self: *const BalanceDiff) bool {
        const bit: u8 = 1 << 6;
        assert(bit == 0x40);
        assert(self.mask <= 0xff);
        return (self.mask & bit) != 0;
    }

    pub fn reserve_differs(self: *const BalanceDiff) bool {
        const bit: u8 = 1 << 7;
        assert(bit == 0x80);
        assert(self.mask <= 0xff);
        return (self.mask & bit) != 0;
    }
};

/// Compact diagnostic comparison report returned by `compare`.
/// `note_trees_diff_mask` bits: `0` = Sprout, `1` = Sapling, `2` = Orchard, `3` = Ironwood.
pub const Report = struct {
    equal: bool,
    left_digest: c.Hash,
    right_digest: c.Hash,
    left_height: u32,
    right_height: u32,
    common_prefix_height: ?u32,
    first_block_divergence: ?BlockDivergence,
    meta_differs: bool,
    chain_differs: bool,
    history_differs: bool,
    note_trees_diff_mask: u8,
    balances: BalanceDiff,
    left_live_keys: u32,
    right_live_keys: u32,
    missing_in_right: u32,
    missing_in_left: u32,
    changed_coins: u32,
    changed_anchors: u32,
    changed_nullifiers: u32,
    first_key_diff: ?KeyDiff,

    pub fn total_missing_keys(self: *const Report) u64 {
        const total = @as(u64, self.missing_in_left) + @as(u64, self.missing_in_right);
        assert(total >= self.missing_in_left);
        assert(total >= self.missing_in_right);
        return total;
    }

    pub fn total_changed_entries(self: *const Report) u64 {
        const total = @as(u64, self.changed_coins) +
            @as(u64, self.changed_anchors) +
            @as(u64, self.changed_nullifiers);
        assert(total >= self.changed_coins);
        assert(total >= self.changed_anchors);
        return total;
    }

    pub fn has_index_diff(self: *const Report) bool {
        const any_count = self.missing_in_left != 0 or
            self.missing_in_right != 0 or
            self.changed_coins != 0 or
            self.changed_anchors != 0 or
            self.changed_nullifiers != 0;
        assert(any_count == (self.first_key_diff != null));
        assert(!any_count or !self.equal);
        return self.first_key_diff != null;
    }
};

const IndexDiff = struct {
    left_live: u32 = 0,
    right_live: u32 = 0,
    missing_in_right: u32 = 0,
    missing_in_left: u32 = 0,
    changed_coins: u32 = 0,
    changed_anchors: u32 = 0,
    changed_nullifiers: u32 = 0,
    first_key_diff: ?KeyDiff = null,
};

const CatalogDiff = struct {
    common_prefix_height: ?u32,
    first_divergence: ?BlockDivergence,
};

const key_tag_transparent: u8 = 0;
const key_tag_sprout_nf: u8 = 7;
const key_tag_sprout_anchor: u8 = 8;
const key_tag_pq_utxo: u8 = 9;

comptime {
    assert(@sizeOf(idx.Key) == 37);
    assert(@sizeOf(c.Hash) == 32);
    assert(@sizeOf(pools.Balances) == 6 * @sizeOf(i64));
    assert(key_tag_transparent == 0);
    assert(key_tag_sprout_nf == 7);
    assert(key_tag_sprout_anchor == 8);
    assert(key_tag_pq_utxo == 9);
}

/// Returns the minimum `u32` scratch workspace length required for `host`.
pub fn required_workspace(host: anytype) usize {
    comptime validate_host_shape(@TypeOf(host));
    const len = state_digest.required_storage(host);
    assert(len == host.index.table.len);
    assert(len <= std.math.maxInt(u32));
    return len;
}

/// Compares two independent node hosts deterministically using caller-owned scratch
/// workspaces (`workspace1.len >= left.index.table.len`,
/// `workspace2.len >= right.index.table.len`) and returns a compact diagnostic `Report`.
pub fn compare(
    left: anytype,
    right: anytype,
    workspace1: []u32,
    workspace2: []u32,
) Error!Report {
    comptime validate_host_shape(@TypeOf(left));
    comptime validate_host_shape(@TypeOf(right));

    const left_digest = try state_digest.compute(left, workspace1);
    const right_digest = try state_digest.compute(right, workspace2);
    try validate_catalog(left);
    try validate_catalog(right);

    const cat = compare_catalogs(&left.catalog, &right.catalog);
    const meta_differs = left.network != right.network or left.head.modern != right.head.modern;
    const chain_differs = !chains_equal(&left.head.chain, &right.head.chain);
    const history_differs = try history_differs_check(&left.head.tree, &right.head.tree);
    const note_mask = compare_note_trees(&left.head, &right.head);
    const bal = compare_balances(&left.head, &right.head);
    const idx_diff = try compare_indices(&left.index, &right.index, workspace1, workspace2);

    const report: Report = .{
        .equal = std.mem.eql(u8, &left_digest, &right_digest),
        .left_digest = left_digest,
        .right_digest = right_digest,
        .left_height = left.head.chain.height,
        .right_height = right.head.chain.height,
        .common_prefix_height = cat.common_prefix_height,
        .first_block_divergence = cat.first_divergence,
        .meta_differs = meta_differs,
        .chain_differs = chain_differs,
        .history_differs = history_differs,
        .note_trees_diff_mask = note_mask,
        .balances = bal,
        .left_live_keys = idx_diff.left_live,
        .right_live_keys = idx_diff.right_live,
        .missing_in_right = idx_diff.missing_in_right,
        .missing_in_left = idx_diff.missing_in_left,
        .changed_coins = idx_diff.changed_coins,
        .changed_anchors = idx_diff.changed_anchors,
        .changed_nullifiers = idx_diff.changed_nullifiers,
        .first_key_diff = idx_diff.first_key_diff,
    };
    assert(report.left_live_keys == left.index.live);
    assert(report.right_live_keys == right.index.live);
    return report;
}

fn validate_host_shape(comptime HostType: type) void {
    const Base = switch (@typeInfo(HostType)) {
        .pointer => |ptr| blk: {
            assert(ptr.size == .one);
            break :blk ptr.child;
        },
        .@"struct" => HostType,
        else => @compileError("state_compare.compare expects a Node or pointer to Node"),
    };
    comptime {
        assert(@hasField(Base, "network"));
        assert(@hasField(Base, "catalog"));
        assert(@hasField(Base, "index"));
        assert(@hasField(Base, "head"));
        assert(@hasField(Base, "stopped"));
        assert(@FieldType(Base, "network") == rules.Network);
        assert(@FieldType(Base, "catalog") == book.Catalog);
        assert(@FieldType(Base, "index") == idx.Index);
        assert(@FieldType(Base, "head") == ledger.State);
        assert(@FieldType(Base, "stopped") == bool);
    }
}

fn validate_catalog(host: anytype) Error!void {
    const cat = &host.catalog;
    if (cat.network != host.network) return error.CatalogCorrupt;
    if (cat.entries.len == 0 or cat.height >= cat.entries.len) return error.CatalogCorrupt;
    if (cat.height != host.head.chain.height) return error.CatalogCorrupt;
    if (!std.mem.eql(u8, &cat.entries[cat.height].hash, &host.head.chain.tip)) {
        return error.CatalogCorrupt;
    }
    assert(cat.height < cat.entries.len);
    assert(cat.height == host.head.chain.height);
}

fn compare_catalogs(left: *const book.Catalog, right: *const book.Catalog) CatalogDiff {
    assert(left.height < left.entries.len);
    assert(right.height < right.entries.len);

    const shared_max = @min(left.height, right.height);
    var common: ?u32 = null;
    var h: u32 = 0;
    while (h <= shared_max) : (h += 1) {
        const lh = left.entries[h].hash;
        const rh = right.entries[h].hash;
        if (!std.mem.eql(u8, &lh, &rh)) {
            return .{
                .common_prefix_height = common,
                .first_divergence = .{
                    .height = h,
                    .left_hash = lh,
                    .right_hash = rh,
                },
            };
        }
        common = h;
    }

    if (left.height == right.height) {
        return .{ .common_prefix_height = common, .first_divergence = null };
    }
    const next_h = shared_max + 1;
    if (left.height < right.height) {
        assert(next_h <= right.height);
        return .{
            .common_prefix_height = common,
            .first_divergence = .{
                .height = next_h,
                .left_hash = null,
                .right_hash = right.entries[next_h].hash,
            },
        };
    }
    assert(next_h <= left.height);
    return .{
        .common_prefix_height = common,
        .first_divergence = .{
            .height = next_h,
            .left_hash = left.entries[next_h].hash,
            .right_hash = null,
        },
    };
}

fn chains_equal(left: *const headers.Chain, right: *const headers.Chain) bool {
    assert(left.count >= 1 and left.count <= left.samples.len);
    assert(right.count >= 1 and right.count <= right.samples.len);

    if (left.network != right.network or
        left.height != right.height or
        left.work != right.work or
        left.count != right.count or
        !std.mem.eql(u8, &left.tip, &right.tip))
    {
        return false;
    }
    var i: u32 = 0;
    while (i < left.count) : (i += 1) {
        const ls = left.samples[i];
        const rs = right.samples[i];
        if (ls.time != rs.time or ls.bits != rs.bits) return false;
    }
    assert(i == left.count);
    return true;
}

fn history_differs_check(left: *const history.Tree, right: *const history.Tree) Error!bool {
    assert(history.peaks_max == 32);
    if (left.version != right.version or
        left.branch_id != right.branch_id or
        left.leaf_count != right.leaf_count or
        left.start_height != right.start_height or
        left.sapling_tx_total != right.sapling_tx_total or
        left.orchard_tx_total != right.orchard_tx_total or
        left.ironwood_tx_total != right.ironwood_tx_total)
    {
        return true;
    }

    var l_buf: [history.node_bytes_max]u8 = undefined;
    var r_buf: [history.node_bytes_max]u8 = undefined;
    var step: u32 = 0;
    while (step < history.peaks_max) : (step += 1) {
        const alt: u5 = @intCast(history.peaks_max - 1 - step);
        const bit = @as(u32, 1) << alt;
        if ((left.leaf_count & bit) == 0) continue;
        const l_enc = left.peaks[alt].serialize(left.version, &l_buf) catch {
            return error.InvalidHistoryTree;
        };
        const r_enc = right.peaks[alt].serialize(right.version, &r_buf) catch {
            return error.InvalidHistoryTree;
        };
        if (!std.mem.eql(u8, l_enc, r_enc)) return true;
    }
    assert(step == history.peaks_max);
    return false;
}

fn compare_note_trees(left: *const ledger.State, right: *const ledger.State) u8 {
    const l_roots = [4]c.Hash{
        left.sprout_tree.root(),
        left.notes.roots[0],
        left.notes.roots[1],
        left.notes.roots[2],
    };
    const r_roots = [4]c.Hash{
        right.sprout_tree.root(),
        right.notes.roots[0],
        right.notes.roots[1],
        right.notes.roots[2],
    };
    const l_sizes = [4]u64{
        left.sprout_tree.size(),
        left.notes.s.size(),
        left.notes.o.size(),
        left.notes.i.size(),
    };
    const r_sizes = [4]u64{
        right.sprout_tree.size(),
        right.notes.s.size(),
        right.notes.o.size(),
        right.notes.i.size(),
    };

    var mask: u8 = 0;
    var pool_id: u3 = 0;
    while (pool_id < 4) : (pool_id += 1) {
        if (l_sizes[pool_id] != r_sizes[pool_id] or
            !std.mem.eql(u8, &l_roots[pool_id], &r_roots[pool_id]))
        {
            mask |= @as(u8, 1) << pool_id;
        }
    }
    assert(pool_id == 4);
    assert(mask <= 0x0f);
    return mask;
}

fn reserve_equal(left: ?funding.ReserveState, right: ?funding.ReserveState) bool {
    const lv = left orelse return right == null;
    const rv = right orelse return false;
    assert(lv.balance <= std.math.maxInt(u64));
    assert(rv.balance <= std.math.maxInt(u64));
    return lv.balance == rv.balance;
}

fn compare_balances(left: *const ledger.State, right: *const ledger.State) BalanceDiff {
    var out: BalanceDiff = .{
        .left_balances = left.balances,
        .right_balances = right.balances,
        .left_fdldf = left.fdldf,
        .right_fdldf = right.fdldf,
        .left_reserve = left.reserve,
        .right_reserve = right.reserve,
    };
    var pool_idx: u3 = 0;
    while (pool_idx < 6) : (pool_idx += 1) {
        if (left.balances[pool_idx] != right.balances[pool_idx]) {
            out.mask |= @as(u8, 1) << pool_idx;
        }
    }
    if (left.fdldf != right.fdldf) out.mask |= @as(u8, 1) << 6;
    if (!reserve_equal(left.reserve, right.reserve)) out.mask |= @as(u8, 1) << 7;
    assert(pool_idx == 6);
    assert(out.mask <= 0xff);
    return out;
}

fn slot_key_less(index: *const idx.Index, lhs: u32, rhs: u32) bool {
    assert(lhs < index.table.len);
    assert(rhs < index.table.len);
    return std.mem.lessThan(u8, &index.table[lhs].key, &index.table[rhs].key);
}

fn collect_and_sort_slots(index: *const idx.Index, workspace: []u32) Error![]u32 {
    assert(workspace.len >= index.table.len);
    assert(index.table.len <= std.math.maxInt(u32));

    var occupied: u32 = 0;
    var slot: u32 = 0;
    const table_len: u32 = @intCast(index.table.len);
    while (slot < table_len) : (slot += 1) {
        if (index.table[slot].tag == .present) {
            workspace[occupied] = slot;
            occupied += 1;
        }
    }
    if (occupied != index.live) return error.CorruptIndex;
    const slots = workspace[0..occupied];
    std.sort.heap(u32, slots, index, slot_key_less);
    assert(slots.len == index.live);
    return slots;
}

fn payload_slice(index: *const idx.Index, start: u32, size: u32) Error![]const u8 {
    assert(index.used <= index.scripts.len);
    const end_u64 = @as(u64, start) + @as(u64, size);
    if (end_u64 > @as(u64, index.used)) return error.CorruptIndex;
    const end: usize = @intCast(end_u64);
    const slice = index.scripts[@as(usize, start)..end];
    assert(slice.len == @as(usize, size));
    return slice;
}

fn logical_cell_equal(
    left: *const idx.Index,
    left_slot: u32,
    right: *const idx.Index,
    right_slot: u32,
) Error!bool {
    assert(left_slot < left.table.len);
    assert(right_slot < right.table.len);
    const lc = &left.table[left_slot];
    const rc = &right.table[right_slot];
    assert(std.mem.eql(u8, &lc.key, &rc.key));

    return switch (lc.key[0]) {
        key_tag_transparent, key_tag_pq_utxo => blk: {
            if (lc.value.amount != rc.value.amount or
                lc.value.height != rc.value.height or
                lc.value.coinbase != rc.value.coinbase or
                lc.value.size != rc.value.size)
            {
                break :blk false;
            }
            const lp = try payload_slice(left, lc.value.start, lc.value.size);
            const rp = try payload_slice(right, rc.value.start, rc.value.size);
            break :blk std.mem.eql(u8, lp, rp);
        },
        1, 2, 3, 4, 5, 6, key_tag_sprout_nf => lc.value.height == rc.value.height,
        key_tag_sprout_anchor => blk: {
            if (lc.value.height != rc.value.height or lc.value.size != rc.value.size) {
                break :blk false;
            }
            const lp = try payload_slice(left, lc.value.start, lc.value.size);
            const rp = try payload_slice(right, rc.value.start, rc.value.size);
            break :blk std.mem.eql(u8, lp, rp);
        },
        else => error.UnknownKeyTag,
    };
}

fn record_value_mismatch(out: *IndexDiff, key: *const idx.Key) Error!void {
    assert(key.len == 37);
    switch (key[0]) {
        key_tag_transparent, key_tag_pq_utxo => out.changed_coins += 1,
        1, 2, 3, key_tag_sprout_nf => out.changed_nullifiers += 1,
        4, 5, 6, key_tag_sprout_anchor => out.changed_anchors += 1,
        else => return error.UnknownKeyTag,
    }
    if (out.first_key_diff == null) {
        out.first_key_diff = .{ .key = key.*, .tag = key[0], .kind = .value_mismatch };
    }
    assert(out.first_key_diff != null);
}

fn record_missing(out: *IndexDiff, key: *const idx.Key, kind: KeyDiffKind) void {
    assert(kind == .only_left or kind == .only_right);
    if (kind == .only_left) {
        out.missing_in_right += 1;
    } else {
        out.missing_in_left += 1;
    }
    if (out.first_key_diff == null) {
        out.first_key_diff = .{ .key = key.*, .tag = key[0], .kind = kind };
    }
    assert(out.first_key_diff != null);
}

fn compare_indices(
    left: *const idx.Index,
    right: *const idx.Index,
    workspace1: []u32,
    workspace2: []u32,
) Error!IndexDiff {
    const l_slots = try collect_and_sort_slots(left, workspace1);
    const r_slots = try collect_and_sort_slots(right, workspace2);

    var out: IndexDiff = .{
        .left_live = @intCast(l_slots.len),
        .right_live = @intCast(r_slots.len),
    };
    const bound = l_slots.len + r_slots.len;
    var li: usize = 0;
    var ri: usize = 0;
    var step: usize = 0;
    while (step < bound and (li < l_slots.len or ri < r_slots.len)) : (step += 1) {
        if (ri == r_slots.len) {
            record_missing(&out, &left.table[l_slots[li]].key, .only_left);
            li += 1;
            continue;
        }
        if (li == l_slots.len) {
            record_missing(&out, &right.table[r_slots[ri]].key, .only_right);
            ri += 1;
            continue;
        }
        const l_key = &left.table[l_slots[li]].key;
        const r_key = &right.table[r_slots[ri]].key;
        switch (std.mem.order(u8, l_key, r_key)) {
            .lt => {
                record_missing(&out, l_key, .only_left);
                li += 1;
            },
            .gt => {
                record_missing(&out, r_key, .only_right);
                ri += 1;
            },
            .eq => {
                if (!try logical_cell_equal(left, l_slots[li], right, r_slots[ri])) {
                    try record_value_mismatch(&out, l_key);
                }
                li += 1;
                ri += 1;
            },
        }
    }
    assert(li == l_slots.len);
    assert(ri == r_slots.len);
    return out;
}
