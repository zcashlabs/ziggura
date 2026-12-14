//! Bounded, zero-heap note commitment tree frontier and historical tree state derivation
//! for read-only Zcash RPC queries (`getblockheader`, `getblock`, `z_gettreestate`).
//!
//! Serves tip state directly from `ledger.State` in O(1) whenever possible, including exact
//! O(1) legacy serialization for Sprout, Sapling, empty trees, and odd-count Orchard/Ironwood
//! trees. When historical state (`height < tip`) or an even non-zero Orchard/Ironwood frontier
//! is requested, replays commitments from `catalog.Catalog` within explicit block and commitment
//! budgets and fails closed (`error.HistoricalStateUnavailable`) if the budget is exceeded.
//!
//! Provenance and licensing:
//! - Zcash legacy `CommitmentTree` serialization and note commitment tree rules: Zcash Protocol
//!   Specification §4.14, §5.3, §5.4.1.1, §5.4.1.3 (Electric Coin Company, CC-BY-SA-4.0 / MIT).
//! - Orchard & Ironwood depth-32 Sinsemilla frontier structure: ZIP 224 / ZIP 258 (MIT License)
//!   and local `src/consensus/trees/orchard.zig`, `src/consensus/trees/sapling.zig`,
//!   `src/consensus/trees/sprout.zig`.
//! - Zcash RPC `z_gettreestate` and `getblock` tree metadata semantics: `zcashd` (MIT License)
//!   and Zebra / Zakura (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../../storage/root.zig").catalog;
const ledger = @import("../../state/root.zig").ledger;
const pools = @import("../../state/root.zig").pools;
const pallas = @import("../../crypto/root.zig").pallas;
const sinsemilla = @import("../../crypto/root.zig").sinsemilla;
const sapling = @import("../../consensus/root.zig").sapling_tree;
const orchard = @import("../../consensus/root.zig").orchard_tree;
const sprout = @import("../../consensus/root.zig").sprout;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const rpc = @import("../wire/root.zig");
const v7_profile = @import("v7.zig");

/// Maximum catalog height replayed on demand for historical or even-Orchard tree queries.
pub const max_replay_blocks: u32 = 1024;

/// Maximum note commitments replayed per pool in a single RPC query.
pub const max_replay_commitments: u32 = 4096;

/// Canonical minimal Zcash legacy `CommitmentTree` bytes for any empty tree (`None, None, []`).
pub const empty_legacy_tree: [3]u8 = .{ 0, 0, 0 };

const orchard_parent_slots: u8 = orchard.depth - 1;
const orchard_full_parent_mask: u32 = (@as(u32, 1) << orchard_parent_slots) - 1;
pub const orchard_legacy_max_bytes: u32 = 33 + 33 + 1 + (@as(u32, orchard_parent_slots) * 33);

comptime {
    assert(max_replay_blocks >= 512);
    assert(max_replay_commitments >= 1024);
    assert(orchard_parent_slots == 31);
    assert(orchard_full_parent_mask == 0x7fff_ffff);
    assert(orchard_legacy_max_bytes == 1090);
    assert(sapling.legacy_max_bytes == 1090);
    assert(sprout.tree.legacy_max_bytes == 991);
}

pub const Error = error{
    HistoricalStateUnavailable,
    CorruptBlock,
    CorruptTransaction,
    BufferTooSmall,
    TreeFull,
    NonCanonicalCommitment,
    InvalidLegacyTree,
    Truncated,
    TrailingData,
};

/// Caller-owned scratch buffers for the four pool legacy frontiers in `z_gettreestate`.
pub const StateBuffers = struct {
    sprout: *[sprout.tree.legacy_max_bytes]u8,
    sapling: *[sapling.legacy_max_bytes]u8,
    orchard: *[orchard_legacy_max_bytes]u8,
    ironwood: *[orchard_legacy_max_bytes]u8,
};

/// Verified tree roots and note counts for verbose `getblock` (verbosity = 1 or 2).
pub const BlockTreeMeta = struct {
    final_sapling_root: ?c.Hash = null,
    final_orchard_root: ?c.Hash = null,
    trees: rpc.BlockTrees = .{},
};

/// Read-only tip commitment-tree view extracted from a live `ledger.State` or modern profile host.
pub const TreeSnapshot = struct {
    chain_height: u32,
    notes: *const pools.Trees,
    sprout_tree: *const sprout.Tree,
    modern: bool = false,

    pub fn from_state(head: *const ledger.State) TreeSnapshot {
        const modern = v7_profile.is_modern_head(head);
        assert(head.sprout_tree.size() <= sprout.max_leaves);
        assert(head.notes.s.size() <= sapling.max_leaves);
        return .{
            .chain_height = head.chain.height,
            .notes = &head.notes,
            .sprout_tree = &head.sprout_tree,
            .modern = modern,
        };
    }
};

const ActionPool = enum(u8) {
    orchard,
    ironwood,
};

/// Depth-32 incremental Orchard / Ironwood frontier retaining `(left, right, parents)` so
/// canonical minimal legacy `CommitmentTree` serialization works for both even and odd counts.
pub const OrchardFrontier = struct {
    left: pallas.Fp = pallas.Fp.zero,
    right: pallas.Fp = pallas.Fp.zero,
    parents: [orchard_parent_slots]pallas.Fp = .{pallas.Fp.zero} ** orchard_parent_slots,
    has_left: bool = false,
    has_right: bool = false,
    parent_mask: u32 = 0,

    pub fn init() OrchardFrontier {
        const f = OrchardFrontier{};
        assert(!f.has_left);
        assert(f.parent_mask == 0);
        return f;
    }

    pub fn size(self: *const OrchardFrontier) u64 {
        assert(self.parent_mask <= orchard_full_parent_mask);
        if (!self.has_left) {
            assert(!self.has_right);
            assert(self.parent_mask == 0);
            return 0;
        }
        const total: u64 = 1 +
            @as(u64, @intFromBool(self.has_right)) +
            (@as(u64, self.parent_mask) << 1);
        assert(total >= 1);
        assert(total <= orchard.max_leaves);
        return total;
    }

    pub fn append(self: *OrchardFrontier, commitment: [32]u8) Error!void {
        const leaf = pallas.Fp.from_bytes(commitment) catch return error.NonCanonicalCommitment;
        const before = self.size();
        try self.append_fp(leaf);
        assert(self.size() == before + 1);
    }

    pub fn append_fp(self: *OrchardFrontier, leaf: pallas.Fp) Error!void {
        const before = self.size();
        if (before >= orchard.max_leaves) return error.TreeFull;
        if (!self.has_left) {
            self.left = leaf;
            self.has_left = true;
            assert(self.size() == 1);
            return;
        }
        if (!self.has_right) {
            self.right = leaf;
            self.has_right = true;
            assert(self.size() == before + 1);
            return;
        }
        var carry = sinsemilla.merkle_crh(0, self.left, self.right);
        self.left = leaf;
        self.right = pallas.Fp.zero;
        self.has_right = false;
        var slot: u8 = 0;
        var placed = false;
        while (slot < orchard_parent_slots) : (slot += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(slot));
            if ((self.parent_mask & bit) == 0) {
                self.parents[slot] = carry;
                self.parent_mask |= bit;
                placed = true;
                break;
            }
            carry = sinsemilla.merkle_crh(slot + 1, self.parents[slot], carry);
            self.parents[slot] = pallas.Fp.zero;
            self.parent_mask &= ~bit;
        }
        assert(placed);
        assert(self.size() == before + 1);
    }

    pub fn root(self: *const OrchardFrontier) [32]u8 {
        assert(self.parent_mask <= orchard_full_parent_mask);
        if (!self.has_left) {
            assert(!self.has_right);
            return orchard.empty_roots[orchard.depth].to_bytes();
        }
        const right_fp = if (self.has_right) self.right else orchard.empty_roots[0];
        var cur = sinsemilla.merkle_crh(0, self.left, right_fp);
        var slot: u8 = 0;
        while (slot < orchard_parent_slots) : (slot += 1) {
            const level: u8 = slot + 1;
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(slot));
            if ((self.parent_mask & bit) != 0) {
                cur = sinsemilla.merkle_crh(level, self.parents[slot], cur);
            } else {
                cur = sinsemilla.merkle_crh(level, cur, orchard.empty_roots[level]);
            }
        }
        const out = cur.to_bytes();
        assert((out[31] & 0x80) == 0);
        return out;
    }

    pub fn legacy_len(self: *const OrchardFrontier) u32 {
        assert(self.parent_mask <= orchard_full_parent_mask);
        const pcount = minimal_parent_count(self.parent_mask);
        var total: u32 = 1 + (if (self.has_left) @as(u32, 32) else 0);
        total += 1 + (if (self.has_right) @as(u32, 32) else 0);
        total += 1 + @as(u32, pcount) + (@as(u32, @popCount(self.parent_mask)) * 32);
        assert(total >= 3);
        assert(total <= orchard_legacy_max_bytes);
        return total;
    }

    pub fn to_legacy(self: *const OrchardFrontier, out: []u8) Error![]const u8 {
        const needed = self.legacy_len();
        if (out.len < needed) return error.BufferTooSmall;
        var pos: u32 = 0;
        write_opt_fp(out, &pos, self.has_left, self.left);
        write_opt_fp(out, &pos, self.has_right, self.right);
        const pcount = minimal_parent_count(self.parent_mask);
        out[pos] = pcount;
        pos += 1;
        var slot: u8 = 0;
        while (slot < pcount) : (slot += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(slot));
            const present = (self.parent_mask & bit) != 0;
            write_opt_fp(out, &pos, present, self.parents[slot]);
        }
        assert(pos == needed);
        assert(pos <= orchard_legacy_max_bytes);
        return out[0..pos];
    }

    pub fn from_legacy(bytes: []const u8) Error!OrchardFrontier {
        if (bytes.len < 3) return error.Truncated;
        if (bytes.len > orchard_legacy_max_bytes) return error.TrailingData;
        var pos: u32 = 0;
        const left_opt = try read_opt_fp(bytes, &pos);
        const right_opt = try read_opt_fp(bytes, &pos);
        if (pos >= bytes.len) return error.Truncated;
        const pcount = bytes[pos];
        pos += 1;
        if (pcount > orchard_parent_slots) return error.InvalidLegacyTree;
        var f = OrchardFrontier.init();
        if (left_opt) |val| {
            f.left = val;
            f.has_left = true;
        }
        if (right_opt) |val| {
            f.right = val;
            f.has_right = true;
        }
        var slot: u8 = 0;
        while (slot < pcount) : (slot += 1) {
            if (try read_opt_fp(bytes, &pos)) |val| {
                f.parents[slot] = val;
                f.parent_mask |= @as(u32, 1) << @as(u5, @intCast(slot));
            }
        }
        if (pos != bytes.len) return error.TrailingData;
        if (!f.has_left and (f.has_right or f.parent_mask != 0)) return error.InvalidLegacyTree;
        assert(f.parent_mask <= orchard_full_parent_mask);
        assert(pos == bytes.len);
        return f;
    }
};

/// O(1) canonical minimal legacy `CommitmentTree` encoder for an odd-count `orchard.Tree`.
/// For odd `count`, `peaks[0]` is `left`, `right` is `None`, and `peaks[1..32]` map 1:1 to
/// `parents[0..31]`.
pub fn orchard_odd_to_legacy(tree: *const orchard.Tree, out: []u8) Error![]const u8 {
    assert(tree.count > 0);
    assert((tree.count & 1) == 1);
    const parent_mask: u32 = @intCast(tree.count >> 1);
    assert(parent_mask <= orchard_full_parent_mask);
    const pcount = minimal_parent_count(parent_mask);
    const needed: u32 = 33 + 1 + 1 + @as(u32, pcount) + (@as(u32, @popCount(parent_mask)) * 32);
    if (out.len < needed) return error.BufferTooSmall;
    var pos: u32 = 0;
    write_opt_fp(out, &pos, true, tree.peaks[0]);
    write_opt_fp(out, &pos, false, pallas.Fp.zero);
    out[pos] = pcount;
    pos += 1;
    var slot: u8 = 0;
    while (slot < pcount) : (slot += 1) {
        const bit: u32 = @as(u32, 1) << @as(u5, @intCast(slot));
        const present = (parent_mask & bit) != 0;
        write_opt_fp(out, &pos, present, tree.peaks[slot + 1]);
    }
    assert(pos == needed);
    assert(pos <= orchard_legacy_max_bytes);
    return out[0..pos];
}

/// Resolves the verified `finalsaplingroot` field for `getblockheader` at `height`.
pub fn header_sapling_root(
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    hdr: *const block.Header,
    height: u32,
) Error!c.Hash {
    const snap = TreeSnapshot.from_state(head);
    assert(height <= cat.height);
    assert(snap.chain_height == cat.height);
    return header_sapling_root_snapshot(cat, &snap, hdr, height);
}

/// Profile-aware `finalsaplingroot` resolution for `getblockheader` at `height`.
pub fn header_sapling_root_snapshot(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    hdr: *const block.Header,
    height: u32,
) Error!c.Hash {
    assert(height <= cat.height);
    assert(cat.height == snap.chain_height);
    const active = v7_profile.active_epoch(cat.network, snap.modern, height);
    if (!active.at_least(.sapling)) return c.zero;
    if (!active.at_least(.heartwood)) return hdr.commitment;
    if (height == cat.height) return snap.notes.roots[0];
    if (snap.notes.s.size() == 0) return snap.notes.roots[0];
    const replayed = try replay_sapling(cat, snap.modern, height);
    return replayed.root();
}

/// Resolves verified tree roots and sizes for verbose `getblock` (verbosity = 1 or 2) at `height`.
pub fn block_tree_meta(
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    hdr: *const block.Header,
    height: u32,
) Error!BlockTreeMeta {
    const snap = TreeSnapshot.from_state(head);
    assert(height <= cat.height);
    assert(snap.chain_height == cat.height);
    return block_tree_meta_snapshot(cat, &snap, hdr, height);
}

/// Profile-aware verified tree roots and sizes for verbose `getblock` at `height`.
pub fn block_tree_meta_snapshot(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    hdr: *const block.Header,
    height: u32,
) Error!BlockTreeMeta {
    assert(height <= cat.height);
    assert(cat.height == snap.chain_height);
    const active = v7_profile.active_epoch(cat.network, snap.modern, height);
    var meta: BlockTreeMeta = .{};
    if (!active.at_least(.sapling)) return meta;

    const sap = try resolve_sapling_summary(cat, snap, hdr, height, active);
    meta.final_sapling_root = sap.root;
    meta.trees.sapling_size = sap.size;
    if (!active.at_least(.nu5)) return meta;

    const orch = try resolve_action_summary(cat, snap, height, .orchard);
    meta.final_orchard_root = orch.root;
    meta.trees.orchard_size = orch.size;
    if (!active.at_least(.nu6_3)) return meta;

    const iron = try resolve_action_summary(cat, snap, height, .ironwood);
    meta.trees.ironwood_size = iron.size;
    return meta;
}

/// Resolves full verified pool roots and legacy frontier bytes for `z_gettreestate` at `height`.
pub fn build_tree_state(
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    hdr: *const block.Header,
    height: u32,
    buffers: *const StateBuffers,
) Error!rpc.TreeStateInfo {
    const snap = TreeSnapshot.from_state(head);
    assert(height <= cat.height);
    assert(snap.chain_height == cat.height);
    return build_tree_state_snapshot(cat, &snap, hdr, height, buffers);
}

/// Profile-aware full verified pool roots and legacy frontier bytes for `z_gettreestate`.
pub fn build_tree_state_snapshot(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    hdr: *const block.Header,
    height: u32,
    buffers: *const StateBuffers,
) Error!rpc.TreeStateInfo {
    assert(height <= cat.height);
    assert(cat.height == snap.chain_height);
    const active = v7_profile.active_epoch(cat.network, snap.modern, height);
    var info: rpc.TreeStateInfo = .{
        .hash = hdr.hash,
        .height = height,
        .time = hdr.time,
        .sprout = try resolve_sprout_state(cat, snap, height, buffers.sprout),
    };
    if (active.at_least(.sapling)) {
        info.sapling = try resolve_sapling_state(cat, snap, hdr, height, active, buffers.sapling);
    }
    if (active.at_least(.nu5)) {
        info.orchard = try resolve_action_state(cat, snap, height, .orchard, buffers.orchard);
    }
    if (active.at_least(.nu6_3)) {
        info.ironwood = try resolve_action_state(cat, snap, height, .ironwood, buffers.ironwood);
    }
    assert(info.height == height);
    return info;
}

const PoolSummary = struct {
    root: c.Hash,
    size: u64,
};

fn resolve_sapling_summary(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    hdr: *const block.Header,
    height: u32,
    active: rules.Epoch,
) Error!PoolSummary {
    assert(height <= cat.height);
    assert(active.at_least(.sapling));
    if (height == cat.height) {
        return .{ .root = snap.notes.roots[0], .size = snap.notes.s.size() };
    }
    if (snap.notes.s.size() == 0) {
        return .{ .root = snap.notes.roots[0], .size = 0 };
    }
    const replayed = try replay_sapling(cat, snap.modern, height);
    const computed_root = replayed.root();
    if (!active.at_least(.heartwood) and !std.mem.eql(u8, &computed_root, &hdr.commitment)) {
        return error.CorruptBlock;
    }
    return .{ .root = computed_root, .size = replayed.size() };
}

fn resolve_action_summary(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    height: u32,
    pool: ActionPool,
) Error!PoolSummary {
    assert(height <= cat.height);
    const tree = if (pool == .orchard) &snap.notes.o else &snap.notes.i;
    const tip_root = if (pool == .orchard) snap.notes.roots[1] else snap.notes.roots[2];
    if (height == cat.height) {
        return .{ .root = tip_root, .size = tree.size() };
    }
    if (tree.size() == 0) {
        return .{ .root = tip_root, .size = 0 };
    }
    const replayed = try replay_action_frontier(cat, snap.modern, height, pool);
    assert(replayed.size() <= tree.size());
    return .{ .root = replayed.root(), .size = replayed.size() };
}

fn resolve_sprout_state(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    height: u32,
    out: *[sprout.tree.legacy_max_bytes]u8,
) Error!rpc.PoolTreeState {
    assert(height <= cat.height);
    if (height == cat.height) {
        const bytes = snap.sprout_tree.to_legacy(out) catch return error.BufferTooSmall;
        assert(bytes.len >= 3);
        return .{ .final_root = snap.sprout_tree.root(), .final_state = bytes };
    }
    if (snap.sprout_tree.size() == 0) {
        return .{
            .final_root = sprout.tree.empty_roots[sprout.merkle_depth],
            .final_state = &empty_legacy_tree,
        };
    }
    const replayed = try replay_sprout(cat, snap.modern, height);
    const bytes = replayed.to_legacy(out) catch return error.BufferTooSmall;
    assert(bytes.len >= 3);
    return .{ .final_root = replayed.root(), .final_state = bytes };
}

fn resolve_sapling_state(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    hdr: *const block.Header,
    height: u32,
    active: rules.Epoch,
    out: *[sapling.legacy_max_bytes]u8,
) Error!rpc.PoolTreeState {
    assert(height <= cat.height);
    assert(active.at_least(.sapling));
    if (height == cat.height) {
        const bytes = snap.notes.s.to_legacy(out) catch return error.BufferTooSmall;
        assert(bytes.len >= 3);
        return .{ .final_root = snap.notes.roots[0], .final_state = bytes };
    }
    if (snap.notes.s.size() == 0) {
        return .{ .final_root = snap.notes.roots[0], .final_state = &empty_legacy_tree };
    }
    const replayed = try replay_sapling(cat, snap.modern, height);
    const computed_root = replayed.root();
    if (!active.at_least(.heartwood) and !std.mem.eql(u8, &computed_root, &hdr.commitment)) {
        return error.CorruptBlock;
    }
    const bytes = replayed.to_legacy(out) catch return error.BufferTooSmall;
    return .{ .final_root = computed_root, .final_state = bytes };
}

fn resolve_action_state(
    cat: *const catalog.Catalog,
    snap: *const TreeSnapshot,
    height: u32,
    pool: ActionPool,
    out: *[orchard_legacy_max_bytes]u8,
) Error!rpc.PoolTreeState {
    assert(height <= cat.height);
    const tree = if (pool == .orchard) &snap.notes.o else &snap.notes.i;
    const tip_root = if (pool == .orchard) snap.notes.roots[1] else snap.notes.roots[2];
    if (tree.size() == 0) {
        return .{ .final_root = tip_root, .final_state = &empty_legacy_tree };
    }
    if (height == cat.height and (tree.size() & 1) == 1) {
        const bytes = try orchard_odd_to_legacy(tree, out);
        assert(bytes.len >= 35);
        return .{ .final_root = tip_root, .final_state = bytes };
    }
    const replayed = try replay_action_frontier(cat, snap.modern, height, pool);
    const computed_root = replayed.root();
    if (height == cat.height and !std.mem.eql(u8, &computed_root, &tip_root)) {
        return error.CorruptBlock;
    }
    const bytes = try replayed.to_legacy(out);
    assert(bytes.len >= 3);
    return .{ .final_root = computed_root, .final_state = bytes };
}

fn replay_sprout(cat: *const catalog.Catalog, modern: bool, target_height: u32) Error!sprout.Tree {
    assert(target_height <= cat.height);
    if (target_height > max_replay_blocks) return error.HistoricalStateUnavailable;
    var tree = sprout.Tree.init();
    var appended: u32 = 0;
    var h: u32 = 0;
    while (h <= target_height) : (h += 1) {
        const active = v7_profile.active_epoch(cat.network, modern, h);
        const raw = cat.at(h) catch return error.CorruptBlock;
        const parsed = block.Parsed.parse(raw, cat.network) catch return error.CorruptBlock;
        var r = c.Reader.init(parsed.transactions) catch return error.CorruptBlock;
        for (0..parsed.count) |_| {
            const btx = block_tx.BlockTx.read_for_epoch(&r, active) catch
                return error.CorruptTransaction;
            if (btx.is_v7()) continue;
            const bundle = (sprout.Bundle.from_tx(btx.standard_tx()) catch
                return error.CorruptTransaction) orelse continue;
            var j: u32 = 0;
            while (j < bundle.count) : (j += 1) {
                if (max_replay_commitments - appended < 2) return error.HistoricalStateUnavailable;
                const js = bundle.get(j) catch return error.CorruptTransaction;
                tree.append_pair(js.commitments[0], js.commitments[1]) catch
                    return error.TreeFull;
                appended += 2;
            }
        }
        if (r.left() != 0) return error.CorruptBlock;
    }
    assert(appended <= max_replay_commitments);
    return tree;
}

fn replay_sapling(
    cat: *const catalog.Catalog,
    modern: bool,
    target_height: u32,
) Error!sapling.Tree {
    assert(target_height <= cat.height);
    if (target_height > max_replay_blocks) return error.HistoricalStateUnavailable;
    var tree = sapling.Tree.init();
    var appended: u32 = 0;
    var h: u32 = 0;
    while (h <= target_height) : (h += 1) {
        const active = v7_profile.active_epoch(cat.network, modern, h);
        const raw = cat.at(h) catch return error.CorruptBlock;
        const parsed = block.Parsed.parse(raw, cat.network) catch return error.CorruptBlock;
        var r = c.Reader.init(parsed.transactions) catch return error.CorruptBlock;
        for (0..parsed.count) |_| {
            const btx = block_tx.BlockTx.read_for_epoch(&r, active) catch
                return error.CorruptTransaction;
            const t = btx.standard_tx();
            if (t.sapling.output_count == 0) continue;
            const stride: u32 = if (t.version >= 5) 756 else 948;
            if (t.sapling.outputs.len != stride * t.sapling.output_count) {
                return error.CorruptTransaction;
            }
            for (0..t.sapling.output_count) |n| {
                if (appended >= max_replay_commitments) return error.HistoricalStateUnavailable;
                const slice = t.sapling.outputs[n * stride ..];
                tree.append(slice[32..64].*) catch return error.NonCanonicalCommitment;
                appended += 1;
            }
        }
        if (r.left() != 0) return error.CorruptBlock;
    }
    assert(appended <= max_replay_commitments);
    return tree;
}

fn replay_action_frontier(
    cat: *const catalog.Catalog,
    modern: bool,
    target_height: u32,
    pool: ActionPool,
) Error!OrchardFrontier {
    assert(target_height <= cat.height);
    if (target_height > max_replay_blocks) return error.HistoricalStateUnavailable;
    var frontier = OrchardFrontier.init();
    var appended: u32 = 0;
    var h: u32 = 0;
    while (h <= target_height) : (h += 1) {
        const active = v7_profile.active_epoch(cat.network, modern, h);
        const raw = cat.at(h) catch return error.CorruptBlock;
        const parsed = block.Parsed.parse(raw, cat.network) catch return error.CorruptBlock;
        var r = c.Reader.init(parsed.transactions) catch return error.CorruptBlock;
        for (0..parsed.count) |_| {
            const btx = block_tx.BlockTx.read_for_epoch(&r, active) catch
                return error.CorruptTransaction;
            const t = btx.standard_tx();
            const bundle = if (pool == .orchard) &t.orchard else &t.ironwood;
            if (bundle.count == 0) continue;
            if (bundle.items.len != bundle.count * 820) return error.CorruptTransaction;
            for (0..bundle.count) |n| {
                if (appended >= max_replay_commitments) return error.HistoricalStateUnavailable;
                const action = bundle.items[n * 820 ..];
                try frontier.append(action[96..128].*);
                appended += 1;
            }
        }
        if (r.left() != 0) return error.CorruptBlock;
    }
    assert(appended <= max_replay_commitments);
    return frontier;
}

fn minimal_parent_count(mask: u32) u8 {
    assert(mask <= orchard_full_parent_mask);
    if (mask == 0) return 0;
    const highest: u8 = @intCast(32 - @as(u32, @clz(mask)));
    assert(highest >= 1);
    assert(highest <= orchard_parent_slots);
    return highest;
}

fn write_opt_fp(out: []u8, pos: *u32, present: bool, fp: pallas.Fp) void {
    assert(pos.* < out.len);
    if (!present) {
        out[pos.*] = 0;
        pos.* += 1;
        return;
    }
    assert(out.len - pos.* >= 33);
    out[pos.*] = 1;
    out[pos.* + 1 ..][0..32].* = fp.to_bytes();
    pos.* += 33;
}

fn read_opt_fp(bytes: []const u8, pos: *u32) Error!?pallas.Fp {
    assert(pos.* <= bytes.len);
    if (pos.* >= bytes.len) return error.Truncated;
    const tag = bytes[pos.*];
    pos.* += 1;
    if (tag == 0) return null;
    if (tag != 1) return error.InvalidLegacyTree;
    if (bytes.len - pos.* < 32) return error.Truncated;
    const raw = bytes[pos.*..][0..32].*;
    pos.* += 32;
    const fp = pallas.Fp.from_bytes(raw) catch return error.NonCanonicalCommitment;
    assert(pos.* <= bytes.len);
    return fp;
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

test "OrchardFrontier and orchard_odd_to_legacy agree with orchard.Tree across 0..65 leaves" {
    var tree = orchard.Tree.init();
    var frontier = OrchardFrontier.init();
    var buf_f: [orchard_legacy_max_bytes]u8 = undefined;
    var buf_odd: [orchard_legacy_max_bytes]u8 = undefined;

    try testing.expectEqualSlices(u8, &empty_legacy_tree, try frontier.to_legacy(&buf_f));
    try testing.expectEqualSlices(u8, &tree.root(), &frontier.root());

    for (1..66) |n| {
        const fp = pallas.Fp.from_u64(@intCast(n * 97 + 13));
        const raw = fp.to_bytes();
        try tree.append(raw);
        try frontier.append(raw);
        try testing.expectEqual(@as(u64, n), frontier.size());
        try testing.expectEqualSlices(u8, &tree.root(), &frontier.root());

        const enc = try frontier.to_legacy(&buf_f);
        const decoded_tree = try orchard.Tree.from_legacy(enc);
        try testing.expectEqual(tree.size(), decoded_tree.size());
        try testing.expectEqualSlices(u8, &tree.root(), &decoded_tree.root());

        const decoded_f = try OrchardFrontier.from_legacy(enc);
        try testing.expectEqual(frontier.size(), decoded_f.size());
        try testing.expectEqualSlices(u8, &frontier.root(), &decoded_f.root());

        if ((n & 1) == 1) {
            const odd_enc = try orchard_odd_to_legacy(&tree, &buf_odd);
            try testing.expectEqualSlices(u8, enc, odd_enc);
        }
    }

    try testing.expectError(error.BufferTooSmall, frontier.to_legacy(buf_f[0..2]));
    try testing.expectError(error.Truncated, OrchardFrontier.from_legacy(&.{ 0, 0 }));
    const bad_frontier = [_]u8{ 0, 1 } ++ ([_]u8{0} ** 32) ++ [_]u8{0};
    try testing.expectError(error.InvalidLegacyTree, OrchardFrontier.from_legacy(&bad_frontier));
}

test "OrchardFrontier matches real Mainnet NU7 Orchard and Ironwood trees from fixtures/nu7.zref" {
    const reference = @import("../../testing/root.zig").reference;
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var rec: reference.Record = undefined;
    for (reference.first..reference.activation + 1) |_| rec = try reader.next();

    var orch_f = try OrchardFrontier.from_legacy(reader.trees[1]);
    var iron_f = try OrchardFrontier.from_legacy(reader.trees[2]);
    try testing.expectEqualSlices(u8, &rec.roots[1], &orch_f.root());
    try testing.expectEqualSlices(u8, &rec.roots[2], &iron_f.root());

    var enc_buf: [orchard_legacy_max_bytes]u8 = undefined;
    const orch_enc = try orch_f.to_legacy(&enc_buf);
    const orch_tree_check = try orchard.Tree.from_legacy(orch_enc);
    try testing.expectEqualSlices(u8, &rec.roots[1], &orch_tree_check.root());

    // Advance through real Mainnet NU7 blocks until both Orchard and Ironwood have updated.
    var orch_seen: u32 = 0;
    var iron_seen: u32 = 0;
    var checked_blocks: u32 = 0;
    const remaining: u32 = reference.last - reference.activation;
    for (0..remaining) |_| {
        const next_rec = try reader.next();
        const parsed = try block.Parsed.parse(next_rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        var orch_changed = false;
        var iron_changed = false;
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&tr);
            for (0..t.orchard.count) |i| {
                try orch_f.append(t.orchard.items[i * 820 ..][96..128].*);
                orch_changed = true;
                orch_seen += 1;
            }
            for (0..t.ironwood.count) |i| {
                try iron_f.append(t.ironwood.items[i * 820 ..][96..128].*);
                iron_changed = true;
                iron_seen += 1;
            }
        }
        if (orch_changed) {
            try testing.expectEqualSlices(u8, &next_rec.roots[1], &orch_f.root());
            const re_enc = try orch_f.to_legacy(&enc_buf);
            const rt = try orchard.Tree.from_legacy(re_enc);
            try testing.expectEqualSlices(u8, &next_rec.roots[1], &rt.root());
        }
        if (iron_changed) {
            try testing.expectEqualSlices(u8, &next_rec.roots[2], &iron_f.root());
            const re_enc = try iron_f.to_legacy(&enc_buf);
            const rt = try orchard.Tree.from_legacy(re_enc);
            try testing.expectEqualSlices(u8, &next_rec.roots[2], &rt.root());
        }
        checked_blocks += 1;
        if (checked_blocks >= 10 and orch_seen > 0 and iron_seen > 0) break;
    }
    try testing.expect(orch_seen > 0);
    try testing.expect(iron_seen > 0);
}

test "build_tree_state and block_tree_meta handle non-empty tip and historical replay" {
    const idx = @import("../../state/root.zig").index;
    var entries: [4]catalog.Entry = undefined;
    var bodies: [4096]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    const b1_bytes = @embedFile("../../testdata/regtest/regtest-1.bin");
    const b1 = try block.Parsed.parse(b1_bytes, .regtest);
    cat.publish(&b1, b1_bytes);

    const SmallMem = idx.Memory(.{
        .cells = 32,
        .changes = 8,
        .scripts = 256,
        .added_scripts = 128,
    });
    var imem: SmallMem = undefined;
    var index = imem.init(cat.entries[0].hash);
    var head = try ledger.State.init(.regtest, &index);
    head.chain.height = 1;
    head.chain.tip = cat.tip();
    try head.sprout_tree.append_pair(@splat(0x11), @splat(0x22));
    try head.notes.s.append(sapling.uncommitted_leaf);
    head.notes.roots[0] = head.notes.s.root();

    var s_buf: [sprout.tree.legacy_max_bytes]u8 = undefined;
    var sap_buf: [sapling.legacy_max_bytes]u8 = undefined;
    var o_buf: [orchard_legacy_max_bytes]u8 = undefined;
    var i_buf: [orchard_legacy_max_bytes]u8 = undefined;
    const bufs: StateBuffers = .{
        .sprout = &s_buf,
        .sapling = &sap_buf,
        .orchard = &o_buf,
        .ironwood = &i_buf,
    };

    // Tip (height 1, Canopy): serves non-empty Sprout & Sapling directly from head.
    const ts1 = try build_tree_state(&cat, &head, &b1.header, 1, &bufs);
    try testing.expectEqualSlices(u8, &head.sprout_tree.root(), &ts1.sprout.?.final_root.?);
    try testing.expect(ts1.sprout.?.final_state.?.len > 3);
    try testing.expectEqualSlices(u8, &head.notes.roots[0], &ts1.sapling.final_root.?);
    try testing.expect(ts1.sapling.final_state.?.len > 3);
    const meta1 = try block_tree_meta(&cat, &head, &b1.header, 1);
    try testing.expectEqual(@as(u64, 1), meta1.trees.sapling_size);
    try testing.expectEqualSlices(u8, &head.notes.roots[0], &meta1.final_sapling_root.?);

    // Historical height 0: replays catalog[0..=0] -> exact empty Sprout root & state!
    const b0 = try block.Parsed.parse(block.genesis(.regtest), .regtest);
    const ts0 = try build_tree_state(&cat, &head, &b0.header, 0, &bufs);
    try testing.expectEqualSlices(
        u8,
        &sprout.tree.empty_roots[sprout.merkle_depth],
        &ts0.sprout.?.final_root.?,
    );
    try testing.expectEqualSlices(u8, &empty_legacy_tree, ts0.sprout.?.final_state.?);
    try testing.expect(ts0.sapling.final_root == null);
    const hdr0_sap = try header_sapling_root(&cat, &head, &b0.header, 0);
    try testing.expectEqualSlices(u8, &c.zero, &hdr0_sap);

    // Odd non-empty Orchard at tip uses O(1) orchard_odd_to_legacy path cleanly.
    try head.notes.o.append(pallas.Fp.from_u64(42).to_bytes());
    head.notes.roots[1] = head.notes.o.root();
    const snap = TreeSnapshot.from_state(&head);
    const o_state = try resolve_action_state(&cat, &snap, 1, .orchard, &o_buf);
    try testing.expectEqualSlices(u8, &head.notes.roots[1], &o_state.final_root.?);
    const o_rt = try orchard.Tree.from_legacy(o_state.final_state.?);
    try testing.expectEqualSlices(u8, &head.notes.roots[1], &o_rt.root());
}
