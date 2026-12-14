//! Sapling note commitment incremental Merkle tree (depth 32, PedersenHash).
//!
//! Implements the Sapling note commitment tree (Zcash Protocol Spec §4.14, §5.4.1.3,
//! §5.4.1.7, §5.4.9.4) over our native Jubjub implementation, including canonical root
//! calculation, bounded static precomputation, and Zcash legacy CommitmentTree frontier
//! decoding and encoding.
//!
//! Design boundaries and limits:
//! - Tree capacity is fixed at 2^32 leaves (`depth = 32`); appending past 2^32 fails
//!   closed with `error.TreeFull`.
//! - Every node (leaf, parent, or root) is a canonical Jubjub base-field element
//!   (`u256 < jubjub.fq_modulus`) serialized in 32-byte little-endian order.
//! - `from_legacy` decodes Zcash legacy `CommitmentTree` bytes accepting both minimal
//!   trimmed `parents` (`zcashd`) and trailing-`None`-padded `parents` up to length 31
//!   (`incrementalmerkletree`), while failing closed on truncation, trailing bytes,
//!   invalid option tags, non-canonical field nodes, or invalid frontier structure.
//! - `to_legacy` emits canonical minimal legacy `CommitmentTree` bytes (trimmed
//!   `parents`, max `legacy_max_bytes = 1090` bytes).
//! - Precomputed PedersenHash tables and empty roots live in fixed static BSS storage
//!   (~263 KiB), initialized once via `std.once` with zero heap allocation in core.
//! - Provides frontier root tracking and legacy frontier serialization; Merkle witness
//!   / authentication path generation is out of scope.

const std = @import("std");
const assert = std.debug.assert;
const jubjub = @import("../../crypto/root.zig").jubjub;
const Fq = jubjub.Fq;
const Point = jubjub.Point;

/// Sapling note commitment Merkle tree depth (Zcash Protocol Spec §5.4.1.3).
pub const depth: u8 = 32;

/// Depth of a tracked Sapling note commitment subtree (`z_getsubtreesbyindex`).
/// Matches `zcashd` / Zebra / Zakura `TRACKED_SUBTREE_HEIGHT = 16` (MIT OR Apache-2.0).
pub const subtree_depth: u8 = 16;

/// Number of leaves in one completed depth-16 Sapling subtree (`2^16 = 65,536`).
pub const subtree_leaves: u64 = @as(u64, 1) << subtree_depth;

/// Maximum number of note commitments supported by a depth-32 tree (2^32).
pub const max_leaves: u64 = @as(u64, 1) << depth;

/// Minimum encoded byte length of a legacy CommitmentTree (empty tree: 00 00 00).
pub const legacy_min_bytes: u32 = 3;

/// Maximum encoded byte length of a depth-32 legacy CommitmentTree (1,090 bytes).
pub const legacy_max_bytes: u32 = 33 + 33 + 1 + (@as(u32, depth - 1) * 33);

/// BLAKE2s personalization for Sapling PedersenHash generators (§5.4.1.7).
pub const pedersen_domain: [8]u8 = "Zcash_PH".*;

/// Uncommitted Sapling leaf node: I2LEBSP_256(1) (Zcash Protocol Spec §5.4.1.3).
pub const uncommitted_leaf: [32]u8 = .{1} ++ (.{0} ** 31);

/// Explicit fail-closed error set for Sapling commitment tree operations.
pub const Error = error{
    TreeFull,
    NonCanonicalNode,
    InvalidLevel,
    Truncated,
    TrailingData,
    InvalidEncoding,
    InvalidFrontier,
    BufferTooSmall,
};

// MerkleCRH^Sapling hashes 6 + 255 + 255 = 516 bits = 172 3-bit chunks across 3 segments:
// - Segment 0: 63 chunks = 31 pairs + 1 single chunk (bits 0..189)
// - Segment 1: 63 chunks = 31 pairs + 1 single chunk (bits 189..378)
// - Segment 2: 46 chunks = 23 pairs (bits 378..516)
const seg0_pairs: u32 = 31;
const seg1_pairs: u32 = 31;
const seg2_pairs: u32 = 23;
const total_pairs: u32 = seg0_pairs + seg1_pairs + seg2_pairs;
const pair_entries: u32 = 32;
const single_entries: u32 = 4;
const merkle_input_bits: u32 = 6 + 255 + 255;

const edwards_d2: Fq = jubjub.edwards_d.double();

comptime {
    assert(depth == 32);
    assert(subtree_depth == 16);
    assert(subtree_depth < depth);
    assert(subtree_leaves == 65_536);
    assert(max_leaves == 4_294_967_296);
    assert((max_leaves & (subtree_leaves - 1)) == 0);
    assert(@sizeOf(Tree) == 1064);
    assert(legacy_max_bytes == 1090);
    assert(merkle_input_bits == 516);
    assert(total_pairs == 85);
    assert((seg0_pairs * 2 + 1) + (seg1_pairs * 2 + 1) + (seg2_pairs * 2) == 172);
    assert(172 * 3 == merkle_input_bits);
}

/// Precomputed affine Niels coordinates (v + u, v - u, 2d * u * v) for fast mixed addition.
const AffineNiels = struct {
    v_plus_u: Fq,
    v_minus_u: Fq,
    t2d: Fq,
};

/// Bounded static precomputed tables (~263 KiB BSS, initialized once on first use).
const Precomputed = struct {
    pairs: [total_pairs][pair_entries]AffineNiels,
    singles: [2][single_entries]AffineNiels,
    empty_roots: [depth + 1][32]u8,
};

var precomputed_storage: Precomputed = undefined;
const root_table = &precomputed_storage.empty_roots;
const pair_tables = &precomputed_storage.pairs;
const single_tables = &precomputed_storage.singles;
var precomputed_once = std.once(init_precomputed_tables);

/// Explicitly initializes the bounded static PedersenHash and empty-root tables.
pub fn precompute() void {
    precomputed_once.call();
    assert(is_canonical_node(root_table[0]));
    assert(is_canonical_node(root_table[depth]));
}

/// Returns the precomputed empty Sapling subtree root at `level` (0..=32).
pub fn empty_root(level: u8) [32]u8 {
    assert(level <= depth);
    precomputed_once.call();
    const node = root_table[level];
    assert(is_canonical_node(node));
    return node;
}

/// Evaluates MerkleCRH^Sapling(level, left, right) on validated canonical inputs (§5.4.1.3).
pub fn merkle_hash(level: u8, left: [32]u8, right: [32]u8) Error![32]u8 {
    if (level >= depth) return error.InvalidLevel;
    if (!is_canonical_node(left)) return error.NonCanonicalNode;
    if (!is_canonical_node(right)) return error.NonCanonicalNode;

    precomputed_once.call();
    const out = merkle_hash_canonical(level, left, right);
    assert(is_canonical_node(out));
    assert((out[31] & 0x80) == 0);
    return out;
}

/// Incremental Sapling note commitment Merkle tree of depth 32.
///
/// Stores the active rightmost frontier `(left, right, parents)` indexed by `leaf_count`:
/// - `leaf_count == 0`: empty tree.
/// - `leaf_count > 0`: `left` is present, `right` is present iff `(leaf_count - 1) & 1 == 1`,
///   and `parents[d]` (`0 <= d < 31`) is present iff `((leaf_count - 1) >> (d + 1)) & 1 == 1`.
pub const Tree = struct {
    left: [32]u8 = uncommitted_leaf,
    right: [32]u8 = uncommitted_leaf,
    parents: [depth - 1][32]u8 = [_][32]u8{uncommitted_leaf} ** (depth - 1),
    leaf_count: u64 = 0,

    /// Initializes an empty depth-32 Sapling note commitment tree.
    pub fn init() Tree {
        const tree = Tree{};
        assert(tree.leaf_count == 0);
        assert(tree.invariants_hold());
        return tree;
    }

    /// Returns the number of appended commitments (`0 ..= 2^32`).
    pub fn size(self: *const Tree) u64 {
        assert(self.leaf_count <= max_leaves);
        assert(self.invariants_hold());
        return self.leaf_count;
    }

    /// Returns true iff no commitments have been appended.
    pub fn is_empty(self: *const Tree) bool {
        assert(self.leaf_count <= max_leaves);
        assert((self.leaf_count == 0) == (self.size() == 0));
        return self.leaf_count == 0;
    }

    /// Returns true iff the tree has reached its 2^32 capacity.
    pub fn is_full(self: *const Tree) bool {
        assert(self.leaf_count <= max_leaves);
        assert((self.leaf_count == max_leaves) == (self.size() == max_leaves));
        return self.leaf_count == max_leaves;
    }

    /// Appends a canonical 32-byte Sapling extracted note commitment (`cmu`).
    pub fn append(self: *Tree, commitment: [32]u8) Error!void {
        assert(self.leaf_count <= max_leaves);
        const before = self.leaf_count;
        _ = try self.append_tracking(commitment);
        assert(self.leaf_count == before + 1);
        assert(self.invariants_hold());
    }

    /// Appends a canonical 32-byte Sapling extracted note commitment (`cmu`),
    /// returning the canonical 32-byte little-endian depth-16 subtree root
    /// (unreversed, matching `z_getsubtreesbyindex`) iff the new size is a
    /// multiple of `subtree_leaves` (65,536).
    pub fn append_tracking(self: *Tree, commitment: [32]u8) Error!?[32]u8 {
        assert(self.leaf_count <= max_leaves);
        if (!is_canonical_node(commitment)) return error.NonCanonicalNode;
        if (self.leaf_count == max_leaves) return error.TreeFull;

        if (self.leaf_count == 0) {
            self.left = commitment;
            self.leaf_count = 1;
            assert(self.invariants_hold());
            return null;
        }

        const prev_pos: u64 = self.leaf_count - 1;
        if ((prev_pos & 1) == 0) {
            self.right = commitment;
            self.leaf_count += 1;
            assert(self.invariants_hold());
            if ((self.leaf_count & (subtree_leaves - 1)) == 0) {
                return self.completed_subtree_root();
            }
            return null;
        }

        precomputed_once.call();
        var combined = merkle_hash_canonical(0, self.left, self.right);
        const parents_mask: u32 = @intCast(prev_pos >> 1);
        var d: u8 = 0;
        while (d < depth - 1) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            if ((parents_mask & bit) != 0) {
                combined = merkle_hash_canonical(d + 1, self.parents[d], combined);
                self.parents[d] = uncommitted_leaf;
            } else {
                self.parents[d] = combined;
                break;
            }
        }
        assert(d < depth - 1);

        self.left = commitment;
        self.right = uncommitted_leaf;
        self.leaf_count += 1;
        assert(self.leaf_count <= max_leaves);
        assert((self.leaf_count & (subtree_leaves - 1)) != 0);
        assert(self.invariants_hold());
        return null;
    }

    fn completed_subtree_root(self: *const Tree) [32]u8 {
        assert(self.leaf_count > 0);
        assert((self.leaf_count & (subtree_leaves - 1)) == 0);
        const pos: u64 = self.leaf_count - 1;
        const parents_mask: u32 = @intCast(pos >> 1);
        const low_mask: u32 = (@as(u32, 1) << (subtree_depth - 1)) - 1;
        assert((parents_mask & low_mask) == low_mask);

        precomputed_once.call();
        var cur = merkle_hash_canonical(0, self.left, self.right);
        var d: u8 = 0;
        while (d < subtree_depth - 1) : (d += 1) {
            cur = merkle_hash_canonical(d + 1, self.parents[d], cur);
        }
        assert(d == subtree_depth - 1);
        assert(is_canonical_node(cur));
        assert((cur[31] & 0x80) == 0);
        return cur;
    }

    /// Computes the canonical 32-byte little-endian Sapling commitment tree root.
    pub fn root(self: *const Tree) [32]u8 {
        assert(self.leaf_count <= max_leaves);
        assert(self.invariants_hold());
        precomputed_once.call();

        if (self.leaf_count == 0) {
            return root_table[depth];
        }

        const pos: u64 = self.leaf_count - 1;
        const right_node = if ((pos & 1) == 1)
            self.right
        else
            root_table[0];
        var cur = merkle_hash_canonical(0, self.left, right_node);

        const parents_mask: u32 = @intCast(pos >> 1);
        var d: u8 = 0;
        while (d < depth - 1) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            if ((parents_mask & bit) != 0) {
                cur = merkle_hash_canonical(d + 1, self.parents[d], cur);
            } else {
                cur = merkle_hash_canonical(d + 1, cur, root_table[d + 1]);
            }
        }
        assert(is_canonical_node(cur));
        return cur;
    }

    /// Decodes a Zcash legacy CommitmentTree frontier from serialized bytes.
    ///
    /// Accepts both minimal trimmed `parents` (`zcashd`) and trailing-`None`-padded
    /// `parents` up to length 31 (`incrementalmerkletree` / RPC seed format).
    pub fn from_legacy(bytes: []const u8) Error!Tree {
        var cursor: u32 = 0;
        const left_opt = try read_optional_node(bytes, &cursor);
        const right_opt = try read_optional_node(bytes, &cursor);
        const parents_len = try read_legacy_parents_len(bytes, &cursor);

        var tree = Tree{};
        var parents_mask: u32 = 0;
        var d: u8 = 0;
        while (d < parents_len) : (d += 1) {
            if (try read_optional_node(bytes, &cursor)) |node| {
                tree.parents[d] = node;
                parents_mask |= @as(u32, 1) << @as(u5, @intCast(d));
            }
        }

        if (cursor != bytes.len) return error.TrailingData;

        if (left_opt == null) {
            if (right_opt != null or parents_len != 0 or parents_mask != 0) {
                return error.InvalidFrontier;
            }
            assert(tree.leaf_count == 0);
            assert(tree.invariants_hold());
            return tree;
        }

        tree.left = left_opt.?;
        var pos: u64 = @as(u64, parents_mask) << 1;
        if (right_opt) |right_node| {
            tree.right = right_node;
            pos |= 1;
        }
        tree.leaf_count = pos + 1;
        assert(tree.leaf_count >= 1 and tree.leaf_count <= max_leaves);
        assert(tree.invariants_hold());
        return tree;
    }

    /// Returns the exact canonical minimal legacy CommitmentTree byte length (3..=1090).
    pub fn legacy_len(self: *const Tree) u32 {
        assert(self.leaf_count <= max_leaves);
        if (self.leaf_count == 0) return legacy_min_bytes;

        const pos: u64 = self.leaf_count - 1;
        const parents_mask: u32 = @intCast(pos >> 1);
        const parents_len: u32 = minimal_parents_len(parents_mask);
        const present_parents: u32 = @popCount(parents_mask);

        var total: u32 = 33; // left (Some)
        total += if ((pos & 1) == 1) @as(u32, 33) else @as(u32, 1); // right
        total += 1; // CompactSize(parents_len), always < 32
        total += parents_len + (present_parents * 32);
        assert(total >= legacy_min_bytes and total <= legacy_max_bytes);
        return total;
    }

    /// Encodes this tree into canonical minimal legacy CommitmentTree bytes.
    pub fn to_legacy(self: *const Tree, out: []u8) Error![]const u8 {
        assert(self.invariants_hold());
        const needed = self.legacy_len();
        if (out.len < needed) return error.BufferTooSmall;

        var cursor: u32 = 0;
        if (self.leaf_count == 0) {
            out[0] = 0;
            out[1] = 0;
            out[2] = 0;
            assert(needed == legacy_min_bytes);
            return out[0..legacy_min_bytes];
        }

        const pos: u64 = self.leaf_count - 1;
        write_optional_node(out, &cursor, self.left);
        write_optional_node(out, &cursor, if ((pos & 1) == 1) self.right else null);

        const parents_mask: u32 = @intCast(pos >> 1);
        const parents_len: u32 = minimal_parents_len(parents_mask);
        out[cursor] = @intCast(parents_len);
        cursor += 1;

        var d: u8 = 0;
        while (d < parents_len) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            const node: ?[32]u8 = if ((parents_mask & bit) != 0) self.parents[d] else null;
            write_optional_node(out, &cursor, node);
        }

        assert(cursor == needed);
        assert(cursor <= legacy_max_bytes);
        return out[0..cursor];
    }

    /// Merges a precomputed aligned-subtree summary covering `[self.leaf_count, +leaves)`.
    pub fn append_summary(self: *Tree, summary: *const Summary) Error!?[32]u8 {
        assert(self.invariants_hold());
        assert(summary.leaves < subtree_leaves);
        if (summary.leaves == 0) return null;
        if (summary.leaves > max_leaves - self.leaf_count) return error.TreeFull;
        precomputed_once.call();
        const before = self.leaf_count;
        var completed: ?[32]u8 = null;
        if (summary.has_first_odd) {
            assert((self.leaf_count & 1) == 1);
            completed = try self.append_tracking(summary.first_odd);
        }
        if (summary.len > 0 or summary.tail_len > 0) {
            assert((self.leaf_count & 1) == 0);
            assert(summary.tail_len == 1 or summary.tail_len == 2);
            if (self.leaf_count > 0) self.flush_pair_to_parents();
            for (0..summary.len) |i| {
                if (self.append_aligned_parent(summary.levels[i], summary.nodes[i])) |r| {
                    assert(completed == null);
                    completed = r;
                }
            }
            self.left = summary.tail_left;
            self.right = if (summary.tail_len == 2) summary.tail_right else uncommitted_leaf;
            self.leaf_count += summary.tail_len;
            if (summary.tail_len == 2 and (self.leaf_count & (subtree_leaves - 1)) == 0) {
                assert(completed == null);
                completed = self.completed_subtree_root();
            }
        }
        assert(self.leaf_count == before + summary.leaves);
        assert(self.invariants_hold());
        return completed;
    }

    fn flush_pair_to_parents(self: *Tree) void {
        assert(self.leaf_count > 0 and (self.leaf_count & 1) == 0);
        const parents_mask: u32 = @intCast((self.leaf_count - 1) >> 1);
        var combined = merkle_hash_canonical(0, self.left, self.right);
        var d: u8 = 0;
        while (d < depth - 1) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            if ((parents_mask & bit) != 0) {
                combined = merkle_hash_canonical(d + 1, self.parents[d], combined);
                self.parents[d] = uncommitted_leaf;
            } else {
                self.parents[d] = combined;
                break;
            }
        }
        assert(d < depth - 1);
    }

    fn append_aligned_parent(self: *Tree, level: u8, node: [32]u8) ?[32]u8 {
        assert(level >= 1 and level < subtree_depth);
        const span: u64 = @as(u64, 1) << @intCast(level);
        assert((self.leaf_count & (span - 1)) == 0);
        const parents_mask: u32 = @intCast(self.leaf_count >> 1);
        var combined = node;
        var completed: ?[32]u8 = null;
        var d: u8 = level - 1;
        while (d < depth - 1) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            if ((parents_mask & bit) != 0) {
                combined = merkle_hash_canonical(d + 1, self.parents[d], combined);
                self.parents[d] = uncommitted_leaf;
                if (d == subtree_depth - 2) completed = combined;
            } else {
                self.parents[d] = combined;
                break;
            }
        }
        assert(d < depth - 1);
        self.leaf_count += span;
        return completed;
    }

    fn invariants_hold(self: *const Tree) bool {
        if (self.leaf_count > max_leaves) return false;
        if (self.leaf_count == 0) return true;
        if (!is_canonical_node(self.left)) return false;

        const pos: u64 = self.leaf_count - 1;
        if ((pos & 1) == 1 and !is_canonical_node(self.right)) return false;

        const parents_mask: u32 = @intCast(pos >> 1);
        var d: u8 = 0;
        while (d < depth - 1) : (d += 1) {
            const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
            if ((parents_mask & bit) != 0 and !is_canonical_node(self.parents[d])) {
                return false;
            }
        }
        return true;
    }
};

pub const max_summary_nodes: u32 = 32;

/// Precomputed maximal aligned power-of-2 subtrees for one block's Sapling commitments.
pub const Summary = struct {
    first_odd: [32]u8 = undefined,
    has_first_odd: bool = false,
    nodes: [max_summary_nodes][32]u8 = undefined,
    levels: [max_summary_nodes]u8 = undefined,
    len: u8 = 0,
    tail_left: [32]u8 = undefined,
    tail_right: [32]u8 = undefined,
    tail_len: u8 = 0,
    leaves: u32 = 0,
};

/// Streaming aligned-subtree reducer using batched Jubjub u-coordinate inversions.
pub const Builder = struct {
    cur: u64,
    summary: Summary = .{},
    chunk: [64][32]u8 = undefined,
    chunk_len: u8 = 0,

    pub fn init(start_count: u64) Builder {
        assert(start_count <= max_leaves);
        precomputed_once.call();
        assert(is_canonical_node(root_table[0]));
        return .{ .cur = start_count };
    }

    pub fn push(self: *Builder, commitment: [32]u8) Error!void {
        if (!is_canonical_node(commitment)) return error.NonCanonicalNode;
        if (self.cur >= max_leaves) return error.TreeFull;
        assert(self.summary.leaves < subtree_leaves - 1);
        if (self.summary.leaves == 0 and (self.cur & 1) == 1) {
            self.summary.first_odd = commitment;
            self.summary.has_first_odd = true;
            self.cur += 1;
            self.summary.leaves += 1;
            return;
        }
        if (self.chunk_len > 0 and (self.cur & 63) == 0) {
            self.flush_even(self.cur - self.chunk_len, self.chunk[0..self.chunk_len]);
            self.chunk_len = 0;
        }
        self.chunk[self.chunk_len] = commitment;
        self.chunk_len += 1;
        self.cur += 1;
        self.summary.leaves += 1;
    }

    pub fn finish(self: *Builder) Summary {
        assert(self.chunk_len <= 64);
        if (self.chunk_len == 0) return self.summary;
        const start = self.cur - self.chunk_len;
        assert((start & 1) == 0);
        const tail_len: u8 = if ((self.chunk_len & 1) == 1) 1 else 2;
        const prefix_len: u8 = self.chunk_len - tail_len;
        if (prefix_len > 0) self.flush_even(start, self.chunk[0..prefix_len]);
        self.summary.tail_left = self.chunk[prefix_len];
        if (tail_len == 2) self.summary.tail_right = self.chunk[prefix_len + 1];
        self.summary.tail_len = tail_len;
        self.chunk_len = 0;
        return self.summary;
    }

    fn flush_even(self: *Builder, start_pos: u64, slice: [][32]u8) void {
        assert((start_pos & 1) == 0 and (slice.len & 1) == 0);
        assert(slice.len >= 2 and slice.len <= 64);
        var off: u8 = 0;
        var pos = start_pos;
        while (off < slice.len) {
            const rem: u8 = @intCast(slice.len - off);
            const ctz: u8 = if (pos == 0) 6 else @intCast(@min(@ctz(pos), 6));
            const fit_lvl: u8 = 7 - @as(u8, @intCast(@clz(rem)));
            const lvl = @min(ctz, fit_lvl);
            assert(lvl >= 1 and lvl <= 6);
            const span: u8 = @as(u8, 1) << @intCast(lvl);
            const node = reduce_aligned_chunk(slice[off .. off + span], lvl);
            self.push_node(pos, lvl, node);
            off += span;
            pos += span;
        }
        assert(off == slice.len);
    }

    fn push_node(self: *Builder, start_pos: u64, start_lvl: u8, start_node: [32]u8) void {
        assert(start_lvl >= 1 and start_lvl < subtree_depth);
        var pos = start_pos;
        var lvl = start_lvl;
        var node = start_node;
        while (self.summary.len > 0 and
            self.summary.levels[self.summary.len - 1] == lvl and
            ((pos >> @intCast(lvl)) & 1) == 1)
        {
            const left = self.summary.nodes[self.summary.len - 1];
            self.summary.len -= 1;
            node = merkle_hash_canonical(lvl, left, node);
            pos -= @as(u64, 1) << @intCast(lvl);
            lvl += 1;
            assert(lvl < subtree_depth);
        }
        assert(self.summary.len < max_summary_nodes);
        self.summary.nodes[self.summary.len] = node;
        self.summary.levels[self.summary.len] = lvl;
        self.summary.len += 1;
    }
};

fn reduce_aligned_chunk(buf: [][32]u8, target_level: u8) [32]u8 {
    const count: usize = @as(usize, 1) << @intCast(target_level);
    assert(buf.len == count and target_level >= 1 and target_level <= 6);
    var cur = count;
    var lvl: u8 = 0;
    while (lvl < target_level) : (lvl += 1) {
        const next = cur / 2;
        merkle_hash_batch(lvl, buf[0..cur], buf[0..next]);
        cur = next;
    }
    assert(cur == 1);
    return buf[0];
}

// -----------------------------------------------------------------------------
// Precomputed PedersenHash (MerkleCRH^Sapling) & Wire Serialization Internals
// -----------------------------------------------------------------------------

fn init_precomputed_tables() void {
    const g0 = pedersen_generator(0);
    const g1 = pedersen_generator(1);
    const g2 = pedersen_generator(2);

    var cur = g0;
    var p_idx: u32 = 0;
    var k: u32 = 0;
    while (k < seg0_pairs) : (k += 1) {
        cur = build_pair_table(cur, &pair_tables[p_idx]);
        p_idx += 1;
    }
    build_single_table(cur, &single_tables[0]);

    cur = g1;
    k = 0;
    while (k < seg1_pairs) : (k += 1) {
        cur = build_pair_table(cur, &pair_tables[p_idx]);
        p_idx += 1;
    }
    build_single_table(cur, &single_tables[1]);

    cur = g2;
    k = 0;
    while (k < seg2_pairs) : (k += 1) {
        cur = build_pair_table(cur, &pair_tables[p_idx]);
        p_idx += 1;
    }
    assert(p_idx == total_pairs);

    root_table[0] = uncommitted_leaf;
    var lvl: u8 = 0;
    while (lvl < depth) : (lvl += 1) {
        const prev = root_table[lvl];
        root_table[lvl + 1] = merkle_hash_canonical(lvl, prev, prev);
    }
    assert(is_canonical_node(root_table[depth]));
}

fn pedersen_generator(segment_index: u32) Point {
    assert(segment_index < 3);
    var idx_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &idx_le, segment_index, .little);
    const point = jubjub.find_group_hash(pedersen_domain, &idx_le) orelse unreachable;
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

fn build_pair_table(base: Point, out: *[pair_entries]AffineNiels) Point {
    assert(base.is_on_curve());
    assert(!base.is_identity());

    const m1 = base;
    const m2 = m1.double();
    const m3 = m2.add(m1);
    const m4 = m2.double();
    const a_muls = [4]Point{ m1, m2, m3, m4 };

    const b16 = m4.double().double();
    const b32 = b16.double();
    const b48 = b32.add(b16);
    const b64 = b32.double();
    const b_muls = [4]Point{ b16, b32, b48, b64 };

    var ext: [pair_entries]Point = undefined;
    var b_idx: u32 = 0;
    while (b_idx < 4) : (b_idx += 1) {
        var a_idx: u32 = 0;
        while (a_idx < 4) : (a_idx += 1) {
            ext[(b_idx << 3) | a_idx] = b_muls[b_idx].add(a_muls[a_idx]);
            ext[(b_idx << 3) | 4 | a_idx] = b_muls[b_idx].sub(a_muls[a_idx]);
        }
    }
    normalize_to_niels(pair_entries, &ext, out);

    // Advance by 2^8 = 256 to reach the base point for the next chunk pair.
    const next_base = b64.double().double();
    assert(next_base.is_on_curve());
    assert(!next_base.is_identity());
    return next_base;
}

fn build_single_table(base: Point, out: *[single_entries]AffineNiels) void {
    assert(base.is_on_curve());
    assert(!base.is_identity());
    const m1 = base;
    const m2 = m1.double();
    const m3 = m2.add(m1);
    const m4 = m2.double();
    const ext = [single_entries]Point{ m1, m2, m3, m4 };
    normalize_to_niels(single_entries, &ext, out);
}

/// Converts `n` extended points to `AffineNiels` using a single batch field inversion.
fn normalize_to_niels(comptime n: u32, extended: *const [n]Point, out: *[n]AffineNiels) void {
    comptime assert(n >= 1 and n <= pair_entries);
    var prefix: [n]Fq = undefined;
    prefix[0] = extended[0].z;
    assert(!prefix[0].is_zero());

    var i: u32 = 1;
    while (i < n) : (i += 1) {
        assert(!extended[i].z.is_zero());
        prefix[i] = prefix[i - 1].mul(extended[i].z);
    }

    var acc_inv = prefix[n - 1].invert() orelse unreachable;
    var rev: u32 = n;
    while (rev > 0) {
        rev -= 1;
        const z_inv = if (rev == 0) acc_inv else acc_inv.mul(prefix[rev - 1]);
        assert(z_inv.mul(extended[rev].z).eql(Fq.one));
        acc_inv = acc_inv.mul(extended[rev].z);

        const u = extended[rev].u.mul(z_inv);
        const v = extended[rev].v.mul(z_inv);
        out[rev] = .{
            .v_plus_u = v.add(u),
            .v_minus_u = v.sub(u),
            .t2d = edwards_d2.mul(u).mul(v),
        };
    }
    assert(acc_inv.eql(Fq.one));
}

fn add_niels(p: Point, q: AffineNiels, negate: bool) Point {
    assert(!p.z.is_zero());
    const v_minus_u = p.v.sub(p.u);
    const v_plus_u = p.v.add(p.u);
    const a = v_minus_u.mul(if (negate) q.v_plus_u else q.v_minus_u);
    const b = v_plus_u.mul(if (negate) q.v_minus_u else q.v_plus_u);
    const c = p.t1.mul(p.t2).mul(q.t2d);
    const d = p.z.double();

    const e = b.sub(a);
    const f = if (negate) d.add(c) else d.sub(c);
    const g = if (negate) d.sub(c) else d.add(c);
    const h = b.add(a);

    const out = Point{
        .u = e.mul(f),
        .v = g.mul(h),
        .z = f.mul(g),
        .t1 = e,
        .t2 = h,
    };
    assert(!out.z.is_zero());
    return out;
}

/// Evaluates MerkleCRH^Sapling into an extended Jubjub point before u-coordinate extraction.
fn merkle_point_canonical(level: u8, left: [32]u8, right: [32]u8) Point {
    assert(level < depth);
    assert(is_canonical_node(left));
    assert(is_canonical_node(right));

    const words = pack_merkle_bits(level, left, right);
    var acc = Point.identity;
    var pair_idx: u32 = 0;

    // Segment 0: 31 chunk pairs (bits 0..186) + 1 single chunk (bits 186..189).
    acc = accum_pairs(acc, &words, 0, seg0_pairs, &pair_idx);
    acc = accum_single(acc, &words, 186, 0);

    // Segment 1: 31 chunk pairs (bits 189..375) + 1 single chunk (bits 375..378).
    acc = accum_pairs(acc, &words, 189, seg1_pairs, &pair_idx);
    acc = accum_single(acc, &words, 375, 1);

    // Segment 2: 23 chunk pairs (bits 378..516).
    acc = accum_pairs(acc, &words, 378, seg2_pairs, &pair_idx);
    assert(pair_idx == total_pairs);
    assert(!acc.z.is_zero());
    return acc;
}

/// Evaluates MerkleCRH^Sapling using the precomputed 2-chunk AffineNiels tables.
fn merkle_hash_canonical(level: u8, left: [32]u8, right: [32]u8) [32]u8 {
    assert(level < depth);
    const out = merkle_point_canonical(level, left, right).extract_u();
    assert(is_canonical_node(out));
    return out;
}

/// Evaluates up to 32 MerkleCRH^Sapling hashes at `level`, sharing one Fq inversion.
fn merkle_hash_batch(level: u8, pairs: []const [32]u8, out: [][32]u8) void {
    assert(level < depth);
    assert(out.len > 0 and out.len <= 32);
    assert(pairs.len == out.len * 2);
    var pts: [32]Point = undefined;
    var prefix: [32]Fq = undefined;
    var acc = Fq.one;
    for (0..out.len) |i| {
        const pt = merkle_point_canonical(level, pairs[2 * i], pairs[2 * i + 1]);
        pts[i] = pt;
        prefix[i] = acc;
        acc = acc.mul(pt.z);
    }
    var inv = acc.invert() orelse unreachable;
    var i: usize = out.len;
    while (i > 0) {
        i -= 1;
        const z_inv = prefix[i].mul(inv);
        inv = inv.mul(pts[i].z);
        out[i] = pts[i].u.mul(z_inv).to_bytes();
        assert(is_canonical_node(out[i]));
    }
    assert(inv.eql(Fq.one));
}

fn accum_pairs(
    start: Point,
    words: *const [9]u64,
    first_bit: u32,
    pair_count: u32,
    pair_idx: *u32,
) Point {
    assert(first_bit + pair_count * 6 <= merkle_input_bits);
    assert(pair_idx.* + pair_count <= total_pairs);

    var acc = start;
    var bit_pos = first_bit;
    var k: u32 = 0;
    while (k < pair_count) : (k += 1) {
        const bits6 = extract_bits(words, bit_pos, 6);
        const negate = (bits6 & 0x20) != 0;
        const entry_idx: u32 = if (negate) (bits6 & 0x1f) ^ 0x04 else (bits6 & 0x1f);
        acc = add_niels(acc, pair_tables[pair_idx.*][entry_idx], negate);
        pair_idx.* += 1;
        bit_pos += 6;
    }
    assert(!acc.z.is_zero());
    return acc;
}

fn accum_single(start: Point, words: *const [9]u64, bit_pos: u32, single_idx: u32) Point {
    assert(bit_pos + 3 <= merkle_input_bits);
    assert(single_idx < 2);
    const bits3 = extract_bits(words, bit_pos, 3);
    const negate = (bits3 & 0x04) != 0;
    const entry_idx: u32 = bits3 & 0x03;
    const out = add_niels(start, single_tables[single_idx][entry_idx], negate);
    assert(!out.z.is_zero());
    return out;
}

/// Packs 6-bit `level` || 255-bit `left` || 255-bit `right` (516 bits total) into 9 u64s.
fn pack_merkle_bits(level: u8, left: [32]u8, right: [32]u8) [9]u64 {
    assert(level < depth);
    const l0 = std.mem.readInt(u64, left[0..8], .little);
    const l1 = std.mem.readInt(u64, left[8..16], .little);
    const l2 = std.mem.readInt(u64, left[16..24], .little);
    const l3 = std.mem.readInt(u64, left[24..32], .little);
    const r0 = std.mem.readInt(u64, right[0..8], .little);
    const r1 = std.mem.readInt(u64, right[8..16], .little);
    const r2 = std.mem.readInt(u64, right[16..24], .little);
    const r3 = std.mem.readInt(u64, right[24..32], .little);
    assert((l3 >> 63) == 0);
    assert((r3 >> 63) == 0);

    const words = [9]u64{
        @as(u64, level) | (l0 << 6),
        (l0 >> 58) | (l1 << 6),
        (l1 >> 58) | (l2 << 6),
        (l2 >> 58) | (l3 << 6),
        (l3 >> 58) | (r0 << 5),
        (r0 >> 59) | (r1 << 5),
        (r1 >> 59) | (r2 << 5),
        (r2 >> 59) | (r3 << 5),
        r3 >> 59,
    };
    assert(words[8] < 16);
    return words;
}

fn extract_bits(words: *const [9]u64, bit_pos: u32, comptime width: u6) u6 {
    comptime assert(width == 3 or width == 6);
    assert(bit_pos + width <= merkle_input_bits);
    const word_idx: u32 = bit_pos >> 6;
    const offset: u6 = @intCast(bit_pos & 63);
    const mask: u64 = (@as(u64, 1) << width) - 1;
    var val: u64 = words[word_idx] >> offset;
    if (@as(u32, offset) + width > 64) {
        const hi_shift: u6 = @intCast(64 - @as(u32, offset));
        val |= words[word_idx + 1] << hi_shift;
    }
    const out: u6 = @intCast(val & mask);
    assert(out < (@as(u8, 1) << width));
    return out;
}

fn is_canonical_node(bytes: [32]u8) bool {
    const limbs = [4]u64{
        std.mem.readInt(u64, bytes[0..8], .little),
        std.mem.readInt(u64, bytes[8..16], .little),
        std.mem.readInt(u64, bytes[16..24], .little),
        std.mem.readInt(u64, bytes[24..32], .little),
    };
    const ok = Fq.is_canonical_limbs(limbs);
    if (ok) assert((bytes[31] & 0x80) == 0);
    assert(ok == (std.mem.readInt(u256, &bytes, .little) < jubjub.fq_modulus));
    return ok;
}

fn minimal_parents_len(parents_mask: u32) u32 {
    assert((parents_mask >> (depth - 1)) == 0);
    if (parents_mask == 0) return 0;
    const len: u32 = 32 - @as(u32, @clz(parents_mask));
    assert(len >= 1 and len <= depth - 1);
    return len;
}

fn read_optional_node(bytes: []const u8, cursor: *u32) Error!?[32]u8 {
    assert(cursor.* <= bytes.len);
    if (cursor.* >= bytes.len) return error.Truncated;
    const tag = bytes[cursor.*];
    cursor.* += 1;

    switch (tag) {
        0 => return null,
        1 => {
            if (bytes.len - cursor.* < 32) return error.Truncated;
            const node: [32]u8 = bytes[cursor.*..][0..32].*;
            cursor.* += 32;
            if (!is_canonical_node(node)) return error.NonCanonicalNode;
            assert(cursor.* <= bytes.len);
            return node;
        },
        else => return error.InvalidEncoding,
    }
}

fn read_legacy_parents_len(bytes: []const u8, cursor: *u32) Error!u8 {
    assert(cursor.* <= bytes.len);
    if (cursor.* >= bytes.len) return error.Truncated;
    const tag = bytes[cursor.*];
    cursor.* += 1;

    if (tag < 253) {
        if (tag > depth - 1) return error.InvalidFrontier;
        assert(tag <= depth - 1);
        return tag;
    }

    // Validate canonical CompactSize for multi-byte tags before rejecting > depth - 1.
    const extra: u32 = switch (tag) {
        253 => 2,
        254 => 4,
        255 => 8,
        else => unreachable,
    };
    if (bytes.len - cursor.* < extra) return error.Truncated;
    const val: u64 = switch (tag) {
        253 => std.mem.readInt(u16, bytes[cursor.*..][0..2], .little),
        254 => std.mem.readInt(u32, bytes[cursor.*..][0..4], .little),
        255 => std.mem.readInt(u64, bytes[cursor.*..][0..8], .little),
        else => unreachable,
    };
    const min_val: u64 = switch (tag) {
        253 => 253,
        254 => 0x1_0000,
        255 => 0x1_0000_0000,
        else => unreachable,
    };
    if (val < min_val) return error.InvalidEncoding;
    return error.InvalidFrontier;
}

fn write_optional_node(out: []u8, cursor: *u32, maybe_node: ?[32]u8) void {
    assert(cursor.* < out.len);
    if (maybe_node) |node| {
        assert(out.len - cursor.* >= 33);
        assert(is_canonical_node(node));
        out[cursor.*] = 1;
        @memcpy(out[cursor.* + 1 ..][0..32], &node);
        cursor.* += 33;
    } else {
        out[cursor.*] = 0;
        cursor.* += 1;
    }
}

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Malformed-Input, Fixture Replay, and Property Tests
// -----------------------------------------------------------------------------

fn test_hex_bytes(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(10_000);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn test_hex_slice(hex: []const u8, buf: []u8) []const u8 {
    const out = std.fmt.hexToBytes(buf, hex) catch unreachable;
    return out;
}

/// Independent un-tabled MerkleCRH^Sapling reference using direct jubjub.Point.mul.
fn test_merkle_hash_reference(level: u8, left: [32]u8, right: [32]u8) [32]u8 {
    const words = pack_merkle_bits(level, left, right);
    var result = Point.identity;
    var seg: u32 = 0;
    var bit_pos: u32 = 0;
    while (bit_pos < merkle_input_bits) : (seg += 1) {
        var acc = jubjub.Fr.zero;
        var cur = jubjub.Fr.one;
        var chunk: u32 = 0;
        while (chunk < 63 and bit_pos < merkle_input_bits) : (chunk += 1) {
            const b = extract_bits(&words, bit_pos, 3);
            bit_pos += 3;
            var term = cur;
            if ((b & 1) != 0) term = term.add(cur);
            cur = cur.double();
            if ((b & 2) != 0) term = term.add(cur);
            if ((b & 4) != 0) term = term.neg();
            acc = acc.add(term);
            if (chunk + 1 < 63) cur = cur.double().double().double();
        }
        result = result.add(pedersen_generator(seg).mul(acc));
    }
    return result.extract_u();
}

const TestVectors = struct {
    // Published empty roots 0..32 from zcash_primitives/src/merkle_tree.rs.
    const empty_roots_hex = [depth + 1]*const [64]u8{
        "0100000000000000000000000000000000000000000000000000000000000000",
        "817de36ab2d57feb077634bca77819c8e0bd298c04f6fed0e6a83cc1356ca155",
        "ffe9fc03f18b176c998806439ff0bb8ad193afdb27b2ccbc88856916dd804e34",
        "d8283386ef2ef07ebdbb4383c12a739a953a4d6e0d6fb1139a4036d693bfbb6c",
        "e110de65c907b9dea4ae0bd83a4b0a51bea175646a64c12b4c9f931b2cb31b49",
        "912d82b2c2bca231f71efcf61737fbf0a08befa0416215aeef53e8bb6d23390a",
        "8ac9cf9c391e3fd42891d27238a81a8a5c1d3a72b1bcbea8cf44a58ce7389613",
        "d6c639ac24b46bd19341c91b13fdcab31581ddaf7f1411336a271f3d0aa52813",
        "7b99abdc3730991cc9274727d7d82d28cb794edbc7034b4f0053ff7c4b680444",
        "43ff5457f13b926b61df552d4e402ee6dc1463f99a535f9a713439264d5b616b",
        "ba49b659fbd0b7334211ea6a9d9df185c757e70aa81da562fb912b84f49bce72",
        "4777c8776a3b1e69b73a62fa701fa4f7a6282d9aee2c7a6b82e7937d7081c23c",
        "ec677114c27206f5debc1c1ed66f95e2b1885da5b7be3d736b1de98579473048",
        "1b77dac4d24fb7258c3c528704c59430b630718bec486421837021cf75dab651",
        "bd74b25aacb92378a871bf27d225cfc26baca344a1ea35fdd94510f3d157082c",
        "d6acdedf95f608e09fa53fb43dcd0990475726c5131210c9e5caeab97f0e642f",
        "1ea6675f9551eeb9dfaaa9247bc9858270d3d3a4c5afa7177a984d5ed1be2451",
        "6edb16d01907b759977d7650dad7e3ec049af1a3d875380b697c862c9ec5d51c",
        "cd1c8dbf6e3acc7a80439bc4962cf25b9dce7c896f3a5bd70803fc5a0e33cf00",
        "6aca8448d8263e547d5ff2950e2ed3839e998d31cbc6ac9fd57bc6002b159216",
        "8d5fa43e5a10d11605ac7430ba1f5d81fb1b68d29a640405767749e841527673",
        "08eeab0c13abd6069e6310197bf80f9c1ea6de78fd19cbae24d4a520e6cf3023",
        "0769557bc682b1bf308646fd0b22e648e8b9e98f57e29f5af40f6edb833e2c49",
        "4c6937d78f42685f84b43ad3b7b00f81285662f85c6a68ef11d62ad1a3ee0850",
        "fee0e52802cb0c46b1eb4d376c62697f4759f6c8917fa352571202fd778fd712",
        "16d6252968971a83da8521d65382e61f0176646d771c91528e3276ee45383e4a",
        "d2e1642c9a462229289e5b0e3b7f9008e0301cbb93385ee0e21da2545073cb58",
        "a5122c08ff9c161d9ca6fc462073396c7d7d38e8ee48cdb3bea7e2230134ed6a",
        "28e7b841dcbc47cceb69d7cb8d94245fb7cb2ba3a7a6bc18f13f945f7dbd6e2a",
        "e1f34b034d4a3cd28557e2907ebf990c918f64ecb50a94f01d6fda5ca5c7ef72",
        "12935f14b676509b81eb49ef25f39269ed72309238b4c145803544b646dca62d",
        "b2eed031d4d6a4f02a097f80b54cc1541d4163c6b6f5971f88b6e41d35c53814",
        "fbc2f4300c01f0b7820d00e3347c8da4ee614674376cbc45359daa54f9b5493e",
    };

    // Published zcashd merkle_commitments_sapling.json (canonical LE bytes).
    const commitments = [16][32]u8{
        test_hex_bytes(32, "b02310f2e087e55bfd07ef5e242e3b87ee5d00c9ab52f61e6bd42542f93a6f55"),
        test_hex_bytes(32, "225747f3b5d5dab4e5a424f81f85c904ff43286e0f3fd07ef0b8c6a627b11458"),
        test_hex_bytes(32, "7c3ea01a6e3a3d90cf59cd789e467044b5cd78eb2c84cc6816f960746d0e036c"),
        test_hex_bytes(32, "50421d6c2c94571dfaaa135a4ff15bf916681ebd62c0e43e69e3b90684d0a030"),
        test_hex_bytes(32, "aaec63863aaa0b2e3b8009429bdddd455e59be6f40ccab887a32eb98723efc12"),
        test_hex_bytes(32, "f76748d40d5ee5f9a608512e7954dd515f86e8f6d009141c89163de1cf351a02"),
        test_hex_bytes(32, "bc8a5ec71647415c380203b681f7717366f3501661512225b6dc3e121efc0b2e"),
        test_hex_bytes(32, "da1adda2ccde9381e11151686c121e7f52d19a990439161c7eb5a9f94be5a511"),
        test_hex_bytes(32, "3a27fed5dbbc475d3880360e38638c882fd9b273b618fc433106896083f77446"),
        test_hex_bytes(32, "c7ca8f7df8fd997931d33985d935ee2d696856cc09cc516d419ea6365f163008"),
        test_hex_bytes(32, "f0fa37e8063b139d342246142fc48e7c0c50d0a62c97768589e06466742c3702"),
        test_hex_bytes(32, "e6d4d7685894d01b32f7e081ab188930be6c2b9f76d6847b7f382e3dddd7c608"),
        test_hex_bytes(32, "8cebb73be883466d18d3b0c06990520e80b936440a2c9fd184d92a1f06c4e826"),
        test_hex_bytes(32, "22fab8bcdb88154dbf5877ad1e2d7f1b541bc8a5ec1b52266095381339c27c03"),
        test_hex_bytes(32, "f43e3aac61e5a753062d4d0508c26ceaf5e4c0c58ba3c956e104b5d2cf67c41c"),
        test_hex_bytes(32, "3a3661bc12b72646c94bc6c92796e81953985ee62d80a9ec3645a9a95740ac15"),
    };

    // Published zcashd merkle_roots_sapling.json (depth-4 roots, canonical LE bytes).
    const roots_depth4 = [16][32]u8{
        test_hex_bytes(32, "8c3daa300c9710bf24d2595536e7c80ff8d147faca726636d28e8683a0c27703"),
        test_hex_bytes(32, "8611f17378eb55e8c3c3f0a5f002e2b0a7ca39442fc928322b8072d1079c213d"),
        test_hex_bytes(32, "3db73b998d536be0e1c2ec124df8e0f383ae7b602968ff6a5276ca0695023c46"),
        test_hex_bytes(32, "7ac2e6442fec5970e116dfa4f2ee606f395366cafb1fa7dfd6c3de3ce18c4363"),
        test_hex_bytes(32, "6a8f11ab2a11c262e39ed4ea3825ae6c94739ccf94479cb69402c5722b034532"),
        test_hex_bytes(32, "149595eed0b54a7e694cc8a68372525b9ae2c7b102514f527460db91eb690565"),
        test_hex_bytes(32, "8c0432f1994a2381a7a4b5fda770336011f9e0b30784f9a5597901619c797045"),
        test_hex_bytes(32, "e780c48d70420601f3313ff8488d7766b70c059c53aa3cda2ff1ef57ff62383c"),
        test_hex_bytes(32, "f919f03caaed8a2c60f58c0d43838f83e670dc7e8ccd25daa04a13f3e8f45541"),
        test_hex_bytes(32, "74f32b36629724038e71cbd6823b5a666440205a7d1a9242e95870b53d81f34a"),
        test_hex_bytes(32, "a4af205a4e1ee02102866b23a68930ac33efda9235832f49b17fcc4939be4525"),
        test_hex_bytes(32, "a946a42f1636045a16e65b2308e036d9da70089686c87c692e45912bd1cab772"),
        test_hex_bytes(32, "a1db2dbac055364c1cb43cbeb49c7e2815bff855122602a2ad0fb981a91e0e39"),
        test_hex_bytes(32, "16329b3ba4f0640f4d306532d9ea6ba0fbf0e70e44ed57d27b4277ed9cda6849"),
        test_hex_bytes(32, "7b6523b2d9b23f72fec6234aa6a1f8fae3dba1c6a266023ea8b1826feba7a25c"),
        test_hex_bytes(32, "5c0bea7e17bde5bee4eb795c2eec3d389a68da587b36dd687b134826ecc09308"),
    };

    // Published zcashd merkle_serialization_sapling.json (legacy CommitmentTree bytes).
    const tree_ser_hex = [16][]const u8{
        "01b02310f2e087e55bfd07ef5e242e3b87ee5d00c9ab52f61e6bd42542f93a6f550000",
        "01b02310f2e087e55bfd07ef5e242e3b87ee5d00c9ab52f61e6bd42542f93a6f55" ++
            "01225747f3b5d5dab4e5a424f81f85c904ff43286e0f3fd07ef0b8c6a627b1145800",
        "017c3ea01a6e3a3d90cf59cd789e467044b5cd78eb2c84cc6816f960746d0e036c0001" ++
            "0162324ff2c329e99193a74d28a585a3c167a93bf41a255135529c913bd9b1e666",
        "017c3ea01a6e3a3d90cf59cd789e467044b5cd78eb2c84cc6816f960746d0e036c" ++
            "0150421d6c2c94571dfaaa135a4ff15bf916681ebd62c0e43e69e3b90684d0a03001" ++
            "0162324ff2c329e99193a74d28a585a3c167a93bf41a255135529c913bd9b1e666",
        "01aaec63863aaa0b2e3b8009429bdddd455e59be6f40ccab887a32eb98723efc12000200" ++
            "011fb189b02ad2f7c6b0d09bd5691c4896c28269da3d4ba768b1b446f655186564",
        "01aaec63863aaa0b2e3b8009429bdddd455e59be6f40ccab887a32eb98723efc12" ++
            "01f76748d40d5ee5f9a608512e7954dd515f86e8f6d009141c89163de1cf351a020200" ++
            "011fb189b02ad2f7c6b0d09bd5691c4896c28269da3d4ba768b1b446f655186564",
        "01bc8a5ec71647415c380203b681f7717366f3501661512225b6dc3e121efc0b2e0002" ++
            "01eb97b35d826f55a65e23ea7febf38fadea8517312ca79346c129a277260fd724" ++
            "011fb189b02ad2f7c6b0d09bd5691c4896c28269da3d4ba768b1b446f655186564",
        "01bc8a5ec71647415c380203b681f7717366f3501661512225b6dc3e121efc0b2e" ++
            "01da1adda2ccde9381e11151686c121e7f52d19a990439161c7eb5a9f94be5a51102" ++
            "01eb97b35d826f55a65e23ea7febf38fadea8517312ca79346c129a277260fd724" ++
            "011fb189b02ad2f7c6b0d09bd5691c4896c28269da3d4ba768b1b446f655186564",
        "013a27fed5dbbc475d3880360e38638c882fd9b273b618fc433106896083f7744600030000" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "013a27fed5dbbc475d3880360e38638c882fd9b273b618fc433106896083f77446" ++
            "01c7ca8f7df8fd997931d33985d935ee2d696856cc09cc516d419ea6365f163008030000" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "01f0fa37e8063b139d342246142fc48e7c0c50d0a62c97768589e06466742c37020003" ++
            "01cca46d2249e0d79669b8ad2e8c3fc5e67a8501112aa4e572fe03a1868ef3173200" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "01f0fa37e8063b139d342246142fc48e7c0c50d0a62c97768589e06466742c3702" ++
            "01e6d4d7685894d01b32f7e081ab188930be6c2b9f76d6847b7f382e3dddd7c60803" ++
            "01cca46d2249e0d79669b8ad2e8c3fc5e67a8501112aa4e572fe03a1868ef3173200" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "018cebb73be883466d18d3b0c06990520e80b936440a2c9fd184d92a1f06c4e826000300" ++
            "01002df68503da9247dfde6585cb8c9fa94897cf21735f8fc1b32116ef474de05c" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "018cebb73be883466d18d3b0c06990520e80b936440a2c9fd184d92a1f06c4e826" ++
            "0122fab8bcdb88154dbf5877ad1e2d7f1b541bc8a5ec1b52266095381339c27c030300" ++
            "01002df68503da9247dfde6585cb8c9fa94897cf21735f8fc1b32116ef474de05c" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "01f43e3aac61e5a753062d4d0508c26ceaf5e4c0c58ba3c956e104b5d2cf67c41c0003" ++
            "015991131c5c25911b35fcea2a8343e2dfd7a4d5b45493390e0cb184394d91c349" ++
            "01002df68503da9247dfde6585cb8c9fa94897cf21735f8fc1b32116ef474de05c" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
        "01f43e3aac61e5a753062d4d0508c26ceaf5e4c0c58ba3c956e104b5d2cf67c41c" ++
            "013a3661bc12b72646c94bc6c92796e81953985ee62d80a9ec3645a9a95740ac1503" ++
            "015991131c5c25911b35fcea2a8343e2dfd7a4d5b45493390e0cb184394d91c349" ++
            "01002df68503da9247dfde6585cb8c9fa94897cf21735f8fc1b32116ef474de05c" ++
            "010d6b42350c11df4fcc17987c13d8492ba4e8b3f31eb9baff9be5d8890cfa512d",
    };
};

test "published Sapling empty roots 0..32 match zcash_primitives vectors" {
    precompute();
    var expected: [32]u8 = undefined;
    var level: u8 = 0;
    while (level <= depth) : (level += 1) {
        _ = std.fmt.hexToBytes(&expected, TestVectors.empty_roots_hex[level]) catch unreachable;
        try std.testing.expectEqualSlices(u8, &expected, &empty_root(level));
    }

    const empty_tree = Tree.init();
    try std.testing.expect(empty_tree.is_empty());
    try std.testing.expect(!empty_tree.is_full());
    try std.testing.expectEqual(@as(u64, 0), empty_tree.size());
    try std.testing.expectEqualSlices(u8, &empty_root(depth), &empty_tree.root());

    var buf: [legacy_max_bytes]u8 = undefined;
    const encoded = try empty_tree.to_legacy(&buf);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, encoded);
    const decoded = try Tree.from_legacy(encoded);
    try std.testing.expect(decoded.is_empty());
    try std.testing.expectEqualSlices(u8, &empty_tree.root(), &decoded.root());
}

test "precomputed merkle_hash agrees with direct un-tabled PedersenHash reference" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_5301);
    const rng = prng.random();

    const levels = [_]u8{ 0, 1, 7, 15, 30, 31 };
    for (levels) |lvl| {
        var wide_l: [64]u8 = undefined;
        var wide_r: [64]u8 = undefined;
        rng.bytes(&wide_l);
        rng.bytes(&wide_r);
        const left = Fq.from_bytes_wide(wide_l).to_bytes();
        const right = Fq.from_bytes_wide(wide_r).to_bytes();

        const fast = try merkle_hash(lvl, left, right);
        const slow = test_merkle_hash_reference(lvl, left, right);
        try std.testing.expectEqualSlices(u8, &slow, &fast);
    }

    // Exercise extreme canonical inputs (0 and q_J - 1).
    const zero_node = Fq.zero.to_bytes();
    const max_node = Fq.one.neg().to_bytes();
    const fast_ext = try merkle_hash(31, zero_node, max_node);
    const slow_ext = test_merkle_hash_reference(31, zero_node, max_node);
    try std.testing.expectEqualSlices(u8, &slow_ext, &fast_ext);
}

test "published zcashd 16-leaf Sapling roots and legacy serialization vectors" {
    var tree = Tree.init();
    var actual_buf: [legacy_max_bytes]u8 = undefined;
    var expected_buf: [legacy_max_bytes]u8 = undefined;

    for (TestVectors.commitments, 0..) |cmu, idx| {
        try tree.append(cmu);
        try std.testing.expectEqual(@as(u64, idx + 1), tree.size());

        // Lift published depth-4 root through empty right subtrees at levels 4..31.
        var expected_root = TestVectors.roots_depth4[idx];
        var lvl: u8 = 4;
        while (lvl < depth) : (lvl += 1) {
            expected_root = try merkle_hash(lvl, expected_root, empty_root(lvl));
        }
        try std.testing.expectEqualSlices(u8, &expected_root, &tree.root());

        const expected_ser = test_hex_slice(TestVectors.tree_ser_hex[idx], &expected_buf);
        const actual_ser = try tree.to_legacy(&actual_buf);
        try std.testing.expectEqualSlices(u8, expected_ser, actual_ser);

        const reloaded = try Tree.from_legacy(expected_ser);
        try std.testing.expectEqual(tree.size(), reloaded.size());
        try std.testing.expectEqualSlices(u8, &expected_root, &reloaded.root());
    }
}

test "fixtures/nu7.zref Sapling frontier seed and post-3543405 replay" {
    const ref = @import("../../testing/root.zig").reference;
    const blk = @import("../block.zig");
    const codec = @import("../../common/root.zig").codec;
    const tx_mod = @import("../../chain/root.zig").transaction;

    const filedata = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        ref.file_size,
    );
    defer std.testing.allocator.free(filedata);

    var reader = try ref.Reader.init(filedata);
    var tree = try Tree.from_legacy(reader.trees[0]);
    try std.testing.expectEqual(@as(u64, 73_994_530), tree.size());

    var ser_buf: [legacy_max_bytes]u8 = undefined;
    var post_blocks: u32 = 0;
    var appended_notes: u32 = 0;
    var idx: u32 = 0;
    while (idx < ref.count) : (idx += 1) {
        const record = try reader.next();
        if (record.height == ref.activation) {
            try std.testing.expectEqualSlices(u8, &record.roots[0], &tree.root());
            continue;
        }
        if (record.height < ref.activation) continue;

        const parsed = try blk.Parsed.parse(record.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_idx: u32 = 0;
        var block_notes: u32 = 0;
        while (tx_idx < parsed.count) : (tx_idx += 1) {
            const tx = try tx_mod.Tx.read(&tx_reader);
            try std.testing.expect(tx.version >= 5);
            try std.testing.expectEqual(tx.sapling.output_count * 756, tx.sapling.outputs.len);

            var out_idx: u32 = 0;
            while (out_idx < tx.sapling.output_count) : (out_idx += 1) {
                const offset: u32 = out_idx * 756 + 32;
                const cmu: [32]u8 = tx.sapling.outputs[offset..][0..32].*;
                try tree.append(cmu);
                block_notes += 1;
            }
        }
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
        try std.testing.expectEqualSlices(u8, &record.roots[0], &tree.root());

        // Exercise legacy round-trip whenever a block modifies the frontier.
        if (block_notes > 0) {
            const encoded = try tree.to_legacy(&ser_buf);
            const reloaded = try Tree.from_legacy(encoded);
            try std.testing.expectEqual(tree.size(), reloaded.size());
            try std.testing.expectEqualSlices(u8, &record.roots[0], &reloaded.root());
        }
        appended_notes += block_notes;
        post_blocks += 1;
    }
    try std.testing.expectEqual(@as(u32, 286), post_blocks);
    try std.testing.expectEqual(@as(u32, 32), appended_notes);
    try std.testing.expectEqual(@as(u64, 73_994_562), tree.size());
}

test "malformed inputs, truncations, non-canonical nodes, and invalid frontiers" {
    // Non-canonical Fq nodes (>= fq_modulus) rejected everywhere.
    var bad_q = [_]u8{0} ** 32;
    std.mem.writeInt(u256, &bad_q, jubjub.fq_modulus, .little);
    const bad_nodes = [_][32]u8{ bad_q, [_]u8{0xff} ** 32 };
    var tree = Tree.init();
    for (bad_nodes) |bad| {
        try std.testing.expectError(error.NonCanonicalNode, tree.append(bad));
        try std.testing.expectError(error.NonCanonicalNode, merkle_hash(0, bad, uncommitted_leaf));
        try std.testing.expectError(error.NonCanonicalNode, merkle_hash(0, uncommitted_leaf, bad));
        const bad_left: [35]u8 = .{1} ++ bad ++ .{ 0, 0 };
        try std.testing.expectError(error.NonCanonicalNode, Tree.from_legacy(&bad_left));
    }
    try std.testing.expectError(
        error.InvalidLevel,
        merkle_hash(depth, uncommitted_leaf, uncommitted_leaf),
    );

    // All truncated prefixes and trailing-byte suffixes of a 16-leaf legacy tree fail closed.
    var ser_buf: [legacy_max_bytes + 1]u8 = undefined;
    const valid = test_hex_slice(TestVectors.tree_ser_hex[15], ser_buf[0..legacy_max_bytes]);
    var cut: u32 = 0;
    while (cut < valid.len) : (cut += 1) {
        try std.testing.expectError(error.Truncated, Tree.from_legacy(valid[0..cut]));
    }
    ser_buf[valid.len] = 0;
    try std.testing.expectError(error.TrailingData, Tree.from_legacy(ser_buf[0 .. valid.len + 1]));

    // Invalid option tags, non-canonical CompactSize, >31 parents, and broken empty frontiers.
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 2, 0, 0 }));
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 0, 2, 0 }));
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 0, 0, 253, 0, 0 }));
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&.{ 0, 0, 32 }));
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&.{ 0, 0, 253, 253, 0 }));
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&.{ 0, 0, 1, 0 }));
    const orphan_right: [35]u8 = .{ 0, 1 } ++ uncommitted_leaf ++ .{0};
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&orphan_right));
    const orphan_parent: [36]u8 = .{ 0, 0, 1, 1 } ++ uncommitted_leaf;
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&orphan_parent));
}

test "depth-32 capacity boundary, padded parents equivalence, and buffer bounds" {
    // Construct a frontier at size = 2^32 - 2 (left=Some, right=Some, parents[0]=None, 1..30=Some).
    var buf: [legacy_max_bytes]u8 = undefined;
    var cursor: u32 = 0;
    write_optional_node(&buf, &cursor, TestVectors.commitments[0]);
    write_optional_node(&buf, &cursor, TestVectors.commitments[1]);
    buf[cursor] = depth - 1;
    cursor += 1;
    write_optional_node(&buf, &cursor, null);
    var d: u8 = 1;
    while (d < depth - 1) : (d += 1) {
        write_optional_node(&buf, &cursor, TestVectors.commitments[d % 16]);
    }

    var tree = try Tree.from_legacy(buf[0..cursor]);
    try std.testing.expectEqual(max_leaves - 2, tree.size());
    try std.testing.expect(!tree.is_full());

    try tree.append(TestVectors.commitments[2]);
    try std.testing.expectEqual(max_leaves - 1, tree.size());
    try tree.append(TestVectors.commitments[3]);
    try std.testing.expectEqual(max_leaves, tree.size());
    try std.testing.expect(tree.is_full());

    const full_root = tree.root();
    try std.testing.expectError(error.TreeFull, tree.append(TestVectors.commitments[4]));
    try std.testing.expectEqual(max_leaves, tree.size());
    try std.testing.expectEqualSlices(u8, &full_root, &tree.root());

    // Full tree hits exact legacy_max_bytes (1090) and fails cleanly on smaller output buffers.
    try std.testing.expectEqual(legacy_max_bytes, tree.legacy_len());
    try std.testing.expectError(
        error.BufferTooSmall,
        tree.to_legacy(buf[0 .. legacy_max_bytes - 1]),
    );
    const full_ser = try tree.to_legacy(&buf);
    try std.testing.expectEqual(legacy_max_bytes, full_ser.len);
    const reloaded = try Tree.from_legacy(full_ser);
    try std.testing.expectEqual(max_leaves, reloaded.size());
    try std.testing.expectEqualSlices(u8, &full_root, &reloaded.root());

    // Verify trailing-None-padded parents decode identically to minimal trimmed legacy encoding.
    var small = Tree.init();
    try small.append(TestVectors.commitments[0]);
    var padded: [legacy_max_bytes]u8 = undefined;
    var p_cur: u32 = 0;
    write_optional_node(&padded, &p_cur, TestVectors.commitments[0]);
    write_optional_node(&padded, &p_cur, null);
    padded[p_cur] = depth - 1;
    p_cur += 1;
    @memset(padded[p_cur..][0 .. depth - 1], 0);
    p_cur += depth - 1;
    const from_padded = try Tree.from_legacy(padded[0..p_cur]);
    try std.testing.expectEqual(small.size(), from_padded.size());
    try std.testing.expectEqualSlices(u8, &small.root(), &from_padded.root());
}

/// Independent full-level binary Merkle oracle for up to 64 leaves.
fn test_naive_root(leaves: []const [32]u8) [32]u8 {
    assert(leaves.len <= 64);
    if (leaves.len == 0) return empty_root(depth);

    var width: u32 = std.math.ceilPowerOfTwo(u32, @intCast(leaves.len)) catch unreachable;
    var layer: [64][32]u8 = undefined;
    for (leaves, 0..) |leaf, idx| layer[idx] = leaf;
    var pad: u32 = @intCast(leaves.len);
    while (pad < width) : (pad += 1) layer[pad] = empty_root(0);

    var lvl: u8 = 0;
    while (width > 1) : (lvl += 1) {
        const half: u32 = width / 2;
        var i: u32 = 0;
        while (i < half) : (i += 1) {
            layer[i] = merkle_hash_canonical(lvl, layer[2 * i], layer[2 * i + 1]);
        }
        width = half;
    }

    var cur = layer[0];
    while (lvl < depth) : (lvl += 1) {
        cur = merkle_hash_canonical(lvl, cur, empty_root(lvl));
    }
    return cur;
}

test "seeded property test comparing incremental Tree against full-level oracle" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_5402);
    const rng = prng.random();

    var leaves: [33][32]u8 = undefined;
    var tree = Tree.init();
    var ser_buf: [legacy_max_bytes]u8 = undefined;

    var count: u32 = 0;
    while (count < 33) : (count += 1) {
        var wide: [64]u8 = undefined;
        rng.bytes(&wide);
        leaves[count] = Fq.from_bytes_wide(wide).to_bytes();
        try tree.append(leaves[count]);

        const expected = test_naive_root(leaves[0 .. count + 1]);
        const actual = tree.root();
        try std.testing.expectEqualSlices(u8, &expected, &actual);

        const encoded = try tree.to_legacy(&ser_buf);
        const decoded = try Tree.from_legacy(encoded);
        try std.testing.expectEqual(tree.size(), decoded.size());
        try std.testing.expectEqualSlices(u8, &actual, &decoded.root());
    }
}

const TestSubtreeSpec = struct {
    pub const Tree = @This().SaplingTree;
    const SaplingTree = @import("sapling.zig").Tree;

    pub fn combine(level: u8, left: [32]u8, right: [32]u8) [32]u8 {
        assert(level < depth);
        assert(is_canonical_node(left) and is_canonical_node(right));
        precomputed_once.call();
        return merkle_hash_canonical(level, left, right);
    }

    pub fn empty_root(level: u8) [32]u8 {
        assert(level <= depth);
        const node = @import("sapling.zig").empty_root(level);
        assert(is_canonical_node(node));
        return node;
    }
};

test "Sapling append_tracking: empty-subtree KATs, zcashd vector, and boundary matrix" {
    const sv = @import("../../testing/root.zig").subtree_vectors;

    // Empty-subtree KAT across first boundary, carry merges, and 2^32 capacity.
    for ([_]u16{ 0, 1, 3, 0x0469, 0xffff }) |sub_idx| {
        try sv.verify_empty_subtree_kat(TestSubtreeSpec, sub_idx, sv.sapling_empty_subtree_root);
    }

    // Ground level-16 extraction against published zcashd 16-leaf depth-4 root.
    var empty_lower: [sv.lower_ommer_count][32]u8 = undefined;
    for (0..sv.lower_ommer_count) |i| empty_lower[i] = empty_root(@intCast(4 + i));
    const zero_upper = [_][32]u8{uncommitted_leaf} ** sv.upper_ommer_count;
    const got_kat = try sv.verify_boundary_case(
        TestSubtreeSpec,
        0,
        &TestVectors.commitments,
        &empty_lower,
        &zero_upper,
        TestVectors.commitments[0..3],
    );
    var expected_kat = TestVectors.roots_depth4[15];
    var lvl: u8 = 4;
    while (lvl < subtree_depth) : (lvl += 1) {
        expected_kat = try merkle_hash(lvl, empty_root(lvl), expected_kat);
    }
    try std.testing.expectEqualSlices(u8, &expected_kat, &got_kat);

    // Exhaustive boundary index matrix including carry cascades and full capacity 2^32.
    var rng = sv.Rng.init(0x5361_706c_696e_6701);
    var tail: [sv.tail_leaves][32]u8 = undefined;
    var lower: [sv.lower_ommer_count][32]u8 = undefined;
    var upper: [sv.upper_ommer_count][32]u8 = undefined;
    var post: [3][32]u8 = undefined;
    for (sv.boundary_indices) |sub_idx| {
        for (&tail) |*n| n.* = rng.next_node();
        for (&lower) |*n| n.* = rng.next_node();
        for (&upper) |*n| n.* = rng.next_node();
        for (&post) |*n| n.* = rng.next_node();
        _ = try sv.verify_boundary_case(TestSubtreeSpec, sub_idx, &tail, &lower, &upper, &post);
    }
}

test "Sapling append_tracking: carry merge verification, two-step boundaries, and errors" {
    const sv = @import("../../testing/root.zig").subtree_vectors;
    var rng = sv.Rng.init(0x5361_706c_696e_6702);

    // Chain 4 consecutive completed subtrees and check internal level-18 parent after carry.
    const subs = try sv.verify_four_subtree_chain(TestSubtreeSpec, &rng);
    const m17_0 = try merkle_hash(16, subs[0], subs[1]);
    const m17_1 = try merkle_hash(16, subs[2], subs[3]);
    const m18 = try merkle_hash(17, m17_0, m17_1);

    // Seed right at 4 * 65_536 - 1 with subs[3] completing, then append 1 more leaf to flush carry.
    var parents = [_][32]u8{uncommitted_leaf} ** (depth - 1);
    for (0..subtree_depth - 1) |d| parents[d] = empty_root(@intCast(d + 1));
    parents[15] = subs[2];
    parents[16] = m17_0;
    const mask3: u32 = (@as(u32, 3) << (subtree_depth - 1)) | 0x7fff;
    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    const enc = sv.encode_legacy_frontier(empty_root(0), null, mask3, &parents, &legacy_buf);
    var t_flush = try Tree.from_legacy(enc);
    const completed = (try t_flush.append_tracking(empty_root(0))).?;
    try std.testing.expectEqualSlices(u8, &sv.sapling_empty_subtree_root, &completed);
    try std.testing.expectEqual(@as(?[32]u8, null), try t_flush.append_tracking(rng.next_node()));
    const expected_m18 = try merkle_hash(17, m17_0, try merkle_hash(16, subs[2], completed));
    try std.testing.expectEqualSlices(u8, &expected_m18, &t_flush.parents[17]);
    try std.testing.expect(!std.mem.eql(u8, &m18, &expected_m18));

    // Even-count (right != null) two-step boundaries including full capacity.
    for ([_]u16{ 0, 1, 7, 0x7fff, 0xffff }) |sub_idx| {
        try sv.verify_two_step_boundary(TestSubtreeSpec, sub_idx, &rng);
    }

    // Negative: non-canonical commitment at boundary does not mutate tree or emit subtree.
    const mask0: u32 = 0x7fff;
    const enc0 = sv.encode_legacy_frontier(empty_root(0), null, mask0, &parents, &legacy_buf);
    var t_neg = try Tree.from_legacy(enc0);
    const snap = t_neg;
    try std.testing.expectError(error.NonCanonicalNode, t_neg.append_tracking([_]u8{0xff} ** 32));
    try std.testing.expect(std.meta.eql(snap, t_neg));
    const ok_sub = (try t_neg.append_tracking(empty_root(0))).?;
    try std.testing.expectEqualSlices(u8, &sv.sapling_empty_subtree_root, &ok_sub);

    // Negative: full 2^32 tree preserves NonCanonicalNode before TreeFull without mutation.
    const mask_full: u32 = 0x7fff_ffff;
    const enc_full = sv.encode_legacy_frontier(
        empty_root(0),
        empty_root(0),
        mask_full,
        &parents,
        &legacy_buf,
    );
    var t_full = try Tree.from_legacy(enc_full);
    const snap_full = t_full;
    try std.testing.expectError(error.TreeFull, t_full.append_tracking(empty_root(0)));
    try std.testing.expectError(error.NonCanonicalNode, t_full.append_tracking([_]u8{0xff} ** 32));
    try std.testing.expect(std.meta.eql(snap_full, t_full));
}

test "Sapling append_tracking: seeded property sweep and fixtures/nu7.zref mainnet boundary" {
    const sv = @import("../../testing/root.zig").subtree_vectors;
    const ref = @import("../../testing/root.zig").reference;
    const blk = @import("../block.zig");
    const codec = @import("../../common/root.zig").codec;
    const tx_mod = @import("../../chain/root.zig").transaction;

    try sv.verify_seeded_property_sweep(TestSubtreeSpec, 0x5355_4254_5245_4531, 12);

    const filedata = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        ref.file_size,
    );
    defer std.testing.allocator.free(filedata);

    var reader = try ref.Reader.init(filedata);
    var t_track = try Tree.from_legacy(reader.trees[0]);
    var t_plain = try Tree.from_legacy(reader.trees[0]);
    var cached_root = t_track.root();
    const upper = try sv.extract_upper_frontier(reader.trees[0]);
    try std.testing.expectEqual(@as(u64, 73_994_530), upper.leaf_count);
    try std.testing.expectEqual(@as(u16, 1129), upper.sub_idx);

    var real_cmus: [32][32]u8 = undefined;
    var cmu_count: u32 = 0;
    var rec_idx: u32 = 0;
    while (rec_idx < ref.count) : (rec_idx += 1) {
        const record = try reader.next();
        if (record.height <= ref.activation) continue;
        const parsed = try blk.Parsed.parse(record.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_idx: u32 = 0;
        var added: u32 = 0;
        while (tx_idx < parsed.count) : (tx_idx += 1) {
            const tx = try tx_mod.Tx.read(&tx_reader);
            var out_idx: u32 = 0;
            while (out_idx < tx.sapling.output_count) : (out_idx += 1) {
                const cmu: [32]u8 = tx.sapling.outputs[out_idx * 756 + 32 ..][0..32].*;
                try std.testing.expectEqual(@as(?[32]u8, null), try t_track.append_tracking(cmu));
                try t_plain.append(cmu);
                try std.testing.expect(std.meta.eql(t_track, t_plain));
                if (cmu_count < real_cmus.len) real_cmus[cmu_count] = cmu;
                cmu_count += 1;
                added += 1;
            }
        }
        if (added > 0) cached_root = t_track.root();
        try std.testing.expectEqualSlices(u8, &record.roots[0], &cached_root);
    }
    try std.testing.expectEqual(@as(u32, 32), cmu_count);

    // Cross the real next Mainnet Sapling subtree boundary (1130 * 65_536) using
    // real upper ommers from reader.trees[0] and real Mainnet cmu commitments.
    const tail: *const [sv.tail_leaves][32]u8 = real_cmus[0..sv.tail_leaves];
    const lower: *const [sv.lower_ommer_count][32]u8 = real_cmus[16..28];
    _ = try sv.verify_boundary_case(
        TestSubtreeSpec,
        upper.sub_idx,
        tail,
        lower,
        &upper.upper_ommers,
        real_cmus[28..32],
    );
}

test "Sapling Builder and append_summary match append_tracking across alignments and 65536" {
    const testing = std.testing;
    var rng = std.Random.DefaultPrng.init(0x5a70_11c9_0012_beef);
    var leaves: [200][32]u8 = undefined;
    for (&leaves, 0..) |*leaf, i| {
        rng.random().bytes(leaf);
        leaf[31] &= 0x0f;
        leaf[0] ^= @truncate(i);
    }

    // 1. Multi-batch sequence from empty tree through odd/even/64-aligned sizes.
    var seq = Tree.init();
    var bat = Tree.init();
    const sizes = [_]usize{ 0, 1, 1, 2, 3, 63, 64, 65, 130, 17, 199 };
    var idx_pos: usize = 0;
    for (sizes) |n| {
        var b = Builder.init(bat.size());
        var exp_comp: ?[32]u8 = null;
        for (0..n) |j| {
            const cm = leaves[(idx_pos + j) % leaves.len];
            if (try seq.append_tracking(cm)) |r| exp_comp = r;
            try b.push(cm);
        }
        const sum = b.finish();
        const got_comp = try bat.append_summary(&sum);
        try testing.expectEqual(exp_comp, got_comp);
        try testing.expect(std.meta.eql(seq, bat));
        try testing.expectEqualSlices(u8, &seq.root(), &bat.root());
        idx_pos += n;
    }

    // 2. Subtree completion boundary (65,536) from odd, even, middle, and exact end offsets.
    for ([_]u64{ 65_500, 65_534, 65_535 }) |start_at| {
        for ([_]usize{ 1, 2, 3, 40, 100 }) |count| {
            var s_tree = Tree.init();
            s_tree.leaf_count = start_at;
            s_tree.left = leaves[0];
            s_tree.right = if ((start_at & 1) == 0) leaves[1] else uncommitted_leaf;
            const pmask: u32 = @intCast((start_at - 1) >> 1);
            for (0..depth - 1) |d| {
                if ((pmask & (@as(u32, 1) << @intCast(d))) != 0) s_tree.parents[d] = leaves[d + 2];
            }
            var b_tree = s_tree;
            var b = Builder.init(b_tree.size());
            var exp_comp: ?[32]u8 = null;
            for (0..count) |j| {
                const cm = leaves[(j + 35) % leaves.len];
                if (try s_tree.append_tracking(cm)) |r| exp_comp = r;
                try b.push(cm);
            }
            const sum = b.finish();
            const got_comp = try b_tree.append_summary(&sum);
            try testing.expectEqual(exp_comp, got_comp);
            try testing.expect(std.meta.eql(s_tree, b_tree));
            try testing.expectEqualSlices(u8, &s_tree.root(), &b_tree.root());
        }
    }

    // 3. Non-canonical commitment fails closed.
    var bad_builder = Builder.init(0);
    try testing.expectError(error.NonCanonicalNode, bad_builder.push([_]u8{0xff} ** 32));
}
