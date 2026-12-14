//! Native bounded incremental Zcash history tree (ZIP 221, ZIP 244, ZIP 258, NU7).
//!
//! Maintains a fixed-size array of Merkle Mountain Range (MMR) peaks indexed by
//! subtree altitude (0..31) with no heap allocation and no recursion. Supports:
//! - v1 (Heartwood, Canopy): 11 node fields, 147..=171 serialized bytes.
//! - v2 (NU5, NU6, NU6.1, NU6.2): 14 node fields (+Orchard), 212..=244 bytes.
//! - v3 (NU6.3, NU7): 17 node fields (+Ironwood), 277..=317 bytes.
//! - ZIP 244 `block_commitments` for NU5 and later.

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;

/// Maximum number of MMR peaks for a 32-bit positive leaf count (one peak per set bit).
pub const peaks_max: u32 = 32;

pub const node_bytes_v1_min: u32 = 147;
pub const node_bytes_v1_max: u32 = 171;
pub const node_bytes_v2_min: u32 = 212;
pub const node_bytes_v2_max: u32 = 244;
pub const node_bytes_v3_min: u32 = 277;
pub const node_bytes_v3_max: u32 = 317;
pub const node_bytes_max: u32 = node_bytes_v3_max;

const history_personalization_prefix = "ZcashHistory";
const block_commit_personalization: [16]u8 = "ZcashBlockCommit".*;
const block_commit_terminator: [32]u8 = [_]u8{0} ** 32;

comptime {
    assert(peaks_max == 32);
    assert(node_bytes_v1_min == 147);
    assert(node_bytes_v1_max == 171);
    assert(node_bytes_v2_min == 212);
    assert(node_bytes_v2_max == 244);
    assert(node_bytes_v3_min == 277);
    assert(node_bytes_v3_max == 317);
    assert(node_bytes_max == node_bytes_v3_max);
    assert(history_personalization_prefix.len + @sizeOf(u32) == 16);
    assert(block_commit_personalization.len == 16);
    assert(Blake2b256.digest_length == 32);
}

/// Official Zcash consensus branch IDs for ZIP 221 epochs (Heartwood through NU7).
pub const BranchId = struct {
    pub const heartwood: u32 = 0xF5B9_230B;
    pub const canopy: u32 = 0xE9FF_75A6;
    pub const nu5: u32 = 0xC2D6_D0B4;
    pub const nu6: u32 = 0xC8E7_1055;
    pub const nu6_1: u32 = 0x4DEC_4DF0;
    pub const nu6_2: u32 = 0x5437_F330;
    pub const nu6_3: u32 = 0x37A5_165B;
    pub const nu7: u32 = 0x7719_0AD9;
};

/// History tree node serialization version.
pub const Version = enum(u8) {
    /// Heartwood and Canopy (ZIP 221).
    v1 = 1,
    /// NU5 through NU6.2 (ZIP 221 + Orchard metadata).
    v2 = 2,
    /// NU6.3 and NU7 (ZIP 221 + ZIP 258 Ironwood metadata).
    v3 = 3,

    pub fn min_node_bytes(self: Version) u32 {
        return switch (self) {
            .v1 => node_bytes_v1_min,
            .v2 => node_bytes_v2_min,
            .v3 => node_bytes_v3_min,
        };
    }

    pub fn max_node_bytes(self: Version) u32 {
        return switch (self) {
            .v1 => node_bytes_v1_max,
            .v2 => node_bytes_v2_max,
            .v3 => node_bytes_v3_max,
        };
    }
};

/// Operating errors returned on invalid external block data, peaks, or encodings.
pub const Error = error{
    BufferTooSmall,
    CountOverflow,
    HeightOverflow,
    InvalidHeightRange,
    InvalidLeafPeak,
    InvalidNodeLength,
    InvalidPeakOrder,
    InvalidPeakSpan,
    InvalidTargetBits,
    MissingPoolData,
    NonCanonicalCompactSize,
    NonContiguousHeight,
    TooManyPeaks,
    TrailingBytes,
    TreeFull,
    TruncatedNode,
    UnexpectedPoolData,
};

/// Final note commitment tree root and shielded transaction count for one block and pool.
pub const PoolState = struct {
    root: [32]u8,
    tx_count: u64,
};

/// Caller-supplied block metadata committed into a single ZIP 221 leaf node.
pub const BlockData = struct {
    /// Consensus block header hash in internal byte order.
    block_hash: [32]u8,
    /// Block header `nTime` field.
    timestamp: u32,
    /// Block header `nBits` compact target field.
    target_bits: u32,
    /// Block height in the chain.
    height: u32,
    /// Final Sapling treestate root and Sapling tx count (required for v1, v2, v3).
    sapling: PoolState,
    /// Final Orchard treestate root and Orchard tx count (required for v2, v3; null for v1).
    orchard: ?PoolState = null,
    /// Final Ironwood treestate root and Ironwood tx count (required for v3; null for v1, v2).
    ironwood: ?PoolState = null,
};

/// Aggregated note commitment root endpoints and transaction count across a subtree range.
pub const PoolRange = struct {
    earliest_root: [32]u8,
    latest_root: [32]u8,
    tx_count: u64,
};

/// Canonical ZIP 221 MMR node (leaf, internal, or bagged root).
pub const Node = struct {
    subtree_commitment: [32]u8,
    earliest_timestamp: u32,
    latest_timestamp: u32,
    earliest_target_bits: u32,
    latest_target_bits: u32,
    sapling: PoolRange,
    subtree_total_work: u256,
    earliest_height: u32,
    latest_height: u32,
    orchard: ?PoolRange = null,
    ironwood: ?PoolRange = null,

    /// Constructs a leaf node from explicit block data for the given history version.
    pub fn from_block(version: Version, block: *const BlockData) Error!Node {
        try validate_block_pools(block, version);
        const work = try work_from_target_bits(block.target_bits);
        const orchard: ?PoolRange = if (block.orchard) |pool| .{
            .earliest_root = pool.root,
            .latest_root = pool.root,
            .tx_count = pool.tx_count,
        } else null;
        const ironwood: ?PoolRange = if (block.ironwood) |pool| .{
            .earliest_root = pool.root,
            .latest_root = pool.root,
            .tx_count = pool.tx_count,
        } else null;

        const node = Node{
            .subtree_commitment = block.block_hash,
            .earliest_timestamp = block.timestamp,
            .latest_timestamp = block.timestamp,
            .earliest_target_bits = block.target_bits,
            .latest_target_bits = block.target_bits,
            .sapling = .{
                .earliest_root = block.sapling.root,
                .latest_root = block.sapling.root,
                .tx_count = block.sapling.tx_count,
            },
            .subtree_total_work = work,
            .earliest_height = block.height,
            .latest_height = block.height,
            .orchard = orchard,
            .ironwood = ironwood,
        };
        assert(node.leaf_count() == 1);
        assert(node.subtree_total_work >= 1);
        return node;
    }

    /// Returns the number of block leaves covered by this node.
    pub fn leaf_count(self: *const Node) u64 {
        assert(self.latest_height >= self.earliest_height);
        const span = (@as(u64, self.latest_height) - @as(u64, self.earliest_height)) + 1;
        assert(span >= 1);
        assert(span <= (@as(u64, std.math.maxInt(u32)) + 1));
        return span;
    }

    /// Computes the exact serialized byte length of this node for `version`.
    pub fn serialized_len(self: *const Node, version: Version) Error!u32 {
        try validate_node_pools(self, version);
        if (self.latest_height < self.earliest_height) {
            return error.InvalidHeightRange;
        }
        const total = node_serialized_len_unchecked(self, version);
        assert(total >= version.min_node_bytes());
        assert(total <= version.max_node_bytes());
        return total;
    }

    /// Serializes this node in canonical ZIP 221 binary format into `out`.
    pub fn serialize(self: *const Node, version: Version, out: []u8) Error![]u8 {
        const needed = try self.serialized_len(version);
        if (out.len < @as(usize, needed)) {
            return error.BufferTooSmall;
        }
        const written = serialize_node_unchecked(self, version, out[0..@as(usize, needed)]);
        assert(written.len == @as(usize, needed));
        assert(written.len <= node_bytes_max);
        return written;
    }

    /// Deserializes a canonical ZIP 221 node from `bytes`, failing closed on malformed data.
    pub fn deserialize(version: Version, bytes: []const u8) Error!Node {
        if (bytes.len < @as(usize, version.min_node_bytes())) {
            return error.TruncatedNode;
        }
        if (bytes.len > @as(usize, version.max_node_bytes())) {
            return error.InvalidNodeLength;
        }

        var offset: u32 = 0;
        const subtree_commitment = try read_bytes_32(bytes, &offset);
        const earliest_timestamp = try read_u32_le(bytes, &offset);
        const latest_timestamp = try read_u32_le(bytes, &offset);
        const earliest_target_bits = try read_u32_le(bytes, &offset);
        const latest_target_bits = try read_u32_le(bytes, &offset);
        const earliest_sapling_root = try read_bytes_32(bytes, &offset);
        const latest_sapling_root = try read_bytes_32(bytes, &offset);
        const subtree_total_work = try read_u256_le(bytes, &offset);
        const earliest_height = try read_height(bytes, &offset);
        const latest_height = try read_height(bytes, &offset);
        const sapling_tx_count = try read_compact_size(bytes, &offset);

        if (latest_height < earliest_height) {
            return error.InvalidHeightRange;
        }

        const orchard: ?PoolRange = switch (version) {
            .v1 => null,
            .v2, .v3 => try read_pool_range(bytes, &offset),
        };
        const ironwood: ?PoolRange = switch (version) {
            .v1, .v2 => null,
            .v3 => try read_pool_range(bytes, &offset),
        };

        if (@as(usize, offset) != bytes.len) {
            return error.TrailingBytes;
        }

        const node = Node{
            .subtree_commitment = subtree_commitment,
            .earliest_timestamp = earliest_timestamp,
            .latest_timestamp = latest_timestamp,
            .earliest_target_bits = earliest_target_bits,
            .latest_target_bits = latest_target_bits,
            .sapling = .{
                .earliest_root = earliest_sapling_root,
                .latest_root = latest_sapling_root,
                .tx_count = sapling_tx_count,
            },
            .subtree_total_work = subtree_total_work,
            .earliest_height = earliest_height,
            .latest_height = latest_height,
            .orchard = orchard,
            .ironwood = ironwood,
        };
        assert(@as(usize, offset) >= @as(usize, version.min_node_bytes()));
        assert(@as(usize, offset) <= @as(usize, version.max_node_bytes()));
        return node;
    }

    /// Computes the ZIP 221 root commitment digest of this node.
    pub fn hash(self: *const Node, version: Version, branch_id: u32) Error![32]u8 {
        var buffer: [node_bytes_max]u8 = undefined;
        const encoded = try self.serialize(version, &buffer);
        const personalization = history_personalization(branch_id);
        const digest = blake2b256_personalized(personalization, &.{encoded});
        assert(encoded.len >= @as(usize, version.min_node_bytes()));
        assert(encoded.len <= @as(usize, version.max_node_bytes()));
        return digest;
    }
};

const zero_node: Node = .{
    .subtree_commitment = [_]u8{0} ** 32,
    .earliest_timestamp = 0,
    .latest_timestamp = 0,
    .earliest_target_bits = 0,
    .latest_target_bits = 0,
    .sapling = .{
        .earliest_root = [_]u8{0} ** 32,
        .latest_root = [_]u8{0} ** 32,
        .tx_count = 0,
    },
    .subtree_total_work = 0,
    .earliest_height = 0,
    .latest_height = 0,
    .orchard = null,
    .ironwood = null,
};

/// Bounded incremental Zcash history tree backed by a fixed-size altitude-indexed peaks array.
pub const Tree = struct {
    version: Version,
    branch_id: u32,
    leaf_count: u32,
    start_height: u32,
    sapling_tx_total: u64,
    orchard_tx_total: u64,
    ironwood_tx_total: u64,
    peaks: [peaks_max]Node,

    /// Initializes an empty history tree for the specified epoch version and branch ID.
    pub fn init(version: Version, branch_id: u32) Tree {
        const tree = Tree{
            .version = version,
            .branch_id = branch_id,
            .leaf_count = 0,
            .start_height = 0,
            .sapling_tx_total = 0,
            .orchard_tx_total = 0,
            .ironwood_tx_total = 0,
            .peaks = [_]Node{zero_node} ** peaks_max,
        };
        assert(tree.leaf_count == 0);
        assert(tree.peak_count() == 0);
        return tree;
    }

    /// Bootstraps a history tree from peaks ordered left-to-right (strictly descending altitude).
    pub fn init_from_peaks(
        version: Version,
        branch_id: u32,
        peaks: []const Node,
    ) Error!Tree {
        if (peaks.len > @as(usize, peaks_max)) {
            return error.TooManyPeaks;
        }
        var tree = Tree.init(version, branch_id);
        if (peaks.len == 0) {
            tree.assert_invariants();
            return tree;
        }

        var prev_altitude: u32 = peaks_max;
        var prev_latest_height: u32 = 0;
        var index: u32 = 0;
        while (index < @as(u32, @intCast(peaks.len))) : (index += 1) {
            const peak = &peaks[@as(usize, index)];
            const altitude = try validate_bootstrap_peak(
                peak,
                version,
                index == 0,
                prev_altitude,
                prev_latest_height,
            );
            try accumulate_tree_totals(&tree, peak, version);
            if (index == 0) {
                tree.start_height = peak.earliest_height;
            }
            const bit = @as(u32, 1) << altitude;
            assert((tree.leaf_count & bit) == 0);
            tree.peaks[@as(usize, altitude)] = peak.*;
            tree.leaf_count |= bit;
            prev_altitude = altitude;
            prev_latest_height = peak.latest_height;
        }

        assert(tree.peak_count() == @as(u32, @intCast(peaks.len)));
        tree.assert_invariants();
        return tree;
    }

    /// Bootstraps a history tree from serialized peak bytes ordered left-to-right.
    pub fn init_from_peak_bytes(
        version: Version,
        branch_id: u32,
        encoded_peaks: []const []const u8,
    ) Error!Tree {
        if (encoded_peaks.len > @as(usize, peaks_max)) {
            return error.TooManyPeaks;
        }
        var decoded: [peaks_max]Node = [_]Node{zero_node} ** peaks_max;
        var index: u32 = 0;
        while (index < @as(u32, @intCast(encoded_peaks.len))) : (index += 1) {
            decoded[@as(usize, index)] = try Node.deserialize(
                version,
                encoded_peaks[@as(usize, index)],
            );
        }
        const tree = try Tree.init_from_peaks(
            version,
            branch_id,
            decoded[0..encoded_peaks.len],
        );
        assert(tree.peak_count() == @as(u32, @intCast(encoded_peaks.len)));
        return tree;
    }

    /// Resets the tree to an empty state for a new consensus epoch.
    /// Callers must query `root()` for an upgrade activation header before calling `reset`.
    pub fn reset(self: *Tree, version: Version, branch_id: u32) void {
        self.assert_invariants();
        self.* = Tree.init(version, branch_id);
        assert(self.leaf_count == 0);
        assert(self.version == version);
        assert(self.branch_id == branch_id);
        self.assert_invariants();
    }

    /// Appends one block's metadata as a new MMR leaf, merging full sibling subtrees.
    /// Leaves the tree unmodified if any validation or overflow error is returned.
    pub fn append(self: *Tree, block: *const BlockData) Error!void {
        self.assert_invariants();
        try self.validate_next_block_height(block.height);

        const leaf = try Node.from_block(self.version, block);
        const totals = try self.checked_next_totals(&leaf);

        var carried = leaf;
        var target_altitude: u32 = 0;
        while (target_altitude < peaks_max) : (target_altitude += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(target_altitude));
            if ((self.leaf_count & bit) == 0) {
                break;
            }
            carried = combine_nodes(
                &self.peaks[@as(usize, target_altitude)],
                &carried,
                self.version,
                self.branch_id,
            );
        }
        assert(target_altitude < peaks_max);

        if (self.leaf_count == 0) {
            self.start_height = block.height;
        }
        var clear_index: u32 = 0;
        while (clear_index < target_altitude) : (clear_index += 1) {
            self.peaks[@as(usize, clear_index)] = zero_node;
        }
        self.peaks[@as(usize, target_altitude)] = carried;
        self.leaf_count += 1;
        self.sapling_tx_total = totals.sapling;
        self.orchard_tx_total = totals.orchard;
        self.ironwood_tx_total = totals.ironwood;

        assert(self.peaks[@as(usize, target_altitude)].latest_height == block.height);
        self.assert_invariants();
    }

    fn validate_next_block_height(self: *const Tree, height: u32) Error!void {
        if (self.leaf_count == std.math.maxInt(u32)) {
            return error.TreeFull;
        }
        if (self.leaf_count > 0) {
            const expected_u64 = @as(u64, self.start_height) + @as(u64, self.leaf_count);
            if (expected_u64 > std.math.maxInt(u32)) {
                return error.HeightOverflow;
            }
            if (height != @as(u32, @intCast(expected_u64))) {
                return error.NonContiguousHeight;
            }
            assert(@as(u64, height) == expected_u64);
        }
        assert(self.leaf_count < std.math.maxInt(u32));
    }

    const TxTotals = struct {
        sapling: u64,
        orchard: u64,
        ironwood: u64,
    };

    fn checked_next_totals(self: *const Tree, leaf: *const Node) Error!TxTotals {
        const sapling = std.math.add(u64, self.sapling_tx_total, leaf.sapling.tx_count) catch {
            return error.CountOverflow;
        };
        const orchard = switch (self.version) {
            .v1 => blk: {
                assert(self.orchard_tx_total == 0);
                break :blk 0;
            },
            .v2, .v3 => std.math.add(
                u64,
                self.orchard_tx_total,
                leaf.orchard.?.tx_count,
            ) catch return error.CountOverflow,
        };
        const ironwood = switch (self.version) {
            .v1, .v2 => blk: {
                assert(self.ironwood_tx_total == 0);
                break :blk 0;
            },
            .v3 => std.math.add(
                u64,
                self.ironwood_tx_total,
                leaf.ironwood.?.tx_count,
            ) catch return error.CountOverflow,
        };
        assert(sapling >= self.sapling_tx_total);
        assert(orchard >= self.orchard_tx_total);
        assert(ironwood >= self.ironwood_tx_total);
        return .{ .sapling = sapling, .orchard = orchard, .ironwood = ironwood };
    }

    /// Bags all active peaks left-to-right (ZIP 221) and returns the root node, or null if empty.
    pub fn root_node(self: *const Tree) ?Node {
        self.assert_invariants();
        if (self.leaf_count == 0) {
            return null;
        }

        var bagged: ?Node = null;
        var step: u32 = 0;
        while (step < peaks_max) : (step += 1) {
            const altitude: u5 = @intCast(peaks_max - 1 - step);
            const bit = @as(u32, 1) << altitude;
            if ((self.leaf_count & bit) != 0) {
                const peak = &self.peaks[@as(usize, altitude)];
                if (bagged) |*left| {
                    bagged = combine_nodes(left, peak, self.version, self.branch_id);
                } else {
                    bagged = peak.*;
                }
            }
        }

        const result = bagged.?;
        assert(result.earliest_height == self.start_height);
        assert(result.leaf_count() == @as(u64, self.leaf_count));
        assert(result.sapling.tx_count == self.sapling_tx_total);
        return result;
    }

    /// Computes `hashChainHistoryRoot` for the current epoch tree, or null if no leaves exist.
    pub fn root(self: *const Tree) ?[32]u8 {
        const node = self.root_node() orelse return null;
        var buffer: [node_bytes_max]u8 = undefined;
        const encoded = serialize_node_unchecked(&node, self.version, &buffer);
        const personalization = history_personalization(self.branch_id);
        const digest = blake2b256_personalized(personalization, &.{encoded});
        assert(encoded.len >= @as(usize, self.version.min_node_bytes()));
        assert(encoded.len <= @as(usize, self.version.max_node_bytes()));
        return digest;
    }

    /// Returns the number of active MMR peaks (popcount of `leaf_count`).
    pub fn peak_count(self: *const Tree) u32 {
        const count: u32 = @popCount(self.leaf_count);
        assert(count <= peaks_max);
        return count;
    }

    /// Copies active peaks into `out` in left-to-right (descending altitude) order.
    pub fn export_peaks(self: *const Tree, out: *[peaks_max]Node) []Node {
        self.assert_invariants();
        var written: u32 = 0;
        var step: u32 = 0;
        while (step < peaks_max) : (step += 1) {
            const altitude: u5 = @intCast(peaks_max - 1 - step);
            const bit = @as(u32, 1) << altitude;
            if ((self.leaf_count & bit) != 0) {
                out[@as(usize, written)] = self.peaks[@as(usize, altitude)];
                written += 1;
            }
        }
        assert(written == self.peak_count());
        assert(written <= peaks_max);
        return out[0..@as(usize, written)];
    }

    /// Returns the height of the latest appended leaf, or null if the tree is empty.
    pub fn latest_height(self: *const Tree) ?u32 {
        self.assert_invariants();
        if (self.leaf_count == 0) {
            return null;
        }
        const height_u64 = @as(u64, self.start_height) + @as(u64, self.leaf_count) - 1;
        assert(height_u64 <= std.math.maxInt(u32));
        return @intCast(height_u64);
    }

    /// Returns the next expected block height to append, or null if empty or at u32 limit.
    pub fn next_height(self: *const Tree) ?u32 {
        self.assert_invariants();
        if (self.leaf_count == 0) {
            return null;
        }
        const next_u64 = @as(u64, self.start_height) + @as(u64, self.leaf_count);
        if (next_u64 > std.math.maxInt(u32)) {
            return null;
        }
        assert(next_u64 > @as(u64, self.start_height));
        return @intCast(next_u64);
    }

    fn assert_invariants(self: *const Tree) void {
        if (self.leaf_count == 0) {
            assert(self.start_height == 0);
            assert(self.sapling_tx_total == 0);
            assert(self.orchard_tx_total == 0);
            assert(self.ironwood_tx_total == 0);
            var slot: u32 = 0;
            while (slot < peaks_max) : (slot += 1) {
                assert(std.meta.eql(self.peaks[@as(usize, slot)], zero_node));
            }
            return;
        }

        var expected_height: u64 = self.start_height;
        var sapling_sum: u64 = 0;
        var orchard_sum: u64 = 0;
        var ironwood_sum: u64 = 0;
        var step: u32 = 0;
        while (step < peaks_max) : (step += 1) {
            const altitude: u5 = @intCast(peaks_max - 1 - step);
            const bit = @as(u32, 1) << altitude;
            const peak = &self.peaks[@as(usize, altitude)];
            if ((self.leaf_count & bit) == 0) {
                assert(std.meta.eql(peak.*, zero_node));
            } else {
                const span = @as(u64, 1) << altitude;
                assert(@as(u64, peak.earliest_height) == expected_height);
                assert(peak.leaf_count() == span);
                expected_height += span;
                sapling_sum += peak.sapling.tx_count;
                switch (self.version) {
                    .v1 => {
                        assert(peak.orchard == null);
                        assert(peak.ironwood == null);
                    },
                    .v2 => {
                        orchard_sum += peak.orchard.?.tx_count;
                        assert(peak.ironwood == null);
                    },
                    .v3 => {
                        orchard_sum += peak.orchard.?.tx_count;
                        ironwood_sum += peak.ironwood.?.tx_count;
                    },
                }
            }
        }
        assert(expected_height == @as(u64, self.start_height) + @as(u64, self.leaf_count));
        assert(sapling_sum == self.sapling_tx_total);
        assert(orchard_sum == self.orchard_tx_total);
        assert(ironwood_sum == self.ironwood_tx_total);
    }
};

/// Computes ZIP 244 `hashBlockCommitments` for NU5 and later epochs:
/// `BLAKE2b-256("ZcashBlockCommit", history_root || auth_root || [0u8; 32])`.
pub fn block_commitments(history_root: [32]u8, auth_root: [32]u8) [32]u8 {
    assert(block_commit_personalization.len == 16);
    assert(block_commit_terminator.len == 32);
    return blake2b256_personalized(
        block_commit_personalization,
        &.{ &history_root, &auth_root, &block_commit_terminator },
    );
}

/// Converts a compact `nBits` target into a 256-bit unsigned target per Protocol Spec §7.7.4.
/// Fails closed on negative targets, zero targets, or targets overflowing 256 bits.
pub fn target_from_bits(target_bits: u32) Error!u256 {
    const exponent: u32 = target_bits >> 24;
    const is_negative: bool = (target_bits & 0x0080_0000) != 0;
    const mantissa: u32 = target_bits & 0x007F_FFFF;

    if (is_negative) {
        return error.InvalidTargetBits;
    }
    if (mantissa == 0) {
        return error.InvalidTargetBits;
    }

    if (exponent <= 3) {
        const shift_right: u5 = @intCast(8 * (3 - exponent));
        const shifted = mantissa >> shift_right;
        if (shifted == 0) {
            return error.InvalidTargetBits;
        }
        const target: u256 = shifted;
        assert(target >= 1);
        assert(target <= 0x007F_FFFF);
        return target;
    }

    const shift_left: u32 = 8 * (exponent - 3);
    if (shift_left >= 256) {
        return error.InvalidTargetBits;
    }
    const mantissa_wide: u256 = mantissa;
    if (shift_left > @as(u32, @clz(mantissa_wide))) {
        return error.InvalidTargetBits;
    }
    const shift_u8: u8 = @intCast(shift_left);
    const target = mantissa_wide << shift_u8;
    assert(target >= 1);
    assert((target >> shift_u8) == mantissa_wide);
    return target;
}

/// Computes block work `floor(2^256 / (ToTarget(nBits) + 1))` per Protocol Spec §7.7.5.
pub fn work_from_target_bits(target_bits: u32) Error!u256 {
    const target = try target_from_bits(target_bits);
    assert(target >= 1);

    const work: u256 = if (target == std.math.maxInt(u256))
        1
    else
        ((~target) / (target + 1)) + 1;

    const denom: u512 = @as(u512, target) + 1;
    const two_pow_256: u512 = @as(u512, 1) << 256;
    assert(work >= 1);
    assert(@as(u512, work) * denom <= two_pow_256);
    assert((@as(u512, work) + 1) * denom > two_pow_256);
    return work;
}

fn validate_block_pools(block: *const BlockData, version: Version) Error!void {
    switch (version) {
        .v1 => {
            if (block.orchard != null) return error.UnexpectedPoolData;
            if (block.ironwood != null) return error.UnexpectedPoolData;
        },
        .v2 => {
            if (block.orchard == null) return error.MissingPoolData;
            if (block.ironwood != null) return error.UnexpectedPoolData;
        },
        .v3 => {
            if (block.orchard == null) return error.MissingPoolData;
            if (block.ironwood == null) return error.MissingPoolData;
        },
    }
    assert((version == .v1) == (block.orchard == null));
    assert((version == .v3) == (block.ironwood != null));
}

fn validate_node_pools(node: *const Node, version: Version) Error!void {
    switch (version) {
        .v1 => {
            if (node.orchard != null) return error.UnexpectedPoolData;
            if (node.ironwood != null) return error.UnexpectedPoolData;
        },
        .v2 => {
            if (node.orchard == null) return error.MissingPoolData;
            if (node.ironwood != null) return error.UnexpectedPoolData;
        },
        .v3 => {
            if (node.orchard == null) return error.MissingPoolData;
            if (node.ironwood == null) return error.MissingPoolData;
        },
    }
    assert((version == .v1) == (node.orchard == null));
    assert((version == .v3) == (node.ironwood != null));
}

fn validate_leaf_peak(peak: *const Node) Error!void {
    assert(peak.earliest_height == peak.latest_height);
    if (peak.earliest_timestamp != peak.latest_timestamp) {
        return error.InvalidLeafPeak;
    }
    if (peak.earliest_target_bits != peak.latest_target_bits) {
        return error.InvalidLeafPeak;
    }
    if (!std.mem.eql(u8, &peak.sapling.earliest_root, &peak.sapling.latest_root)) {
        return error.InvalidLeafPeak;
    }
    if (peak.orchard) |pool| {
        if (!std.mem.eql(u8, &pool.earliest_root, &pool.latest_root)) {
            return error.InvalidLeafPeak;
        }
    }
    if (peak.ironwood) |pool| {
        if (!std.mem.eql(u8, &pool.earliest_root, &pool.latest_root)) {
            return error.InvalidLeafPeak;
        }
    }
    assert(peak.earliest_timestamp == peak.latest_timestamp);
}

fn validate_bootstrap_peak(
    peak: *const Node,
    version: Version,
    is_first: bool,
    prev_altitude: u32,
    prev_latest_height: u32,
) Error!u5 {
    try validate_node_pools(peak, version);
    if (peak.latest_height < peak.earliest_height) {
        return error.InvalidHeightRange;
    }
    const span = (@as(u64, peak.latest_height) - @as(u64, peak.earliest_height)) + 1;
    const max_peak_span: u64 = @as(u64, 1) << (peaks_max - 1);
    if (span == 0) {
        return error.InvalidPeakSpan;
    }
    if ((span & (span - 1)) != 0) {
        return error.InvalidPeakSpan;
    }
    if (span > max_peak_span) {
        return error.InvalidPeakSpan;
    }
    const altitude: u5 = @intCast(@ctz(span));
    if (altitude == 0) {
        try validate_leaf_peak(peak);
    }
    if (!is_first) {
        if (@as(u32, altitude) >= prev_altitude) {
            return error.InvalidPeakOrder;
        }
        if (@as(u64, peak.earliest_height) != @as(u64, prev_latest_height) + 1) {
            return error.NonContiguousHeight;
        }
    }
    assert((@as(u64, 1) << altitude) == span);
    assert(is_first or @as(u32, altitude) < prev_altitude);
    return altitude;
}

fn accumulate_tree_totals(tree: *Tree, peak: *const Node, version: Version) Error!void {
    const prev_sapling = tree.sapling_tx_total;
    tree.sapling_tx_total = std.math.add(u64, tree.sapling_tx_total, peak.sapling.tx_count) catch {
        return error.CountOverflow;
    };
    switch (version) {
        .v1 => {},
        .v2 => {
            const orchard = peak.orchard.?;
            tree.orchard_tx_total = std.math.add(
                u64,
                tree.orchard_tx_total,
                orchard.tx_count,
            ) catch return error.CountOverflow;
        },
        .v3 => {
            const orchard = peak.orchard.?;
            tree.orchard_tx_total = std.math.add(
                u64,
                tree.orchard_tx_total,
                orchard.tx_count,
            ) catch return error.CountOverflow;
            const ironwood = peak.ironwood.?;
            tree.ironwood_tx_total = std.math.add(
                u64,
                tree.ironwood_tx_total,
                ironwood.tx_count,
            ) catch return error.CountOverflow;
        },
    }
    assert(tree.sapling_tx_total >= prev_sapling);
    if (version == .v1) assert(tree.orchard_tx_total == 0);
}

fn combine_pool_ranges(left: *const PoolRange, right: *const PoolRange) PoolRange {
    const sum = std.math.add(u64, left.tx_count, right.tx_count) catch unreachable;
    assert(sum >= left.tx_count);
    assert(sum >= right.tx_count);
    return .{
        .earliest_root = left.earliest_root,
        .latest_root = right.latest_root,
        .tx_count = sum,
    };
}

fn combine_nodes(
    left: *const Node,
    right: *const Node,
    version: Version,
    branch_id: u32,
) Node {
    assert(left.latest_height >= left.earliest_height);
    assert(right.latest_height >= right.earliest_height);
    assert(@as(u64, right.earliest_height) == @as(u64, left.latest_height) + 1);

    var left_buf: [node_bytes_max]u8 = undefined;
    var right_buf: [node_bytes_max]u8 = undefined;
    const left_bytes = serialize_node_unchecked(left, version, &left_buf);
    const right_bytes = serialize_node_unchecked(right, version, &right_buf);
    const personalization = history_personalization(branch_id);
    const commitment = blake2b256_personalized(personalization, &.{ left_bytes, right_bytes });

    const sapling = combine_pool_ranges(&left.sapling, &right.sapling);
    const orchard: ?PoolRange = switch (version) {
        .v1 => blk: {
            assert(left.orchard == null);
            assert(right.orchard == null);
            break :blk null;
        },
        .v2, .v3 => combine_pool_ranges(&left.orchard.?, &right.orchard.?),
    };
    const ironwood: ?PoolRange = switch (version) {
        .v1, .v2 => blk: {
            assert(left.ironwood == null);
            assert(right.ironwood == null);
            break :blk null;
        },
        .v3 => combine_pool_ranges(&left.ironwood.?, &right.ironwood.?),
    };

    const parent = Node{
        .subtree_commitment = commitment,
        .earliest_timestamp = left.earliest_timestamp,
        .latest_timestamp = right.latest_timestamp,
        .earliest_target_bits = left.earliest_target_bits,
        .latest_target_bits = right.latest_target_bits,
        .sapling = sapling,
        .subtree_total_work = left.subtree_total_work +% right.subtree_total_work,
        .earliest_height = left.earliest_height,
        .latest_height = right.latest_height,
        .orchard = orchard,
        .ironwood = ironwood,
    };
    assert(parent.leaf_count() == left.leaf_count() + right.leaf_count());
    return parent;
}

fn history_personalization(branch_id: u32) [16]u8 {
    var out: [16]u8 = undefined;
    @memcpy(out[0..12], history_personalization_prefix);
    std.mem.writeInt(u32, out[12..16], branch_id, .little);
    assert(std.mem.eql(u8, out[0..12], history_personalization_prefix));
    assert(std.mem.readInt(u32, out[12..16], .little) == branch_id);
    return out;
}

fn blake2b256_personalized(personalization: [16]u8, parts: []const []const u8) [32]u8 {
    assert(parts.len <= 4);
    var hasher = Blake2b256.init(.{
        .key = null,
        .salt = null,
        .context = personalization,
        .expected_out_bits = 256,
    });
    var index: u32 = 0;
    while (index < @as(u32, @intCast(parts.len))) : (index += 1) {
        hasher.update(parts[@as(usize, index)]);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    assert(index == @as(u32, @intCast(parts.len)));
    return digest;
}

fn node_serialized_len_unchecked(node: *const Node, version: Version) u32 {
    var total: u32 = 144;
    total += compact_size_len(node.earliest_height);
    total += compact_size_len(node.latest_height);
    total += compact_size_len(node.sapling.tx_count);
    switch (version) {
        .v1 => {},
        .v2 => {
            total += 64 + compact_size_len(node.orchard.?.tx_count);
        },
        .v3 => {
            total += 64 + compact_size_len(node.orchard.?.tx_count);
            total += 64 + compact_size_len(node.ironwood.?.tx_count);
        },
    }
    assert(total >= version.min_node_bytes());
    assert(total <= version.max_node_bytes());
    return total;
}

fn serialize_node_unchecked(node: *const Node, version: Version, out: []u8) []u8 {
    const expected = node_serialized_len_unchecked(node, version);
    assert(out.len >= @as(usize, expected));

    var offset: u32 = 0;
    write_bytes_32(out, &offset, &node.subtree_commitment);
    write_u32_le(out, &offset, node.earliest_timestamp);
    write_u32_le(out, &offset, node.latest_timestamp);
    write_u32_le(out, &offset, node.earliest_target_bits);
    write_u32_le(out, &offset, node.latest_target_bits);
    write_bytes_32(out, &offset, &node.sapling.earliest_root);
    write_bytes_32(out, &offset, &node.sapling.latest_root);
    write_u256_le(out, &offset, node.subtree_total_work);
    write_compact_size_unchecked(out, &offset, node.earliest_height);
    write_compact_size_unchecked(out, &offset, node.latest_height);
    write_compact_size_unchecked(out, &offset, node.sapling.tx_count);

    switch (version) {
        .v1 => {},
        .v2 => {
            write_pool_range_unchecked(out, &offset, &node.orchard.?);
        },
        .v3 => {
            write_pool_range_unchecked(out, &offset, &node.orchard.?);
            write_pool_range_unchecked(out, &offset, &node.ironwood.?);
        },
    }

    assert(offset == expected);
    return out[0..@as(usize, offset)];
}

fn write_pool_range_unchecked(out: []u8, offset: *u32, pool: *const PoolRange) void {
    const start = offset.*;
    write_bytes_32(out, offset, &pool.earliest_root);
    write_bytes_32(out, offset, &pool.latest_root);
    write_compact_size_unchecked(out, offset, pool.tx_count);
    assert(offset.* >= start + 65);
    assert(offset.* <= start + 73);
}

fn compact_size_len(value: u64) u32 {
    if (value <= 0xFC) return 1;
    if (value <= 0xFFFF) return 3;
    if (value <= 0xFFFF_FFFF) return 5;
    return 9;
}

fn write_compact_size_unchecked(out: []u8, offset: *u32, value: u64) void {
    const start = offset.*;
    const needed = compact_size_len(value);
    assert(@as(usize, start) + @as(usize, needed) <= out.len);

    if (value <= 0xFC) {
        out[@as(usize, start)] = @intCast(value);
    } else {
        if (value <= 0xFFFF) {
            out[@as(usize, start)] = 0xFD;
            std.mem.writeInt(u16, out[@as(usize, start + 1)..][0..2], @intCast(value), .little);
        } else {
            if (value <= 0xFFFF_FFFF) {
                out[@as(usize, start)] = 0xFE;
                std.mem.writeInt(
                    u32,
                    out[@as(usize, start + 1)..][0..4],
                    @intCast(value),
                    .little,
                );
            } else {
                out[@as(usize, start)] = 0xFF;
                std.mem.writeInt(u64, out[@as(usize, start + 1)..][0..8], value, .little);
            }
        }
    }
    offset.* = start + needed;
    assert(offset.* - start == needed);
}

fn read_compact_size(bytes: []const u8, offset: *u32) Error!u64 {
    const start = offset.*;
    if (@as(usize, start) >= bytes.len) {
        return error.TruncatedNode;
    }
    const prefix = bytes[@as(usize, start)];
    switch (prefix) {
        0x00...0xFC => {
            offset.* = start + 1;
            assert(offset.* == start + 1);
            return prefix;
        },
        0xFD => {
            if (@as(usize, start) + 3 > bytes.len) return error.TruncatedNode;
            const val = std.mem.readInt(u16, bytes[@as(usize, start + 1)..][0..2], .little);
            if (val < 0xFD) return error.NonCanonicalCompactSize;
            offset.* = start + 3;
            assert(offset.* == start + 3);
            return val;
        },
        0xFE => {
            if (@as(usize, start) + 5 > bytes.len) return error.TruncatedNode;
            const val = std.mem.readInt(u32, bytes[@as(usize, start + 1)..][0..4], .little);
            if (val < 0x1_0000) return error.NonCanonicalCompactSize;
            offset.* = start + 5;
            assert(offset.* == start + 5);
            return val;
        },
        0xFF => {
            if (@as(usize, start) + 9 > bytes.len) return error.TruncatedNode;
            const val = std.mem.readInt(u64, bytes[@as(usize, start + 1)..][0..8], .little);
            if (val < 0x1_0000_0000) return error.NonCanonicalCompactSize;
            offset.* = start + 9;
            assert(offset.* == start + 9);
            return val;
        },
    }
}

fn read_height(bytes: []const u8, offset: *u32) Error!u32 {
    const start = offset.*;
    const raw = try read_compact_size(bytes, offset);
    if (raw > std.math.maxInt(u32)) {
        return error.HeightOverflow;
    }
    assert(offset.* > start);
    assert(raw <= std.math.maxInt(u32));
    return @intCast(raw);
}

fn read_pool_range(bytes: []const u8, offset: *u32) Error!PoolRange {
    const start = offset.*;
    const earliest_root = try read_bytes_32(bytes, offset);
    const latest_root = try read_bytes_32(bytes, offset);
    const tx_count = try read_compact_size(bytes, offset);
    assert(offset.* >= start + 65);
    assert(offset.* <= start + 73);
    return .{
        .earliest_root = earliest_root,
        .latest_root = latest_root,
        .tx_count = tx_count,
    };
}

fn write_u32_le(out: []u8, offset: *u32, value: u32) void {
    const start = offset.*;
    assert(@as(usize, start) + 4 <= out.len);
    std.mem.writeInt(u32, out[@as(usize, start)..][0..4], value, .little);
    offset.* = start + 4;
    assert(std.mem.readInt(u32, out[@as(usize, start)..][0..4], .little) == value);
}

fn read_u32_le(bytes: []const u8, offset: *u32) Error!u32 {
    const start = offset.*;
    if (@as(usize, start) + 4 > bytes.len) {
        return error.TruncatedNode;
    }
    const value = std.mem.readInt(u32, bytes[@as(usize, start)..][0..4], .little);
    offset.* = start + 4;
    assert(offset.* == start + 4);
    assert(@as(usize, offset.*) <= bytes.len);
    return value;
}

fn write_bytes_32(out: []u8, offset: *u32, value: *const [32]u8) void {
    const start = offset.*;
    assert(@as(usize, start) + 32 <= out.len);
    @memcpy(out[@as(usize, start)..][0..32], value);
    offset.* = start + 32;
    assert(offset.* == start + 32);
}

fn read_bytes_32(bytes: []const u8, offset: *u32) Error![32]u8 {
    const start = offset.*;
    if (@as(usize, start) + 32 > bytes.len) {
        return error.TruncatedNode;
    }
    var out: [32]u8 = undefined;
    @memcpy(&out, bytes[@as(usize, start)..][0..32]);
    offset.* = start + 32;
    assert(offset.* == start + 32);
    assert(@as(usize, offset.*) <= bytes.len);
    return out;
}

fn write_u256_le(out: []u8, offset: *u32, value: u256) void {
    const start = offset.*;
    assert(@as(usize, start) + 32 <= out.len);
    std.mem.writeInt(u256, out[@as(usize, start)..][0..32], value, .little);
    offset.* = start + 32;
    assert(std.mem.readInt(u256, out[@as(usize, start)..][0..32], .little) == value);
}

fn read_u256_le(bytes: []const u8, offset: *u32) Error!u256 {
    const start = offset.*;
    if (@as(usize, start) + 32 > bytes.len) {
        return error.TruncatedNode;
    }
    const value = std.mem.readInt(u256, bytes[@as(usize, start)..][0..32], .little);
    offset.* = start + 32;
    assert(offset.* == start + 32);
    assert(@as(usize, offset.*) <= bytes.len);
    return value;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn hex_to_bytes(comptime hex: []const u8) [hex.len / 2]u8 {
    comptime assert(hex.len % 2 == 0);
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn reverse_32(input: [32]u8) [32]u8 {
    var out = input;
    std.mem.reverse(u8, &out);
    return out;
}

fn hash_header_sha256d(header: []const u8) [32]u8 {
    var first: [32]u8 = undefined;
    var second: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(header, &first, .{});
    std.crypto.hash.sha2.Sha256.hash(&first, &second, .{});
    return second;
}

/// Independent ZIP 221 reference oracle: rebuilds the full MMR from scratch from leaves,
/// then bags peaks left-to-right per ZIP 221 §Specification.
fn oracle_root_from_blocks(
    version: Version,
    branch_id: u32,
    blocks: []const BlockData,
) Error!?[32]u8 {
    if (blocks.len == 0) return null;
    assert(blocks.len <= 128);

    var level: [128]Node = undefined;
    var peaks: [peaks_max]Node = undefined;
    var peak_len: u32 = 0;

    var cursor: u32 = 0;
    const total: u32 = @intCast(blocks.len);
    while (cursor < total) {
        const remaining = total - cursor;
        const chunk_log: u5 = @intCast(31 - @clz(remaining));
        const chunk_size: u32 = @as(u32, 1) << chunk_log;

        var i: u32 = 0;
        while (i < chunk_size) : (i += 1) {
            level[@as(usize, i)] = try Node.from_block(
                version,
                &blocks[@as(usize, cursor + i)],
            );
        }

        var width = chunk_size;
        while (width > 1) {
            var pair: u32 = 0;
            while (pair < width / 2) : (pair += 1) {
                level[@as(usize, pair)] = combine_nodes(
                    &level[@as(usize, pair * 2)],
                    &level[@as(usize, pair * 2 + 1)],
                    version,
                    branch_id,
                );
            }
            width /= 2;
        }
        peaks[@as(usize, peak_len)] = level[0];
        peak_len += 1;
        cursor += chunk_size;
    }

    var root_val = peaks[0];
    var p: u32 = 1;
    while (p < peak_len) : (p += 1) {
        root_val = combine_nodes(&root_val, &peaks[@as(usize, p)], version, branch_id);
    }
    return try root_val.hash(version, branch_id);
}

test "known answer: testnet heartwood activation 903800 -> 903801 (v1)" {
    // Public Testnet blocks 903,800 and 903,801 (ZIP 221 / ZIP 250).
    // Block 903,800 hash equals block 903,801 hashPrevBlock; expected root equals
    // block 903,801 hashLightClientRoot.
    var tree = Tree.init(.v1, BranchId.heartwood);
    try testing.expect(tree.root() == null);

    const block_903800 = BlockData{
        .block_hash = hex_to_bytes(
            "8e46d2272b0b36ae772d3403489c3bb45adc95d6e6056f4fc0f79f0e8a8d6805",
        ),
        .timestamp = 0x5EB0_7B15,
        .target_bits = 0x2007_FFFF,
        .height = 903_800,
        .sapling = .{
            .root = reverse_32(hex_to_bytes(
                "626444395cd5963d3dba2652ee5bd73ef57555cca4d9f0d52e887a3bf44488e2",
            )),
            .tx_count = 0,
        },
    };
    try tree.append(&block_903800);

    const expected = hex_to_bytes(
        "17d05811e9c5fef7303a453b1e424aeac1a1ed914ec3a2a67f890d897cac61a4",
    );
    try testing.expectEqualSlices(u8, &expected, &tree.root().?);
    try testing.expectEqual(@as(u32, 1), tree.leaf_count);
    try testing.expectEqual(@as(?u32, 903_800), tree.latest_height());
    try testing.expectEqual(@as(?u32, 903_801), tree.next_height());
}

test "known answer: testnet canopy activation 1028500 -> 1028501 (v1)" {
    // Public Testnet blocks 1,028,500 and 1,028,501 (ZIP 221 / ZIP 251).
    var tree = Tree.init(.v1, BranchId.canopy);

    const block_1028500 = BlockData{
        .block_hash = hex_to_bytes(
            "a2e779bd59fa2752dbbf1676fdb16672dff5ff33bfc16277c830daaac6d7a401",
        ),
        .timestamp = 0x5F28_7AB0,
        .target_bits = 0x2007_FFFF,
        .height = 1_028_500,
        .sapling = .{
            .root = reverse_32(hex_to_bytes(
                "580adc0253cd0545250039267b7b49445ca0550df735920b7466bba1a64f7cf7",
            )),
            .tx_count = 0,
        },
    };
    try tree.append(&block_1028500);

    const expected = hex_to_bytes(
        "50c45960aa319e288f838d938636dba9289b6fb5df6b267d6515449ce6234055",
    );
    try testing.expectEqualSlices(u8, &expected, &tree.root().?);
}

test "known answer: mainnet heartwood activation 903000 -> 903001 (v1 with sapling txs)" {
    // Public Mainnet blocks 903,000 and 903,001: exercises real Mainnet compact target
    // 0x1c02954a and non-zero Sapling tx count (3 Sapling transactions in block 903,000).
    var tree = Tree.init(.v1, BranchId.heartwood);

    const block_903000 = BlockData{
        .block_hash = hex_to_bytes(
            "4356be3971060676fee2e98d845ed0b4f8ec353ca9648969c8d1aa0000000000",
        ),
        .timestamp = 0x5F10_3248,
        .target_bits = 0x1C02_954A,
        .height = 903_000,
        .sapling = .{
            .root = reverse_32(hex_to_bytes(
                "11e48300f0e2296d5c413340b26426eddada1155155f4e959ebe307396976c79",
            )),
            .tx_count = 3,
        },
    };
    try tree.append(&block_903000);

    const expected = hex_to_bytes(
        "3f8864630c963601d31a23bec902e68175ca339160c8e2425e8bf98671be0c4e",
    );
    try testing.expectEqualSlices(u8, &expected, &tree.root().?);
}

test "known answer: work calculation and invalid compact targets" {
    // Testnet minimum difficulty: 0x2007ffff -> target = 0x7ffff << 232 -> work = 32.
    try testing.expectEqual(@as(u256, 32), try work_from_target_bits(0x2007_FFFF));
    // Mainnet PoWLimit: 0x1f07ffff -> target = 0x7ffff << 224 -> work = 8192.
    try testing.expectEqual(@as(u256, 8192), try work_from_target_bits(0x1F07_FFFF));
    // Small exponent <= 3: target = 1 -> floor(2^256 / 2) = 2^255.
    try testing.expectEqual(@as(u256, 1) << 255, try work_from_target_bits(0x0101_0000));
    try testing.expectEqual(@as(u256, 1) << 255, try work_from_target_bits(0x0300_0001));
    // Largest valid compact target (0x220000ff -> 0xff << 248): work = 1.
    try testing.expectEqual(@as(u256, 1), try work_from_target_bits(0x2200_00FF));

    // Invalid compact targets must fail closed.
    const invalid_bits = [_]u32{
        0x0000_0000, // zero mantissa
        0x0300_0000, // zero mantissa
        0x0100_00FF, // shifts to zero
        0x0200_00FF, // shifts to zero
        0x1D80_0001, // negative sign bit
        0x2087_FFFF, // negative sign bit
        0x2101_0000, // overflows u256 at exponent 33
        0x2200_0100, // overflows u256 at exponent 34
        0x2300_0001, // overflows u256 at exponent 35
        0xFF7F_FFFF, // huge exponent overflow
    };
    for (invalid_bits) |bits| {
        try testing.expectError(error.InvalidTargetBits, work_from_target_bits(bits));
    }
}

test "known answer: ZIP 244 block_commitments domain and terminator" {
    const history_root = hex_to_bytes(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    );
    const auth_root = hex_to_bytes(
        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
    );
    const got = block_commitments(history_root, auth_root);

    // Independent single-buffer BLAKE2b-256 reference computation.
    var payload: [96]u8 = [_]u8{0} ** 96;
    @memcpy(payload[0..32], &history_root);
    @memcpy(payload[32..64], &auth_root);
    var ref_hasher = Blake2b256.init(.{
        .key = null,
        .salt = null,
        .context = "ZcashBlockCommit".*,
        .expected_out_bits = 256,
    });
    ref_hasher.update(&payload);
    var expected: [32]u8 = undefined;
    ref_hasher.final(&expected);

    try testing.expectEqualSlices(u8, &expected, &got);
    // Swapping arguments must produce a distinct commitment.
    const swapped = block_commitments(auth_root, history_root);
    try testing.expect(!std.mem.eql(u8, &got, &swapped));
}

test "left-to-right bagging order verified at 7 and 11 leaves across v1, v2, v3" {
    const versions = [_]struct { ver: Version, bid: u32 }{
        .{ .ver = .v1, .bid = BranchId.canopy },
        .{ .ver = .v2, .bid = BranchId.nu5 },
        .{ .ver = .v3, .bid = BranchId.nu7 },
    };

    for (versions) |cfg| {
        var blocks: [11]BlockData = undefined;
        var tree = Tree.init(cfg.ver, cfg.bid);
        var i: u32 = 0;
        while (i < 11) : (i += 1) {
            var hash_bytes = [_]u8{0} ** 32;
            hash_bytes[0] = @intCast(i + 1);
            var sap_root = [_]u8{0x10} ** 32;
            sap_root[31] = @intCast(i);
            var orc_root = [_]u8{0x20} ** 32;
            orc_root[31] = @intCast(i);
            var irw_root = [_]u8{0x30} ** 32;
            irw_root[31] = @intCast(i);

            blocks[@as(usize, i)] = .{
                .block_hash = hash_bytes,
                .timestamp = 1_700_000_000 + i * 25,
                .target_bits = 0x2007_FFFF,
                .height = 3_543_405 + i,
                .sapling = .{ .root = sap_root, .tx_count = i + 1 },
                .orchard = if (cfg.ver != .v1) .{ .root = orc_root, .tx_count = i * 2 } else null,
                .ironwood = if (cfg.ver == .v3) .{ .root = irw_root, .tx_count = i * 3 } else null,
            };
            try tree.append(&blocks[@as(usize, i)]);

            const ref = (try oracle_root_from_blocks(
                cfg.ver,
                cfg.bid,
                blocks[0..@as(usize, i + 1)],
            )).?;
            try testing.expectEqualSlices(u8, &ref, &tree.root().?);
        }

        // At 11 leaves (8 + 2 + 1), verify left-to-right ((P8, P2), P1) differs from
        // right-to-left (P8, (P2, P1)).
        var exported: [peaks_max]Node = undefined;
        const p = tree.export_peaks(&exported);
        try testing.expectEqual(@as(usize, 3), p.len);
        const ltr = combine_nodes(
            &combine_nodes(&p[0], &p[1], cfg.ver, cfg.bid),
            &p[2],
            cfg.ver,
            cfg.bid,
        );
        const rtl = combine_nodes(
            &p[0],
            &combine_nodes(&p[1], &p[2], cfg.ver, cfg.bid),
            cfg.ver,
            cfg.bid,
        );
        const ltr_hash = try ltr.hash(cfg.ver, cfg.bid);
        const rtl_hash = try rtl.hash(cfg.ver, cfg.bid);
        try testing.expectEqualSlices(u8, &ltr_hash, &tree.root().?);
        try testing.expect(!std.mem.eql(u8, &ltr_hash, &rtl_hash));
    }
}

test "mainnet raw blocks 0..9 headers fed through v1, v2, v3 trees" {
    const raw_blocks = [_][]const u8{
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

    var blocks_v3: [10]BlockData = undefined;
    var tree = Tree.init(.v3, BranchId.nu7);
    var i: u32 = 0;
    while (i < 10) : (i += 1) {
        const raw = raw_blocks[@as(usize, i)];
        // Mainnet header is 1487 bytes (140 prefix + 3 compactSize + 1344 Equihash).
        try testing.expect(raw.len >= 1487);
        const header = raw[0..1487];
        const block_hash = hash_header_sha256d(header);
        const n_time = std.mem.readInt(u32, header[100..104], .little);
        const n_bits = std.mem.readInt(u32, header[104..108], .little);
        if (i > 0) {
            // Confirm header chain linkage via hashPrevBlock.
            try testing.expectEqualSlices(
                u8,
                &blocks_v3[@as(usize, i - 1)].block_hash,
                header[4..36],
            );
        }
        blocks_v3[@as(usize, i)] = .{
            .block_hash = block_hash,
            .timestamp = n_time,
            .target_bits = n_bits,
            .height = i,
            .sapling = .{ .root = [_]u8{@intCast(i)} ** 32, .tx_count = i },
            .orchard = .{ .root = [_]u8{@intCast(i + 10)} ** 32, .tx_count = i + 1 },
            .ironwood = .{ .root = [_]u8{@intCast(i + 20)} ** 32, .tx_count = i + 2 },
        };
        try tree.append(&blocks_v3[@as(usize, i)]);
    }

    const expected = (try oracle_root_from_blocks(.v3, BranchId.nu7, &blocks_v3)).?;
    try testing.expectEqualSlices(u8, &expected, &tree.root().?);
    const rn = tree.root_node().?;
    try testing.expectEqual(@as(u32, 0), rn.earliest_height);
    try testing.expectEqual(@as(u32, 9), rn.latest_height);
    try testing.expectEqual(@as(u64, 45), rn.sapling.tx_count);
    try testing.expectEqual(@as(u64, 55), rn.orchard.?.tx_count);
    try testing.expectEqual(@as(u64, 65), rn.ironwood.?.tx_count);
}

test "epoch transitions across heartwood -> canopy -> nu5 -> nu6.3 -> nu7" {
    const auth_root = [_]u8{0xAA} ** 32;
    var tree = Tree.init(.v1, BranchId.heartwood);
    try testing.expect(tree.root() == null);

    // Append Heartwood block; verify Canopy activation reads Heartwood root before reset.
    try tree.append(&.{
        .block_hash = [_]u8{0x01} ** 32,
        .timestamp = 1_594_896_968,
        .target_bits = 0x1F07_FFFF,
        .height = 1_046_399,
        .sapling = .{ .root = [_]u8{0x11} ** 32, .tx_count = 2 },
    });
    const canopy_activation_commitment = tree.root().?;
    tree.reset(.v1, BranchId.canopy);
    try testing.expect(tree.root() == null);

    // Append Canopy block; verify NU5 activation commits to Canopy root via block_commitments.
    try tree.append(&.{
        .block_hash = [_]u8{0x02} ** 32,
        .timestamp = 1_605_695_000,
        .target_bits = 0x1F07_FFFF,
        .height = 1_687_103,
        .sapling = .{ .root = [_]u8{0x22} ** 32, .tx_count = 3 },
    });
    const nu5_activation_header_commit = block_commitments(tree.root().?, auth_root);
    try testing.expect(!std.mem.eql(u8, &canopy_activation_commitment, &tree.root().?));

    // Reset to NU5 (v2), append block, then transition to NU6.3 (v3).
    tree.reset(.v2, BranchId.nu5);
    try tree.append(&.{
        .block_hash = [_]u8{0x03} ** 32,
        .timestamp = 1_653_955_200,
        .target_bits = 0x1F07_FFFF,
        .height = 1_687_104,
        .sapling = .{ .root = [_]u8{0x33} ** 32, .tx_count = 4 },
        .orchard = .{ .root = [_]u8{0x44} ** 32, .tx_count = 5 },
    });
    const nu5_post_root = tree.root().?;
    try testing.expect(!std.mem.eql(u8, &nu5_activation_header_commit, &nu5_post_root));

    // Transition NU6.3 -> NU7: both are v3, different branch IDs must yield distinct roots.
    const same_v3_block = BlockData{
        .block_hash = [_]u8{0x04} ** 32,
        .timestamp = 1_790_000_000,
        .target_bits = 0x1F07_FFFF,
        .height = 3_543_405,
        .sapling = .{ .root = [_]u8{0x55} ** 32, .tx_count = 1 },
        .orchard = .{ .root = [_]u8{0x66} ** 32, .tx_count = 2 },
        .ironwood = .{ .root = [_]u8{0x77} ** 32, .tx_count = 3 },
    };
    tree.reset(.v3, BranchId.nu6_3);
    try tree.append(&same_v3_block);
    const nu6_3_root = tree.root().?;

    tree.reset(.v3, BranchId.nu7);
    try tree.append(&same_v3_block);
    const nu7_root = tree.root().?;
    try testing.expect(!std.mem.eql(u8, &nu6_3_root, &nu7_root));
    const nu7_header_commit = block_commitments(nu7_root, auth_root);
    try testing.expect(!std.mem.eql(u8, &nu7_header_commit, &nu7_root));
}

test "node serialization sizes, round-trip, truncation, and trailing bytes" {
    const v3_node = Node{
        .subtree_commitment = [_]u8{0xAB} ** 32,
        .earliest_timestamp = 0x1122_3344,
        .latest_timestamp = 0x1122_3300, // Decreasing timestamp is permitted by ZIP 221.
        .earliest_target_bits = 0x1C02_954A,
        .latest_target_bits = 0x1F07_FFFF,
        .sapling = .{
            .earliest_root = [_]u8{0x01} ** 32,
            .latest_root = [_]u8{0x02} ** 32,
            .tx_count = 0x1_0000_0001, // 9-byte CompactSize
        },
        .subtree_total_work = (@as(u256, 1) << 200) + 12345,
        .earliest_height = 0x0001_0000, // 5-byte CompactSize
        .latest_height = 0x0001_0003,
        .orchard = .{
            .earliest_root = [_]u8{0x03} ** 32,
            .latest_root = [_]u8{0x04} ** 32,
            .tx_count = 0x00FD, // 3-byte CompactSize
        },
        .ironwood = .{
            .earliest_root = [_]u8{0x05} ** 32,
            .latest_root = [_]u8{0x06} ** 32,
            .tx_count = 0x00FC, // 1-byte CompactSize
        },
    };

    var buf: [node_bytes_max + 4]u8 = undefined;
    const encoded = try v3_node.serialize(.v3, buf[0..node_bytes_max]);
    try testing.expect(encoded.len >= node_bytes_v3_min);
    try testing.expect(encoded.len <= node_bytes_v3_max);
    try testing.expectError(
        error.BufferTooSmall,
        v3_node.serialize(.v3, buf[0 .. encoded.len - 1]),
    );

    const decoded = try Node.deserialize(.v3, encoded);
    try testing.expect(std.meta.eql(v3_node, decoded));

    // Every truncated prefix must fail closed.
    var cut: usize = 0;
    while (cut < encoded.len) : (cut += 1) {
        try testing.expectError(error.TruncatedNode, Node.deserialize(.v3, encoded[0..cut]));
    }

    // Trailing byte, length > max, and cross-version decode must fail closed.
    buf[encoded.len] = 0x00;
    try testing.expectError(error.TrailingBytes, Node.deserialize(.v3, buf[0 .. encoded.len + 1]));
    try testing.expectError(
        error.InvalidNodeLength,
        Node.deserialize(.v3, buf[0 .. node_bytes_v3_max + 1]),
    );
    try testing.expectError(error.InvalidNodeLength, Node.deserialize(.v1, encoded));
    try testing.expectError(error.InvalidNodeLength, Node.deserialize(.v2, encoded));

    // Minimum serialized sizes for v1 (147), v2 (212), and v3 (277).
    const empty_pool = PoolRange{
        .earliest_root = [_]u8{0} ** 32,
        .latest_root = [_]u8{0} ** 32,
        .tx_count = 0,
    };
    var min_node = zero_node;
    try testing.expectEqual(@as(u32, node_bytes_v1_min), try min_node.serialized_len(.v1));
    min_node.orchard = empty_pool;
    try testing.expectEqual(@as(u32, node_bytes_v2_min), try min_node.serialized_len(.v2));
    min_node.ironwood = empty_pool;
    try testing.expectEqual(@as(u32, node_bytes_v3_min), try min_node.serialized_len(.v3));
}

test "node deserialization rejects non-canonical compactSize and invalid height ranges" {
    var bad_v1: [node_bytes_v1_max]u8 = [_]u8{0} ** node_bytes_v1_max;

    // 0xFD with value < 0xFD.
    bad_v1[144] = 0xFD;
    std.mem.writeInt(u16, bad_v1[145..147], 0x00FC, .little);
    bad_v1[147] = 0xFC;
    bad_v1[148] = 0x00;
    try testing.expectError(error.NonCanonicalCompactSize, Node.deserialize(.v1, bad_v1[0..149]));

    // 0xFE with value < 0x10000.
    bad_v1[144] = 0xFE;
    std.mem.writeInt(u32, bad_v1[145..149], 0xFFFF, .little);
    bad_v1[149] = 0x00;
    bad_v1[150] = 0x00;
    try testing.expectError(error.NonCanonicalCompactSize, Node.deserialize(.v1, bad_v1[0..151]));

    // 0xFF with value < 0x1_0000_0000 in sapling tx count.
    bad_v1[144] = 0x01;
    bad_v1[145] = 0x01;
    bad_v1[146] = 0xFF;
    std.mem.writeInt(u64, bad_v1[147..155], 0xFFFF_FFFF, .little);
    try testing.expectError(error.NonCanonicalCompactSize, Node.deserialize(.v1, bad_v1[0..155]));

    // Height > u32::MAX via 0xFF CompactSize must fail closed.
    bad_v1[144] = 0xFF;
    std.mem.writeInt(u64, bad_v1[145..153], 0x1_0000_0000, .little);
    bad_v1[153] = 0x00;
    bad_v1[154] = 0x00;
    try testing.expectError(error.HeightOverflow, Node.deserialize(.v1, bad_v1[0..155]));

    // Inverted height range (latest < earliest) must fail closed.
    bad_v1[144] = 0x0A;
    bad_v1[145] = 0x09;
    bad_v1[146] = 0x00;
    try testing.expectError(error.InvalidHeightRange, Node.deserialize(.v1, bad_v1[0..147]));
}

fn make_full_v1_peaks() [peaks_max]Node {
    var full_peaks: [peaks_max]Node = undefined;
    var cursor: u64 = 0;
    var i: u32 = 0;
    while (i < peaks_max) : (i += 1) {
        const altitude: u5 = @intCast(peaks_max - 1 - i);
        const span: u64 = @as(u64, 1) << altitude;
        full_peaks[@as(usize, i)] = .{
            .subtree_commitment = [_]u8{@intCast(i + 1)} ** 32,
            .earliest_timestamp = 100,
            .latest_timestamp = 100,
            .earliest_target_bits = 0x2007_FFFF,
            .latest_target_bits = 0x2007_FFFF,
            .sapling = .{
                .earliest_root = [_]u8{0x10} ** 32,
                .latest_root = [_]u8{0x10} ** 32,
                .tx_count = 1,
            },
            .subtree_total_work = span * 32,
            .earliest_height = @intCast(cursor),
            .latest_height = @intCast(cursor + span - 1),
            .orchard = null,
            .ironwood = null,
        };
        cursor += span;
    }
    return full_peaks;
}

test "boundary limits: tree full, max u32 height, count overflow, and work modulo 2^256" {
    const full_peaks = make_full_v1_peaks();
    var full_tree = try Tree.init_from_peaks(.v1, BranchId.canopy, &full_peaks);
    try testing.expectEqual(std.math.maxInt(u32), full_tree.leaf_count);
    try testing.expectEqual(@as(u32, 32), full_tree.peak_count());
    try testing.expectEqual(@as(?u32, std.math.maxInt(u32) - 1), full_tree.latest_height());
    try testing.expectError(error.TreeFull, full_tree.append(&.{
        .block_hash = [_]u8{0xFF} ** 32,
        .timestamp = 200,
        .target_bits = 0x2007_FFFF,
        .height = std.math.maxInt(u32),
        .sapling = .{ .root = [_]u8{0x10} ** 32, .tx_count = 0 },
    }));

    // Appending past u32::MAX height fails closed without mutating tree.
    var hi_tree = Tree.init(.v1, BranchId.canopy);
    try hi_tree.append(&.{
        .block_hash = [_]u8{0xEE} ** 32,
        .timestamp = 200,
        .target_bits = 0x2007_FFFF,
        .height = std.math.maxInt(u32),
        .sapling = .{ .root = [_]u8{0x10} ** 32, .tx_count = std.math.maxInt(u64) },
    });
    const hi_root_before = hi_tree.root().?;
    try testing.expect(hi_tree.next_height() == null);
    try testing.expectError(error.HeightOverflow, hi_tree.append(&.{
        .block_hash = [_]u8{0xEF} ** 32,
        .timestamp = 201,
        .target_bits = 0x2007_FFFF,
        .height = 0,
        .sapling = .{ .root = [_]u8{0x10} ** 32, .tx_count = 0 },
    }));
    try testing.expectEqualSlices(u8, &hi_root_before, &hi_tree.root().?);

    // CountOverflow and NonContiguousHeight leave tree state intact.
    var ovf_tree = Tree.init(.v3, BranchId.nu7);
    try ovf_tree.append(&.{
        .block_hash = [_]u8{0x01} ** 32,
        .timestamp = 100,
        .target_bits = 0x2007_FFFF,
        .height = 10,
        .sapling = .{ .root = [_]u8{1} ** 32, .tx_count = 1 },
        .orchard = .{ .root = [_]u8{2} ** 32, .tx_count = 1 },
        .ironwood = .{ .root = [_]u8{3} ** 32, .tx_count = std.math.maxInt(u64) },
    });
    const ovf_root_before = ovf_tree.root().?;
    try testing.expectError(error.NonContiguousHeight, ovf_tree.append(&.{
        .block_hash = [_]u8{0x02} ** 32,
        .timestamp = 125,
        .target_bits = 0x2007_FFFF,
        .height = 12,
        .sapling = .{ .root = [_]u8{1} ** 32, .tx_count = 0 },
        .orchard = .{ .root = [_]u8{2} ** 32, .tx_count = 0 },
        .ironwood = .{ .root = [_]u8{3} ** 32, .tx_count = 0 },
    }));
    try testing.expectError(error.CountOverflow, ovf_tree.append(&.{
        .block_hash = [_]u8{0x02} ** 32,
        .timestamp = 125,
        .target_bits = 0x2007_FFFF,
        .height = 11,
        .sapling = .{ .root = [_]u8{1} ** 32, .tx_count = 0 },
        .orchard = .{ .root = [_]u8{2} ** 32, .tx_count = 0 },
        .ironwood = .{ .root = [_]u8{3} ** 32, .tx_count = 1 },
    }));
    try testing.expectEqual(@as(u32, 1), ovf_tree.leaf_count);
    try testing.expectEqualSlices(u8, &ovf_root_before, &ovf_tree.root().?);
}

test "subtree total work wraps modulo 2^256 per ZIP 221" {
    const full_peaks = make_full_v1_peaks();
    var p0 = full_peaks[30];
    p0.subtree_total_work = std.math.maxInt(u256);
    var p1 = full_peaks[31];
    p1.subtree_total_work = 5;
    const wrap_tree = try Tree.init_from_peaks(.v1, BranchId.canopy, &.{ p0, p1 });
    try testing.expectEqual(@as(u256, 4), wrap_tree.root_node().?.subtree_total_work);
}

test "bootstrapping peaks and pool-version mismatches fail closed" {
    const full_peaks = make_full_v1_peaks();

    // Empty bootstrap produces a valid empty tree.
    const empty = try Tree.init_from_peaks(.v2, BranchId.nu5, &.{});
    try testing.expect(empty.root() == null);
    try testing.expectEqual(@as(u32, 0), empty.peak_count());

    // TooManyPeaks (33) rejected.
    var too_many: [peaks_max + 1]Node = undefined;
    @memcpy(too_many[0..peaks_max], &full_peaks);
    too_many[peaks_max] = full_peaks[31];
    try testing.expectError(
        error.TooManyPeaks,
        Tree.init_from_peaks(.v1, BranchId.canopy, &too_many),
    );

    // Non-power-of-two span, out-of-order peaks, gap, and bad leaf peak rejected.
    var bad_span = full_peaks[30];
    bad_span.latest_height += 1;
    try testing.expectError(
        error.InvalidPeakSpan,
        Tree.init_from_peaks(.v1, BranchId.canopy, &.{bad_span}),
    );
    try testing.expectError(
        error.InvalidPeakOrder,
        Tree.init_from_peaks(.v1, BranchId.canopy, &.{ full_peaks[31], full_peaks[30] }),
    );
    try testing.expectError(
        error.NonContiguousHeight,
        Tree.init_from_peaks(.v1, BranchId.canopy, &.{ full_peaks[29], full_peaks[31] }),
    );
    var bad_leaf = full_peaks[31];
    bad_leaf.latest_timestamp += 1;
    try testing.expectError(
        error.InvalidLeafPeak,
        Tree.init_from_peaks(.v1, BranchId.canopy, &.{bad_leaf}),
    );

    // Malformed peak bytes rejected.
    const truncated = [_][]const u8{"short"};
    try testing.expectError(
        error.TruncatedNode,
        Tree.init_from_peak_bytes(.v1, BranchId.canopy, &truncated),
    );

    // Pool-version mismatches fail closed across v1, v2, and v3.
    const pool = PoolState{ .root = [_]u8{0x01} ** 32, .tx_count = 1 };
    const base = BlockData{
        .block_hash = [_]u8{0x02} ** 32,
        .timestamp = 100,
        .target_bits = 0x2007_FFFF,
        .height = 1,
        .sapling = pool,
    };
    var v1_block_extra = base;
    v1_block_extra.orchard = pool;
    try testing.expectError(error.UnexpectedPoolData, Node.from_block(.v1, &v1_block_extra));
    try testing.expectError(error.MissingPoolData, Node.from_block(.v2, &base));
    var v2_block_extra = base;
    v2_block_extra.orchard = pool;
    v2_block_extra.ironwood = pool;
    try testing.expectError(error.UnexpectedPoolData, Node.from_block(.v2, &v2_block_extra));
    var v3_block_missing = base;
    v3_block_missing.orchard = pool;
    try testing.expectError(error.MissingPoolData, Node.from_block(.v3, &v3_block_missing));
}

fn random_block(
    random: std.Random,
    version: Version,
    height: u32,
) BlockData {
    const valid_targets = [_]u32{ 0x2007_FFFF, 0x1F07_FFFF, 0x1C02_954A, 0x1B04_04CB };
    var block = BlockData{
        .block_hash = undefined,
        .timestamp = random.int(u32), // Includes decreasing timestamps.
        .target_bits = valid_targets[random.uintLessThan(usize, valid_targets.len)],
        .height = height,
        .sapling = .{
            .root = undefined,
            .tx_count = random.intRangeAtMost(u64, 0, 1000),
        },
        .orchard = null,
        .ironwood = null,
    };
    random.bytes(&block.block_hash);
    random.bytes(&block.sapling.root);
    if (version == .v2 or version == .v3) {
        var r: [32]u8 = undefined;
        random.bytes(&r);
        block.orchard = .{ .root = r, .tx_count = random.intRangeAtMost(u64, 0, 1000) };
    }
    if (version == .v3) {
        var r: [32]u8 = undefined;
        random.bytes(&r);
        block.ironwood = .{ .root = r, .tx_count = random.intRangeAtMost(u64, 0, 1000) };
    }
    return block;
}

fn bootstrap_tree_from_snapshot(tree: *const Tree) Error!Tree {
    var peak_nodes: [peaks_max]Node = undefined;
    const exported = tree.export_peaks(&peak_nodes);
    var raw_storage: [peaks_max][node_bytes_max]u8 = undefined;
    var slices: [peaks_max][]const u8 = undefined;
    var p: u32 = 0;
    while (p < @as(u32, @intCast(exported.len))) : (p += 1) {
        slices[@as(usize, p)] = try exported[@as(usize, p)].serialize(
            tree.version,
            &raw_storage[@as(usize, p)],
        );
    }
    return Tree.init_from_peak_bytes(tree.version, tree.branch_id, slices[0..exported.len]);
}

test "seeded property test: incremental vs oracle and serialized peak bootstrap" {
    var prng = std.Random.DefaultPrng.init(0x5A43_4153_4832_3231);
    const random = prng.random();
    const versions = [_]Version{ .v1, .v2, .v3 };

    var trial: u32 = 0;
    while (trial < 30) : (trial += 1) {
        const version = versions[@as(usize, trial % 3)];
        const branch_id = random.int(u32);
        const start_height: u32 = random.intRangeAtMost(u32, 0, 5_000_000);
        const count: u32 = random.intRangeAtMost(u32, 1, 48);
        const checkpoint: u32 = random.intRangeAtMost(u32, 1, count);

        var blocks: [48]BlockData = undefined;
        var tree = Tree.init(version, branch_id);
        var resumed: ?Tree = null;

        var i: u32 = 0;
        while (i < count) : (i += 1) {
            blocks[@as(usize, i)] = random_block(random, version, start_height + i);
            try tree.append(&blocks[@as(usize, i)]);
            if (resumed) |*r_tree| {
                try r_tree.append(&blocks[@as(usize, i)]);
                try testing.expectEqualSlices(u8, &tree.root().?, &r_tree.root().?);
            }
            if (i + 1 == checkpoint) {
                const boot = try bootstrap_tree_from_snapshot(&tree);
                try testing.expectEqualSlices(u8, &tree.root().?, &boot.root().?);
                resumed = boot;
            }
        }

        const expected = (try oracle_root_from_blocks(
            version,
            branch_id,
            blocks[0..@as(usize, count)],
        )).?;
        try testing.expectEqualSlices(u8, &expected, &tree.root().?);
    }
}

test "seeded property test: malformed and random bytes deserialization fails closed" {
    var prng = std.Random.DefaultPrng.init(0x4655_5A5A_4849_5354);
    const random = prng.random();
    const versions = [_]Version{ .v1, .v2, .v3 };

    var fuzz_buf: [node_bytes_max + 8]u8 = undefined;
    var f: u32 = 0;
    while (f < 512) : (f += 1) {
        const len = random.intRangeAtMost(usize, 0, fuzz_buf.len);
        random.bytes(fuzz_buf[0..len]);
        for (versions) |version| {
            if (Node.deserialize(version, fuzz_buf[0..len])) |node| {
                var rt_buf: [node_bytes_max]u8 = undefined;
                const rt = try node.serialize(version, &rt_buf);
                try testing.expectEqualSlices(u8, fuzz_buf[0..len], rt);
            } else |_| {}
        }
    }
}
