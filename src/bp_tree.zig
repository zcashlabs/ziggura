//! Native Zakura BPv1 part Merkle tree, BLAKE3 KDF hashing, stripe roots, and proof verification.
//!
//! Tree geometry and domain separation (`docs/specs/bpv1.md` / `bpv1/tree.rs`):
//! - `T(name, bytes)` = BLAKE3 key-derivation mode with context `"Zakura BPv1 " ++ name`
//! - `encoding_id = T("encoding", coding.to_bytes())`
//! - `leaf[i]     = T("leaf", encoding_id || u32_le(i) || payload[i])`
//! - `pad[p]      = T("pad",  encoding_id || u32_le(p))`
//! - `parent      = T("node", left || right)`
//!
//! Provenance and license attribution:
//! - Tree geometry, BLAKE3 KDF contexts (`"Zakura BPv1 encoding"`, `"Zakura BPv1 leaf"`,
//!   `"Zakura BPv1 pad"`, `"Zakura BPv1 node"`, `"Zakura BPv1 commit"`), empty-body pad root,
//!   trimmed wire-payload zero extension, and wire-index-to-leaf mapping derived from stock
//!   Zakura (`zakura-network/src/zakura/bpv1/tree.rs` and `profile.rs`; MIT OR Apache-2.0).
//! - Uses Zig `std.crypto.hash.Blake3.initKdf` (verified against official BLAKE3 test vectors).
//! - Clean-room TigerStyle Zig: zero heap allocation, zero recursion, zero I/O, bounded memory.

const std = @import("std");
const assert = std.debug.assert;
const Blake3 = std.crypto.hash.Blake3;
const timing_safe = std.crypto.timing_safe;
const profile = @import("bp_profile.zig");

/// Maximum Merkle proof depth under W2 (`log2(next_pow2(512)) + log2(next_pow2(86)) = 16`).
pub const max_proof_depth: usize = profile.w2_max_proof_depth;
/// Maximum power-of-two leaf width of one stripe subtree (`next_pow2(86) = 128`).
pub const max_stripe_width: u32 = 128;
/// Maximum leaves stored in a bounded `Tree` (`4_096`, covering all W2 blocks <= 2,000,000 B
/// and all `Profile.tiny` multi-stripe layouts up to 512 stripes x 8 slots).
pub const max_tree_leaves: u32 = 4_096;
const max_tree_nodes: usize = @as(usize, max_tree_leaves) * 2;
const zero_chunk_bytes: usize = 256;

/// Domain-separated BLAKE3 KDF context strings (`"Zakura BPv1 " ++ name`).
pub const context_encoding = "Zakura BPv1 encoding";
pub const context_leaf = "Zakura BPv1 leaf";
pub const context_pad = "Zakura BPv1 pad";
pub const context_node = "Zakura BPv1 node";
pub const context_commit = "Zakura BPv1 commit";

comptime {
    assert(max_proof_depth == 16);
    assert(max_stripe_width == 128);
    assert(max_stripe_width >= profile.w2_max_n);
    assert(max_tree_leaves >= 128);
    assert((max_tree_leaves & (max_tree_leaves - 1)) == 0);
    assert(max_tree_leaves >= profile.Profile.tiny.max_total_parts());
    assert(max_tree_nodes == 8_192);
}

/// Explicit fail-closed error set for BPv1 tree building and Merkle proof verification.
pub const Error = error{
    IndexOutOfRange,
    InvalidCoding,
    NotInitialized,
    PaddingPartOnWire,
    RootMismatch,
    StripeOutOfRange,
    TreeTooLarge,
    WrongPayloadLength,
    WrongProofDepth,
    WrongShardsLength,
};

/// Computes `T(context, chunks[0] || chunks[1] || ...)` in BLAKE3 key-derivation mode.
pub fn kdf_hash(context: []const u8, chunks: []const []const u8) [32]u8 {
    assert(context.len > 0);
    var hasher = Blake3.initKdf(context, .{});
    for (chunks) |chunk| {
        hasher.update(chunk);
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Computes `encoding_id = T("encoding", coding.to_bytes())`.
pub fn encoding_id(coding: profile.Coding) [32]u8 {
    const encoded = coding.to_bytes();
    assert(encoded.len == profile.coding_bytes);
    const out = kdf_hash(context_encoding, &.{&encoded});
    assert(out.len == 32);
    return out;
}

/// Computes `leaf[index] = T("leaf", encoding_id || u32_le(index) || payload)`.
pub fn leaf_hash(enc_id: [32]u8, index: u32, payload: []const u8) [32]u8 {
    var idx_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &idx_le, index, .little);
    assert(enc_id.len == 32);
    const out = kdf_hash(context_leaf, &.{ &enc_id, &idx_le, payload });
    assert(out.len == 32);
    return out;
}

/// Computes `leaf[index]` over `wire_payload` zero-extended to `part_bytes` without heap or
/// 64 KiB stack buffers.
pub fn leaf_hash_padded(
    enc_id: [32]u8,
    index: u32,
    wire_payload: []const u8,
    part_bytes: u32,
) [32]u8 {
    assert(wire_payload.len <= part_bytes);
    assert(part_bytes <= profile.w2_s_max);
    var idx_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &idx_le, index, .little);

    var hasher = Blake3.initKdf(context_leaf, .{});
    hasher.update(&enc_id);
    hasher.update(&idx_le);
    hasher.update(wire_payload);

    const zeros = [_]u8{0} ** zero_chunk_bytes;
    var rem: usize = @as(usize, part_bytes) - wire_payload.len;
    const max_steps: usize = (profile.w2_s_max + zero_chunk_bytes - 1) / zero_chunk_bytes;
    var step: usize = 0;
    while (rem > 0) : (step += 1) {
        assert(step < max_steps);
        const take = @min(rem, zeros.len);
        hasher.update(zeros[0..take]);
        rem -= take;
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(rem == 0);
    return out;
}

/// Computes `pad[position] = T("pad", encoding_id || u32_le(position))`.
pub fn pad_hash(enc_id: [32]u8, position: u32) [32]u8 {
    var pos_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &pos_le, position, .little);
    assert(enc_id.len == 32);
    const out = kdf_hash(context_pad, &.{ &enc_id, &pos_le });
    assert(out.len == 32);
    return out;
}

/// Computes `parent = T("node", left || right)`.
pub fn node_hash(left: [32]u8, right: [32]u8) [32]u8 {
    assert(left.len == 32);
    assert(right.len == 32);
    return kdf_hash(context_node, &.{ &left, &right });
}

/// Validates structural coding invariants and W2 maxima for tree/proof operations.
pub fn validate_coding_geometry(coding: profile.Coding) Error!void {
    if (coding.codec_id != profile.w2_codec_id) return error.InvalidCoding;
    if (coding.tx_count == 0) return error.InvalidCoding;
    if (coding.part_bytes == 0 or coding.part_bytes > profile.w2_s_max) return error.InvalidCoding;
    if (coding.stripes > profile.w2_max_stripes) return error.InvalidCoding;
    if (coding.n > profile.w2_max_n) return error.InvalidCoding;
    if (coding.body_bytes > profile.max_block_bytes) return error.InvalidCoding;
    if (coding.tree_depth() > max_proof_depth) return error.InvalidCoding;

    if (coding.stripes == 0) {
        if (coding.body_bytes != 0 or coding.k != 0 or coding.n != 0 or coding.tx_count != 1) {
            return error.InvalidCoding;
        }
        assert(coding.padded_stripes() == 1 and coding.stripe_width() == 1);
        return;
    }
    if (coding.body_bytes == 0 or coding.tx_count < 2) return error.InvalidCoding;
    if (coding.k == 0 or coding.k >= coding.n) return error.InvalidCoding;
    if (coding.total_parts() == null) return error.InvalidCoding;
    const padded_src = coding.padded_source_bytes() orelse return error.InvalidCoding;
    if (coding.body_bytes > padded_src) return error.InvalidCoding;
    assert(coding.stripe_width() <= max_stripe_width);
}

/// Folds `start` at leaf/node position `pos` upward through `siblings` (leaf-to-root order).
pub fn fold(start: [32]u8, pos: u32, siblings: []const [32]u8) [32]u8 {
    assert(siblings.len <= max_proof_depth);
    var cur = start;
    var cursor = pos;
    for (siblings) |sibling| {
        if ((cursor & 1) == 0) {
            cur = node_hash(cur, sibling);
        } else {
            cur = node_hash(sibling, cur);
        }
        cursor >>= 1;
    }
    assert(cur.len == 32);
    return cur;
}

/// Verifies a received wire part's Merkle proof against `root` and returns its verified
/// `stripe_root` (bpv1-12, bpv1-66). Rejects padding parts (`wire_len == 0`) on the wire.
pub fn verify_part_stripe_root(
    coding: profile.Coding,
    root: [32]u8,
    index: u32,
    wire_payload: []const u8,
    siblings: []const [32]u8,
) Error![32]u8 {
    try validate_coding_geometry(coding);
    const pos = coding.tree_position(index) orelse return error.IndexOutOfRange;
    const expected_wire_len = coding.wire_len(index) orelse return error.IndexOutOfRange;
    if (coding.is_padding(index)) return error.PaddingPartOnWire;
    if (wire_payload.len != expected_wire_len) return error.WrongPayloadLength;

    const depth = coding.tree_depth();
    if (siblings.len != depth) return error.WrongProofDepth;
    const stripe_depth = coding.stripe_tree_depth();
    assert(stripe_depth <= depth);

    const enc_id = encoding_id(coding);
    const leaf = leaf_hash_padded(enc_id, index, wire_payload, coding.part_bytes);
    const s_root = fold(leaf, pos, siblings[0..stripe_depth]);
    const computed_root = fold(s_root, pos >> @intCast(stripe_depth), siblings[stripe_depth..]);
    if (!timing_safe.eql([32]u8, computed_root, root)) return error.RootMismatch;
    assert(s_root.len == 32);
    return s_root;
}

/// Verifies a received wire part's Merkle proof against `root` (bpv1-12, bpv1-66).
/// Rejects padding parts on the wire and zero-extends trimmed source parts to `part_bytes`.
pub fn verify_part(
    coding: profile.Coding,
    root: [32]u8,
    index: u32,
    wire_payload: []const u8,
    siblings: []const [32]u8,
) Error!void {
    const s_root = try verify_part_stripe_root(coding, root, index, wire_payload, siblings);
    assert(s_root.len == 32);
    assert(siblings.len == coding.tree_depth());
}

/// Computes `stripe_root(stripe)` directly from one stripe's `n * part_bytes` padded shards
/// without constructing a full `Tree` (useful for `bpv1-41` re-encode verification).
pub fn compute_stripe_root(
    coding: profile.Coding,
    enc_id: [32]u8,
    stripe: u32,
    stripe_shards: []const u8,
) Error![32]u8 {
    try validate_coding_geometry(coding);
    if (stripe >= coding.stripes) return error.StripeOutOfRange;
    const part_len: usize = coding.part_bytes;
    const expected_bytes: usize = @as(usize, coding.n) * part_len;
    if (stripe_shards.len != expected_bytes) return error.WrongShardsLength;

    const width = coding.stripe_width();
    assert(width >= 1 and width <= max_stripe_width);

    var level: [max_stripe_width][32]u8 = undefined;
    var slot: u32 = 0;
    while (slot < coding.n) : (slot += 1) {
        const off: usize = @as(usize, slot) * part_len;
        const idx = coding.wire_index(stripe, slot).?;
        level[slot] = leaf_hash(enc_id, idx, stripe_shards[off .. off + part_len]);
    }
    const base_pos = stripe * width;
    while (slot < width) : (slot += 1) {
        level[slot] = pad_hash(enc_id, base_pos + slot);
    }

    var count: u32 = width;
    while (count > 1) {
        const half = count >> 1;
        var i: u32 = 0;
        while (i < half) : (i += 1) {
            level[i] = node_hash(level[2 * i], level[2 * i + 1]);
        }
        count = half;
    }
    assert(count == 1);
    return level[0];
}

/// Bounded full BPv1 part Merkle tree stored in 1-based heap order (`nodes[1]` is `part_root`,
/// `nodes[padded_stripes + s]` is `stripe_root(s)`, `nodes[leaf_count + pos]` is leaf `pos`).
///
/// Always initialize in place via `init(self: *Tree, ...)` — never copy by value.
pub const Tree = struct {
    coding: profile.Coding = undefined,
    enc_id: [32]u8 = @splat(0),
    leaf_count: u32 = 0,
    padded_stripes: u32 = 0,
    stripe_width: u32 = 0,
    initialized: bool = false,
    nodes: [max_tree_nodes][32]u8 = undefined,

    /// Top-level `verify_part` aliased onto `Tree` for caller convenience.
    pub const verify_part = @import("bp_tree.zig").verify_part;

    /// Builds the complete BPv1 part Merkle tree in place from contiguous padded `shards`
    /// (`coding.stripes * coding.n * coding.part_bytes`, stripe-then-slot order).
    ///
    /// For an empty body (`stripes == 0`), `shards` must be empty and `root()` is
    /// `pad_hash(encoding_id(coding), 0)`.
    pub fn init(self: *Tree, coding: profile.Coding, shards: []const u8) Error!void {
        self.initialized = false;
        try validate_coding_geometry(coding);

        const total = coding.total_parts() orelse return error.InvalidCoding;
        const expected_bytes: u64 = @as(u64, total) * @as(u64, coding.part_bytes);
        if (shards.len != expected_bytes) return error.WrongShardsLength;

        const p_stripes = coding.padded_stripes();
        const s_width = coding.stripe_width();
        const leaves_u64: u64 = @as(u64, p_stripes) * @as(u64, s_width);
        if (leaves_u64 > max_tree_leaves) return error.TreeTooLarge;
        const leaves: u32 = @intCast(leaves_u64);
        assert(leaves >= 1 and (leaves & (leaves - 1)) == 0);

        const enc_id = encoding_id(coding);
        self.populate_leaves(coding, enc_id, shards, p_stripes, s_width, leaves);
        self.build_internal_nodes(leaves);

        self.coding = coding;
        self.enc_id = enc_id;
        self.leaf_count = leaves;
        self.padded_stripes = p_stripes;
        self.stripe_width = s_width;
        self.initialized = true;
        assert(self.leaf_count == leaves);
    }

    /// Returns the authenticated `part_root`.
    pub fn root(self: *const Tree) [32]u8 {
        assert(self.initialized);
        assert(self.leaf_count >= 1);
        const nodes = &self.nodes;
        return nodes[1];
    }

    /// Returns `encoding_id = T("encoding", coding)`.
    pub fn encoding_id_bytes(self: *const Tree) [32]u8 {
        assert(self.initialized);
        assert(self.enc_id.len == 32);
        return self.enc_id;
    }

    /// Returns the Merkle leaf hash for wire part `index`.
    pub fn leaf(self: *const Tree, index: u32) Error![32]u8 {
        if (!self.initialized) return error.NotInitialized;
        const pos = self.coding.tree_position(index) orelse return error.IndexOutOfRange;
        assert(pos < self.leaf_count);
        assert(self.leaf_count + pos < max_tree_nodes);
        const nodes = &self.nodes;
        return nodes[self.leaf_count + pos];
    }

    /// Returns `stripe_root(stripe)` for a real stripe (`0..coding.stripes`).
    pub fn stripe_root(self: *const Tree, stripe: u32) Error![32]u8 {
        if (!self.initialized) return error.NotInitialized;
        if (stripe >= self.coding.stripes) return error.StripeOutOfRange;
        const idx: u32 = self.padded_stripes + stripe;
        assert(idx >= 1 and idx < self.leaf_count * 2);
        const nodes = &self.nodes;
        return nodes[idx];
    }

    /// Writes the leaf-to-root Merkle proof siblings for wire part `index` into `out` and
    /// returns the active slice (`0..coding.tree_depth()`).
    pub fn proof(
        self: *const Tree,
        index: u32,
        out: *[max_proof_depth][32]u8,
    ) Error![]const [32]u8 {
        if (!self.initialized) return error.NotInitialized;
        const pos = self.coding.tree_position(index) orelse return error.IndexOutOfRange;
        const depth = self.coding.tree_depth();
        assert(depth <= max_proof_depth);

        var cursor: u32 = self.leaf_count + pos;
        var level: u32 = 0;
        const nodes = &self.nodes;
        while (level < depth) : (level += 1) {
            out[level] = nodes[cursor ^ 1];
            cursor >>= 1;
        }
        assert(cursor == 1);
        return out[0..depth];
    }

    /// Writes the upper-tree siblings above `stripe_root(stripe)` into `out`.
    pub fn upper_proof(
        self: *const Tree,
        stripe: u32,
        out: *[max_proof_depth][32]u8,
    ) Error![]const [32]u8 {
        if (!self.initialized) return error.NotInitialized;
        if (stripe >= self.coding.stripes) return error.StripeOutOfRange;
        const upper_depth = self.coding.tree_depth() - self.coding.stripe_tree_depth();
        assert(upper_depth <= max_proof_depth);

        var cursor: u32 = self.padded_stripes + stripe;
        var level: u32 = 0;
        const nodes = &self.nodes;
        while (level < upper_depth) : (level += 1) {
            out[level] = nodes[cursor ^ 1];
            cursor >>= 1;
        }
        assert(cursor == 1);
        return out[0..upper_depth];
    }

    fn populate_leaves(
        self: *Tree,
        coding: profile.Coding,
        enc_id: [32]u8,
        shards: []const u8,
        p_stripes: u32,
        s_width: u32,
        leaves: u32,
    ) void {
        assert(leaves == p_stripes * s_width);
        assert(leaves <= max_tree_leaves);
        const part_len: usize = coding.part_bytes;
        var stripe: u32 = 0;
        while (stripe < p_stripes) : (stripe += 1) {
            const base_pos = stripe * s_width;
            var slot: u32 = 0;
            while (slot < s_width) : (slot += 1) {
                const pos = base_pos + slot;
                if (stripe < coding.stripes and slot < coding.n) {
                    const idx = stripe * coding.n + slot;
                    const off: usize = @as(usize, idx) * part_len;
                    self.nodes[leaves + pos] = leaf_hash(
                        enc_id,
                        idx,
                        shards[off .. off + part_len],
                    );
                } else {
                    self.nodes[leaves + pos] = pad_hash(enc_id, pos);
                }
            }
        }
    }

    fn build_internal_nodes(self: *Tree, leaves: u32) void {
        assert(leaves >= 1 and leaves <= max_tree_leaves);
        assert((leaves & (leaves - 1)) == 0);
        if (leaves == 1) return;
        const nodes = &self.nodes;
        var idx: u32 = leaves - 1;
        while (idx >= 1) : (idx -= 1) {
            nodes[idx] = node_hash(nodes[2 * idx], nodes[2 * idx + 1]);
            if (idx == 1) break;
        }
    }
};

test {
    _ = @import("bp_tree_test.zig");
}
