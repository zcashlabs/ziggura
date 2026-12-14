//! Shared deterministic subtree-boundary vectors and independent Merkle oracles
//! for testing level-16 (`2^16 = 65,536`-leaf) note commitment subtree extraction
//! in `src/consensus/trees/sapling.zig` and `src/consensus/trees/orchard.zig` (covering Orchard
//! and Ironwood).
//!
//! Provenance and licensing:
//! - Depth-32 note commitment tree rules and legacy `CommitmentTree` serialization:
//!   Zcash Protocol Specification §4.14, §5.3, §5.4.1.3 (Electric Coin Company,
//!   CC-BY-SA-4.0 / MIT).
//! - Tracked subtree height `TRACKED_SUBTREE_HEIGHT = 16` (`65,536` leaves per subtree)
//!   and unreversed canonical 32-byte little-endian subtree root order for
//!   `z_getsubtreesbyindex`: `zcashd` (MIT License) and Zebra / Zakura
//!   (`crates/zakura-chain/src/subtree.rs`, `subtree_verify.rs`, `sapling/tree.rs`,
//!   `orchard/tree.rs`, `crates/zakura-rpc/src/methods.rs`, MIT OR Apache-2.0).
//! - Published level-16 empty subtree root KATs:
//!   - Sapling: `zcash_primitives/src/merkle_tree.rs` (MIT OR Apache-2.0).
//!   - Orchard / Ironwood: `zcash-test-vectors/orchard_empty_roots.py` (MIT OR Apache-2.0).
//!
//! Test-only support module: zero heap allocation, zero wall-clock or OS randomness,
//! strictly bounded loops, and explicit fixed stack storage.

const std = @import("std");
const assert = std.debug.assert;

pub const depth: u8 = 32;
pub const subtree_depth: u8 = 16;
pub const subtree_leaves: u64 = @as(u64, 1) << subtree_depth;
pub const max_leaves: u64 = @as(u64, 1) << depth;
pub const tail_depth: u8 = 4;
pub const tail_leaves: u32 = @as(u32, 1) << tail_depth;
pub const lower_ommer_count: u8 = subtree_depth - tail_depth;
pub const upper_ommer_count: u8 = depth - subtree_depth;
pub const legacy_max_bytes: u32 = 33 + 33 + 1 + (@as(u32, depth - 1) * 33);

/// Published Sapling depth-16 empty subtree root (canonical 32-byte LE).
/// Source: `zcash_primitives/src/merkle_tree.rs` (MIT OR Apache-2.0), entry `[16]`.
pub const sapling_empty_subtree_root: [32]u8 = .{
    0x1e, 0xa6, 0x67, 0x5f, 0x95, 0x51, 0xee, 0xb9,
    0xdf, 0xaa, 0xa9, 0x24, 0x7b, 0xc9, 0x85, 0x82,
    0x70, 0xd3, 0xd3, 0xa4, 0xc5, 0xaf, 0xa7, 0x17,
    0x7a, 0x98, 0x4d, 0x5e, 0xd1, 0xbe, 0x24, 0x51,
};

/// Published Orchard / Ironwood depth-16 empty subtree root (canonical 32-byte LE).
/// Source: `zcash-test-vectors/orchard_empty_roots.py` (MIT OR Apache-2.0), entry `[16]`.
pub const orchard_empty_subtree_root: [32]u8 = .{
    0x21, 0x82, 0x16, 0x3e, 0xac, 0x40, 0x61, 0x88,
    0x5a, 0x31, 0x35, 0x68, 0x14, 0x8d, 0xfa, 0xe5,
    0x64, 0xe4, 0x78, 0x06, 0x6d, 0xcb, 0xe3, 0x89,
    0xa0, 0xdd, 0xb1, 0xec, 0xb7, 0xf5, 0xdc, 0x34,
};

/// Representative subtree indices covering first boundary, carry-merge cascades
/// across levels 17..32, Mainnet nu7.zref subtree indices (16, 770, 1129),
/// penultimate subtree (0xfffe), and exact 2^32 full capacity (0xffff).
pub const boundary_indices = [_]u16{
    0x0000,
    0x0001,
    0x0002,
    0x0003,
    0x0007,
    0x000f,
    0x0010,
    0x002a,
    0x00ff,
    0x0302,
    0x0469,
    0x7fff,
    0xfffe,
    0xffff,
};

comptime {
    assert(depth == 32);
    assert(subtree_depth == 16);
    assert(subtree_leaves == 65_536);
    assert(max_leaves == 4_294_967_296);
    assert(tail_leaves == 16);
    assert(lower_ommer_count == 12);
    assert(upper_ommer_count == 16);
    assert(legacy_max_bytes == 1090);
    assert((sapling_empty_subtree_root[31] & 0x80) == 0);
    assert((orchard_empty_subtree_root[31] & 0x80) == 0);
}

/// Deterministic SplitMix64 stream for reproducible canonical test nodes.
pub const Rng = struct {
    state: u64,

    pub fn init(seed: u64) Rng {
        assert(seed != 0);
        const rng: Rng = .{ .state = seed };
        assert(rng.state == seed);
        return rng;
    }

    pub fn next_u64(self: *Rng) u64 {
        const before = self.state;
        self.state +%= 0x9e37_79b9_7f4a_7c15;
        assert(self.state != before);
        var z = self.state;
        z = (z ^ (z >> 30)) *% 0xbf58_476d_1ce4_e5b9;
        z = (z ^ (z >> 27)) *% 0x94d0_49bb_1331_11eb;
        const out = z ^ (z >> 31);
        assert(self.state == before +% 0x9e37_79b9_7f4a_7c15);
        return out;
    }

    /// Generates a deterministic 32-byte canonical field element `< 2^252`
    /// (strictly below both Jubjub `q_J` and Pallas `p`, exercising 252 bits).
    pub fn next_node(self: *Rng) [32]u8 {
        var out: [32]u8 = undefined;
        var word: u8 = 0;
        while (word < 4) : (word += 1) {
            std.mem.writeInt(u64, out[word * 8 ..][0..8], self.next_u64(), .little);
        }
        out[31] &= 0x0f;
        assert(word == 4);
        assert((out[31] & 0xf0) == 0);
        return out;
    }
};

/// Upper-frontier extraction from a real Zcash legacy `CommitmentTree` byte slice.
pub const UpperFrontier = struct {
    leaf_count: u64,
    sub_idx: u16,
    upper_ommers: [upper_ommer_count][32]u8,
};

fn minimal_parents_len(mask: u32) u8 {
    assert(mask <= 0x7fff_ffff);
    if (mask == 0) return 0;
    const len: u8 = @intCast(32 - @clz(mask));
    assert(len >= 1 and len <= depth - 1);
    return len;
}

fn write_opt_node(out: *[legacy_max_bytes]u8, pos: *u32, node: ?[32]u8) void {
    assert(pos.* < legacy_max_bytes);
    if (node) |bytes| {
        assert(pos.* + 33 <= legacy_max_bytes);
        out[pos.*] = 1;
        out[pos.* + 1 ..][0..32].* = bytes;
        pos.* += 33;
    } else {
        out[pos.*] = 0;
        pos.* += 1;
    }
    assert(pos.* <= legacy_max_bytes);
}

fn read_opt_node(bytes: []const u8, pos: *u32) !?[32]u8 {
    assert(pos.* <= bytes.len);
    if (pos.* >= bytes.len) return error.Truncated;
    const tag = bytes[pos.*];
    pos.* += 1;
    if (tag == 0) return null;
    if (tag != 1) return error.InvalidEncoding;
    if (bytes.len - pos.* < 32) return error.Truncated;
    const node: [32]u8 = bytes[pos.*..][0..32].*;
    pos.* += 32;
    assert(pos.* <= bytes.len);
    return node;
}

/// Encodes a canonical minimal legacy `CommitmentTree` frontier from explicit parts.
pub fn encode_legacy_frontier(
    left: [32]u8,
    right: ?[32]u8,
    parents_mask: u32,
    parents: *const [depth - 1][32]u8,
    out: *[legacy_max_bytes]u8,
) []const u8 {
    assert(parents_mask <= 0x7fff_ffff);
    var pos: u32 = 0;
    write_opt_node(out, &pos, left);
    write_opt_node(out, &pos, right);
    const plen = minimal_parents_len(parents_mask);
    out[pos] = plen;
    pos += 1;
    var d: u8 = 0;
    while (d < plen) : (d += 1) {
        const bit: u32 = @as(u32, 1) << @as(u5, @intCast(d));
        const present: ?[32]u8 = if ((parents_mask & bit) != 0) parents[d] else null;
        write_opt_node(out, &pos, present);
    }
    assert(pos <= legacy_max_bytes);
    return out[0..pos];
}

/// Extracts `leaf_count`, active subtree index `sub_idx`, and completed upper ommers
/// (`levels 16..31`) from a non-boundary Zcash legacy `CommitmentTree` encoding.
pub fn extract_upper_frontier(bytes: []const u8) !UpperFrontier {
    assert(bytes.len >= 3);
    var pos: u32 = 0;
    const left_opt = try read_opt_node(bytes, &pos);
    const right_opt = try read_opt_node(bytes, &pos);
    if (left_opt == null or pos >= bytes.len) return error.InvalidFrontier;
    const plen = bytes[pos];
    pos += 1;
    if (plen >= depth) return error.InvalidFrontier;

    var parents_mask: u32 = 0;
    var upper = [_][32]u8{[_]u8{0} ** 32} ** upper_ommer_count;
    var d: u8 = 0;
    while (d < plen) : (d += 1) {
        if (try read_opt_node(bytes, &pos)) |node| {
            parents_mask |= @as(u32, 1) << @as(u5, @intCast(d));
            if (d >= subtree_depth - 1) {
                upper[d - (subtree_depth - 1)] = node;
            }
        }
    }
    if (pos != bytes.len) return error.TrailingData;

    const leaf_pos: u64 = (@as(u64, parents_mask) << 1) | @as(u64, @intFromBool(right_opt != null));
    const leaf_count: u64 = leaf_pos + 1;
    assert(leaf_count <= max_leaves);
    assert((leaf_count & (subtree_leaves - 1)) != 0);
    return .{
        .leaf_count = leaf_count,
        .sub_idx = @intCast(leaf_count >> subtree_depth),
        .upper_ommers = upper,
    };
}

/// Independent oracle computing a depth-16 subtree root from its final 16 leaves
/// (folded bottom-up across levels `0..3`) and its 12 preceding sibling ommers
/// at levels `4..15`.
pub fn oracle_subtree_root(
    comptime Spec: type,
    tail: *const [tail_leaves][32]u8,
    lower_ommers: *const [lower_ommer_count][32]u8,
) [32]u8 {
    var layer: [tail_leaves][32]u8 = tail.*;
    var width: u32 = tail_leaves;
    var lvl: u8 = 0;
    while (width > 1) : (lvl += 1) {
        const half: u32 = width >> 1;
        var i: u32 = 0;
        while (i < half) : (i += 1) {
            layer[i] = Spec.combine(lvl, layer[2 * i], layer[2 * i + 1]);
        }
        width = half;
    }
    assert(lvl == tail_depth);

    var cur = layer[0];
    while (lvl < subtree_depth) : (lvl += 1) {
        cur = Spec.combine(lvl, lower_ommers[lvl - tail_depth], cur);
    }
    assert(lvl == subtree_depth);
    return cur;
}

/// Independent oracle computing the full depth-32 tree root immediately after
/// completing depth-16 subtree `sub_idx`, given upper ommers at levels `16..31`.
pub fn oracle_full_root_at_boundary(
    comptime Spec: type,
    sub_idx: u16,
    upper_ommers: *const [upper_ommer_count][32]u8,
    completed_subtree: [32]u8,
) [32]u8 {
    var cur = completed_subtree;
    var lvl: u8 = subtree_depth;
    while (lvl < depth) : (lvl += 1) {
        const k: u4 = @intCast(lvl - subtree_depth);
        if (((sub_idx >> k) & 1) == 1) {
            cur = Spec.combine(lvl, upper_ommers[k], cur);
        } else {
            cur = Spec.combine(lvl, cur, Spec.empty_root(lvl));
        }
    }
    assert(lvl == depth);
    assert((cur[31] & 0x80) == 0);
    return cur;
}

/// Seeds a canonical frontier at `size = sub_idx * 65_536 + 65_521`, appends the
/// remaining 15 leaves of subtree `sub_idx` plus optional `post_leaves`, and checks:
/// - `append_tracking` returns `null` before and after the boundary,
/// - returns the exact independent-oracle depth-16 root at `(sub_idx + 1) * 65_536`,
/// - full depth-32 `root()` matches the independent full-tree oracle at the boundary,
/// - `append` and `append_tracking` maintain bit-for-bit identical `Tree` state,
/// - `sub_idx == 0xffff` reaches full capacity `2^32` and fails closed on overflow.
pub fn verify_boundary_case(
    comptime Spec: type,
    sub_idx: u16,
    tail: *const [tail_leaves][32]u8,
    lower_ommers: *const [lower_ommer_count][32]u8,
    upper_ommers: *const [upper_ommer_count][32]u8,
    post_leaves: []const [32]u8,
) ![32]u8 {
    const testing = std.testing;
    assert(post_leaves.len <= 8);

    const start_size: u64 =
        (@as(u64, sub_idx) << subtree_depth) + (subtree_leaves - tail_leaves + 1);
    const parents_mask: u32 = (@as(u32, sub_idx) << (subtree_depth - 1)) | 0x7ff8;
    var parents = [_][32]u8{[_]u8{0} ** 32} ** (depth - 1);
    for (0..lower_ommer_count) |i| parents[3 + i] = lower_ommers[i];
    for (0..upper_ommer_count) |k| parents[(subtree_depth - 1) + k] = upper_ommers[k];

    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    const encoded = encode_legacy_frontier(tail[0], null, parents_mask, &parents, &legacy_buf);

    var t_track = try Spec.Tree.from_legacy(encoded);
    var t_plain = try Spec.Tree.from_legacy(encoded);
    try testing.expectEqual(start_size, t_track.size());
    try testing.expect(std.meta.eql(t_track, t_plain));

    var idx: u32 = 1;
    while (idx < tail_leaves - 1) : (idx += 1) {
        try testing.expectEqual(@as(?[32]u8, null), try t_track.append_tracking(tail[idx]));
        try t_plain.append(tail[idx]);
        try testing.expect(std.meta.eql(t_track, t_plain));
    }

    const boundary_size: u64 = (@as(u64, sub_idx) + 1) << subtree_depth;
    const got = (try t_track.append_tracking(tail[tail_leaves - 1])) orelse
        return error.MissingSubtreeRoot;
    try t_plain.append(tail[tail_leaves - 1]);
    try testing.expectEqual(boundary_size, t_track.size());
    try testing.expect(std.meta.eql(t_track, t_plain));

    const expected_sub = oracle_subtree_root(Spec, tail, lower_ommers);
    try testing.expectEqualSlices(u8, &expected_sub, &got);

    const expected_full = oracle_full_root_at_boundary(Spec, sub_idx, upper_ommers, expected_sub);
    try testing.expectEqualSlices(u8, &expected_full, &t_track.root());

    if (sub_idx == std.math.maxInt(u16)) {
        try testing.expectEqual(max_leaves, t_track.size());
        try testing.expectError(error.TreeFull, t_track.append_tracking(tail[0]));
        try testing.expect(std.meta.eql(t_track, t_plain));
    } else {
        for (post_leaves) |leaf| {
            try testing.expectEqual(@as(?[32]u8, null), try t_track.append_tracking(leaf));
            try t_plain.append(leaf);
            try testing.expect(std.meta.eql(t_track, t_plain));
        }
    }
    assert(std.meta.eql(t_track, t_plain));
    return got;
}

/// Seeds a canonical frontier at `size = (sub_idx + 1) * 65_536 - 2` (even count,
/// `right != null`), appends two leaves to cross the boundary, and checks against
/// an independent bottom-up oracle.
pub fn verify_two_step_boundary(
    comptime Spec: type,
    sub_idx: u16,
    rng: *Rng,
) !void {
    const testing = std.testing;
    assert(Spec.Tree.init().size() == 0);

    const left_node = rng.next_node();
    const right_node = rng.next_node();
    const leaf_prev = rng.next_node();
    const leaf_last = rng.next_node();

    const parents_mask: u32 = (@as(u32, sub_idx) << (subtree_depth - 1)) | 0x7ffe;
    var parents = [_][32]u8{[_]u8{0} ** 32} ** (depth - 1);
    var d: u8 = 1;
    while (d < depth - 1) : (d += 1) {
        parents[d] = rng.next_node();
    }

    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    const encoded = encode_legacy_frontier(
        left_node,
        right_node,
        parents_mask,
        &parents,
        &legacy_buf,
    );
    var t_track = try Spec.Tree.from_legacy(encoded);
    var t_plain = try Spec.Tree.from_legacy(encoded);
    const boundary_size: u64 = (@as(u64, sub_idx) + 1) << subtree_depth;
    try testing.expectEqual(boundary_size - 2, t_track.size());

    try testing.expectEqual(@as(?[32]u8, null), try t_track.append_tracking(leaf_prev));
    try t_plain.append(leaf_prev);
    try testing.expect(std.meta.eql(t_track, t_plain));

    const got = (try t_track.append_tracking(leaf_last)) orelse return error.MissingSubtreeRoot;
    try t_plain.append(leaf_last);
    try testing.expectEqual(boundary_size, t_track.size());
    try testing.expect(std.meta.eql(t_track, t_plain));

    const pair_left = Spec.combine(0, left_node, right_node);
    const pair_right = Spec.combine(0, leaf_prev, leaf_last);
    var expected = Spec.combine(1, pair_left, pair_right);
    var lvl: u8 = 2;
    while (lvl < subtree_depth) : (lvl += 1) {
        expected = Spec.combine(lvl, parents[lvl - 1], expected);
    }
    assert(lvl == subtree_depth);
    try testing.expectEqualSlices(u8, &expected, &got);

    const upper = parents[subtree_depth - 1 ..][0..upper_ommer_count];
    const full = oracle_full_root_at_boundary(Spec, sub_idx, upper, expected);
    try testing.expectEqualSlices(u8, &full, &t_track.root());
}

/// Verifies the empty-subtree KAT at `sub_idx`: filling every leaf up to
/// `(sub_idx + 1) * 65_536` with `empty_root(0)` yields `expected_empty_subtree`
/// at level 16 and `empty_root(32)` at level 32.
pub fn verify_empty_subtree_kat(
    comptime Spec: type,
    sub_idx: u16,
    expected_empty_subtree: [32]u8,
) !void {
    const testing = std.testing;
    assert((expected_empty_subtree[31] & 0x80) == 0);

    const parents_mask: u32 = (@as(u32, sub_idx) << (subtree_depth - 1)) | 0x7fff;
    var parents = [_][32]u8{[_]u8{0} ** 32} ** (depth - 1);
    var d: u8 = 0;
    while (d < depth - 1) : (d += 1) {
        parents[d] = Spec.empty_root(d + 1);
    }
    assert(d == depth - 1);

    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    const encoded = encode_legacy_frontier(
        Spec.empty_root(0),
        null,
        parents_mask,
        &parents,
        &legacy_buf,
    );
    var tree = try Spec.Tree.from_legacy(encoded);
    const boundary_size: u64 = (@as(u64, sub_idx) + 1) << subtree_depth;
    try testing.expectEqual(boundary_size - 1, tree.size());

    const got = (try tree.append_tracking(Spec.empty_root(0))) orelse
        return error.MissingSubtreeRoot;
    try testing.expectEqual(boundary_size, tree.size());
    try testing.expectEqualSlices(u8, &expected_empty_subtree, &got);
    try testing.expectEqualSlices(u8, &Spec.empty_root(depth), &tree.root());
}

/// Chains four consecutive completed subtrees (`0, 1, 2, 3`) and verifies that
/// their returned level-16 roots fold to the exact level-18 peak inside the tree.
pub fn verify_four_subtree_chain(comptime Spec: type, rng: *Rng) ![4][32]u8 {
    const testing = std.testing;
    var subs: [4][32]u8 = undefined;
    var tail: [tail_leaves][32]u8 = undefined;
    var lower: [lower_ommer_count][32]u8 = undefined;
    var upper = [_][32]u8{[_]u8{0} ** 32} ** upper_ommer_count;
    var post: [2][32]u8 = undefined;

    var s: u16 = 0;
    while (s < 4) : (s += 1) {
        for (&tail) |*leaf| leaf.* = rng.next_node();
        for (&lower) |*om| om.* = rng.next_node();
        for (&post) |*leaf| leaf.* = rng.next_node();
        upper = [_][32]u8{[_]u8{0} ** 32} ** upper_ommer_count;
        if (s == 1) upper[0] = subs[0];
        if (s == 2) upper[1] = Spec.combine(subtree_depth, subs[0], subs[1]);
        if (s == 3) {
            upper[0] = subs[2];
            upper[1] = Spec.combine(subtree_depth, subs[0], subs[1]);
        }
        subs[s] = try verify_boundary_case(Spec, s, &tail, &lower, &upper, &post);
    }
    assert(s == 4);

    const m17_0 = Spec.combine(subtree_depth, subs[0], subs[1]);
    const m17_1 = Spec.combine(subtree_depth, subs[2], subs[3]);
    const m18 = Spec.combine(subtree_depth + 1, m17_0, m17_1);
    var lifted = m18;
    var lvl: u8 = subtree_depth + 2;
    while (lvl < depth) : (lvl += 1) {
        lifted = Spec.combine(lvl, lifted, Spec.empty_root(lvl));
    }
    assert(lvl == depth);

    // Confirm full root from folding [sub0, sub1, sub2, sub3] matches boundary 3's oracle.
    const oracle_root = oracle_full_root_at_boundary(Spec, 3, &upper, subs[3]);
    try testing.expectEqualSlices(u8, &lifted, &oracle_root);
    return subs;
}

/// Runs a deterministic seeded property sweep over `count` randomized `u16` subtree
/// indices, exercising carry-merge depths `16..32`, boundary extraction, and equality.
pub fn verify_seeded_property_sweep(comptime Spec: type, seed: u64, count: u32) !void {
    assert(count >= 1 and count <= 64);
    var rng = Rng.init(seed);
    var tail: [tail_leaves][32]u8 = undefined;
    var lower: [lower_ommer_count][32]u8 = undefined;
    var upper: [upper_ommer_count][32]u8 = undefined;
    var post: [3][32]u8 = undefined;

    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const sub_idx: u16 = @truncate(rng.next_u64());
        for (&tail) |*leaf| leaf.* = rng.next_node();
        for (&lower) |*om| om.* = rng.next_node();
        for (&upper) |*om| om.* = rng.next_node();
        for (&post) |*leaf| leaf.* = rng.next_node();
        _ = try verify_boundary_case(Spec, sub_idx, &tail, &lower, &upper, &post);
    }
    assert(i == count);
}
