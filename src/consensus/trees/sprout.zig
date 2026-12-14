//! Native Zcash Sprout note commitment incremental Merkle tree (depth 29, SHA256Compress).
//!
//! Implements the Sprout note commitment tree per the Zcash Protocol Specification
//! (§4.14, §5.3, §5.4.1.1, §5.4.1.3), including:
//! - FIPS 180-4 single-block `SHA256Compress` (no padding or length finalization)
//! - Comptime-computed `empty_roots[0..30]` with zero runtime initialization
//! - Fixed-size incremental frontier (`Tree`, depth 29, capacity 2^29 = 536,870,912 leaves)
//! - Zcash legacy `CommitmentTree<SHA256Compress, 29>` frontier encode/decode
//!
//! Provenance and license attribution:
//! - SHA-256 initial hash values (`sha256_iv`) and round constants (`sha256_k`):
//!   NIST FIPS 180-4 (public domain, U.S. Government work) and Zcash Protocol Spec §5.4.1.1 (MIT).
//! - Empty root and incremental commitment known-answer test vectors:
//!   `zcashd` (`src/zcash/IncrementalMerkleTree.cpp`, `src/test/data/merkle_commitments.json`,
//!   MIT license) and `zebra`/`zakura` (`crates/zakura-chain/src/sprout/tests/test_vectors.rs`,
//!   MIT OR Apache-2.0).
//! - Mainnet block 396 JoinSplit commitments and final Sprout root vector:
//!   Public Zcash Mainnet blockchain data, cross-checked against `zakura-test`
//!   (`block-main-0-000-396.txt` and `SPROUT_FINAL_ROOT_MAINNET_396_BYTES`, MIT OR Apache-2.0).
//!
//! Design boundaries and limits:
//! - Tree capacity is fixed at 2^29 leaves (`depth = 29`); appending past 2^29 fails closed
//!   with `error.TreeFull`. `append_pair` is atomic and leaves `self` unchanged if fewer than
//!   two slots remain.
//! - Sprout nodes are arbitrary 256-bit digests (`[32]u8`), unlike Sapling/Orchard field nodes.
//! - `from_legacy` accepts both minimal trimmed `parents` (`zcashd`) and trailing-`None`-padded
//!   `parents` up to length 28 (`incrementalmerkletree`), failing closed on truncation, trailing
//!   bytes, invalid option tags, excess parent count, or invalid frontier structure.
//! - `to_legacy` emits minimal canonical legacy `CommitmentTree` bytes (`<= 991` bytes).
//! - Provides frontier root tracking and legacy frontier serialization; Merkle witness /
//!   authentication path generation is out of scope.

const std = @import("std");
const assert = std.debug.assert;

/// Sprout note commitment Merkle tree depth (Zcash Protocol Spec §5.3).
pub const depth: u8 = 29;

/// Maximum number of note commitments supported by a depth-29 tree (2^29).
pub const max_leaves: u64 = @as(u64, 1) << depth;

/// Number of parent slots in the depth-29 frontier (`depth - 1 = 28`).
pub const parent_slots: u8 = depth - 1;

/// Bitmask covering all valid parent slot bits (`0..28`).
const full_parent_mask: u32 = (@as(u32, 1) << parent_slots) - 1;

/// Minimum encoded byte length of a legacy CommitmentTree (empty tree: 00 00 00).
pub const legacy_min_bytes: u32 = 3;

/// Maximum encoded byte length of a depth-29 legacy CommitmentTree (991 bytes).
pub const legacy_max_bytes: u32 = 33 + 33 + 1 + (@as(u32, parent_slots) * 33);

/// Uncommitted Sprout leaf node: `[0]^256` (Zcash Protocol Spec §5.3).
pub const uncommitted_leaf: [32]u8 = @splat(0);

/// Explicit fail-closed error set for Sprout commitment tree operations.
pub const Error = error{
    TreeFull,
    InvalidLevel,
    Truncated,
    TrailingData,
    InvalidEncoding,
    InvalidFrontier,
    BufferTooSmall,
};

/// SHA-256 initial hash values H^(0) (NIST FIPS 180-4 §5.3.3, public domain).
const sha256_iv: [8]u32 = .{
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

/// SHA-256 round constants K_0..K_63 (NIST FIPS 180-4 §4.2.2, public domain).
const sha256_k: [64]u32 = .{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/// Precomputed empty Sprout subtree roots indexed by bottom-up level:
/// `empty_roots[0]` = `uncommitted_leaf`, `empty_roots[depth]` = empty tree root.
pub const empty_roots: [depth + 1][32]u8 = compute_empty_roots_comptime();

comptime {
    assert(depth == 29);
    assert(max_leaves == 536_870_912);
    assert(parent_slots == 28);
    assert(full_parent_mask == 0x0fff_ffff);
    assert(legacy_min_bytes == 3);
    assert(legacy_max_bytes == 991);
    assert(empty_roots[0][0] == 0 and empty_roots[0][31] == 0);
    // Genesis empty Sprout tree root (Zcash Mainnet & Testnet).
    assert(empty_roots[depth][0] == 0xd7 and empty_roots[depth][31] == 0x59);
}

fn compute_empty_roots_comptime() [depth + 1][32]u8 {
    @setEvalBranchQuota(200_000);
    var table: [depth + 1][32]u8 = undefined;
    table[0] = uncommitted_leaf;
    var level: u8 = 0;
    while (level < depth) : (level += 1) {
        table[level + 1] = combine(table[level], table[level]);
    }
    assert(level == depth);
    assert(std.mem.eql(u8, &table[0], &uncommitted_leaf));
    return table;
}

/// Evaluates NIST FIPS 180-4 `SHA256Compress` on a single 64-byte block using the
/// standard SHA-256 IV with NO padding or length finalization (Zcash Spec §5.4.1.1).
pub fn sha256_compress(block: [64]u8) [32]u8 {
    comptime assert(@sizeOf(@TypeOf(block)) == 64);
    var w: [64]u32 = undefined;
    var i: u32 = 0;
    while (i < 16) : (i += 1) {
        const off: u32 = i * 4;
        w[i] = std.mem.readInt(u32, block[off..][0..4], .big);
    }
    while (i < 64) : (i += 1) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const s0 = std.math.rotr(u32, w15, 7) ^ std.math.rotr(u32, w15, 18) ^ (w15 >> 3);
        const s1 = std.math.rotr(u32, w2, 17) ^ std.math.rotr(u32, w2, 19) ^ (w2 >> 10);
        w[i] = w[i - 16] +% s0 +% w[i - 7] +% s1;
    }
    assert(i == 64);

    var a = sha256_iv[0];
    var b = sha256_iv[1];
    var c = sha256_iv[2];
    var d = sha256_iv[3];
    var e = sha256_iv[4];
    var f = sha256_iv[5];
    var g = sha256_iv[6];
    var h = sha256_iv[7];

    var r: u32 = 0;
    while (r < 64) : (r += 1) {
        const s1 = std.math.rotr(u32, e, 6) ^ std.math.rotr(u32, e, 11) ^ std.math.rotr(u32, e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = h +% s1 +% ch +% sha256_k[r] +% w[r];
        const s0 = std.math.rotr(u32, a, 2) ^ std.math.rotr(u32, a, 13) ^ std.math.rotr(u32, a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = s0 +% maj;

        h = g;
        g = f;
        f = e;
        e = d +% temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 +% temp2;
    }
    assert(r == 64);

    const state = [8]u32{
        sha256_iv[0] +% a, sha256_iv[1] +% b, sha256_iv[2] +% c, sha256_iv[3] +% d,
        sha256_iv[4] +% e, sha256_iv[5] +% f, sha256_iv[6] +% g, sha256_iv[7] +% h,
    };
    var out: [32]u8 = undefined;
    var word: u32 = 0;
    while (word < 8) : (word += 1) {
        const off: u32 = word * 4;
        std.mem.writeInt(u32, out[off..][0..4], state[word], .big);
    }
    assert(word == 8);
    return out;
}

/// Evaluates `MerkleCRH^Sprout(left, right) = SHA256Compress(left || right)` (§5.4.1.3).
pub fn combine(left: [32]u8, right: [32]u8) [32]u8 {
    comptime assert(left.len + right.len == 64);
    var block: [64]u8 = undefined;
    @memcpy(block[0..32], &left);
    @memcpy(block[32..64], &right);
    const out = sha256_compress(block);
    assert(out.len == 32);
    return out;
}

/// Evaluates `MerkleCRH^Sprout(level, left, right)` validating `level < depth` (§5.4.1.3).
pub fn merkle_hash(level: u8, left: [32]u8, right: [32]u8) Error![32]u8 {
    if (level >= depth) return error.InvalidLevel;
    assert(level < depth);
    const out = combine(left, right);
    assert(out.len == 32);
    return out;
}

/// Returns the precomputed empty Sprout subtree root at bottom-up `level` (`0..=29`).
pub fn empty_root(level: u8) [32]u8 {
    assert(level <= depth);
    const out = empty_roots[level];
    assert(out.len == 32);
    return out;
}

/// Incremental Sprout note commitment Merkle tree frontier of fixed depth 29.
pub const Tree = struct {
    left: [32]u8 = @splat(0),
    right: [32]u8 = @splat(0),
    has_left: bool = false,
    has_right: bool = false,
    parent_mask: u32 = 0,
    parents: [parent_slots][32]u8 = @splat(@splat(0)),

    /// Returns an empty Sprout note commitment tree.
    pub fn init() Tree {
        const tree: Tree = .{};
        assert(tree.is_empty());
        assert(tree.size() == 0);
        return tree;
    }

    /// Returns the number of appended note commitments (`0..=2^29`).
    pub fn size(self: *const Tree) u64 {
        assert(self.parent_mask <= full_parent_mask);
        assert(!self.has_right or self.has_left);
        const total: u64 = (@as(u64, self.parent_mask) << 1) +
            @as(u64, @intFromBool(self.has_left)) +
            @as(u64, @intFromBool(self.has_right));
        assert(total <= max_leaves);
        return total;
    }

    /// Returns true if no commitments have been appended.
    pub fn is_empty(self: *const Tree) bool {
        assert(self.parent_mask <= full_parent_mask);
        const empty = !self.has_left;
        if (empty) {
            assert(!self.has_right);
            assert(self.parent_mask == 0);
        }
        return empty;
    }

    /// Returns true if the tree has reached its 2^29 leaf capacity.
    pub fn is_full(self: *const Tree) bool {
        assert(self.parent_mask <= full_parent_mask);
        const full = self.has_left and self.has_right and self.parent_mask == full_parent_mask;
        assert(full == (self.size() == max_leaves));
        return full;
    }

    /// Returns true if `self` and `other` have identical frontier state.
    pub fn eql(self: *const Tree, other: *const Tree) bool {
        assert(self.parent_mask <= full_parent_mask);
        assert(other.parent_mask <= full_parent_mask);
        if (self.has_left != other.has_left or self.has_right != other.has_right) return false;
        if (self.parent_mask != other.parent_mask) return false;
        if (self.has_left and !std.mem.eql(u8, &self.left, &other.left)) return false;
        if (self.has_right and !std.mem.eql(u8, &self.right, &other.right)) return false;
        var slot: u8 = 0;
        while (slot < parent_slots) : (slot += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(slot));
            if ((self.parent_mask & bit) != 0) {
                if (!std.mem.eql(u8, &self.parents[slot], &other.parents[slot])) return false;
            }
        }
        return true;
    }

    /// Appends one Sprout note commitment `cm` to the tree.
    pub fn append(self: *Tree, commitment: [32]u8) Error!void {
        if (self.is_full()) return error.TreeFull;
        const size_before = self.size();
        assert(size_before < max_leaves);

        if (!self.has_left) {
            self.left = commitment;
            self.has_left = true;
            assert(self.size() == size_before + 1);
            return;
        }
        if (!self.has_right) {
            self.right = commitment;
            self.has_right = true;
            assert(self.size() == size_before + 1);
            return;
        }

        var cur = combine(self.left, self.right);
        self.left = commitment;
        self.right = @splat(0);
        self.has_right = false;

        var placed = false;
        var slot: u8 = 0;
        while (slot < parent_slots) : (slot += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(slot));
            if ((self.parent_mask & bit) == 0) {
                self.parents[slot] = cur;
                self.parent_mask |= bit;
                placed = true;
                break;
            }
            cur = combine(self.parents[slot], cur);
            self.parents[slot] = @splat(0);
            self.parent_mask &= ~bit;
        }
        assert(placed);
        assert(self.size() == size_before + 1);
    }

    /// Atomically appends a JoinSplit's pair of note commitments `(cm0, cm1)`.
    /// Fails closed with `error.TreeFull` without mutating `self` if fewer than 2 slots remain.
    pub fn append_pair(self: *Tree, cm0: [32]u8, cm1: [32]u8) Error!void {
        const size_before = self.size();
        assert(size_before <= max_leaves);
        if (max_leaves - size_before < 2) return error.TreeFull;
        try self.append(cm0);
        try self.append(cm1);
        assert(self.size() == size_before + 2);
    }

    /// Computes the canonical 32-byte Sprout note commitment tree root.
    pub fn root(self: *const Tree) [32]u8 {
        assert(self.parent_mask <= full_parent_mask);
        if (!self.has_left) {
            assert(!self.has_right and self.parent_mask == 0);
            return empty_roots[depth];
        }

        var cur = combine(self.left, if (self.has_right) self.right else empty_roots[0]);
        var slot: u8 = 0;
        while (slot < parent_slots) : (slot += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(slot));
            if ((self.parent_mask & bit) != 0) {
                cur = combine(self.parents[slot], cur);
            } else {
                cur = combine(cur, empty_roots[slot + 1]);
            }
        }
        assert(slot == parent_slots);
        return cur;
    }

    /// Returns the canonical minimal legacy `CommitmentTree` byte length of `self`.
    pub fn legacy_len(self: *const Tree) u32 {
        assert(self.parent_mask <= full_parent_mask);
        const parent_count = trimmed_parent_count(self.parent_mask);
        var len: u32 = 1 + (if (self.has_left) @as(u32, 32) else 0);
        len += 1 + (if (self.has_right) @as(u32, 32) else 0);
        len += 1;
        var slot: u8 = 0;
        while (slot < parent_count) : (slot += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(slot));
            len += 1 + (if ((self.parent_mask & bit) != 0) @as(u32, 32) else 0);
        }
        assert(len >= legacy_min_bytes and len <= legacy_max_bytes);
        return len;
    }

    /// Encodes `self` in canonical minimal Zcash legacy `CommitmentTree<Node, 29>` format.
    pub fn to_legacy(self: *const Tree, out: []u8) Error![]u8 {
        const needed = self.legacy_len();
        if (out.len < needed) return error.BufferTooSmall;
        assert(needed >= legacy_min_bytes and needed <= legacy_max_bytes);

        var pos: u32 = 0;
        write_optional_node(out, &pos, self.has_left, self.left);
        write_optional_node(out, &pos, self.has_right, self.right);

        const parent_count = trimmed_parent_count(self.parent_mask);
        out[pos] = parent_count;
        pos += 1;
        var slot: u8 = 0;
        while (slot < parent_count) : (slot += 1) {
            const bit = @as(u32, 1) << @as(u5, @intCast(slot));
            const present = (self.parent_mask & bit) != 0;
            write_optional_node(out, &pos, present, self.parents[slot]);
        }
        assert(pos == needed);
        return out[0..pos];
    }

    /// Decodes Zcash legacy `CommitmentTree<Node, 29>` frontier bytes.
    pub fn from_legacy(bytes: []const u8) Error!Tree {
        if (bytes.len < legacy_min_bytes) return error.Truncated;
        if (bytes.len > legacy_max_bytes) return error.TrailingData;

        var pos: u32 = 0;
        const left_opt = try read_optional_node(bytes, &pos);
        const right_opt = try read_optional_node(bytes, &pos);

        if (pos >= bytes.len) return error.Truncated;
        const parent_count = bytes[pos];
        pos += 1;
        if (parent_count > parent_slots) return error.InvalidEncoding;

        var tree = Tree.init();
        if (left_opt) |node| {
            tree.left = node;
            tree.has_left = true;
        }
        if (right_opt) |node| {
            tree.right = node;
            tree.has_right = true;
        }

        var slot: u8 = 0;
        while (slot < parent_count) : (slot += 1) {
            if (try read_optional_node(bytes, &pos)) |node| {
                const bit = @as(u32, 1) << @as(u5, @intCast(slot));
                tree.parents[slot] = node;
                tree.parent_mask |= bit;
            }
        }

        if (pos != bytes.len) return error.TrailingData;
        if (!tree.has_left and (tree.has_right or tree.parent_mask != 0)) {
            return error.InvalidFrontier;
        }
        assert(tree.parent_mask <= full_parent_mask);
        assert(tree.size() <= max_leaves);
        return tree;
    }
};

fn trimmed_parent_count(mask: u32) u8 {
    assert(mask <= full_parent_mask);
    if (mask == 0) return 0;
    const highest: u8 = @intCast(32 - @as(u32, @clz(mask)));
    assert(highest >= 1 and highest <= parent_slots);
    return highest;
}

fn write_optional_node(out: []u8, pos: *u32, present: bool, node: [32]u8) void {
    assert(pos.* < out.len);
    if (!present) {
        out[pos.*] = 0;
        pos.* += 1;
        return;
    }
    assert(out.len - pos.* >= 33);
    out[pos.*] = 1;
    @memcpy(out[pos.* + 1 ..][0..32], &node);
    pos.* += 33;
}

fn read_optional_node(bytes: []const u8, pos: *u32) Error!?[32]u8 {
    assert(bytes.len <= legacy_max_bytes);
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

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Mainnet Block 396, Boundary, and Property Tests
// -----------------------------------------------------------------------------

fn hex_to_hash(comptime hex_str: *const [64]u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex_str) catch unreachable;
    return out;
}

fn display_hex_to_hash(comptime hex_str: *const [64]u8) [32]u8 {
    var out = hex_to_hash(hex_str);
    std.mem.reverse(u8, &out);
    return out;
}

test "sha256_compress matches std Sha256 single-block internal state" {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var prng = std.Random.DefaultPrng.init(0x5350_524f_5554_3239);
    const rand = prng.random();
    var i: u32 = 0;
    while (i < 64) : (i += 1) {
        var block: [64]u8 = undefined;
        if (i == 0) {
            @memset(&block, 0);
        } else if (i == 1) {
            @memset(&block, 0xff);
        } else {
            rand.bytes(&block);
        }
        const got = sha256_compress(block);
        var std_sha = Sha256.init(.{});
        std_sha.update(&block);
        var expected: [32]u8 = undefined;
        var w: u32 = 0;
        while (w < 8) : (w += 1) {
            std.mem.writeInt(u32, expected[w * 4 ..][0..4], std_sha.s[w], .big);
        }
        try std.testing.expectEqualSlices(u8, &expected, &got);
    }
}

test "known-answer empty roots for all 30 levels (zcashd / zebra vectors)" {
    // From zcashd src/zcash/IncrementalMerkleTree.cpp#L439 (MIT) and
    // zakura-chain/src/sprout/tests/test_vectors.rs HEX_EMPTY_ROOTS (MIT OR Apache-2.0).
    const expected_hex = [30]*const [64]u8{
        "0000000000000000000000000000000000000000000000000000000000000000",
        "da5698be17b9b46962335799779fbeca8ce5d491c0d26243bafef9ea1837a9d8",
        "dc766fab492ccf3d1e49d4f374b5235fa56506aac2224d39f943fcd49202974c",
        "3f0a406181105968fdaee30679e3273c66b72bf9a7f5debbf3b5a0a26e359f92",
        "26b0052694fc42fdff93e6fb5a71d38c3dd7dc5b6ad710eb048c660233137fab",
        "0109ecc0722659ff83450b8f7b8846e67b2859f33c30d9b7acd5bf39cae54e31",
        "3f909b8ce3d7ffd8a5b30908f605a03b0db85169558ddc1da7bbbcc9b09fd325",
        "40460fa6bc692a06f47521a6725a547c028a6a240d8409f165e63cb54da2d23f",
        "8c085674249b43da1b9a31a0e820e81e75f342807b03b6b9e64983217bc2b38e",
        "a083450c1ba2a3a7be76fad9d13bc37be4bf83bd3e59fc375a36ba62dc620298",
        "1ddddabc2caa2de9eff9e18c8c5a39406d7936e889bc16cfabb144f5c0022682",
        "c22d8f0b5e4056e5f318ba22091cc07db5694fbeb5e87ef0d7e2c57ca352359e",
        "89a434ae1febd7687eceea21d07f20a2512449d08ce2eee55871cdb9d46c1233",
        "7333dbffbd11f09247a2b33a013ec4c4342029d851e22ba485d4461851370c15",
        "5dad844ab9466b70f745137195ca221b48f346abd145fb5efc23a8b4ba508022",
        "507e0dae81cbfbe457fd370ef1ca4201c2b6401083ddab440e4a038dc1e358c4",
        "bdcdb3293188c9807d808267018684cfece07ac35a42c00f2c79b4003825305d",
        "bab5800972a16c2c22530c66066d0a5867e987bed21a6d5a450b683cf1cfd709",
        "11aa0b4ad29b13b057a31619d6500d636cd735cdd07d811ea265ec4bcbbbd058",
        "5145b1b055c2df02b95675e3797b91de1b846d25003c0a803d08900728f2cd6a",
        "0323f2850bf3444f4b4c5c09a6057ec7169190f45acb9e46984ab3dfcec4f06a",
        "671546e26b1da1af754531e26d8a6a51073a57ddd72dc472efb43fcb257cffff",
        "bb23a9bba56de57cb284b0d2b01c642cf79c9a5563f0067a21292412145bd78a",
        "f30cc836b9f71b4e7ee3c72b1fd253268af9a27e9d7291a23d02821b21ddfd16",
        "58a2753dade103cecbcda50b5ebfce31e12d41d5841dcc95620f7b3d50a1b9a1",
        "925e6d474a5d8d3004f29da0dd78d30ae3824ce79dfe4934bb29ec3afaf3d521",
        "08f279618616bcdd4eadc9c7a9062691a59b43b07e2c1e237f17bd189cd6a8fe",
        "c92b32db42f42e2bf0a59df9055be5c669d3242df45357659b75ae2c27a76f50",
        "c0db2a74998c50eb7ba6534f6d410efc27c4bb88acb0222c7906ea28a327b511",
        "d7c612c817793191a1e68652121876d6b3bde40f4fa52bc314145ce6e5cdd259",
    };
    inline for (expected_hex, 0..) |hex_str, lvl| {
        const expected = hex_to_hash(hex_str);
        try std.testing.expectEqualSlices(u8, &expected, &empty_root(@intCast(lvl)));
    }
    const empty = Tree.init();
    try std.testing.expectEqualSlices(u8, &empty_roots[depth], &empty.root());
    try std.testing.expectError(
        error.InvalidLevel,
        merkle_hash(depth, uncommitted_leaf, uncommitted_leaf),
    );
}

test "known-answer 16 incremental commitments and roots (zcashd / zebra vectors)" {
    // zcashd merkle_commitments.json (MIT), zakura-chain test_vectors.rs (MIT OR Apache-2.0).
    const commitments = [16]*const [64]u8{
        "62fdad9bfbf17c38ea626a9c9b8af8a748e6b4367c8494caf0ca592999e8b6ba",
        "68eb35bc5e1ddb80a761718e63a1ecf4d4977ae22cc19fa732b85515b2a4c943",
        "836045484077cf6390184ea7cd48b460e2d0f22b2293b69633bb152314a692fb",
        "92498a8295ea36d593eaee7cb8b55be3a3e37b8185d3807693184054cd574ae4",
        "ff7c360374a6508ae0904c782127ff5dce90918f3ee81cf92ef1b69afb8bf443",
        "68c4d0f69d1f18b756c2ee875c14f1c6cd38682e715ded14bf7e3c1c5610e9fc",
        "8b16cd3ec44875e4856e30344c0b4a68a6f929a68be5117b225b80926301e7b1",
        "50c0b43061c39191c3ec529734328b7f9cafeb6fd162cc49a4495442d9499a2d",
        "70ffdd5fa0f3aea18bd4700f1ac2e2e03cf5d4b7b857e8dd93b862a8319b9653",
        "d81ef64a0063573d80cd32222d8d04debbe807345ad7af2e9edf0f44bdfaf817",
        "8b92a4ec694271fe1b16cc0ea8a433bf19e78eb5ca733cc137f38e5ecb05789b",
        "04e963ab731e4aaaaaf931c3c039ea8c9d7904163936e19a8929434da9adeba3",
        "be3f6c181f162824191ecf1f78cae3ffb0ddfda671bb93277ce6ebc9201a0912",
        "1880967fc8226380a849c63532bba67990f7d0a10e9c90b848f58d634957c6e9",
        "c465bb2893cba233351094f259396301c23d73a6cf6f92bc63428a43f0dd8f8e",
        "84c834e7cb38d6f08d82f5cf4839b8920185174b11c7af771fd38dd02b206a20",
    };
    const roots = [16]*const [64]u8{
        "b8e10b6c157be92c43a733e2c9bddb963a2fb9ea80ebcb307acdcc5fc89f1656",
        "83a7754b8240699dd1b63bf70cf70db28ffeb74ef87ce2f4dd32c28ae5009f4f",
        "c45297124f50dcd3f78eed017afd1e30764cd74cdf0a57751978270fd0721359",
        "b61f588fcba9cea79e94376adae1c49583f716d2f20367141f1369a235b95c98",
        "a3165c1708f0cc028014b9bf925a81c30091091ca587624de853260cd151b524",
        "6bb8c538c550abdd26baa2a7510a4ae50a03dc00e52818b9db3e4ffaa29c1f41",
        "e04e4731085ba95e3fa7c8f3d5eb9a56af63363403b783bc68802629c3fe505b",
        "c3714ab74d8e3984e8b58a2b4806934d20f6e67d7246cf8f5b2762305294a0ea",
        "63657edeead4bc45610b6d5eb80714a0622aad5788119b7d9961453e3aacda21",
        "e31b80819221718440c5351525dbb902d60ed16b74865a2528510959a1960077",
        "872f13df2e12f5503c39100602930b0f91ea360e5905a9f5ceb45d459efc36b2",
        "bdd7105febb3590832e946aa590d07377d1366cf5e7267507efa399dd0febdbc",
        "0f45f4adcb846a8bb56833ca0cae96f2fb8747958daa191a46d0f9d93268260a",
        "41c6e456e2192ab74f72cb27c444a2734ca8ade5a4788c1bc2546118dda01778",
        "8261355fd9bafc52a08d738fed29a859fbe15f2e74a5353954b150be200d0e16",
        "90665cb8a43001f0655169952399590cd17f99165587c1dd842eb674fb9f0afe",
    };

    var tree = Tree.init();
    var buf: [legacy_max_bytes]u8 = undefined;
    inline for (commitments, roots, 0..) |cm_hex, rt_hex, idx| {
        try tree.append(hex_to_hash(cm_hex));
        const expected = hex_to_hash(rt_hex);
        try std.testing.expectEqual(@as(u64, idx + 1), tree.size());
        try std.testing.expectEqualSlices(u8, &expected, &tree.root());
        const encoded = try tree.to_legacy(&buf);
        const decoded = try Tree.from_legacy(encoded);
        try std.testing.expect(tree.eql(&decoded));
        try std.testing.expectEqualSlices(u8, &expected, &decoded.root());
    }
}

test "mainnet block 396 first real JoinSplit commitments match final Sprout root" {
    // Extracted from Zcash Mainnet block 396 tx[1] (first JoinSplit on Mainnet).
    const cm0 = hex_to_hash("d8a290cca91f23792df8e56aed6c142eaa322e66360b5c49132b940689fb2bc5");
    const cm1 = hex_to_hash("e77f7877bba6d2c4425d9861515cbe8a5c87dfd7cf159e9d4ac9ff63c096fbcd");
    // SPROUT_FINAL_ROOT_MAINNET_396_BYTES (RPC display order, reversed to internal order).
    const expected_root = display_hex_to_hash(
        "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
    );

    var tree = Tree.init();
    try tree.append_pair(cm0, cm1);
    try std.testing.expectEqual(@as(u64, 2), tree.size());
    try std.testing.expectEqualSlices(u8, &expected_root, &tree.root());
}

test "capacity boundaries at 2^29 and atomic append_pair near full" {
    var tree = Tree.init();
    tree.has_left = true;
    tree.has_right = false;
    tree.parent_mask = full_parent_mask;
    try std.testing.expectEqual(max_leaves - 1, tree.size());
    try std.testing.expect(!tree.is_full());

    // append_pair must fail atomically when only 1 slot remains.
    const cm_a: [32]u8 = @splat(0xaa);
    const cm_b: [32]u8 = @splat(0xbb);
    const before = tree;
    try std.testing.expectError(error.TreeFull, tree.append_pair(cm_a, cm_b));
    try std.testing.expect(tree.eql(&before));

    // Single append fills the final slot; subsequent append fails closed.
    try tree.append(cm_a);
    try std.testing.expect(tree.is_full());
    try std.testing.expectEqual(max_leaves, tree.size());
    try std.testing.expectError(error.TreeFull, tree.append(cm_b));

    // Full tree legacy encode/decode round-trip hits exact legacy_max_bytes.
    var buf: [legacy_max_bytes]u8 = undefined;
    try std.testing.expectEqual(legacy_max_bytes, tree.legacy_len());
    const enc = try tree.to_legacy(&buf);
    try std.testing.expectEqual(@as(usize, legacy_max_bytes), enc.len);
    const dec = try Tree.from_legacy(enc);
    try std.testing.expect(tree.eql(&dec));
    try std.testing.expectEqualSlices(u8, &tree.root(), &dec.root());
}

test "legacy decoding rejects malformed, truncated, padded-overflow, and invalid frontiers" {
    // Truncated empty inputs.
    try std.testing.expectError(error.Truncated, Tree.from_legacy(&.{}));
    try std.testing.expectError(error.Truncated, Tree.from_legacy(&.{ 0, 0 }));
    try std.testing.expectError(error.Truncated, Tree.from_legacy(&.{1}));
    try std.testing.expectError(error.Truncated, Tree.from_legacy(&.{ 0, 0, 1 }));

    // Trailing data and oversized buffer.
    try std.testing.expectError(error.TrailingData, Tree.from_legacy(&.{ 0, 0, 0, 0 }));
    var huge: [legacy_max_bytes + 1]u8 = @splat(0);
    try std.testing.expectError(error.TrailingData, Tree.from_legacy(&huge));

    // Invalid option tags and parent_count > 28.
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 2, 0, 0 }));
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 0, 2, 0 }));
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 0, 0, 29 }));
    try std.testing.expectError(error.InvalidEncoding, Tree.from_legacy(&.{ 0, 0, 1, 2 }));

    // Invalid frontier: right without left, or parent without left.
    const node: [32]u8 = @splat(0x11);
    const right_no_left = [_]u8{ 0, 1 } ++ node ++ [_]u8{0};
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&right_no_left));
    const parent_no_left = [_]u8{ 0, 0, 1, 1 } ++ node;
    try std.testing.expectError(error.InvalidFrontier, Tree.from_legacy(&parent_no_left));

    // Padded trailing None parents (incrementalmerkletree format) up to 28 are accepted.
    const padded = [_]u8{1} ++ node ++ [_]u8{ 0, 3, 0, 0, 0 };
    const decoded = try Tree.from_legacy(&padded);
    try std.testing.expectEqual(@as(u64, 1), decoded.size());
    var small: [2]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, decoded.to_legacy(&small));
}

fn naive_subtree_root(leaves: []const [32]u8) [32]u8 {
    assert(leaves.len <= 32);
    var row: [32][32]u8 = @splat(uncommitted_leaf);
    var i: u32 = 0;
    while (i < leaves.len) : (i += 1) {
        row[i] = leaves[i];
    }
    var width: u32 = 32;
    var lvl: u8 = 0;
    while (width > 1) : (lvl += 1) {
        const half: u32 = width / 2;
        var j: u32 = 0;
        while (j < half) : (j += 1) {
            row[j] = combine(row[2 * j], row[2 * j + 1]);
        }
        width = half;
    }
    var cur = row[0];
    while (lvl < depth) : (lvl += 1) {
        cur = combine(cur, empty_roots[lvl]);
    }
    return cur;
}

test "seeded property test: incremental tree equals dense reference and legacy round-trips" {
    var prng = std.Random.DefaultPrng.init(0x5350_5254_5452_4545);
    const rand = prng.random();
    var leaves: [32][32]u8 = undefined;
    var buf: [legacy_max_bytes]u8 = undefined;

    var trial: u32 = 0;
    while (trial < 8) : (trial += 1) {
        var tree = Tree.init();
        const count: u32 = rand.intRangeAtMost(u32, 0, 32);
        var idx: u32 = 0;
        while (idx < count) : (idx += 1) {
            rand.bytes(&leaves[idx]);
            try tree.append(leaves[idx]);
            const expected = naive_subtree_root(leaves[0 .. idx + 1]);
            try std.testing.expectEqualSlices(u8, &expected, &tree.root());
        }
        const encoded = try tree.to_legacy(&buf);
        const decoded = try Tree.from_legacy(encoded);
        try std.testing.expect(tree.eql(&decoded));
        // Every truncated prefix of a valid legacy encoding must fail cleanly.
        var cut: u32 = 0;
        while (cut < encoded.len) : (cut += 1) {
            try std.testing.expectError(error.Truncated, Tree.from_legacy(encoded[0..cut]));
        }
    }
}
