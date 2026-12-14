const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");

/// Bits per Sinsemilla message word (k = 10, Zcash Protocol Spec §5.4.1.9).
pub const word_bits: u32 = 10;

/// Bitmask for one 10-bit Sinsemilla word.
pub const word_mask: u16 = (1 << word_bits) - 1;

/// Number of Sinsemilla lookup generators S[0..1024].
pub const generator_count: u32 = 1 << word_bits;

/// Maximum Sinsemilla message length in 10-bit words (c = 253, §5.4.1.9).
pub const max_words: u32 = 253;

/// Maximum Sinsemilla message length in bits (k * c = 2530).
pub const max_bits: u32 = word_bits * max_words;

/// GroupHash_P domain prefix for Sinsemilla Q(D) initial accumulators (§5.4.1.9).
pub const q_personalization = "z.cash:SinsemillaQ";

/// GroupHash_P domain prefix for Sinsemilla S(j) word generators (§5.4.1.9).
pub const s_personalization = "z.cash:SinsemillaS";

/// Domain string for Orchard and Ironwood MerkleCRH (§5.4.1.3).
pub const merkle_crh_domain = "z.cash:Orchard-MerkleCRH";

/// Depth of the Orchard / Ironwood note commitment tree.
pub const merkle_depth: u8 = 32;

/// Number of 10-bit words in one MerkleCRH input (10 + 255 + 255 = 520 bits = 52 words).
pub const merkle_crh_words: u32 = 52;

/// Normative initial accumulator Q("z.cash:Orchard-MerkleCRH") on Pallas.
pub const merkle_crh_q: pallas.Affine = .{
    .x = pallas.Fp.from_u256_comptime(
        0x1616d29663a818b9a00f365aef890e99c9beb955c08d1070f8b9c7f97f29c6a0,
    ),
    .y = pallas.Fp.from_u256_comptime(
        0x358642a3e3af20992dc4f23e4fa35979e21c96ea0574159686e9aece25f2ea62,
    ),
    .infinity = false,
};

/// Explicit fail-closed error set for Sinsemilla operations.
pub const Error = pallas.Error || error{
    InvalidWord,
    InvalidLevel,
    BitLengthMismatch,
};

var s_table_mutex: std.Thread.Mutex = .{};
var s_table_ready = std.atomic.Value(bool).init(false);
var s_table_storage: [generator_count]pallas.Affine = undefined;

/// Returns the startup-derived Sinsemilla S[0..1024] affine generator table (zero heap).
pub fn generators() *const [generator_count]pallas.Affine {
    if (!s_table_ready.load(.acquire)) {
        init_generators();
    }
    assert(s_table_ready.load(.acquire));
    assert(!s_table_storage[0].is_identity());
    return &s_table_storage;
}

fn init_generators() void {
    s_table_mutex.lock();
    defer s_table_mutex.unlock();
    if (s_table_ready.load(.acquire)) {
        return;
    }
    pallas.hash_to_curve_batch_u32(s_personalization, &s_table_storage) catch unreachable;
    assert(!s_table_storage[0].is_identity());
    assert(!s_table_storage[generator_count - 1].is_identity());
    s_table_ready.store(true, .release);
}

/// Sinsemilla hash domain holding the initial accumulator Q(D) (§5.4.1.9).
pub const Domain = struct {
    q: pallas.Point,

    pub fn init(domain: []const u8) Error!Domain {
        const q = try pallas.hash_to_curve(q_personalization, domain);
        assert(!q.is_identity());
        assert(q.eql(q));
        return .{ .q = q };
    }

    pub fn from_q(q: pallas.Point) Domain {
        assert(!q.is_identity());
        assert(q.eql(q));
        return .{ .q = q };
    }

    /// SinsemillaHashToPoint over pre-decoded 10-bit words (§5.4.1.9).
    /// Returns null on incomplete-addition failure (⊥).
    pub fn hash_words_to_point(self: Domain, words: []const u16) Error!?pallas.Point {
        if (words.len > max_words) {
            return error.MessageTooLong;
        }
        const count: u32 = @intCast(words.len);
        assert(count <= max_words);
        assert(!self.q.is_identity());

        const gens = generators();
        var acc = self.q;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            const word = words[i];
            if (word >= generator_count) {
                return error.InvalidWord;
            }
            acc = acc.double_and_add_incomplete(gens[word]) orelse return null;
        }
        assert(!acc.is_identity());
        return acc;
    }

    /// SinsemillaHash over pre-decoded 10-bit words (§5.4.1.9).
    /// Returns null on incomplete-addition failure (⊥).
    pub fn hash_words(self: Domain, words: []const u16) Error!?pallas.Fp {
        assert(!self.q.is_identity());
        const point = (try self.hash_words_to_point(words)) orelse return null;
        const extracted = point.to_x();
        assert(!point.is_identity());
        return extracted;
    }

    /// SinsemillaHashToPoint over little-endian bit string with zero-padding to 10-bit words.
    pub fn hash_bits_to_point(
        self: Domain,
        bit_bytes: []const u8,
        bit_len: u32,
    ) Error!?pallas.Point {
        if (bit_len > max_bits) {
            return error.MessageTooLong;
        }
        const min_bytes: u32 = (bit_len + 7) / 8;
        if (bit_bytes.len < min_bytes) {
            return error.BitLengthMismatch;
        }
        assert(bit_len <= max_bits);

        const word_count: u32 = (bit_len + word_bits - 1) / word_bits;
        var words: [max_words]u16 = undefined;
        var w_idx: u32 = 0;
        while (w_idx < word_count) : (w_idx += 1) {
            var word: u16 = 0;
            var bit_in_word: u32 = 0;
            while (bit_in_word < word_bits) : (bit_in_word += 1) {
                const bit_pos: u32 = w_idx * word_bits + bit_in_word;
                if (bit_pos >= bit_len) break;
                const byte = bit_bytes[bit_pos >> 3];
                const bit: u16 = (byte >> @intCast(bit_pos & 7)) & 1;
                word |= bit << @intCast(bit_in_word);
            }
            words[w_idx] = word;
        }
        assert(word_count <= max_words);
        return self.hash_words_to_point(words[0..word_count]);
    }

    /// SinsemillaHash over little-endian bit string (§5.4.1.9).
    pub fn hash_bits(self: Domain, bit_bytes: []const u8, bit_len: u32) Error!?pallas.Fp {
        assert(!self.q.is_identity());
        const point = (try self.hash_bits_to_point(bit_bytes, bit_len)) orelse return null;
        assert(!point.is_identity());
        return point.to_x();
    }
};

fn read_word_10(bytes: [32]u8, bit_offset: u32) u16 {
    assert(bit_offset + word_bits <= 255);
    const byte_idx: u32 = bit_offset >> 3;
    const shift: u4 = @intCast(bit_offset & 7);
    assert(byte_idx + 1 < 32);

    var window: u32 = @as(u32, bytes[byte_idx]) | (@as(u32, bytes[byte_idx + 1]) << 8);
    if (shift > 6) {
        assert(byte_idx + 2 < 32);
        window |= @as(u32, bytes[byte_idx + 2]) << 16;
    }
    const word: u16 = @intCast((window >> @as(u5, shift)) & word_mask);
    assert(word < generator_count);
    return word;
}

/// Packs MerkleCRH^Orchard input `I2LEBSP_10(level) || left || right` into 52 10-bit words.
/// `level` is 0 at the leaf-combining layer (layer 31) through 31 at the root (layer 0).
pub fn pack_merkle_words(level: u8, left: pallas.Fp, right: pallas.Fp) [merkle_crh_words]u16 {
    assert(level < merkle_depth);
    const left_bytes = left.to_bytes();
    const right_bytes = right.to_bytes();
    assert((left_bytes[31] & 0x80) == 0);
    assert((right_bytes[31] & 0x80) == 0);

    var words: [merkle_crh_words]u16 = undefined;
    words[0] = level;

    var i: u32 = 0;
    while (i < 25) : (i += 1) {
        words[1 + i] = read_word_10(left_bytes, i * word_bits);
    }

    // Word 26 bridges left bits [250..255] and right bits [0..5].
    const left_tail: u16 = (left_bytes[31] >> 2) & 0x1f;
    const right_head: u16 = right_bytes[0] & 0x1f;
    words[26] = left_tail | (right_head << 5);

    var j: u32 = 0;
    while (j < 25) : (j += 1) {
        words[27 + j] = read_word_10(right_bytes, 5 + j * word_bits);
    }
    assert(words[26] < generator_count);
    return words;
}

/// MerkleCRH^Orchard (shared by Orchard and Ironwood note commitment trees, §5.4.1.3).
/// `level` is 0 when combining leaves up to 31 when computing the tree root.
/// Maps Sinsemilla failure (⊥) to 0 per specification.
pub fn merkle_crh(level: u8, left: pallas.Fp, right: pallas.Fp) pallas.Fp {
    assert(level < merkle_depth);
    const words = pack_merkle_words(level, left, right);
    const domain = Domain.from_q(merkle_crh_q.to_point());
    const result = (domain.hash_words(&words) catch unreachable) orelse pallas.Fp.zero;
    assert(words[0] == level);
    return result;
}

/// Evaluates up to 32 MerkleCRH^Orchard hashes at `level` over adjacent pairs
/// `(pairs[2*i], pairs[2*i + 1])`, sharing a single field inversion for x extraction.
pub fn merkle_crh_batch(level: u8, pairs: []const pallas.Fp, out: []pallas.Fp) void {
    assert(level < merkle_depth);
    assert(out.len > 0 and out.len <= 32);
    assert(pairs.len == out.len * 2);
    const domain = Domain.from_q(merkle_crh_q.to_point());
    var pts: [32]pallas.Point = undefined;
    var prefix: [32]pallas.Fp = undefined;
    var acc = pallas.Fp.one;
    for (0..out.len) |i| {
        const words = pack_merkle_words(level, pairs[2 * i], pairs[2 * i + 1]);
        const pt = (domain.hash_words_to_point(&words) catch unreachable) orelse
            pallas.Point.identity;
        pts[i] = pt;
        prefix[i] = acc;
        if (!pt.z.is_zero()) acc = acc.mul(pt.z);
    }
    var inv = acc.invert().?;
    var i: usize = out.len;
    while (i > 0) {
        i -= 1;
        if (pts[i].z.is_zero()) {
            out[i] = pallas.Fp.zero;
            continue;
        }
        const z_inv = prefix[i].mul(inv);
        inv = inv.mul(pts[i].z);
        out[i] = pts[i].x.mul(z_inv.square());
    }
    assert(inv.eql(pallas.Fp.one));
}

/// Checked byte-level wrapper around `merkle_crh` rejecting non-canonical field bytes.
pub fn merkle_crh_bytes(level: u8, left: [32]u8, right: [32]u8) Error![32]u8 {
    if (level >= merkle_depth) {
        return error.InvalidLevel;
    }
    const left_fp = try pallas.Fp.from_bytes(left);
    const right_fp = try pallas.Fp.from_bytes(right);
    assert(level < merkle_depth);
    const out = merkle_crh(level, left_fp, right_fp).to_bytes();
    assert((out[31] & 0x80) == 0);
    return out;
}

comptime {
    assert(word_bits == 10);
    assert(generator_count == 1024);
    assert(max_words == 253);
    assert(10 + 2 * 255 == merkle_crh_words * word_bits);
    assert(!merkle_crh_q.is_identity());
}

// ============================================================================
// Tests (Sinsemilla generators, word packing, MerkleCRH vectors, error bounds)
// ============================================================================

test "Sinsemilla Q and S[0] match normative protocol generators" {
    const testing = std.testing;

    const domain = try Domain.init(merkle_crh_domain);
    try testing.expect(domain.q.to_affine().eql(merkle_crh_q));

    const gens = generators();
    const s0_expected = pallas.Affine{
        .x = pallas.Fp.from_u256_comptime(
            0x0db5218be6881f0f1431d4ea7d4afc7b29a05bafbede62b55a91eb912044ea5f,
        ),
        .y = pallas.Fp.from_u256_comptime(
            0x2f0f40c2f152a01c9caf66298493d5d0944a041c2e65ba0117c24f76bf8e6483,
        ),
        .infinity = false,
    };
    try testing.expect(gens[0].eql(s0_expected));

    // Spot-check generators across the table against direct GroupHash_P.
    for ([_]u32{ 1, 17, 511, 512, 1023 }) |idx| {
        var msg: [4]u8 = undefined;
        std.mem.writeInt(u32, &msg, idx, .little);
        const expected = (try pallas.hash_to_curve(s_personalization, &msg)).to_affine();
        try testing.expect(gens[idx].eql(expected));
    }
}

test "pack_merkle_words matches bit-level MerkleCRH message layout" {
    const testing = std.testing;

    const edges = [_]pallas.Fp{
        pallas.Fp.zero,
        pallas.Fp.one,
        pallas.Fp.from_u64(2),
        pallas.Fp.zero.sub(pallas.Fp.one),
        pallas.Fp.from_u64(std.math.maxInt(u64)),
        pallas.Fp.from_bytes_wide([_]u8{0x55} ** 64),
        pallas.Fp.from_bytes_wide([_]u8{0xaa} ** 64),
    };

    const domain = Domain.from_q(merkle_crh_q.to_point());
    for ([_]u8{ 0, 1, 15, 31 }) |level| {
        for (edges) |left| {
            for (edges) |right| {
                const words = pack_merkle_words(level, left, right);
                // Independently pack bits into 65 bytes (520 bits) and hash via hash_bits.
                var bit_buf = [_]u8{0} ** 65;
                const left_b = left.to_bytes();
                const right_b = right.to_bytes();
                var pos: u32 = 0;
                while (pos < 10) : (pos += 1) {
                    const bit: u8 = @intCast((@as(u16, level) >> @intCast(pos)) & 1);
                    bit_buf[pos >> 3] |= bit << @intCast(pos & 7);
                }
                var bi: u32 = 0;
                while (bi < 255) : (bi += 1) {
                    const lb: u8 = (left_b[bi >> 3] >> @intCast(bi & 7)) & 1;
                    const lp: u32 = 10 + bi;
                    bit_buf[lp >> 3] |= lb << @intCast(lp & 7);
                    const rb: u8 = (right_b[bi >> 3] >> @intCast(bi & 7)) & 1;
                    const rp: u32 = 265 + bi;
                    bit_buf[rp >> 3] |= rb << @intCast(rp & 7);
                }
                const by_words = (try domain.hash_words(&words)).?;
                const by_bits = (try domain.hash_bits(&bit_buf, 520)).?;
                try testing.expect(by_words.eql(by_bits));
            }
        }
    }
}

test "upstream vector: Orchard empty roots levels 0..32 via MerkleCRH" {
    const testing = std.testing;

    // Published zcash-test-vectors/orchard_empty_roots.py (selected & final root checks).
    const expected_level_1 = [32]u8{
        0xd1, 0xab, 0x25, 0x07, 0xc8, 0x09, 0xc2, 0x71,
        0x3c, 0x00, 0x0f, 0x52, 0x5e, 0x9f, 0xbd, 0xcb,
        0x06, 0xc9, 0x58, 0x38, 0x4e, 0x51, 0xb9, 0xcc,
        0x7f, 0x79, 0x2d, 0xde, 0x6c, 0x97, 0xf4, 0x11,
    };
    const expected_level_2 = [32]u8{
        0xc7, 0x41, 0x3f, 0x46, 0x14, 0xcd, 0x64, 0x04,
        0x3a, 0xbb, 0xab, 0x7c, 0xc1, 0x09, 0x5c, 0x9b,
        0xb1, 0x04, 0x23, 0x1c, 0xea, 0x89, 0xe2, 0xc3,
        0xe0, 0xdf, 0x83, 0x76, 0x95, 0x56, 0xd0, 0x30,
    };
    const expected_level_32 = [32]u8{
        0xae, 0x29, 0x35, 0xf1, 0xdf, 0xd8, 0xa2, 0x4a,
        0xed, 0x7c, 0x70, 0xdf, 0x7d, 0xe3, 0xa6, 0x68,
        0xeb, 0x7a, 0x49, 0xb1, 0x31, 0x98, 0x80, 0xdd,
        0xe2, 0xbb, 0xd9, 0x03, 0x1a, 0xe5, 0xd8, 0x2f,
    };

    var cur = pallas.Fp.from_u64(2);
    var level: u8 = 0;
    while (level < merkle_depth) : (level += 1) {
        cur = merkle_crh(level, cur, cur);
        if (level == 0) {
            try testing.expectEqualSlices(u8, &expected_level_1, &cur.to_bytes());
        } else if (level == 1) {
            try testing.expectEqualSlices(u8, &expected_level_2, &cur.to_bytes());
        }
    }
    try testing.expectEqualSlices(u8, &expected_level_32, &cur.to_bytes());
}

test "Sinsemilla error bounds, empty message, and incomplete-addition failure" {
    const testing = std.testing;
    const domain = Domain.from_q(merkle_crh_q.to_point());

    // Empty message returns Q unmodified.
    const empty_pt = (try domain.hash_words_to_point(&.{})).?;
    try testing.expect(empty_pt.to_affine().eql(merkle_crh_q));
    const empty_bits = (try domain.hash_bits(&.{}, 0)).?;
    try testing.expect(empty_bits.eql(merkle_crh_q.x));

    // Invalid word >= 1024 rejected.
    try testing.expectError(error.InvalidWord, domain.hash_words(&[_]u16{1024}));

    // Oversized message > 253 words or > 2530 bits rejected.
    const too_many_words = [_]u16{0} ** (max_words + 1);
    try testing.expectError(error.MessageTooLong, domain.hash_words(&too_many_words));
    const bit_buf = [_]u8{0} ** 318;
    try testing.expectError(error.MessageTooLong, domain.hash_bits(&bit_buf, max_bits + 1));
    try testing.expectError(error.BitLengthMismatch, domain.hash_bits(bit_buf[0..1], 9));

    // Incomplete addition fails (returns null) when Q == S[0] and message word is 0.
    const s0 = generators()[0];
    const colliding = Domain.from_q(s0.to_point());
    try testing.expect((try colliding.hash_words(&[_]u16{0})) == null);

    // merkle_crh_bytes rejects invalid level >= 32 and non-canonical field elements.
    const zero_bytes = [_]u8{0} ** 32;
    const bad_fp = [_]u8{0xff} ** 32;
    try testing.expectError(error.InvalidLevel, merkle_crh_bytes(32, zero_bytes, zero_bytes));
    try testing.expectError(
        error.NonCanonicalFieldElement,
        merkle_crh_bytes(0, bad_fp, zero_bytes),
    );
    try testing.expectError(
        error.NonCanonicalFieldElement,
        merkle_crh_bytes(0, zero_bytes, bad_fp),
    );
}
