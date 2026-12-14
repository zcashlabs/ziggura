//! Native Zakura BPv1 coding profiles, layout arithmetic, and wire index geometry.
//!
//! Provenance & Licenses:
//! - W2 profile constants (`w2_profile_id = 2`, `w2_codec_id = 2`, `w2_s_min = 4_096`,
//!   `w2_s_max = 65_536`, `w2_part_align = 64`, `w2_stripe_k = 64`, `w2_max_n = 86`,
//!   `w2_max_stripes = 512`, `w2_max_proof_depth = 16`, `w2_max_have_indices = 4_096`,
//!   `w2_max_header_bytes = 4_096`, `w2_max_coinbase_bytes = 2_000_000`,
//!   `w2_max_commitment_path_depth = 32`, `coding_bytes = 30`), `Profile.w2` / `Profile.tiny`,
//!   canonical `derive_coding`, `validate_coding`, and `Coding` wire/tree geometry are derived
//!   from stock Zakura (`zakura-network/src/zakura/bpv1/profile.rs`, MIT OR Apache-2.0).
//! - Clean-room TigerStyle Zig implementation: zero heap allocation, zero recursion, zero I/O,
//!   checked arithmetic throughout.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../v2/codec.zig");

/// Wire profile and codec identifiers for W2.
pub const w2_profile_id: u16 = 2;
pub const w2_codec_id: u16 = 2;

/// W2 coding geometry and syntax bounds matching `bpv1/profile.rs`.
pub const w2_s_min: u32 = 4_096;
pub const w2_s_max: u32 = 65_536;
pub const w2_part_align: u32 = 64;
pub const w2_stripe_k: u32 = 64;
pub const w2_max_n: u32 = 86;
pub const w2_max_stripes: u32 = 512;
pub const w2_max_proof_depth: u32 = 16;
pub const w2_max_have_indices: u32 = 4_096;
pub const w2_max_header_bytes: u32 = 4_096;
pub const w2_max_coinbase_bytes: u32 = codec.max_block_bytes;
pub const w2_max_commitment_path_depth: u32 = 32;
pub const max_block_bytes: u64 = codec.max_block_bytes;

/// Canonical serialized byte length of a `Coding` tuple.
pub const coding_bytes: usize = 30;

/// Explicit fail-closed error set for coding derivation and layout validation.
pub const Error = error{
    ZeroTransactions,
    UnsupportedCodec,
    CodingMismatch,
    TooManyStripes,
    ArithmeticOverflow,
    HeaderLengthOutOfRange,
    CoinbaseLengthOutOfRange,
    BlockTooLarge,
};

/// Pair `(stripe, slot)` produced by splitting a linear wire part index.
pub const SplitIndex = struct {
    stripe: u32,
    slot: u32,
};

/// Coding geometry of a BPv1 profile (`Profile.w2` on wire; `Profile.tiny` for tests/fuzzers).
pub const Profile = struct {
    s_min: u32,
    s_max: u32,
    part_align: u32,
    stripe_k: u32,
    max_stripes: u32,
    max_block_bytes: u64,

    /// Negotiated production profile W2 enforcing the consensus 2,000,000-byte block limit.
    pub const w2 = Profile{
        .s_min = w2_s_min,
        .s_max = w2_s_max,
        .part_align = w2_part_align,
        .stripe_k = w2_stripe_k,
        .max_stripes = w2_max_stripes,
        .max_block_bytes = max_block_bytes,
    };

    /// Tiny profile for property tests and fuzzers (`S_MIN=8`, `S_MAX=32`, `STRIPE_K=4`).
    pub const tiny = Profile{
        .s_min = 8,
        .s_max = 32,
        .part_align = 8,
        .stripe_k = 4,
        .max_stripes = w2_max_stripes,
        .max_block_bytes = 65_536,
    };

    /// Number of parity parts for a stripe of `k` source parts (`ceil(k / 3)`).
    pub fn parity_parts(k: u32) u32 {
        const out = div_ceil_u32(k, 3);
        assert(out <= k);
        assert(k == 0 or out >= 1);
        return out;
    }

    /// Maximum coded parts `n` per stripe under this profile.
    pub fn max_n(self: Profile) u32 {
        assert(self.is_valid());
        const out = self.stripe_k + parity_parts(self.stripe_k);
        assert(out > self.stripe_k);
        return out;
    }

    /// Most coded parts (`stripes * n`) of any coding `derive_coding` produces up to
    /// `max_block_bytes`.
    pub fn max_total_parts(self: Profile) u32 {
        assert(self.is_valid());
        const clamped_source = div_ceil_u64(self.max_block_bytes, self.s_max);
        const source = @max(clamped_source, @as(u64, self.stripe_k));
        const raw_stripes = div_ceil_u64(source, self.stripe_k);
        const stripes: u32 = @intCast(@min(raw_stripes, @as(u64, self.max_stripes)));
        const out = stripes * self.max_n();
        assert(stripes >= 1 and stripes <= self.max_stripes);
        return out;
    }

    /// Maximum Merkle proof depth under this profile.
    pub fn max_proof_depth(self: Profile) u32 {
        assert(self.is_valid());
        const stripe_bits: u32 = @ctz(next_pow2_u32(self.max_stripes));
        const slot_bits: u32 = @ctz(next_pow2_u32(self.max_n()));
        const depth = stripe_bits + slot_bits;
        assert(depth <= 32);
        return depth;
    }

    /// Largest `Part` frame payload under this profile:
    /// `block_id(32) || index(4) || depth(1) || siblings(32 * depth) || S_MAX`.
    pub fn max_part_payload_bytes(self: Profile) u32 {
        assert(self.is_valid());
        const out: u32 = 32 + 4 + 1 + 32 * self.max_proof_depth() + self.s_max;
        assert(out > self.s_max);
        return out;
    }

    /// Returns whether the profile's part-size parameters are well-formed.
    pub fn is_valid(self: Profile) bool {
        const ok = self.part_align > 0 and
            (self.part_align % 2) == 0 and
            self.s_min > 0 and
            self.s_min <= self.s_max and
            (self.s_min % self.part_align) == 0 and
            (self.s_max % self.part_align) == 0 and
            self.stripe_k > 0 and
            self.max_stripes > 0;
        assert(!ok or self.s_min >= self.part_align);
        assert(!ok or self.s_max >= self.s_min);
        return ok;
    }

    /// Part size `S` for a body of `body_bytes` bytes: smallest granule multiple fitting
    /// `body_bytes` in one stripe of `stripe_k` source parts, clamped to `s_min..=s_max`.
    pub fn part_bytes_for(self: Profile, body_bytes: u64) u32 {
        assert(self.is_valid());
        const per_slot = div_ceil_u64(body_bytes, self.stripe_k);
        const granules = div_ceil_u64(per_slot, self.part_align);
        const fit = granules *| @as(u64, self.part_align);
        const clamped = std.math.clamp(fit, @as(u64, self.s_min), @as(u64, self.s_max));
        const out: u32 = @intCast(clamped);
        assert(out >= self.s_min and out <= self.s_max);
        return out;
    }

    /// Derives the unique canonical `Coding` for `body_bytes` and `tx_count` (coinbase included).
    pub fn derive_coding(self: Profile, body_bytes: u64, tx_count: u32) Error!Coding {
        assert(self.is_valid());
        if (tx_count == 0) return error.ZeroTransactions;
        const part_bytes = self.part_bytes_for(body_bytes);
        const s: u64 = part_bytes;
        const total_source_u64 = div_ceil_u64(body_bytes, s);
        if (total_source_u64 > std.math.maxInt(u32)) return error.TooManyStripes;
        const total_source: u32 = @intCast(total_source_u64);
        const stripes = div_ceil_u32(total_source, self.stripe_k);
        if (stripes > self.max_stripes) return error.TooManyStripes;

        const k: u32 = if (stripes == 0) 0 else div_ceil_u32(total_source, stripes);
        const parity = parity_parts(k);
        const n = std.math.add(u32, k, parity) catch return error.ArithmeticOverflow;
        const stripe_parts = std.math.mul(u64, stripes, k) catch return error.ArithmeticOverflow;
        _ = std.math.mul(u64, stripe_parts, s) catch return error.ArithmeticOverflow;

        assert((body_bytes == 0) == (stripes == 0));
        return Coding{
            .codec_id = w2_codec_id,
            .body_bytes = body_bytes,
            .tx_count = tx_count,
            .part_bytes = part_bytes,
            .stripes = stripes,
            .k = k,
            .n = n,
        };
    }

    /// Validates an untrusted `Coding` against this profile, header length, and coinbase length.
    pub fn validate_coding(
        self: Profile,
        coding: Coding,
        header_len: usize,
        coinbase_len: usize,
    ) Error!void {
        assert(self.is_valid());
        if (coding.codec_id != w2_codec_id) return error.UnsupportedCodec;
        if (header_len == 0 or header_len > w2_max_header_bytes) {
            return error.HeaderLengthOutOfRange;
        }
        if (coinbase_len == 0 or coinbase_len > w2_max_coinbase_bytes) {
            return error.CoinbaseLengthOutOfRange;
        }
        const expected = try self.derive_coding(coding.body_bytes, coding.tx_count);
        if (!coding.eql(expected)) return error.CodingMismatch;
        if (coding.tx_count == 1 and coding.body_bytes != 0) return error.CodingMismatch;
        if (coding.tx_count > 1 and coding.body_bytes == 0) return error.CodingMismatch;

        const count_len: u64 = codec.compact_size_len(coding.tx_count);
        const h_plus_c = std.math.add(u64, header_len, count_len) catch {
            return error.ArithmeticOverflow;
        };
        const with_cb = std.math.add(u64, h_plus_c, coinbase_len) catch {
            return error.ArithmeticOverflow;
        };
        const total = std.math.add(u64, with_cb, coding.body_bytes) catch {
            return error.ArithmeticOverflow;
        };
        if (total > self.max_block_bytes) return error.BlockTooLarge;
        assert(total <= self.max_block_bytes);
    }
};

/// Canonical coding parameters carried in `HeaderMeta` and committed by the coinbase.
pub const Coding = struct {
    codec_id: u16,
    body_bytes: u64,
    tx_count: u32,
    part_bytes: u32,
    stripes: u32,
    k: u32,
    n: u32,

    /// Exact field equality helper.
    pub fn eql(self: Coding, other: Coding) bool {
        const same = self.codec_id == other.codec_id and
            self.body_bytes == other.body_bytes and
            self.tx_count == other.tx_count and
            self.part_bytes == other.part_bytes and
            self.stripes == other.stripes and
            self.k == other.k and
            self.n == other.n;
        assert(!same or self.n == other.n);
        assert(!same or self.body_bytes == other.body_bytes);
        return same;
    }

    /// Canonical 30-byte little-endian serialization used in wire frames and commitments.
    pub fn to_bytes(self: Coding) [coding_bytes]u8 {
        var out: [coding_bytes]u8 = undefined;
        std.mem.writeInt(u16, out[0..2], self.codec_id, .little);
        std.mem.writeInt(u64, out[2..10], self.body_bytes, .little);
        std.mem.writeInt(u32, out[10..14], self.tx_count, .little);
        std.mem.writeInt(u32, out[14..18], self.part_bytes, .little);
        std.mem.writeInt(u32, out[18..22], self.stripes, .little);
        std.mem.writeInt(u32, out[22..26], self.k, .little);
        std.mem.writeInt(u32, out[26..30], self.n, .little);
        assert(out.len == 30);
        assert(std.mem.readInt(u16, out[0..2], .little) == self.codec_id);
        return out;
    }

    /// Parses a 30-byte little-endian coding tuple (caller validates separately).
    pub fn from_bytes(bytes: [coding_bytes]u8) Coding {
        const out = Coding{
            .codec_id = std.mem.readInt(u16, bytes[0..2], .little),
            .body_bytes = std.mem.readInt(u64, bytes[2..10], .little),
            .tx_count = std.mem.readInt(u32, bytes[10..14], .little),
            .part_bytes = std.mem.readInt(u32, bytes[14..18], .little),
            .stripes = std.mem.readInt(u32, bytes[18..22], .little),
            .k = std.mem.readInt(u32, bytes[22..26], .little),
            .n = std.mem.readInt(u32, bytes[26..30], .little),
        };
        assert(bytes.len == 30);
        assert(out.codec_id == std.mem.readInt(u16, bytes[0..2], .little));
        return out;
    }

    /// Total coded parts (`stripes * n`), or `null` on `u32` overflow.
    pub fn total_parts(self: Coding) ?u32 {
        const out = std.math.mul(u32, self.stripes, self.n) catch return null;
        assert(self.stripes == 0 or self.n == 0 or out >= self.stripes);
        assert(self.stripes == 0 or self.n == 0 or out >= self.n);
        return out;
    }

    /// Total padded source bytes (`stripes * k * part_bytes`), or `null` on `u64` overflow.
    pub fn padded_source_bytes(self: Coding) ?u64 {
        const parts = std.math.mul(u64, self.stripes, self.k) catch return null;
        const total = std.math.mul(u64, parts, self.part_bytes) catch return null;
        assert(parts == 0 or self.part_bytes == 0 or total >= parts);
        assert(total >= self.part_bytes or parts == 0);
        return total;
    }

    /// Power-of-two leaf width of one stripe subtree (`next_pow2(n)`, `1` for empty body).
    pub fn stripe_width(self: Coding) u32 {
        const w = next_pow2_u32(self.n);
        assert(w >= 1);
        assert((w & (w - 1)) == 0);
        return w;
    }

    /// Power-of-two stripe count (`next_pow2(stripes)`, `1` for empty body).
    pub fn padded_stripes(self: Coding) u32 {
        const s = next_pow2_u32(self.stripes);
        assert(s >= 1);
        assert((s & (s - 1)) == 0);
        return s;
    }

    /// Depth of each stripe subtree (`log2(next_pow2(n))`).
    pub fn stripe_tree_depth(self: Coding) u32 {
        const depth: u32 = @ctz(self.stripe_width());
        assert(depth <= 31);
        assert((@as(u32, 1) << @intCast(depth)) == self.stripe_width());
        return depth;
    }

    /// Full Merkle tree depth (`log2(next_pow2(stripes)) + log2(next_pow2(n))`).
    pub fn tree_depth(self: Coding) u32 {
        const stripe_bits: u32 = @ctz(self.padded_stripes());
        const slot_bits = self.stripe_tree_depth();
        const depth = stripe_bits + slot_bits;
        assert(depth >= slot_bits);
        assert(depth <= 62);
        return depth;
    }

    /// Wire index for `(stripe, slot)` (`stripe * n + slot`).
    pub fn wire_index(self: Coding, stripe: u32, slot: u32) ?u32 {
        if (stripe >= self.stripes or slot >= self.n) return null;
        const base = std.math.mul(u32, stripe, self.n) catch return null;
        const idx = std.math.add(u32, base, slot) catch return null;
        assert(idx >= slot);
        assert(idx / self.n == stripe);
        return idx;
    }

    /// Splits a wire index `i < stripes * n` into `{ .stripe, .slot }`.
    pub fn split_index(self: Coding, index: u32) ?SplitIndex {
        const total = self.total_parts() orelse return null;
        if (self.n == 0 or index >= total) return null;
        const out = SplitIndex{ .stripe = index / self.n, .slot = index % self.n };
        assert(out.stripe < self.stripes);
        assert(out.slot < self.n);
        return out;
    }

    /// Payload bytes of part `index` on the wire: source parts end at `body_bytes`, parity
    /// parts carry full `part_bytes`.
    pub fn wire_len(self: Coding, index: u32) ?u32 {
        const split = self.split_index(index) orelse return null;
        if (split.slot >= self.k) {
            assert(split.slot < self.n);
            return self.part_bytes;
        }
        const linear_slot: u64 = @as(u64, split.stripe) * @as(u64, self.k) + @as(u64, split.slot);
        const start = linear_slot *| @as(u64, self.part_bytes);
        const rem = self.body_bytes -| start;
        const out: u32 = @intCast(@min(rem, @as(u64, self.part_bytes)));
        assert(out <= self.part_bytes);
        assert(split.slot < self.k);
        return out;
    }

    /// Whether part `index` carries only zero padding (`wire_len(index) == 0`).
    pub fn is_padding(self: Coding, index: u32) bool {
        const len = self.wire_len(index);
        const pad = len != null and len.? == 0;
        assert(!pad or index < (self.total_parts() orelse 0));
        assert(!pad or len.? == 0);
        return pad;
    }

    /// Merkle leaf position for wire index `i`: `(i / n) * next_pow2(n) + (i mod n)`.
    pub fn tree_position(self: Coding, index: u32) ?u32 {
        const split = self.split_index(index) orelse return null;
        const base = std.math.mul(u32, split.stripe, self.stripe_width()) catch return null;
        const pos = std.math.add(u32, base, split.slot) catch return null;
        assert(pos >= index);
        assert(split.slot < self.stripe_width());
        return pos;
    }

    /// Validates `self` against the canonical W2 profile (`Profile.w2`).
    pub fn validate(self: Coding) Error!void {
        if (self.codec_id != w2_codec_id) return error.UnsupportedCodec;
        const expected = try Profile.w2.derive_coding(self.body_bytes, self.tx_count);
        if (!self.eql(expected)) return error.CodingMismatch;
        if (self.tx_count == 1 and self.body_bytes != 0) return error.CodingMismatch;
        if (self.tx_count > 1 and self.body_bytes == 0) return error.CodingMismatch;
        if (self.body_bytes > Profile.w2.max_block_bytes) return error.BlockTooLarge;
        assert(self.codec_id == w2_codec_id);
        assert(self.body_bytes <= Profile.w2.max_block_bytes);
    }
};

/// Derives the unique canonical W2 `Coding` for `body_bytes` and `tx_count` (coinbase included).
pub fn derive(body_bytes: u64, tx_count: u32) Error!Coding {
    const out = try Profile.w2.derive_coding(body_bytes, tx_count);
    assert(out.codec_id == w2_codec_id);
    assert(out.tx_count == tx_count);
    return out;
}

fn div_ceil_u32(num: u32, den: u32) u32 {
    assert(den > 0);
    const q = num / den;
    const rem = num % den;
    const out = q + @intFromBool(rem != 0);
    assert(out >= q);
    return out;
}

fn div_ceil_u64(num: u64, den: u64) u64 {
    assert(den > 0);
    const q = num / den;
    const rem = num % den;
    const out = q + @intFromBool(rem != 0);
    assert(out >= q);
    return out;
}

fn next_pow2_u32(value: u32) u32 {
    if (value <= 1) return 1;
    const clamped = @min(value, @as(u32, 1) << 31);
    const out = std.math.ceilPowerOfTwoAssert(u32, clamped);
    assert(out >= clamped);
    assert(out != 0 and (out & (out - 1)) == 0);
    return out;
}

comptime {
    assert(Profile.w2.is_valid());
    assert(Profile.tiny.is_valid());
    assert(Profile.w2.s_max == w2_s_max);
    assert(Profile.w2.stripe_k == w2_stripe_k);
    assert(Profile.w2.max_n() == w2_max_n);
    assert(Profile.w2.max_proof_depth() == w2_max_proof_depth);
    assert(Profile.w2.max_total_parts() == 86);
    assert(Profile.w2.max_part_payload_bytes() == 32 + 4 + 1 + 32 * 16 + 65_536);
    assert(Profile.tiny.max_n() == 6);
    assert(Profile.tiny.max_proof_depth() == 9 + 3);
    assert(coding_bytes == 30);
}

const testing = std.testing;

test "W2 profile derivation, serialization, geometry, and boundary cases" {
    // Coinbase-only block: empty B' => stripes=k=n=0, part_bytes=S_MIN.
    const empty = try derive(0, 1);
    try empty.validate();
    try testing.expectEqual(@as(u16, 2), empty.codec_id);
    try testing.expectEqual(@as(u32, 4_096), empty.part_bytes);
    try testing.expectEqual(@as(u32, 0), empty.stripes);
    try testing.expectEqual(@as(u32, 0), empty.k);
    try testing.expectEqual(@as(u32, 0), empty.n);
    try testing.expectEqual(@as(?u32, 0), empty.total_parts());
    try testing.expectEqual(@as(u32, 0), empty.tree_depth());
    try testing.expectEqual(@as(?u32, null), empty.wire_len(0));
    try testing.expect(!empty.is_padding(0));
    try testing.expectEqualDeep(empty, Coding.from_bytes(empty.to_bytes()));

    // Small 10 KiB body: S=4096, 3 source parts, 1 stripe, k=3, parity=1, n=4.
    const small = try derive(10_000, 12);
    try small.validate();
    try testing.expectEqual(@as(u32, 4_096), small.part_bytes);
    try testing.expectEqual(@as(u32, 1), small.stripes);
    try testing.expectEqual(@as(u32, 3), small.k);
    try testing.expectEqual(@as(u32, 4), small.n);
    try testing.expectEqual(@as(u32, 2), small.stripe_tree_depth());
    try testing.expectEqual(@as(u32, 2), small.tree_depth());
    try testing.expectEqual(@as(?u32, 4_096), small.wire_len(0));
    try testing.expectEqual(@as(?u32, 4_096), small.wire_len(1));
    try testing.expectEqual(@as(?u32, 1_808), small.wire_len(2));
    try testing.expectEqual(@as(?u32, 4_096), small.wire_len(3));
    try testing.expectEqual(@as(?u32, null), small.wire_len(4));
    try testing.expectEqual(@as(?u32, 3), small.wire_index(0, 3));
    try testing.expectEqual(@as(?u32, 3), small.tree_position(3));

    // Max W2 block body (2,000,000 bytes): S=31296, 1 stripe, k=64, n=86.
    const max_w2 = try derive(2_000_000, 1_000);
    try max_w2.validate();
    try testing.expectEqual(@as(u32, 31_296), max_w2.part_bytes);
    try testing.expectEqual(@as(u32, 1), max_w2.stripes);
    try testing.expectEqual(@as(u32, 64), max_w2.k);
    try testing.expectEqual(@as(u32, 86), max_w2.n);
    try testing.expectEqual(@as(u32, 7), max_w2.tree_depth());
    try testing.expectEqual(@as(?u32, 28_352), max_w2.wire_len(63));
    try testing.expectEqual(@as(?u32, 31_296), max_w2.wire_len(64));
}

test "TINY profile multi-stripe padding and tree_position gaps" {
    // 5 source parts of 32 bytes => 2 stripes, k=3, parity=1, n=4 (slot 2 of stripe 1 is padding).
    const c = try Profile.tiny.derive_coding(32 * 4 + 17, 6);
    try testing.expectEqual(@as(u32, 32), c.part_bytes);
    try testing.expectEqual(@as(u32, 2), c.stripes);
    try testing.expectEqual(@as(u32, 3), c.k);
    try testing.expectEqual(@as(u32, 4), c.n);
    try testing.expectEqual(@as(u32, 2), c.stripe_tree_depth());
    try testing.expectEqual(@as(u32, 3), c.tree_depth());
    try testing.expectEqual(@as(?u32, 17), c.wire_len(5));
    try testing.expectEqual(@as(?u32, 0), c.wire_len(6));
    try testing.expect(c.is_padding(6));
    try testing.expect(!c.is_padding(7));
    try testing.expectEqual(@as(?u32, 32), c.wire_len(7));
    try testing.expectEqual(@as(?u32, 7), c.wire_index(1, 3));
    try testing.expectEqual(@as(?u32, 7), c.tree_position(7));

    // When n=5 (k=4, parity=2 => n=6, next_pow2(6)=8), stripe 1 starts at tree position 8.
    const c2 = try Profile.tiny.derive_coding(32 * 8, 9);
    try testing.expectEqual(@as(u32, 2), c2.stripes);
    try testing.expectEqual(@as(u32, 6), c2.n);
    try testing.expectEqual(@as(?u32, 6), c2.wire_index(1, 0));
    try testing.expectEqual(@as(?u32, 8), c2.tree_position(6));
    try testing.expectEqual(@as(?u32, 13), c2.tree_position(11));
}

test "validate_coding and Coding.validate negative rejections" {
    try testing.expectError(error.ZeroTransactions, derive(0, 0));
    var bad = try derive(10_000, 2);
    bad.codec_id = 1;
    try testing.expectError(error.UnsupportedCodec, bad.validate());
    bad.codec_id = w2_codec_id;
    bad.n += 1;
    try testing.expectError(error.CodingMismatch, bad.validate());

    const tx1_body = try derive(100, 1);
    try testing.expectError(error.CodingMismatch, tx1_body.validate());
    const tx2_empty = try derive(0, 2);
    try testing.expectError(error.CodingMismatch, tx2_empty.validate());

    const big_body = try derive(2_000_001, 2);
    try testing.expectError(error.BlockTooLarge, big_body.validate());

    const ok = try derive(1_999_000, 10);
    try Profile.w2.validate_coding(ok, 140, 200);
    try testing.expectError(error.HeaderLengthOutOfRange, Profile.w2.validate_coding(ok, 0, 200));
    try testing.expectError(
        error.HeaderLengthOutOfRange,
        Profile.w2.validate_coding(ok, w2_max_header_bytes + 1, 200),
    );
    try testing.expectError(error.CoinbaseLengthOutOfRange, Profile.w2.validate_coding(ok, 140, 0));
    try testing.expectError(error.BlockTooLarge, Profile.w2.validate_coding(ok, 140, 900));
}
