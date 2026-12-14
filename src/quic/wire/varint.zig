//! QUIC version 1 variable-length integers (RFC 9000 Section 16) and packet number
//! truncation / reconstruction (RFC 9000 Appendix A.2 and A.3).
//!
//! Provenance:
//! - Algorithms and test vectors follow IETF RFC 9000 (May 2021), Section 16 and Appendix A.
//! - Zero heap allocation, zero I/O, explicit error sets, TigerStyle bounds and invariants.

const std = @import("std");
const assert = std.debug.assert;

/// Maximum value representable in a QUIC 62-bit variable-length integer (2^62 - 1).
pub const varint_max: u64 = (@as(u64, 1) << 62) - 1;

/// Maximum valid QUIC packet number (RFC 9000 Section 12.3: 0 to 2^62 - 1).
pub const packet_number_max: u64 = varint_max;

pub const varint_1_max: u64 = (@as(u64, 1) << 6) - 1;
pub const varint_2_max: u64 = (@as(u64, 1) << 14) - 1;
pub const varint_4_max: u64 = (@as(u64, 1) << 30) - 1;

comptime {
    assert(varint_1_max == 63);
    assert(varint_2_max == 16_383);
    assert(varint_4_max == 1_073_741_823);
    assert(varint_max == 4_611_686_018_427_387_903);
}

/// Explicit error set for varint and packet-number operations.
pub const VarIntError = error{
    BufferTooSmall,
    InvalidPacketNumber,
    InvalidPacketNumberLength,
    PacketNumberOverflow,
    Truncated,
    VarIntOverflow,
};

/// Decoded QUIC variable-length integer and byte length consumed (`1`, `2`, `4`, or `8`).
pub const DecodedVarInt = struct {
    value: u64,
    consumed: u8,
};

/// Truncated QUIC packet number ready for wire serialization (`len` in `1..=4`).
pub const EncodedPacketNumber = struct {
    truncated: u32,
    len: u8,
};

/// Returns the minimal QUIC varint byte length (`1`, `2`, `4`, or `8`) for `value`.
pub fn encoded_len(value: u64) VarIntError!u8 {
    if (value > varint_max) return error.VarIntOverflow;
    const len: u8 = if (value <= varint_1_max)
        1
    else if (value <= varint_2_max)
        2
    else if (value <= varint_4_max)
        4
    else
        8;
    assert(len == 1 or len == 2 or len == 4 or len == 8);
    assert(value <= varint_max);
    return len;
}

/// Encodes `value` in minimal QUIC big-endian varint format into `buffer`.
pub fn encode(buffer: []u8, value: u64) VarIntError!u8 {
    const len = try encoded_len(value);
    if (buffer.len < len) return error.BufferTooSmall;

    switch (len) {
        1 => {
            buffer[0] = @intCast(value);
            assert((buffer[0] >> 6) == 0);
        },
        2 => {
            const raw: u16 = @as(u16, @intCast(value)) | (@as(u16, 0b01) << 14);
            std.mem.writeInt(u16, buffer[0..2], raw, .big);
            assert((buffer[0] >> 6) == 1);
        },
        4 => {
            const raw: u32 = @as(u32, @intCast(value)) | (@as(u32, 0b10) << 30);
            std.mem.writeInt(u32, buffer[0..4], raw, .big);
            assert((buffer[0] >> 6) == 2);
        },
        8 => {
            const raw: u64 = value | (@as(u64, 0b11) << 62);
            std.mem.writeInt(u64, buffer[0..8], raw, .big);
            assert((buffer[0] >> 6) == 3);
        },
        else => unreachable,
    }
    return len;
}

/// Decodes one QUIC varint from `bytes`. Accepts non-minimal encodings per RFC 9000 Section 16.
pub fn decode(bytes: []const u8) VarIntError!DecodedVarInt {
    if (bytes.len < 1) return error.Truncated;

    const prefix = bytes[0] >> 6;
    const len: u8 = @as(u8, 1) << @as(u3, @intCast(prefix));
    if (bytes.len < len) return error.Truncated;

    const value: u64 = switch (len) {
        1 => bytes[0] & 0x3f,
        2 => std.mem.readInt(u16, bytes[0..2], .big) & 0x3fff,
        4 => std.mem.readInt(u32, bytes[0..4], .big) & 0x3fff_ffff,
        8 => std.mem.readInt(u64, bytes[0..8], .big) & varint_max,
        else => unreachable,
    };

    assert(value <= varint_max);
    assert(len <= bytes.len);
    return DecodedVarInt{ .value = value, .consumed = len };
}

/// Truncates `full_pn` relative to `largest_acked` per RFC 9000 Appendix A.2.
pub fn encode_packet_number(full_pn: u64, largest_acked: ?u64) VarIntError!EncodedPacketNumber {
    if (full_pn > packet_number_max) return error.InvalidPacketNumber;
    if (largest_acked) |la| {
        if (la > packet_number_max) return error.InvalidPacketNumber;
    }

    const num_unacked: u64 = if (largest_acked) |la|
        if (full_pn > la) full_pn - la else 1
    else
        full_pn + 1;

    const len: u8 = if (num_unacked < (@as(u64, 1) << 7))
        1
    else if (num_unacked < (@as(u64, 1) << 15))
        2
    else if (num_unacked < (@as(u64, 1) << 23))
        3
    else
        4;

    const pn_nbits: u6 = @as(u6, @intCast(len)) * 8;
    const mask: u64 = (@as(u64, 1) << pn_nbits) - 1;
    const truncated: u32 = @intCast(full_pn & mask);
    assert(len >= 1 and len <= 4);
    assert(truncated <= mask);
    return EncodedPacketNumber{ .truncated = truncated, .len = len };
}

/// Writes `pn_len` (`1..=4`) big-endian bytes of `truncated_pn` into `buffer`.
pub fn write_truncated_pn(buffer: []u8, truncated_pn: u32, pn_len: u8) VarIntError!u8 {
    if (pn_len < 1 or pn_len > 4) return error.InvalidPacketNumberLength;
    if (buffer.len < pn_len) return error.BufferTooSmall;

    var full: [4]u8 = undefined;
    std.mem.writeInt(u32, &full, truncated_pn, .big);
    const start: usize = 4 - pn_len;
    @memcpy(buffer[0..pn_len], full[start..4]);

    assert(pn_len >= 1 and pn_len <= 4);
    assert(buffer[pn_len - 1] == full[3]);
    return pn_len;
}

/// Reads `pn_len` (`1..=4`) big-endian bytes as a truncated packet number.
pub fn read_truncated_pn(bytes: []const u8, pn_len: u8) VarIntError!u32 {
    if (pn_len < 1 or pn_len > 4) return error.InvalidPacketNumberLength;
    if (bytes.len < pn_len) return error.Truncated;

    var full = [_]u8{0} ** 4;
    const start: usize = 4 - pn_len;
    @memcpy(full[start..4], bytes[0..pn_len]);
    const result = std.mem.readInt(u32, &full, .big);

    const pn_nbits: u6 = @as(u6, @intCast(pn_len)) * 8;
    const max_val: u64 = (@as(u64, 1) << pn_nbits) - 1;
    assert(result <= max_val);
    assert(pn_len >= 1 and pn_len <= 4);
    return result;
}

/// Reconstructs a full 62-bit packet number per RFC 9000 Appendix A.3.
/// Pass `largest_pn = null` when no packet has yet been successfully processed in this space.
pub fn decode_packet_number(
    largest_pn: ?u64,
    truncated_pn: u32,
    pn_len: u8,
) VarIntError!u64 {
    if (pn_len < 1 or pn_len > 4) return error.InvalidPacketNumberLength;
    const pn_nbits: u6 = @as(u6, @intCast(pn_len)) * 8;
    const pn_win: u64 = @as(u64, 1) << pn_nbits;
    const pn_hwin: u64 = pn_win >> 1;
    const pn_mask: u64 = pn_win - 1;
    if (@as(u64, truncated_pn) > pn_mask) return error.InvalidPacketNumber;

    const expected_pn: u64 = if (largest_pn) |lp| blk: {
        if (lp >= packet_number_max) return error.PacketNumberOverflow;
        break :blk lp + 1;
    } else 0;

    var candidate_pn: u64 = (expected_pn & ~pn_mask) | truncated_pn;
    const max_space: u64 = @as(u64, 1) << 62;
    if (candidate_pn + pn_hwin <= expected_pn and candidate_pn < (max_space - pn_win)) {
        candidate_pn += pn_win;
    } else if (candidate_pn > expected_pn + pn_hwin and candidate_pn >= pn_win) {
        candidate_pn -= pn_win;
    }

    assert(candidate_pn <= packet_number_max);
    assert((candidate_pn & pn_mask) == truncated_pn);
    return candidate_pn;
}

const testing = std.testing;

test "RFC 9000 Section 16 Table 4 varint known-answer vectors and boundaries" {
    const vectors = [_]struct { bytes: []const u8, value: u64, minimal: bool }{
        .{ .bytes = &.{0x00}, .value = 0, .minimal = true },
        .{ .bytes = &.{0x25}, .value = 37, .minimal = true },
        .{ .bytes = &.{0x3f}, .value = 63, .minimal = true },
        .{ .bytes = &.{ 0x40, 0x25 }, .value = 37, .minimal = false },
        .{ .bytes = &.{ 0x40, 0x40 }, .value = 64, .minimal = true },
        .{ .bytes = &.{ 0x7b, 0xbd }, .value = 15_293, .minimal = true },
        .{ .bytes = &.{ 0x7f, 0xff }, .value = 16_383, .minimal = true },
        .{ .bytes = &.{ 0x80, 0x00, 0x40, 0x00 }, .value = 16_384, .minimal = true },
        .{ .bytes = &.{ 0x9d, 0x7f, 0x3e, 0x7d }, .value = 494_878_333, .minimal = true },
        .{ .bytes = &.{ 0xbf, 0xff, 0xff, 0xff }, .value = 1_073_741_823, .minimal = true },
        .{
            .bytes = &.{ 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00 },
            .value = 1_073_741_824,
            .minimal = true,
        },
        .{
            .bytes = &.{ 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c },
            .value = 151_288_809_941_952_652,
            .minimal = true,
        },
        .{
            .bytes = &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
            .value = varint_max,
            .minimal = true,
        },
    };

    var buf: [8]u8 = undefined;
    for (vectors) |v| {
        const dec = try decode(v.bytes);
        try testing.expectEqual(v.value, dec.value);
        try testing.expectEqual(@as(u8, @intCast(v.bytes.len)), dec.consumed);
        for (0..v.bytes.len) |cut| {
            try testing.expectError(error.Truncated, decode(v.bytes[0..cut]));
        }
        if (v.minimal) {
            const n = try encode(&buf, v.value);
            try testing.expectEqualSlices(u8, v.bytes, buf[0..n]);
            try testing.expectError(error.BufferTooSmall, encode(buf[0 .. n - 1], v.value));
        }
    }
    try testing.expectError(error.VarIntOverflow, encode(&buf, varint_max + 1));
}

test "RFC 9000 Appendix A.2 and A.3 packet number encoding and reconstruction" {
    // Exact RFC 9000 Appendix A.3 example: largest_pn=0xa82f30ea, truncated=0x9b32, 16-bit.
    const rfc_pn = try decode_packet_number(0xa82f_30ea, 0x9b32, 2);
    try testing.expectEqual(@as(u64, 0xa82f_9b32), rfc_pn);

    // First packet in a space (largest_pn == null).
    try testing.expectEqual(@as(u64, 0), try decode_packet_number(null, 0, 1));
    try testing.expectEqual(@as(u64, 2), try decode_packet_number(null, 2, 4));

    // Wrap-around across 8-bit and 16-bit boundaries.
    try testing.expectEqual(@as(u64, 0x101), try decode_packet_number(0xfe, 0x01, 1));
    try testing.expectEqual(@as(u64, 0xfe), try decode_packet_number(0x101, 0xfe, 1));
    try testing.expectEqual(@as(u64, 0x1_0005), try decode_packet_number(0xfff0, 0x0005, 2));

    // Encoding/decoding round-trip across distance boundaries.
    const cases = [_]struct { full: u64, acked: ?u64, exp_len: u8 }{
        .{ .full = 0, .acked = null, .exp_len = 1 },
        .{ .full = 126, .acked = null, .exp_len = 1 },
        .{ .full = 127, .acked = null, .exp_len = 2 },
        .{ .full = 1000, .acked = 900, .exp_len = 1 },
        .{ .full = 1000, .acked = 872, .exp_len = 2 },
        .{ .full = 100_000, .acked = 67_232, .exp_len = 3 },
        .{ .full = 0x0200_0000, .acked = 0, .exp_len = 4 },
    };
    var pn_buf: [4]u8 = undefined;
    for (cases) |c| {
        const enc = try encode_packet_number(c.full, c.acked);
        try testing.expectEqual(c.exp_len, enc.len);
        const w = try write_truncated_pn(&pn_buf, enc.truncated, enc.len);
        const read_trunc = try read_truncated_pn(pn_buf[0..w], enc.len);
        try testing.expectEqual(enc.truncated, read_trunc);
        const decoded = try decode_packet_number(c.acked, read_trunc, enc.len);
        try testing.expectEqual(c.full, decoded);
    }

    // Reject invalid lengths and overflow.
    try testing.expectError(error.InvalidPacketNumberLength, decode_packet_number(0, 0, 0));
    try testing.expectError(error.InvalidPacketNumberLength, decode_packet_number(0, 0, 5));
    try testing.expectError(error.InvalidPacketNumber, decode_packet_number(0, 0x100, 1));
    try testing.expectError(
        error.PacketNumberOverflow,
        decode_packet_number(packet_number_max, 0, 1),
    );
}
