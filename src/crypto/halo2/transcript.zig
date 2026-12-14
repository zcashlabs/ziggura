//! Halo 2 BLAKE2b-512 Fiat-Shamir transcript and checked proof reader.
//!
//! Implements the `halo2-blake2b-transcript-v1` / `halo2-blake2b-write-v1` protocol:
//! - Hash primitive: BLAKE2b-512 personalized with `"Halo2-Transcript"`.
//! - Domain prefixes: challenge = 0, point = 1, scalar = 2.
//! - Points enter the transcript as canonical affine `(x || y)` over `Fq` (64 bytes)
//!   while serialized proof points use 32-byte compressed Vesta encodings.
//! - Identity points are forbidden in both common and proof point absorption.
//! - Challenges absorb `[0]`, finalize a clone of the state, and reduce the 64-byte
//!   little-endian digest modulo `p` into `Fp` without reabsorbing the challenge.
//!
//! References: Halo 2 (`halo2_proofs::transcript`, MIT OR Apache-2.0) and
//! `zakura-sensei` (`src/native/transcript.rs`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const vesta = @import("../pasta/vesta.zig");

pub const Fp = pallas.Fp;
pub const Fq = pallas.Fq;
pub const Point = vesta.Point;

const Blake2b512 = std.crypto.hash.blake2.Blake2b512;

pub const Error = error{
    ProofTooLarge,
    UnexpectedEof,
    TrailingBytes,
    IdentityPoint,
    InvalidPointEncoding,
    NonCanonicalScalar,
};

pub const personalization: [16]u8 = "Halo2-Transcript".*;
pub const prefix_challenge: u8 = 0;
pub const prefix_point: u8 = 1;
pub const prefix_scalar: u8 = 2;
pub const max_proof_len: u32 = 2 * 1024 * 1024;

comptime {
    assert(Blake2b512.digest_length == 64);
    assert(Blake2b512.block_length == 128);
    assert(personalization.len == 16);
    assert(prefix_challenge != prefix_point);
    assert(prefix_point != prefix_scalar);
    assert(prefix_challenge != prefix_scalar);
}

/// Streaming BLAKE2b-512 Halo 2 Fiat-Shamir transcript state.
pub const Transcript = struct {
    state: Blake2b512,

    pub fn init() Transcript {
        assert(Blake2b512.digest_length == 64);
        assert(personalization.len == 16);
        return .{
            .state = Blake2b512.init(.{
                .key = null,
                .salt = null,
                .context = personalization,
                .expected_out_bits = 512,
            }),
        };
    }

    /// Absorbs a canonical `Fp` scalar with the scalar domain prefix.
    pub fn common_scalar(self: *Transcript, scalar: Fp) void {
        var buf: [33]u8 = undefined;
        buf[0] = prefix_scalar;
        const encoded = scalar.to_bytes();
        assert((encoded[31] & 0x80) == 0);
        @memcpy(buf[1..33], &encoded);
        assert(buf[0] == prefix_scalar);
        self.state.update(&buf);
    }

    /// Absorbs a non-identity Vesta point as uncompressed affine `x || y` over `Fq`.
    pub fn common_point(self: *Transcript, point: Point) Error!void {
        const coords = point.coordinates() orelse return error.IdentityPoint;
        assert(!point.is_identity());
        var buf: [65]u8 = undefined;
        buf[0] = prefix_point;
        const x_bytes = coords[0].to_bytes();
        const y_bytes = coords[1].to_bytes();
        assert((x_bytes[31] & 0x80) == 0);
        assert((y_bytes[31] & 0x80) == 0);
        @memcpy(buf[1..33], &x_bytes);
        @memcpy(buf[33..65], &y_bytes);
        self.state.update(&buf);
    }

    /// Absorbs the challenge prefix, finalizes a clone, and reduces the 64-byte digest to `Fp`.
    pub fn squeeze_challenge(self: *Transcript) Fp {
        const prefix = [1]u8{prefix_challenge};
        assert(prefix[0] == 0);
        self.state.update(&prefix);
        var cloned = self.state;
        var digest: [64]u8 = undefined;
        cloned.final(&digest);
        const challenge = Fp.from_bytes_wide(digest);
        assert(digest.len == 64);
        return challenge;
    }
};

/// Checked proof reader coupled to a `Transcript` for Halo 2 verification.
pub const Reader = struct {
    transcript: Transcript,
    bytes: []const u8,
    cursor: u32,

    pub fn init(proof: []const u8) Error!Reader {
        if (proof.len > max_proof_len) {
            return error.ProofTooLarge;
        }
        assert(proof.len <= max_proof_len);
        const reader = Reader{
            .transcript = Transcript.init(),
            .bytes = proof,
            .cursor = 0,
        };
        assert(reader.cursor == 0);
        return reader;
    }

    pub fn remaining(self: *const Reader) u32 {
        const total: u32 = @intCast(self.bytes.len);
        assert(self.cursor <= total);
        const left: u32 = total - self.cursor;
        assert(left <= total);
        return left;
    }

    pub fn common_scalar(self: *Reader, scalar: Fp) void {
        assert(self.cursor <= self.bytes.len);
        self.transcript.common_scalar(scalar);
        assert(self.cursor <= self.bytes.len);
    }

    pub fn common_point(self: *Reader, point: Point) Error!void {
        assert(self.cursor <= self.bytes.len);
        try self.transcript.common_point(point);
        assert(!point.is_identity());
    }

    /// Reads 32 bytes, decodes a canonical non-identity Vesta point, and absorbs its coordinates.
    pub fn read_point(self: *Reader) Error!Point {
        const raw = try self.take_word();
        if (is_all_zero(raw)) {
            return error.IdentityPoint;
        }
        const point = Point.from_bytes(raw) catch return error.InvalidPointEncoding;
        if (point.is_identity()) {
            return error.IdentityPoint;
        }
        try self.transcript.common_point(point);
        assert(!point.is_identity());
        assert(std.mem.eql(u8, &point.to_bytes(), &raw));
        return point;
    }

    /// Reads 32 bytes, decodes a canonical `Fp` scalar, and absorbs it into the transcript.
    pub fn read_scalar(self: *Reader) Error!Fp {
        const raw = try self.take_word();
        const scalar = Fp.from_bytes(raw) catch return error.NonCanonicalScalar;
        self.transcript.common_scalar(scalar);
        assert(std.mem.eql(u8, &scalar.to_bytes(), &raw));
        assert(self.cursor <= self.bytes.len);
        return scalar;
    }

    pub fn squeeze_challenge(self: *Reader) Fp {
        assert(self.cursor <= self.bytes.len);
        const challenge = self.transcript.squeeze_challenge();
        assert(self.cursor <= self.bytes.len);
        return challenge;
    }

    /// Verifies that the entire proof slice was consumed with no trailing bytes.
    pub fn finish(self: *const Reader) Error!void {
        assert(self.cursor <= self.bytes.len);
        if (self.cursor != self.bytes.len) {
            return error.TrailingBytes;
        }
        assert(self.remaining() == 0);
    }

    fn take_word(self: *Reader) Error![32]u8 {
        if (self.remaining() < 32) {
            return error.UnexpectedEof;
        }
        const start: u32 = self.cursor;
        const end: u32 = start + 32;
        assert(end <= self.bytes.len);
        self.cursor = end;
        return self.bytes[start..end][0..32].*;
    }
};

fn is_all_zero(bytes: [32]u8) bool {
    var acc: u8 = 0;
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        acc |= bytes[i];
    }
    assert(i == 32);
    if (acc == 0) assert(bytes[0] == 0);
    return acc == 0;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "transcript matches independent python blake2b-512 known answer vector" {
    const expected_c1 = Fp.from_u256_comptime(
        0x07dbe7c18928b42e78ec04d4008902587136bb42f27fa3bc2d7778e2031ede1d,
    );
    const expected_c2 = Fp.from_u256_comptime(
        0x30a3fa7a77b0a4d28d9b6f623f363adeac667af78eff53056726824e92adb9c7,
    );

    var transcript = Transcript.init();
    try transcript.common_point(Point.generator);
    transcript.common_scalar(Fp.from_u64(19));
    const c1 = transcript.squeeze_challenge();
    const c2 = transcript.squeeze_challenge();
    try testing.expect(c1.eql(expected_c1));
    try testing.expect(c2.eql(expected_c2));
    try testing.expect(!c1.eql(c2));
}

test "reader consumes proof bytes identically to common transcript absorption" {
    const p1 = Point.generator.mul(Fp.from_u64(3));
    const s1 = Fp.from_u64(11);
    const p2 = Point.generator.mul(Fp.from_u64(5));

    var proof: [96]u8 = undefined;
    @memcpy(proof[0..32], &p1.to_bytes());
    @memcpy(proof[32..64], &s1.to_bytes());
    @memcpy(proof[64..96], &p2.to_bytes());

    var reader = try Reader.init(&proof);
    try reader.common_point(Point.generator.mul(Fp.from_u64(2)));
    reader.common_scalar(Fp.from_u64(7));
    const read_p1 = try reader.read_point();
    const read_s1 = try reader.read_scalar();
    const c1 = reader.squeeze_challenge();
    const read_p2 = try reader.read_point();
    const c2 = reader.squeeze_challenge();
    try reader.finish();

    try testing.expect(read_p1.sub(p1).is_identity());
    try testing.expect(read_s1.eql(s1));
    try testing.expect(read_p2.sub(p2).is_identity());

    // Replay with direct Transcript absorption and confirm bit-identical challenges.
    var direct = Transcript.init();
    try direct.common_point(Point.generator.mul(Fp.from_u64(2)));
    direct.common_scalar(Fp.from_u64(7));
    try direct.common_point(p1);
    direct.common_scalar(s1);
    try testing.expect(c1.eql(direct.squeeze_challenge()));
    try direct.common_point(p2);
    try testing.expect(c2.eql(direct.squeeze_challenge()));
}

test "reader rejects identity, non-canonical encodings, truncation, and trailing bytes" {
    var empty_reader = try Reader.init(&.{});
    try testing.expectError(Error.IdentityPoint, empty_reader.common_point(Point.identity));
    try testing.expectError(Error.UnexpectedEof, empty_reader.read_point());
    try testing.expectError(Error.UnexpectedEof, empty_reader.read_scalar());

    // Identity point bytes (all zero) and invalid curve bytes fail closed.
    const zero_word = [_]u8{0} ** 32;
    var zero_reader = try Reader.init(&zero_word);
    try testing.expectError(Error.IdentityPoint, zero_reader.read_point());

    const ff_word = [_]u8{0xff} ** 32;
    var ff_reader = try Reader.init(&ff_word);
    try testing.expectError(Error.InvalidPointEncoding, ff_reader.read_point());

    var noncanon_scalar_reader = try Reader.init(&ff_word);
    try testing.expectError(Error.NonCanonicalScalar, noncanon_scalar_reader.read_scalar());

    // Truncated 31-byte buffer and 33-byte trailing buffer fail closed.
    const short_buf = [_]u8{0} ** 31;
    var short_reader = try Reader.init(&short_buf);
    try testing.expectError(Error.UnexpectedEof, short_reader.read_scalar());

    var trailing_buf: [33]u8 = [_]u8{0} ** 33;
    @memcpy(trailing_buf[0..32], &Fp.from_u64(42).to_bytes());
    var trailing_reader = try Reader.init(&trailing_buf);
    _ = try trailing_reader.read_scalar();
    try testing.expectError(Error.TrailingBytes, trailing_reader.finish());
}
