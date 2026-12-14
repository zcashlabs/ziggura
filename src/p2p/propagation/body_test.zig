//! The known-answer digest comes from unmodified profile.rs, tree.rs, codec.rs at
//! Zakura 2993e029dadc9b94 (MIT OR Apache-2.0) with reed-solomon-simd 3.1.0.
//! Input bytes, record order and the entire digest transcript are specified below.
const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const bp = @import("body.zig");
const tree = @import("tree.zig");
const Hash = std.crypto.hash.Blake3;

fn material(dst: []u8) void {
    assert(dst.len <= c.max_block);
    for (dst, 0..) |*b, i| b.* = @truncate(i * 37 + (i >> 7) * 103 + (i >> 13) * 61 + 17);
    assert(dst.len == 0 or dst[0] == 17);
}

fn record(digest: *Hash, body: *bp.Body, bytes: []const u8) !void {
    try body.encode(bytes, if (bytes.len == 0) 1 else 2);
    try testing.expectEqualSlices(u8, bytes, body.raw().?);
    digest.update(&body.coding.to_bytes());
    digest.update(&body.merkle.encoding_id_bytes());
    digest.update(&body.root);
    var index: u32 = 0;
    while (index < body.coding.n) : (index += 1) {
        var proof: bp.Proof = undefined;
        const p = try body.part(index, &proof);
        var le: [4]u8 = undefined;
        std.mem.writeInt(u32, &le, index, .little);
        digest.update(&le);
        digest.update(p.payload);
        digest.update(std.mem.sliceAsBytes(p.siblings));
    }
    assert(index == body.coding.n);
    assert(body.state == .ready);
}

test "bp_body W2 matches stock codewords and proofs at all widths and size boundaries" {
    const body = try testing.allocator.create(bp.Body);
    defer testing.allocator.destroy(body);
    const bytes = try testing.allocator.alloc(u8, c.max_block);
    defer testing.allocator.free(bytes);
    body.init();
    material(bytes);
    var digest = Hash.init(.{});
    const sizes = [_]u32{
        0,         1,         63,        64, 4095, 4096, 4097, 262_144, 262_145, 600_051,
        1_491_211, 1_999_999, 2_000_000,
    };
    for (sizes) |size| try record(&digest, body, bytes[0..size]);
    for (1..65) |k| try record(&digest, body, bytes[0 .. k * 4096 - 23]);
    var result: c.Hash = undefined;
    digest.final(&result);
    const expected = "ea0800a9e592321b1d13fc2f09d1c0ceae93098c622e1fd7eb22682e2a51b0d4";
    try testing.expectEqualStrings(expected, &std.fmt.bytesToHex(result, .lower));
}

fn copy_part(a: *const bp.Body, b: *bp.Body, index: u32) !bp.Outcome {
    var proof: bp.Proof = undefined;
    const p = try a.part(index, &proof);
    assert(a != b);
    assert(index < a.coding.n);
    return b.accept(index, p.payload, p.siblings);
}

test "bp_body verify before retaining, forward, recover missing first and last sources" {
    const a = try testing.allocator.create(bp.Body);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(bp.Body);
    defer testing.allocator.destroy(b);
    a.init();
    b.init();
    var bytes: [17003]u8 = undefined;
    material(&bytes);
    try a.encode(&bytes, 7);
    try testing.expectEqual(5, a.coding.k);
    try b.begin(a.coding, a.root);
    try testing.expectEqual(.accepted, try copy_part(a, b, 5));
    try testing.expectEqual(.duplicate, try copy_part(a, b, 5));
    var proof: bp.Proof = undefined;
    const part = try b.part(5, &proof);
    try tree.verify_part(a.coding, a.root, 5, part.payload, part.siblings);
    try testing.expectError(error.PartUnavailable, b.part(1, &proof));
    const replay = try a.part(5, &proof);
    proof[1][11] ^= 0x80;
    try testing.expectError(error.RootMismatch, b.accept(5, replay.payload, replay.siblings));
    try testing.expectError(error.WrongPayloadLength, b.accept(5, "", replay.siblings));
    try testing.expectEqual(1, b.count);
    for ([_]u32{ 3, 1, 6 }) |i| try testing.expectEqual(.accepted, try copy_part(a, b, i));
    try testing.expect(b.raw() == null);
    try testing.expectEqual(.complete, try copy_part(a, b, 2));
    try testing.expectEqualSlices(u8, &bytes, b.raw().?);
    try testing.expectEqual(3, b.sources);
    try testing.expectError(error.BodyUnavailable, copy_part(a, b, 0));
    const last = try b.part(4, &proof);
    try testing.expectEqual(619, last.payload.len);
    try tree.verify_part(a.coding, a.root, 4, last.payload, last.siblings);
    try testing.expectError(error.IndexOutOfRange, b.part(7, &proof));
    try a.encode("", 1);
    try testing.expectError(error.RootMismatch, b.begin(a.coding, c.zero));
    try testing.expectEqualSlices(u8, &bytes, b.raw().?);
    try b.begin(a.coding, a.root);
    try testing.expectEqual(0, b.raw().?.len);
    try testing.expectError(error.CodingMismatch, a.encode("x", 1));
    try testing.expectError(error.CodingMismatch, a.encode("", 2));
    try testing.expectError(error.ZeroTransactions, a.encode("", 0));
}

test "bp_body one failed reconstruction is terminal, systematic data stays usable" {
    const a = try testing.allocator.create(bp.Body);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(bp.Body);
    defer testing.allocator.destroy(b);
    a.init();
    b.init();
    // Commit one authentic data shard and a different authentic parity shard. For k=1
    // the parity must equal the data. A proof alone cannot show this equality.
    try a.encode("test", 2);
    const shards = &a.bytes;
    shards[4096] ^= 1;
    try a.merkle.init(a.coding, shards[0..8192]);
    a.root = a.merkle.root();
    try b.begin(a.coding, a.root);
    try testing.expectError(error.CodewordMismatch, copy_part(a, b, 1));
    try testing.expect(b.raw() == null);
    try testing.expectError(error.BodyUnavailable, copy_part(a, b, 0));
    try b.begin(a.coding, a.root);
    try testing.expectEqual(.complete, try copy_part(a, b, 0));
    try testing.expectEqualStrings("test", b.raw().?);
    try testing.expectEqual(.systematic, b.state);
    var proof: bp.Proof = undefined;
    try testing.expectError(error.PartUnavailable, b.part(1, &proof));
    const original = try b.part(0, &proof);
    try tree.verify_part(a.coding, a.root, 0, original.payload, original.siblings);

    // Nonzero padding decoded from an authenticated parity shard is never body data.
    shards[8191] = 9;
    try a.merkle.init(a.coding, shards[0..8192]);
    a.root = a.merkle.root();
    try b.begin(a.coding, a.root);
    try testing.expectError(error.NonZeroTail, copy_part(a, b, 1));
    try testing.expect(b.raw() == null);
}
