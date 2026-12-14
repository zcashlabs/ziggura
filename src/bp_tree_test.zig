//! Known-answer, adversarial, W2-limit, and seeded property tests for `bp_tree.zig`.
//!
//! Includes official BLAKE3 `derive_key` test vectors (BLAKE3-team/BLAKE3, CC0-1.0 / Apache-2.0)
//! verifying `std.crypto.hash.Blake3.initKdf` compatibility with Rust `blake3` KDF mode,
//! plus exact BPv1 tree geometry, padding, trimmed-tail, and multi-stripe verification scenarios
//! from stock Zakura (`bpv1/tests.rs`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const profile = @import("bp_profile.zig");
const tree_mod = @import("bp_tree.zig");

fn alloc_tree() !*tree_mod.Tree {
    const t = try testing.allocator.create(tree_mod.Tree);
    t.initialized = false;
    assert(@sizeOf(tree_mod.Tree) > 0);
    assert(!t.initialized);
    return t;
}

fn mk_coding(
    codec_id: u16,
    body_bytes: u64,
    tx_count: u32,
    part_bytes: u32,
    stripes: u32,
    k: u32,
    n: u32,
) profile.Coding {
    assert(codec_id <= 10);
    assert(stripes <= 1000);
    return .{
        .codec_id = codec_id,
        .body_bytes = body_bytes,
        .tx_count = tx_count,
        .part_bytes = part_bytes,
        .stripes = stripes,
        .k = k,
        .n = n,
    };
}

fn hex_to_32(comptime hex: []const u8) [32]u8 {
    comptime assert(hex.len == 64);
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

/// Fills contiguous `stripes * n * part_bytes` shards deterministically, placing zero padding
/// past `body_bytes` in source slots and non-zero deterministic data in parity slots.
fn fill_canonical_shards(coding: profile.Coding, body: []const u8, shards: []u8) void {
    assert(body.len == coding.body_bytes);
    const total = coding.total_parts().?;
    const part_len: usize = coding.part_bytes;
    assert(shards.len == @as(usize, total) * part_len);
    @memset(shards, 0);

    var stripe: u32 = 0;
    while (stripe < coding.stripes) : (stripe += 1) {
        var slot: u32 = 0;
        while (slot < coding.n) : (slot += 1) {
            const idx = coding.wire_index(stripe, slot).?;
            const dst_off: usize = @as(usize, idx) * part_len;
            if (slot < coding.k) {
                const src_off: usize = (@as(usize, stripe) * @as(usize, coding.k) +
                    @as(usize, slot)) * part_len;
                const wlen: usize = coding.wire_len(idx).?;
                if (wlen > 0) {
                    @memcpy(shards[dst_off .. dst_off + wlen], body[src_off .. src_off + wlen]);
                }
            } else {
                var b: usize = 0;
                while (b < part_len) : (b += 1) {
                    shards[dst_off + b] = @truncate((idx * 31 + @as(u32, @intCast(b)) * 17) ^ 0xa5);
                }
            }
        }
    }
}

test "BLAKE3 KDF matches official BLAKE3 derive_key spec vectors and separates BPv1 domains" {
    const spec_ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    var pat: [1025]u8 = undefined;
    for (&pat, 0..) |*byte, i| byte.* = @intCast(i % 251);

    const cases = [_]struct { len: usize, expected: [32]u8 }{
        .{
            .len = 0,
            .expected = hex_to_32(
                "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
            ),
        },
        .{
            .len = 1,
            .expected = hex_to_32(
                "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c",
            ),
        },
        .{
            .len = 1023,
            .expected = hex_to_32(
                "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea5",
            ),
        },
        .{
            .len = 1024,
            .expected = hex_to_32(
                "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
            ),
        },
        .{
            .len = 1025,
            .expected = hex_to_32(
                "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
            ),
        },
    };
    for (cases) |tc| {
        try testing.expectEqualSlices(
            u8,
            &tc.expected,
            &tree_mod.kdf_hash(spec_ctx, &.{pat[0..tc.len]}),
        );
    }

    // Domain separation across all 5 BPv1 KDF contexts on identical input bytes.
    const msg = "bpv1-domain-test";
    const contexts = [_][]const u8{
        tree_mod.context_encoding,
        tree_mod.context_leaf,
        tree_mod.context_pad,
        tree_mod.context_node,
        tree_mod.context_commit,
    };
    var digests: [contexts.len][32]u8 = undefined;
    for (contexts, 0..) |ctx, i| digests[i] = tree_mod.kdf_hash(ctx, &.{msg});
    for (0..contexts.len) |i| {
        for (i + 1..contexts.len) |j| {
            try testing.expect(!std.mem.eql(u8, &digests[i], &digests[j]));
        }
    }

    // Streaming zero-extension matches contiguous zero-padded buffer across BLAKE3 chunks.
    const enc = [_]u8{0x42} ** 32;
    const full_buf = try testing.allocator.alloc(u8, 4_096);
    defer testing.allocator.free(full_buf);
    for ([_]usize{ 0, 1, 63, 64, 1023, 1024, 1025, 4095, 4096 }) |wlen| {
        @memset(full_buf, 0);
        for (0..wlen) |i| full_buf[i] = @truncate(i * 7 + 3);
        const direct = tree_mod.leaf_hash(enc, 17, full_buf);
        const streamed = tree_mod.leaf_hash_padded(enc, 17, full_buf[0..wlen], 4_096);
        try testing.expectEqualSlices(u8, &direct, &streamed);
    }
}

test "empty body coding produces pad_hash(encoding_id, 0) root and rejects part queries" {
    const t = try alloc_tree();
    defer testing.allocator.destroy(t);

    for ([_]profile.Profile{ profile.Profile.w2, profile.Profile.tiny }) |prof| {
        const coding = try prof.derive_coding(0, 1);
        try testing.expectEqual(@as(u32, 0), coding.stripes);
        try testing.expectEqual(@as(u32, 0), coding.tree_depth());

        try t.init(coding, &.{});
        const enc = tree_mod.encoding_id(coding);
        try testing.expectEqualSlices(u8, &enc, &t.encoding_id_bytes());
        try testing.expectEqualSlices(u8, &tree_mod.pad_hash(enc, 0), &t.root());

        var sibs: [16][32]u8 = undefined;
        try testing.expectError(error.IndexOutOfRange, t.proof(0, &sibs));
        try testing.expectError(error.IndexOutOfRange, t.leaf(0));
        try testing.expectError(error.StripeOutOfRange, t.stripe_root(0));
        try testing.expectError(error.StripeOutOfRange, t.upper_proof(0, &sibs));
        try testing.expectError(
            error.IndexOutOfRange,
            tree_mod.verify_part(coding, t.root(), 0, &.{}, &.{}),
        );
        try testing.expectError(error.WrongShardsLength, t.init(coding, &[_]u8{0}));
    }
}

test "multi-stripe manual tree vector with trimmed source, padding source, and pad leaves" {
    const t = try alloc_tree();
    defer testing.allocator.destroy(t);

    // Case 1: TINY body=150 -> S=32, stripes=2, k=3, n=4, width=4, padded_stripes=2, depth=3.
    // Slot 5 (stripe 1, slot 1) is trimmed (wire_len=22); slot 6 (stripe 1, slot 2) is padding (0).
    const coding1 = try profile.Profile.tiny.derive_coding(150, 3);
    try testing.expectEqual(@as(u32, 2), coding1.stripes);
    try testing.expectEqual(@as(u32, 3), coding1.k);
    try testing.expectEqual(@as(u32, 4), coding1.n);
    try testing.expectEqual(@as(?u32, 22), coding1.wire_len(5));
    try testing.expect(coding1.is_padding(6));

    var body1: [150]u8 = undefined;
    for (&body1, 0..) |*b, i| b.* = @intCast((i * 13 + 5) & 0xff);
    var shards1: [2 * 4 * 32]u8 = undefined;
    fill_canonical_shards(coding1, &body1, &shards1);

    try t.init(coding1, &shards1);
    const enc1 = tree_mod.encoding_id(coding1);

    // Independently compute every leaf, both stripe roots, and the full part_root by hand.
    var l: [8][32]u8 = undefined;
    for (0..8) |i| {
        const idx: u32 = @intCast(i);
        l[i] = tree_mod.leaf_hash(enc1, idx, shards1[i * 32 .. (i + 1) * 32]);
        try testing.expectEqualSlices(u8, &l[i], &try t.leaf(idx));
    }
    const sr0 = tree_mod.node_hash(
        tree_mod.node_hash(l[0], l[1]),
        tree_mod.node_hash(l[2], l[3]),
    );
    const sr1 = tree_mod.node_hash(
        tree_mod.node_hash(l[4], l[5]),
        tree_mod.node_hash(l[6], l[7]),
    );
    const expected_root = tree_mod.node_hash(sr0, sr1);
    try testing.expectEqualSlices(u8, &sr0, &try t.stripe_root(0));
    try testing.expectEqualSlices(u8, &sr1, &try t.stripe_root(1));
    try testing.expectEqualSlices(u8, &expected_root, &t.root());
    try testing.expectEqualSlices(
        u8,
        &sr0,
        &try tree_mod.compute_stripe_root(coding1, enc1, 0, shards1[0 .. 4 * 32]),
    );
    try testing.expectEqualSlices(
        u8,
        &sr1,
        &try tree_mod.compute_stripe_root(coding1, enc1, 1, shards1[4 * 32 ..]),
    );

    // Every non-padding part verifies via both top-level and Tree.verify_part; padding part fails.
    var sib_buf: [16][32]u8 = undefined;
    for (0..8) |i| {
        const idx: u32 = @intCast(i);
        const sibs = try t.proof(idx, &sib_buf);
        try testing.expectEqual(@as(usize, 3), sibs.len);
        const wlen = coding1.wire_len(idx).?;
        const wpay = shards1[i * 32 .. i * 32 + wlen];
        if (coding1.is_padding(idx)) {
            try testing.expectError(
                error.PaddingPartOnWire,
                tree_mod.verify_part(coding1, t.root(), idx, wpay, sibs),
            );
        } else {
            try tree_mod.verify_part(coding1, t.root(), idx, wpay, sibs);
            try tree_mod.Tree.verify_part(coding1, t.root(), idx, wpay, sibs);
            const got_sr = try tree_mod.verify_part_stripe_root(coding1, t.root(), idx, wpay, sibs);
            const s = coding1.split_index(idx).?.stripe;
            try testing.expectEqualSlices(u8, &try t.stripe_root(s), &got_sr);
        }
    }

    // Case 2: Non-pow2 stripes=3 and non-pow2 n=6 (padded_stripes=4, stripe_width=8, depth=5).
    const coding2 = try profile.Profile.tiny.derive_coding(300, 5);
    try testing.expectEqual(@as(u32, 3), coding2.stripes);
    try testing.expectEqual(@as(u32, 6), coding2.n);
    try testing.expectEqual(@as(u32, 5), coding2.tree_depth());
    try testing.expectEqual(@as(u32, 3), coding2.stripe_tree_depth());

    var body2: [300]u8 = undefined;
    for (&body2, 0..) |*b, i| b.* = @intCast((i * 29 + 1) & 0xff);
    var shards2: [3 * 6 * 32]u8 = undefined;
    fill_canonical_shards(coding2, &body2, &shards2);
    try t.init(coding2, &shards2);
    const enc2 = tree_mod.encoding_id(coding2);

    // Verify upper_proof folds each stripe_root to part_root (covering padded stripe 3).
    var up_buf: [16][32]u8 = undefined;
    for (0..3) |s| {
        const stripe: u32 = @intCast(s);
        const sr = try t.stripe_root(stripe);
        const direct_sr = try tree_mod.compute_stripe_root(
            coding2,
            enc2,
            stripe,
            shards2[s * 6 * 32 .. (s + 1) * 6 * 32],
        );
        try testing.expectEqualSlices(u8, &direct_sr, &sr);
        const up = try t.upper_proof(stripe, &up_buf);
        try testing.expectEqual(@as(usize, 2), up.len);
        try testing.expectEqualSlices(u8, &t.root(), &tree_mod.fold(sr, stripe, up));
    }

    // Every non-padding part of the 3-stripe tree verifies with trimmed wire payload.
    const total2 = coding2.total_parts().?;
    for (0..total2) |i| {
        const idx: u32 = @intCast(i);
        const sibs = try t.proof(idx, &sib_buf);
        const wlen = coding2.wire_len(idx).?;
        const wpay = shards2[i * 32 .. i * 32 + wlen];
        if (coding2.is_padding(idx)) {
            try testing.expectError(
                error.PaddingPartOnWire,
                tree_mod.verify_part(coding2, t.root(), idx, wpay, sibs),
            );
        } else {
            try tree_mod.verify_part(coding2, t.root(), idx, wpay, sibs);
        }
    }
}

test "W2 canonical codings verify across small, medium, and 2,000,000-byte cap blocks" {
    const t = try alloc_tree();
    defer testing.allocator.destroy(t);

    const sizes = [_]struct { body: u64, txs: u32 }{
        .{ .body = 4_000, .txs = 2 },
        .{ .body = 40_000, .txs = 5 },
        .{ .body = 2_000_000, .txs = 100 },
    };
    var sib_buf: [16][32]u8 = undefined;
    for (sizes) |tc| {
        const coding = try profile.derive(tc.body, tc.txs);
        try coding.validate();
        const total = coding.total_parts().?;
        const part_len: usize = coding.part_bytes;

        const body = try testing.allocator.alloc(u8, @intCast(tc.body));
        defer testing.allocator.free(body);
        for (body, 0..) |*b, i| b.* = @truncate(i * 37 + 11);

        const shards = try testing.allocator.alloc(u8, @as(usize, total) * part_len);
        defer testing.allocator.free(shards);
        fill_canonical_shards(coding, body, shards);

        try t.init(coding, shards);
        try testing.expectEqualSlices(u8, &t.root(), &try t.stripe_root(0));
        for (0..total) |i| {
            const idx: u32 = @intCast(i);
            const sibs = try t.proof(idx, &sib_buf);
            const wlen: usize = coding.wire_len(idx).?;
            try tree_mod.verify_part(
                coding,
                t.root(),
                idx,
                shards[i * part_len .. i * part_len + wlen],
                sibs,
            );
        }
    }
}

test "adversarial checks reject nonzero tail, bad length, bad depth, tamper, and invalid codings" {
    const t = try alloc_tree();
    defer testing.allocator.destroy(t);

    // Uninitialized tree accessors fail closed.
    var sib_buf: [16][32]u8 = undefined;
    try testing.expectError(error.NotInitialized, t.proof(0, &sib_buf));
    try testing.expectError(error.NotInitialized, t.leaf(0));
    try testing.expectError(error.NotInitialized, t.stripe_root(0));
    try testing.expectError(error.NotInitialized, t.upper_proof(0, &sib_buf));

    // Malicious proposer sets nonzero byte in trimmed tail: verify_part rejects it.
    const coding = try profile.Profile.tiny.derive_coding(10, 2); // S=8, k=2, n=3; wire_len(1)=2
    try testing.expectEqual(@as(?u32, 2), coding.wire_len(1));
    var body = [_]u8{0x5a} ** 10;
    var shards: [3 * 8]u8 = undefined;
    fill_canonical_shards(coding, &body, &shards);
    shards[8 + 7] = 0xff; // nonzero tail byte past wire_len(1)=2
    try t.init(coding, &shards);
    const sibs1 = try t.proof(1, &sib_buf);
    try testing.expectError(
        error.RootMismatch,
        tree_mod.verify_part(coding, t.root(), 1, shards[8..10], sibs1),
    );
    // Sending full S=8 bytes for a trimmed source part is rejected as WrongPayloadLength.
    try testing.expectError(
        error.WrongPayloadLength,
        tree_mod.verify_part(coding, t.root(), 1, shards[8..16], sibs1),
    );

    // Clean shards for proof-tamper checks.
    shards[8 + 7] = 0x00;
    try t.init(coding, &shards);
    const root = t.root();
    const valid_sibs = try t.proof(1, &sib_buf);
    try tree_mod.verify_part(coding, root, 1, shards[8..10], valid_sibs);

    // Wrong payload length, wrong proof depth, wrong index, tampered payload/sibling/root/coding.
    try testing.expectError(
        error.WrongPayloadLength,
        tree_mod.verify_part(coding, root, 1, shards[8..9], valid_sibs),
    );
    try testing.expectError(
        error.WrongProofDepth,
        tree_mod.verify_part(coding, root, 1, shards[8..10], valid_sibs[0 .. valid_sibs.len - 1]),
    );
    try testing.expectError(
        error.IndexOutOfRange,
        tree_mod.verify_part(coding, root, 3, shards[8..10], valid_sibs),
    );

    var bad_pay = [2]u8{ shards[8] ^ 1, shards[9] };
    try testing.expectError(
        error.RootMismatch,
        tree_mod.verify_part(coding, root, 1, &bad_pay, valid_sibs),
    );
    var bad_sibs = sib_buf;
    bad_sibs[0][0] ^= 0x80;
    try testing.expectError(
        error.RootMismatch,
        tree_mod.verify_part(coding, root, 1, shards[8..10], bad_sibs[0..valid_sibs.len]),
    );
    var bad_root = root;
    bad_root[31] ^= 1;
    try testing.expectError(
        error.RootMismatch,
        tree_mod.verify_part(coding, bad_root, 1, shards[8..10], valid_sibs),
    );
    var wrong_coding = coding;
    wrong_coding.tx_count += 1;
    try testing.expectError(
        error.RootMismatch,
        tree_mod.verify_part(wrong_coding, root, 1, shards[8..10], valid_sibs),
    );

    // Invalid coding geometries fail closed.
    const bad_codings = [_]profile.Coding{
        mk_coding(1, 0, 1, 8, 0, 0, 0),
        mk_coding(2, 0, 0, 8, 0, 0, 0),
        mk_coding(2, 1, 2, 0, 1, 1, 2),
        mk_coding(2, 2_000_001, 2, 65_536, 1, 31, 42),
        mk_coding(2, 10, 2, 8, 0, 0, 0),
        mk_coding(2, 10, 2, 8, 1, 2, 2),
        mk_coding(2, 100, 2, 8, 1, 2, 3),
        mk_coding(2, 10, 2, 8, 513, 1, 2),
    };
    for (bad_codings) |bc| {
        try testing.expectError(error.InvalidCoding, t.init(bc, &.{}));
        try testing.expectError(error.InvalidCoding, tree_mod.verify_part(bc, root, 0, &.{}, &.{}));
    }

    // Valid geometry exceeding bounded Tree capacity fails TreeTooLarge, while stateless
    // verify_part handles full max_proof_depth = 16 (512 stripes x 86 slots).
    const huge = mk_coding(2, 1_000, 2, 64, 64, 64, 86);
    const huge_shards = try testing.allocator.alloc(u8, 64 * 86 * 64);
    defer testing.allocator.free(huge_shards);
    try testing.expectError(error.TreeTooLarge, t.init(huge, huge_shards));

    const max_depth_coding = mk_coding(2, 1_000, 2, 64, 512, 64, 86);
    try testing.expectEqual(@as(u32, 16), max_depth_coding.tree_depth());
    const d16_idx = max_depth_coding.wire_index(511, 85).?;
    const d16_pos = max_depth_coding.tree_position(d16_idx).?;
    var d16_pay = [_]u8{0x33} ** 64;
    var d16_sibs: [16][32]u8 = undefined;
    for (&d16_sibs, 0..) |*s, lv| s.* = [_]u8{@intCast(lv + 1)} ** 32;
    const d16_leaf = tree_mod.leaf_hash(tree_mod.encoding_id(max_depth_coding), d16_idx, &d16_pay);
    const d16_root = tree_mod.fold(d16_leaf, d16_pos, &d16_sibs);
    try tree_mod.verify_part(max_depth_coding, d16_root, d16_idx, &d16_pay, &d16_sibs);
}

test "seeded property test: random TINY multi-stripe trees verify all parts and reject mutations" {
    const t = try alloc_tree();
    defer testing.allocator.destroy(t);

    var prng = std.Random.DefaultPrng.init(0x4250_7631_7472_6565);
    const rand = prng.random();
    var sib_buf: [16][32]u8 = undefined;

    for (0..12) |_| {
        const body_len = rand.intRangeAtMost(usize, 1, 1_500);
        const tx_count = rand.intRangeAtMost(u32, 2, 64);
        const coding = try profile.Profile.tiny.derive_coding(body_len, tx_count);
        const total = coding.total_parts().?;
        const part_len: usize = coding.part_bytes;

        const body = try testing.allocator.alloc(u8, body_len);
        defer testing.allocator.free(body);
        rand.bytes(body);
        const shards = try testing.allocator.alloc(u8, @as(usize, total) * part_len);
        defer testing.allocator.free(shards);
        fill_canonical_shards(coding, body, shards);

        try t.init(coding, shards);
        const root = t.root();
        const enc = tree_mod.encoding_id(coding);

        for (0..coding.stripes) |s| {
            const stripe: u32 = @intCast(s);
            const sr = try t.stripe_root(stripe);
            const slice = shards[s * coding.n * part_len .. (s + 1) * coding.n * part_len];
            try testing.expectEqualSlices(
                u8,
                &try tree_mod.compute_stripe_root(coding, enc, stripe, slice),
                &sr,
            );
        }

        for (0..total) |i| {
            const idx: u32 = @intCast(i);
            const sibs = try t.proof(idx, &sib_buf);
            const wlen: usize = coding.wire_len(idx).?;
            const wpay = shards[i * part_len .. i * part_len + wlen];
            if (coding.is_padding(idx)) {
                try testing.expectError(
                    error.PaddingPartOnWire,
                    tree_mod.verify_part(coding, root, idx, wpay, sibs),
                );
            } else {
                try tree_mod.verify_part(coding, root, idx, wpay, sibs);
                // Mutating one byte in payload must fail RootMismatch.
                const mut_pay = try testing.allocator.dupe(u8, wpay);
                defer testing.allocator.free(mut_pay);
                mut_pay[rand.intRangeLessThan(usize, 0, wlen)] ^= 0x01;
                try testing.expectError(
                    error.RootMismatch,
                    tree_mod.verify_part(coding, root, idx, mut_pay, sibs),
                );
            }
        }
    }
}
