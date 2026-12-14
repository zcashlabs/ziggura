//! Independent known-answer, W2 exhaustive, boundary, corruption, and real-transaction tests
//! for `src/wire/propagation/rs.zig`.
//!
//! Provenance & Licenses:
//! - Independent SHA-256 parity digests (`reed_solomon_simd_kats`) are copied verbatim from
//!   `reed-solomon-simd` 3.1.0 (`src/test_util.rs`, `DEFAULT_TINY` / `HIGH_TINY` / `HIGH_3_2_232`,
//!   `MIT AND BSD-3-Clause`, Anders Trier Olesen / Markus Laire).
//! - Deterministic `chacha8_fill` reproduces `rand_chacha` 0.9.0
//!   `ChaCha8Rng::from_seed([seed; 32])` (`MIT OR Apache-2.0`, Rand project; D. J. Bernstein).
//! - Real Mainnet transactions are loaded at runtime from `fixtures/nu7.zref` via
//!   `src/audit/reference.zig`, `src/consensus/block.zig`, `src/chain/transaction.zig`, and
//!   `src/wire/propagation/profile.zig`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const rs = @import("rs.zig");
const profile = @import("profile.zig");
const reference = @import("../../testing/root.zig").reference;
const block = @import("../../consensus/root.zig").block;
const codec = @import("../../common/root.zig").codec;
const digest = @import("../../chain/root.zig").digest;
const tx = @import("../../chain/root.zig").transaction;

const Kat = struct { u32, u32, u8, *const [64]u8 };

/// All 31 `k >= r` entries from `reed-solomon-simd` 3.1.0 `DEFAULT_TINY` (`shard_bytes = 1024`)
/// plus `HIGH_3_2_232`. Every single entry matches `reed_solomon_simd::encode(k, r, ...)`.
const reed_solomon_simd_kats = [_]Kat{
    .{ 1, 1, 111, "17e3108283196d04f027f01c23577076a1db3c4caeed6269995733ffef6d3398" },
    .{ 2, 1, 121, "7fc8ed9211851121e4a80cf995b113f498c20646e18dc312db7d27efd6cd60d2" },
    .{ 3, 1, 131, "1f118cce8f4c528a4f68c9215d6996e982bce81ba7c0132193a65961f777943a" },
    .{ 2, 2, 122, "7d53725125394f5913300b40f09055bb75e6335a936305070da3707c9211dd26" },
    .{ 3, 2, 132, "afd47751b63fb0a62671e0e4a124a8ba51eb6d4b55f79c3dd54a60c28583634f" },
    .{ 3, 2, 232, "2ee88d495ae1fff216f2865dbbdda2e1a051c5d98c7117a2a0b2ebcdfb57cd33" },
    .{ 3, 3, 133, "9502b325f6f50a25e6816144603f1b0cda09e00b4949965babbaf8266ff81e84" },
    .{ 4, 2, 142, "e0c05cb0f4e699694907ce9a5c16034e5b1d8b4eee51942ba87854149036d8f1" },
    .{ 4, 3, 143, "e43d0903b619f4b17c5389ce869317ce549e3f6d2fe3aa2805ef4d4fb7adce74" },
    .{ 4, 4, 144, "df2c520f15464bfe3448ebbbfbb6bfc2f64237a7a20cfa65bc6f1046e97470d2" },
    .{ 5, 2, 152, "5387208d6756e3e79558a9b9ddebe0439eb3b08eec2393d4acafce6fc5332683" },
    .{ 5, 3, 153, "6f53d5175900d70b4821d1d0c947d0c47a802add0d620bfa72d57dd983dfc156" },
    .{ 5, 4, 154, "3eb67a0993903f688d767928d2d35d5762f25fdb196a5f6a0e49b36f9a5a229b" },
    .{ 5, 5, 155, "41b83349a18ec3c20fb19879e0e513512c60078e57b4ff98f57cae0d93effc7c" },
    .{ 6, 2, 162, "6e45e014adf6201172f45c23e2918e2b628c55bc60d9e88c359337758ca63e27" },
    .{ 6, 3, 163, "b2295f7f0f055476f9385cdfbba27512d3fef0aee872b9794193a457132af7d4" },
    .{ 6, 4, 164, "0242981363ddab69e3f3f7bac4e0aeb8d64ed040eb1925d0d63fbba864a7aebc" },
    .{ 6, 5, 165, "0619cf8025f6c6f25b2c4c3609f71224de518108b4d6f577762c5160f2753733" },
    .{ 6, 6, 166, "27472dea67ef5470579f8f2fcab5f9370334a91af49382780a6ccf0df6027a98" },
    .{ 7, 2, 172, "b07a9064742825258206c4c4ab041305ad6d3646380740bb54b938962630df6c" },
    .{ 7, 3, 173, "64061b0af048381c22e8b08c19a1148de6859a7bcc26ddee348bdf6006554578" },
    .{ 7, 4, 174, "4cdab47a556582096b8195a5bf30f63d3effbb1f9ad9e25a48b41ba260739247" },
    .{ 7, 5, 175, "feb342a8e0b9c33d120983c3f4df95ca19fded3e0ed3484a0d02f5ec27961d4b" },
    .{ 7, 6, 176, "7f127b5c827854f721c7592faecb11a239894c653ac6efb95cfcf54e1348c326" },
    .{ 7, 7, 177, "b03e8b01d887050f762c40cce37042a8b5a8afb601a2476eb138f65b9234efe7" },
    .{ 8, 2, 182, "dcf2306c7f9aab2dd0590708864d68ba1a6484632c3a7a4b1c1c56a3d6b0bb50" },
    .{ 8, 3, 183, "83c2cdcc981c627f778f061c7eadc6be49e7665c4ed591a0884cfa4adc3a20cf" },
    .{ 8, 4, 184, "356d75c370e3ed29c7d458a9d5f5b48798119d0d32dc8e742a423f94647eb085" },
    .{ 8, 5, 185, "4b0a3bd10e64f8db57abeddb028ce7c93b89d84b59c2e4805eecf1ef43aef858" },
    .{ 8, 6, 186, "44ffaeac7c1585d8b8c3afd813ea388b3dcceeebe3ef46bab4219df554ef057f" },
    .{ 8, 7, 187, "2627846d37793df3ddeb1922892c2723a5fefe36b6d244506fa810c11fb70df7" },
    .{ 8, 8, 188, "b8da62e75f305a59128b2257162605e541fd252aca8f74ceb2a91fb2a3276d6e" },
};

fn chacha_quarter(s: *[16]u32, a: usize, b: usize, c: usize, d: usize) void {
    assert(a < 16 and b < 16);
    assert(c < 16 and d < 16);
    s[a] +%= s[b];
    s[d] = std.math.rotl(u32, s[d] ^ s[a], 16);
    s[c] +%= s[d];
    s[b] = std.math.rotl(u32, s[b] ^ s[c], 12);
    s[a] +%= s[b];
    s[d] = std.math.rotl(u32, s[d] ^ s[a], 8);
    s[c] +%= s[d];
    s[b] = std.math.rotl(u32, s[b] ^ s[c], 7);
}

fn chacha8_fill(seed_byte: u8, out: []u8) void {
    assert(out.len > 0);
    const key_word: u32 = @as(u32, seed_byte) * 0x0101_0101;
    var counter: u64 = 0;
    var pos: usize = 0;
    while (pos < out.len) : (counter += 1) {
        const init = [16]u32{
            0x6170_7865,        0x3320_646e,              0x7962_2d32, 0x6b20_6574,
            key_word,           key_word,                 key_word,    key_word,
            key_word,           key_word,                 key_word,    key_word,
            @truncate(counter), @truncate(counter >> 32), 0,           0,
        };
        var state = init;
        for (0..4) |_| {
            chacha_quarter(&state, 0, 4, 8, 12);
            chacha_quarter(&state, 1, 5, 9, 13);
            chacha_quarter(&state, 2, 6, 10, 14);
            chacha_quarter(&state, 3, 7, 11, 15);
            chacha_quarter(&state, 0, 5, 10, 15);
            chacha_quarter(&state, 1, 6, 11, 12);
            chacha_quarter(&state, 2, 7, 8, 13);
            chacha_quarter(&state, 3, 4, 9, 14);
        }
        var block_bytes: [64]u8 = undefined;
        for (0..16) |i| {
            std.mem.writeInt(u32, block_bytes[i * 4 ..][0..4], state[i] +% init[i], .little);
        }
        const take = @min(out.len - pos, 64);
        @memcpy(out[pos .. pos + take], block_bytes[0..take]);
        pos += take;
    }
    assert(pos == out.len);
}

fn erase_and_check(
    ws: *rs.Workspace,
    k: u32,
    n: u32,
    sb: u32,
    orig: []const u8,
    work: []u8,
    present: []const bool,
) !void {
    assert(orig.len == @as(usize, n) * @as(usize, sb));
    assert(work.len == orig.len and present.len == n);
    @memcpy(work, orig);
    for (0..n) |i| {
        if (!present[i]) {
            const start = i * @as(usize, sb);
            @memset(work[start .. start + sb], 0xA5);
        }
    }
    try ws.restore(k, n, sb, work, present);
    try testing.expectEqualSlices(u8, orig, work);
}

fn check_single_bit_corruption(
    ws: *rs.Workspace,
    k: u32,
    n: u32,
    sb: u32,
    orig: []const u8,
    work: []u8,
    present: []const bool,
    corrupt_shard: u32,
    corrupt_byte: u32,
) !void {
    assert(corrupt_shard < n and present[corrupt_shard]);
    assert(corrupt_byte < sb);
    @memcpy(work, orig);
    for (0..n) |i| {
        if (!present[i]) {
            const start = i * @as(usize, sb);
            @memset(work[start .. start + sb], 0xCC);
        }
    }
    const idx = @as(usize, corrupt_shard) * @as(usize, sb) + @as(usize, corrupt_byte);
    work[idx] ^= 0x80;
    try testing.expectError(error.ParityMismatch, ws.restore(k, n, sb, work, present));
    // Verify fail-closed postcondition: every non-present slot is zeroed on error.
    for (0..n) |i| {
        if (!present[i]) {
            const start = i * @as(usize, sb);
            for (work[start .. start + sb]) |b| try testing.expectEqual(@as(u8, 0), b);
        }
    }
}

fn extract_non_coinbase_body(raw_block: []const u8) !struct { body: []const u8, tx_count: u32 } {
    assert(raw_block.len > 140);
    const parsed = try block.Parsed.parse(raw_block, .mainnet);
    assert(parsed.count >= 1);
    var r = try codec.Reader.init(parsed.transactions);
    _ = try tx.Tx.read(&r);
    const body = parsed.transactions[r.pos..];
    return .{ .body = body, .tx_count = parsed.count };
}

fn verify_body_txs_match(expected: []const u8, restored: []const u8, non_cb_count: u32) !void {
    assert(expected.len == restored.len);
    assert(non_cb_count >= 1);
    try testing.expectEqualSlices(u8, expected, restored);
    var r_exp = try codec.Reader.init(expected);
    var r_got = try codec.Reader.init(restored);
    for (0..non_cb_count) |_| {
        const t_exp = try tx.Tx.read(&r_exp);
        const t_got = try tx.Tx.read(&r_got);
        const id_exp = digest.ids(&t_exp);
        const id_got = digest.ids(&t_got);
        try testing.expectEqual(id_exp.txid, id_got.txid);
        try testing.expectEqual(id_exp.auth, id_got.auth);
    }
    try testing.expectEqual(@as(usize, 0), r_exp.left());
    try testing.expectEqual(@as(usize, 0), r_got.left());
}

test "independent reed-solomon-simd 3.1.0 SHA-256 known-answer vectors" {
    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    const sb: u32 = 1024;
    const max_buf = try testing.allocator.alloc(u8, 16 * sb);
    defer testing.allocator.free(max_buf);
    const work_buf = try testing.allocator.alloc(u8, 16 * sb);
    defer testing.allocator.free(work_buf);

    for (reed_solomon_simd_kats) |kat| {
        const k = kat[0];
        const r = kat[1];
        const seed = kat[2];
        const expected_hex = kat[3];
        const n = k + r;
        const src_len = @as(usize, k) * sb;
        const total_len = @as(usize, n) * sb;
        const orig = max_buf[0..total_len];
        const work = work_buf[0..total_len];

        chacha8_fill(seed, orig[0..src_len]);
        try ws.encode(k, n, sb, orig[0..src_len], orig[src_len..]);
        try ws.verify(k, n, sb, orig[0..src_len], orig[src_len..]);

        var sha_out: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(orig[src_len..], &sha_out, .{});
        const got_hex = std.fmt.bytesToHex(sha_out, .lower);
        try testing.expectEqualSlices(u8, expected_hex, &got_hex);

        // Erase first `r` source shards and restore using all `r` parity shards.
        var present = [_]bool{true} ** 16;
        for (0..r) |i| present[i] = false;
        try erase_and_check(ws, k, n, sb, orig, work, present[0..n]);
    }
}

test "all 64 W2 configurations (k=1..64, n=k+ceil(k/3)) with full and partial tails" {
    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    const sizes = [_]u32{ 2, 8, 32, 62, 64, 66, 130, 256 };
    const orig_all = try testing.allocator.alloc(u8, rs.max_n * 256);
    defer testing.allocator.free(orig_all);
    const work_all = try testing.allocator.alloc(u8, rs.max_n * 256);
    defer testing.allocator.free(work_all);

    var prng = std.Random.DefaultPrng.init(0xB971_5732_0064);
    const rand = prng.random();

    for (1..rs.max_k + 1) |k_usize| {
        const k: u32 = @intCast(k_usize);
        const r: u32 = profile.Profile.parity_parts(k);
        const n: u32 = k + r;
        const sb: u32 = sizes[(k_usize - 1) % sizes.len];
        const src_len = @as(usize, k) * sb;
        const total_len = @as(usize, n) * sb;
        const orig = orig_all[0..total_len];
        const work = work_all[0..total_len];
        rand.bytes(orig[0..src_len]);

        try ws.encode(k, n, sb, orig[0..src_len], orig[src_len..]);
        try ws.verify(k, n, sb, orig[0..src_len], orig[src_len..]);

        // Pattern 1: erase `r` highest-index source shards (max erasures).
        var present = [_]bool{true} ** rs.max_n;
        for (k - r..k) |s| present[s] = false;
        try erase_and_check(ws, k, n, sb, orig, work, present[0..n]);

        // Pattern 2: all sources present, all parities missing.
        @memset(present[0..k], true);
        @memset(present[k..n], false);
        try erase_and_check(ws, k, n, sb, orig, work, present[0..n]);

        // Pattern 3: seeded random erasure of exactly `r` shards (mixed sources + parities).
        @memset(present[0..n], true);
        var order: [rs.max_n]u32 = undefined;
        for (0..n) |i| order[i] = @intCast(i);
        rand.shuffle(u32, order[0..n]);
        for (0..r) |i| present[order[i]] = false;
        try erase_and_check(ws, k, n, sb, orig, work, present[0..n]);

        // Pattern 4: k + 1 present shards (when r >= 2) with 1-bit corruption detection.
        if (r >= 2) {
            @memset(present[0..n], true);
            for (0..r - 1) |i| present[order[i]] = false;
            const victim = order[r];
            try check_single_bit_corruption(
                ws,
                k,
                n,
                sb,
                orig,
                work,
                present[0..n],
                victim,
                sb - 1,
            );
        }
    }
}

test "W2 boundary sizes (S_MIN=4096, 2MB block S=31296, S_MAX=65536) at max k=64 n=86" {
    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    const k: u32 = 64;
    const n: u32 = 86;
    const shard_sizes = [_]u32{ profile.w2_s_min, 31_296, profile.w2_s_max };

    const orig_max = try testing.allocator.alloc(u8, n * profile.w2_s_max);
    defer testing.allocator.free(orig_max);
    const work_max = try testing.allocator.alloc(u8, n * profile.w2_s_max);
    defer testing.allocator.free(work_max);

    var prng = std.Random.DefaultPrng.init(0x57A8_6553_6086);
    const rand = prng.random();

    for (shard_sizes) |sb| {
        const src_len = @as(usize, k) * sb;
        const total_len = @as(usize, n) * sb;
        const orig = orig_max[0..total_len];
        const work = work_max[0..total_len];
        rand.bytes(orig[0..src_len]);

        try ws.encode(k, n, sb, orig[0..src_len], orig[src_len..]);
        try ws.verify(k, n, sb, orig[0..src_len], orig[src_len..]);

        // Worst-case 22 missing sources spread across both 32-shard chunks.
        var present = [_]bool{true} ** n;
        for (0..22) |i| present[i * 3] = false;
        try erase_and_check(ws, k, n, sb, orig, work, &present);

        // Detect 1-bit flip in the last byte of an extra present parity shard.
        present[0] = true; // 21 missing sources, 22 present parities => 1 extra parity check.
        try check_single_bit_corruption(ws, k, n, sb, orig, work, &present, n - 1, sb - 1);
    }
}

test "limits, invalid parameters, buffer mismatches, and fail-closed corruption" {
    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    var buf: [16 * 64]u8 = [_]u8{0} ** (16 * 64);
    var present = [_]bool{true} ** 16;

    // Invalid (k, n) combinations.
    try testing.expectError(error.InvalidParams, ws.encode(0, 2, 64, buf[0..0], buf[0..128]));
    try testing.expectError(error.InvalidParams, ws.encode(65, 86, 64, &buf, &buf));
    try testing.expectError(error.InvalidParams, ws.encode(4, 4, 64, &buf, &buf));
    try testing.expectError(error.InvalidParams, ws.encode(4, 3, 64, &buf, &buf));
    try testing.expectError(error.InvalidParams, ws.encode(64, 87, 64, &buf, &buf));
    try testing.expectError(error.InvalidParams, ws.encode(60, 83, 64, &buf, &buf));
    try testing.expectError(error.InvalidParams, ws.encode(2, 5, 64, &buf, &buf));

    // Invalid shard_bytes: 0, odd, > max_shard_bytes.
    for ([_]u32{ 0, 1, 3, 63, 65, rs.max_shard_bytes + 2 }) |bad_sb| {
        try testing.expectError(error.InvalidShardBytes, ws.encode(4, 6, bad_sb, &buf, &buf));
        try testing.expectError(error.InvalidShardBytes, ws.verify(4, 6, bad_sb, &buf, &buf));
        try testing.expectError(
            error.InvalidShardBytes,
            ws.restore(4, 6, bad_sb, &buf, present[0..6]),
        );
    }

    // Buffer length mismatches.
    try testing.expectError(
        error.BufferLengthMismatch,
        ws.encode(4, 6, 64, buf[0..255], buf[0..128]),
    );
    try testing.expectError(
        error.BufferLengthMismatch,
        ws.encode(4, 6, 64, buf[0..256], buf[0..127]),
    );
    try testing.expectError(
        error.BufferLengthMismatch,
        ws.restore(4, 6, 64, buf[0..383], present[0..6]),
    );
    try testing.expectError(
        error.BufferLengthMismatch,
        ws.restore(4, 6, 64, buf[0..384], present[0..5]),
    );

    // NotEnoughShards: 3 of 4 present (0..3 -> 3 present < k=4).
    const sb: u32 = 70;
    var orig: [7 * sb]u8 = undefined;
    for (0..5 * sb) |i| orig[i] = @truncate((i * 19 + 7) ^ (i >> 2));
    try ws.encode(5, 7, sb, orig[0 .. 5 * sb], orig[5 * sb ..]);

    var work = orig;
    var p7 = [_]bool{ false, false, false, true, true, true, true };
    try testing.expectError(error.NotEnoughShards, ws.restore(5, 7, sb, &work, &p7));
    try testing.expectEqualSlices(u8, orig[3 * sb ..], work[3 * sb ..]);

    // Tail-byte corruption on source and parity (k=5, n=7, 1 missing source + 2 present parities).
    p7 = [_]bool{ false, true, true, true, true, true, true };
    try check_single_bit_corruption(ws, 5, 7, sb, &orig, &work, &p7, 1, 69); // present source tail
    try check_single_bit_corruption(ws, 5, 7, sb, &orig, &work, &p7, 5, 65); // used parity tail
    try check_single_bit_corruption(ws, 5, 7, sb, &orig, &work, &p7, 6, 68); // extra parity tail

    // All sources present + corrupted parity.
    p7 = [_]bool{ true, true, true, true, true, true, false };
    try check_single_bit_corruption(ws, 5, 7, sb, &orig, &work, &p7, 5, 0);
}

test "even tail-block layout equivalence with 64-byte blocks and max 22x22 inversion" {
    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    var prng = std.Random.DefaultPrng.init(0x7A11_B10C_0022);
    const rand = prng.random();

    // Verify tail layout for every even tail length 2..62 matches reed-solomon-simd lanes.
    const k: u32 = 7;
    const n: u32 = 10;
    const r: u32 = n - k;
    var full_src: [k * 128]u8 = undefined;
    var full_par: [r * 128]u8 = undefined;
    var tail_src: [k * 128]u8 = undefined;
    var tail_par: [r * 128]u8 = undefined;

    for (1..32) |t| {
        const sb: u32 = @intCast(64 + 2 * t);
        @memset(&full_src, 0);
        for (0..k) |s| {
            const dst_s = tail_src[s * sb .. (s + 1) * sb];
            rand.bytes(dst_s);
            const f_s = full_src[s * 128 .. (s + 1) * 128];
            @memcpy(f_s[0..64], dst_s[0..64]);
            @memcpy(f_s[64 .. 64 + t], dst_s[64 .. 64 + t]);
            @memcpy(f_s[96 .. 96 + t], dst_s[64 + t .. 64 + 2 * t]);
        }
        try ws.encode(k, n, 128, &full_src, &full_par);
        try ws.encode(k, n, sb, tail_src[0 .. k * sb], tail_par[0 .. r * sb]);
        for (0..r) |p| {
            const f_p = full_par[p * 128 .. (p + 1) * 128];
            const t_p = tail_par[p * sb .. (p + 1) * sb];
            try testing.expectEqualSlices(u8, f_p[0..64], t_p[0..64]);
            try testing.expectEqualSlices(u8, f_p[64 .. 64 + t], t_p[64 .. 64 + t]);
            try testing.expectEqualSlices(u8, f_p[96 .. 96 + t], t_p[64 + t .. 64 + 2 * t]);
        }
    }

    // Max 22x22 inversion with ZERO source shards present (k=22, n=44), plus cache switching.
    const k22: u32 = 22;
    const n44: u32 = 44;
    const sb22: u32 = 130;
    const orig = try testing.allocator.alloc(u8, n44 * sb22);
    defer testing.allocator.free(orig);
    const work = try testing.allocator.alloc(u8, n44 * sb22);
    defer testing.allocator.free(work);
    rand.bytes(orig[0 .. k22 * sb22]);
    try ws.encode(k22, n44, sb22, orig[0 .. k22 * sb22], orig[k22 * sb22 ..]);
    var present = [_]bool{false} ** k22 ++ [_]bool{true} ** k22;
    try erase_and_check(ws, k22, n44, sb22, orig, work, &present);

    // Switch (k, r) on the same Workspace to verify generator cache invalidation.
    const orig2 = orig[0 .. 30 * sb22];
    const work2 = work[0 .. 30 * sb22];
    rand.bytes(orig2[0 .. 22 * sb22]);
    try ws.encode(22, 30, sb22, orig2[0 .. 22 * sb22], orig2[22 * sb22 ..]);
    var p30 = [_]bool{true} ** 30;
    for (0..8) |i| p30[i] = false;
    try erase_and_check(ws, 22, 30, sb22, orig2, work2, &p30);
}

test "real Mainnet fixtures/nu7.zref block bodies under canonical W2 striping" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const ws = try testing.allocator.create(rs.Workspace);
    defer testing.allocator.destroy(ws);
    ws.init();

    var ref = try reference.Reader.init(data);
    var checked_blocks: u32 = 0;
    var checked_txs: u32 = 0;
    var max_k_seen: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try ref.next();
        const extracted = try extract_non_coinbase_body(rec.bytes);
        if (extracted.tx_count <= 1) continue;
        const coding = try profile.derive(extracted.body.len, extracted.tx_count);
        try coding.validate();
        try testing.expectEqual(@as(u32, 1), coding.stripes);
        max_k_seen = @max(max_k_seen, coding.k);

        const sb: usize = coding.part_bytes;
        const src_len = @as(usize, coding.k) * sb;
        const total_len = @as(usize, coding.n) * sb;
        const orig = try testing.allocator.alloc(u8, total_len);
        defer testing.allocator.free(orig);
        const work = try testing.allocator.alloc(u8, total_len);
        defer testing.allocator.free(work);

        @memcpy(orig[0..extracted.body.len], extracted.body);
        @memset(orig[extracted.body.len..src_len], 0);

        try ws.encode(coding.k, coding.n, coding.part_bytes, orig[0..src_len], orig[src_len..]);
        try ws.verify(coding.k, coding.n, coding.part_bytes, orig[0..src_len], orig[src_len..]);

        // Erase maximum `n - k` source shards, restore, and verify every transaction's IDs.
        const r = coding.n - coding.k;
        var present = [_]bool{true} ** rs.max_n;
        for (0..r) |i| present[i] = false;
        try erase_and_check(
            ws,
            coding.k,
            coding.n,
            coding.part_bytes,
            orig,
            work,
            present[0..coding.n],
        );
        try verify_body_txs_match(
            extracted.body,
            work[0..extracted.body.len],
            extracted.tx_count - 1,
        );

        // Corrupt 1 byte inside a real transaction payload when > k shards are present.
        if (checked_blocks < 16 or coding.k == max_k_seen) {
            present[0] = true;
            try check_single_bit_corruption(
                ws,
                coding.k,
                coding.n,
                coding.part_bytes,
                orig,
                work,
                present[0..coding.n],
                0,
                0,
            );
        }
        checked_blocks += 1;
        checked_txs += extracted.tx_count - 1;
    }

    try testing.expect(checked_blocks >= 100);
    try testing.expect(checked_txs >= 500);
    try testing.expect(max_k_seen >= 10);
}
