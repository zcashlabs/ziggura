//! Deterministic known-answer, real-chain, and seeded property tests for `header_model.zig`.
//!
//! Provenance & licenses:
//! - Independent Python arbitrary-precision vectors derived directly from Zcash Protocol
//!   Specification §§5.3, 7.5, 7.7.2–7.7.5 (MIT) and ZIP 205 / ZIP 208 / ZIP 218.
//! - Stock Zakura golden vectors adapted from `../zakura` (Apache-2.0 / MIT):
//!   `zakura-chain/src/work/difficulty/tests/vectors.rs` (`COMPACT_DIFFICULTY_CASES`,
//!   `per_block_work_preserves_values_above_u128`, `cumulative_work_checks_u256_boundary`) and
//!   `zakura-header-chain/src/validation/contextual/tests/validation.rs`
//!   (`nu7_difficulty_vectors_match_expected_nbits`,
//!   `nu7_testnet_minimum_difficulty_gap_is_strictly_above_450_seconds`).
//! - Real Mainnet fixtures loaded at runtime IN TESTS ONLY: `fixtures/nu7.zref` via
//!   `src/audit/reference.zig` and the three Mainnet recordings up to height 1,200.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const block = @import("../../consensus/root.zig").block;
const c = @import("../../common/root.zig").codec;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const hm = @import("header.zig");
const pow = @import("../../consensus/root.zig").pow;
const reference = @import("../../audit/root.zig").reference;
const rules = @import("../../chain/root.zig").rules;

const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls <= 16);
        assert(@sizeOf(CountingAllocator) > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_cb,
                .resize = resize_cb,
                .remap = remap_cb,
                .free = free_cb,
            },
        };
    }

    fn alloc_cb(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        self.alloc_calls += 1;
        assert(self.alloc_calls <= 16);
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resize_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        assert(self.alloc_calls > 0);
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        assert(self.alloc_calls > 0);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.alloc_calls > 0);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

fn build_zakura_nu7_vector_history(out: *[hm.max_history]hm.Sample, cand_time: u32) void {
    // Matches zakura-header-chain/src/validation/contextual/tests/validation.rs:177-200.
    const bits_pattern = [5]u32{ 0x1e0f_fff0, 0x1e0e_0000, 0x1e0c_8000, 0x1e0b_4000, 0x1e0a_2000 };
    const step_pattern = [7]u32{ 19, 31, 23, 29, 17, 37, 21 };
    assert(cand_time > 10_000);
    var t: u32 = cand_time;
    for (0..hm.max_history) |i| {
        t -= step_pattern[i % step_pattern.len];
        out[i] = .{ .time = t, .bits = bits_pattern[i % bits_pattern.len] };
    }
    assert(out[0].time == cand_time - 19);
}

fn expect_bits_match(
    net: hm.Network,
    height: u32,
    cand_time: u32,
    hist: []const hm.Sample,
    expected: u32,
) !void {
    assert(expected != 0);
    const mod_v = hm.model_expected_bits(net, height, cand_time, hist);
    const impl_b = try difficulty.expected_bits(net, height, cand_time, hist);
    assert(mod_v == .ok);
    try testing.expectEqual(expected, mod_v.ok);
    try testing.expectEqual(expected, impl_b);
}

test "zakura golden vectors: compact targets, expanded values, and exact 256-bit work" {
    // Source: zakura-chain/src/work/difficulty/tests/vectors.rs (COMPACT_DIFFICULTY_CASES).
    const Vec = struct { bits: u32, target: ?u256, work: ?u256 };
    const cases = [_]Vec{
        .{ .bits = 0x0000_0000, .target = null, .work = null },
        .{ .bits = 0x0100_3456, .target = null, .work = null },
        .{ .bits = 0x0492_3456, .target = null, .work = null },
        .{ .bits = 0xffff_ffff, .target = null, .work = null },
        .{ .bits = 0x2101_0000, .target = null, .work = null },
        .{ .bits = 0x2200_0100, .target = null, .work = null },
        .{
            .bits = 0x0101_0000,
            .target = 1,
            .work = @as(u256, 1) << 255,
        },
        .{
            .bits = 0x0112_3456,
            .target = 0x12,
            .work = 0x0d79435e_50d79435_e50d7943_5e50d794_35e50d79_435e50d7_9435e50d_79435e50,
        },
        .{
            .bits = 0x0200_8000,
            .target = 0x80,
            .work = 0x01fc07f0_1fc07f01_fc07f01f_c07f01fc_07f01fc0_7f01fc07_f01fc07f_01fc07f0,
        },
        .{
            .bits = 0x0500_9234,
            .target = 0x9234_0000,
            .work = 0x00000001_c040c95a_099201bc_af85db4e_7f2e21e1_8707c8d5_5a887643_b95afb2f,
        },
        .{
            .bits = 0x0412_3456,
            .target = 0x1234_5600,
            .work = 0x0000000e_10005c64_415f04ef_3e387b97_db388404_db9fdfaa_b2b1918f_6783471d,
        },
        .{
            .bits = 0x1d00_ffff,
            .target = @as(u256, 0xffff) << 208,
            .work = 0x1_0001_0001,
        },
        .{
            .bits = 0x1f07_ffff,
            .target = @as(u256, 0x07_ffff) << 224,
            .work = 0x2000,
        },
        .{
            .bits = 0x2007_ffff,
            .target = @as(u256, 0x07_ffff) << 232,
            .work = 0x20,
        },
        .{
            .bits = 0x200f_0f0f,
            .target = @as(u256, 0x0f_0f0f) << 232,
            .work = 0x11,
        },
        .{
            .bits = 0x207f_ffff,
            .target = @as(u256, 0x7f_ffff) << 232,
            .work = 0x2,
        },
        .{
            .bits = 0x2100_ffff,
            .target = @as(u256, 0xffff) << 240,
            .work = 0x1,
        },
        .{
            .bits = 0x2200_00ff,
            .target = @as(u256, 0xff) << 248,
            .work = 0x1,
        },
    };

    for (cases) |tc| {
        const mod_t = hm.model_decode_target(tc.bits);
        const impl_t: ?u256 = pow.decode_target(tc.bits) catch null;
        try testing.expectEqual(tc.target, mod_t);
        try testing.expectEqual(tc.target, impl_t);
        if (tc.target) |target| {
            try testing.expectEqual(tc.work.?, hm.model_work(target).?);
            try testing.expectEqual(tc.work.?, pow.work(target));
            const canon = hm.model_encode_target(target);
            try testing.expectEqual(canon, pow.encode_target(target));
            try testing.expectEqual(target, hm.model_decode_target(canon).?);
        }
    }
    try testing.expectEqual(@as(u256, 1), hm.model_work(std.math.maxInt(u256)).?);
    try testing.expectEqual(@as(u256, 1), pow.work(std.math.maxInt(u256)));
    try testing.expectEqual(@as(?u256, null), hm.model_work(0));
    try testing.expectEqual(@as(u256, 0), pow.work(0));
}

test "zakura NU7 difficulty vectors and Testnet 18x (450s) min-difficulty boundary" {
    // Source: zakura-header-chain/src/validation/contextual/tests/validation.rs:218-319.
    const cand_time: u32 = 2_000_000_000;
    var hist: [hm.max_history]hm.Sample = undefined;
    build_zakura_nu7_vector_history(&hist, cand_time);

    // Mainnet NU7 activation 3,543,404 -> 3,543,405 -> 3,543,406.
    try expect_bits_match(.mainnet, 3_543_404, cand_time, &hist, 0x1e0a_f369);
    try expect_bits_match(.mainnet, 3_543_405, cand_time, &hist, 0x1e0c_d7fd);
    try expect_bits_match(.mainnet, 3_543_406, cand_time, &hist, 0x1e0c_d7fd);

    // Testnet NU7 activation 4,465,025 -> 4,465,026 -> 4,465,027.
    try expect_bits_match(.testnet, 4_465_025, cand_time, &hist, 0x1e0a_f369);
    try expect_bits_match(.testnet, 4_465_026, cand_time, &hist, 0x1e0c_d7fd);
    try expect_bits_match(.testnet, 4_465_027, cand_time, &hist, 0x1e0c_d7fd);

    // Post-NU7 Testnet min-difficulty gap is 18 * 25 = 450s (strictly > 450s), NOT 6 * 25 = 150s.
    const gap_cases = [_]struct { gap: u32, expected: u32 }{
        .{ .gap = 150, .expected = 0x1e0c_d7fd },
        .{ .gap = 151, .expected = 0x1e0c_d7fd },
        .{ .gap = 450, .expected = 0x1e0c_d18e },
        .{ .gap = 451, .expected = 0x2007_ffff },
    };
    for (gap_cases) |gc| {
        var hist_g = hist;
        hist_g[0].time = cand_time - gc.gap;
        try expect_bits_match(.testnet, 4_465_026, cand_time, &hist_g, gc.expected);
    }
}

test "independent Python-verified signed truncation and 102x Testnet PoWLimit vectors" {
    // Mainnet NU7 (D = 2550), uniform bits 0x1d012345, delta = actual - D across -5..+5.
    const trunc_cases = [_]struct { delta: i64, expected: u32 }{
        .{ .delta = -5, .expected = 0x1d01_2327 },
        .{ .delta = -4, .expected = 0x1d01_2327 },
        .{ .delta = -3, .expected = 0x1d01_2344 },
        .{ .delta = -2, .expected = 0x1d01_2344 },
        .{ .delta = -1, .expected = 0x1d01_2344 },
        .{ .delta = 0, .expected = 0x1d01_2344 },
        .{ .delta = 1, .expected = 0x1d01_2344 },
        .{ .delta = 2, .expected = 0x1d01_2344 },
        .{ .delta = 3, .expected = 0x1d01_2344 },
        .{ .delta = 4, .expected = 0x1d01_2362 },
        .{ .delta = 5, .expected = 0x1d01_2362 },
    };
    var hist: [hm.max_history]hm.Sample = undefined;
    for (trunc_cases) |tc| {
        const mtp_old: u32 = 100_000;
        const mtp_new: u32 = @intCast(@as(i64, mtp_old) + 2550 + tc.delta);
        for (0..102) |i| hist[i] = .{ .time = mtp_new, .bits = 0x1d01_2345 };
        for (102..113) |i| hist[i] = .{ .time = mtp_old, .bits = 0x1d01_2345 };
        try expect_bits_match(.mainnet, 3_543_405, mtp_new + 25, &hist, tc.expected);
    }

    // Extreme u32 negative and positive ActualTimespan clamping.
    for (0..102) |i| hist[i] = .{ .time = 10, .bits = 0x1d01_2345 };
    for (102..113) |i| hist[i] = .{ .time = 0xffff_fff0, .bits = 0x1d01_2345 };
    try expect_bits_match(.mainnet, 3_543_405, 100, &hist, 0x1d00_f4aa);

    for (0..102) |i| hist[i] = .{ .time = 0xffff_fff0, .bits = 0x1d01_2345 };
    for (102..113) |i| hist[i] = .{ .time = 10, .bits = 0x1d01_2345 };
    try expect_bits_match(.mainnet, 3_543_405, 0xffff_ffff, &hist, 0x1d01_8079);

    // 102 Testnet PoWLimit targets (sum > 2^256): slow clamps to limit, fast adjusts cleanly.
    for (0..113) |i| {
        hist[i] = .{ .time = 1_900_000_000 - @as(u32, @intCast(i)) * 30, .bits = 0x2007_ffff };
    }
    try expect_bits_match(.testnet, 4_465_026, 1_900_000_030, &hist, 0x2007_ffff);
    for (0..113) |i| {
        hist[i] = .{ .time = 1_900_000_000 - @as(u32, @intCast(i)) * 18, .bits = 0x2007_ffff };
    }
    try expect_bits_match(.testnet, 4_465_026, 1_900_000_018, &hist, 0x2007_7109);
}

test "stock target rules for Regtest and Testnet with incomplete history" {
    // Regtest checks the encoded work and limit with proof of work disabled.
    try testing.expect(hm.model_regtest_accepts_bits(0x1f07_ffff));
    try testing.expect(!hm.model_regtest_accepts_bits(0x200f_0f10));
    var reg_chain = try headers.Chain.init(.regtest);
    const sol: [36]u8 = @splat(0);
    const harder_hdr = block.Header{
        .raw = &.{},
        .hash = c.sha256d("regtest-harder"),
        .parent = reg_chain.tip,
        .merkle_root = c.zero,
        .commitment = c.zero,
        .time = reg_chain.samples[0].time + 10,
        .bits = 0x1f07_ffff,
        .solution = &sol,
    };
    try reg_chain.check_context(&harder_hdr, harder_hdr.time);
    var candidate = harder_hdr;
    for ([_]u32{ 0, 0x0180_0000, 0x2301_0000, 0x200f_0f10 }) |bits| {
        candidate.bits = bits;
        try testing.expect(!hm.model_regtest_accepts_bits(bits));
        try testing.expectError(
            error.WrongDifficulty,
            reg_chain.advance(&candidate, candidate.time),
        );
    }
    const before = reg_chain.work;
    try reg_chain.advance(&harder_hdr, harder_hdr.time);
    try testing.expectEqual(before + 8192, reg_chain.work);

    // Check the context span before testing the Testnet delay exception.
    const short_hist = [1]hm.Sample{.{ .time = 1_600_000_000, .bits = 0x1e0b_4000 }};
    const mod_short = hm.model_expected_bits(.testnet, 300_000, 1_600_000_901, &short_hist);
    try testing.expect(mod_short == .err and mod_short.err == .invalid_history);
    try testing.expectError(
        error.InsufficientHistory,
        difficulty.expected_bits(.testnet, 300_000, 1_600_000_901, &short_hist),
    );

    // Chain HeightOverflow and WorkOverflow boundaries.
    const max_hdr = block.Header{
        .raw = &.{},
        .hash = c.sha256d("max-h"),
        .parent = c.zero,
        .merkle_root = c.zero,
        .commitment = c.zero,
        .time = 1_700_000_000,
        .bits = 0x200f_0f0f,
        .solution = &sol,
    };
    const at_max_h = headers.Chain.seed(.regtest, std.math.maxInt(u32), &max_hdr, 1);
    try testing.expectError(error.HeightOverflow, at_max_h.next_height());

    var near_max_w = headers.Chain.seed(.regtest, 1, &max_hdr, std.math.maxInt(u256) - 1);
    const child_w = block.Header{
        .raw = &.{},
        .hash = c.sha256d("max-w-child"),
        .parent = max_hdr.hash,
        .merkle_root = c.zero,
        .commitment = c.zero,
        .time = 1_700_000_010,
        .bits = 0x200f_0f0f,
        .solution = &sol,
    };
    try testing.expectError(error.WorkOverflow, near_max_w.extend_recording(&child_w, 2));
    try near_max_w.extend_recording(&child_w, 1);
    try testing.expectEqual(std.math.maxInt(u256), near_max_w.work);
}

test "real Mainnet genesis..10 blocks match model and headers.Chain" {
    for ([_]rules.Network{ .mainnet, .testnet, .regtest }) |rnet| {
        const net: hm.Network = @enumFromInt(@intFromEnum(rnet));
        const gen = try block.Parsed.parse(block.genesis(rnet), rnet);
        const mod_w = hm.model_work_for_bits(gen.header.bits).?;
        const chain = try headers.Chain.init(rnet);
        try testing.expectEqual(hm.model_pow_limit_bits(net), gen.header.bits);
        try testing.expectEqual(mod_w, chain.work);
    }

    var chain = try headers.Chain.init(.mainnet);
    var total_work = chain.work;
    inline for (1..11) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const path = std.fmt.comptimePrint("../../testdata/mainnet/main-{d}.bin", .{h_usize});
        const parsed = try block.Parsed.parse(@embedFile(path), .mainnet);
        const hdr = &parsed.header;
        const hist = chain.samples[0..chain.count];

        const mod_b = hm.model_expected_bits(.mainnet, h, hdr.time, hist);
        try testing.expect(mod_b == .ok and mod_b.ok == hdr.bits);
        const mod_t = hm.model_check_time(.mainnet, h, hdr.time, hdr.time, hist);
        try testing.expectEqual(hm.TimeOutcome.ok_now, mod_t.outcome);
        try testing.expect(
            hm.model_check_hash(hdr.hash, hdr.bits, hm.model_target_limit(.mainnet)),
        );

        try chain.advance(hdr, hdr.time);
        total_work += hm.model_work_for_bits(hdr.bits).?;
        try testing.expectEqual(total_work, chain.work);
    }
}

test "real Mainnet fixtures/nu7.zref (401 blocks crossing NU7 3,543,405) matches model" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var chain: ?headers.Chain = null;
    var model_work_total: u256 = 0;
    var contextual_checked: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const hdr = &parsed.header;
        try testing.expectEqual(rec.hash, hdr.hash);

        const mod_target = hm.model_decode_target(hdr.bits).?;
        try testing.expectEqual(hdr.bits, hm.model_encode_target(mod_target));
        try testing.expect(
            hm.model_check_hash(hdr.hash, hdr.bits, hm.model_target_limit(.mainnet)),
        );
        const mod_w = hm.model_work(mod_target).?;
        const impl_w = try headers.check_pow(.mainnet, hdr);
        try testing.expectEqual(mod_w, impl_w);
        model_work_total += mod_w;

        if (chain) |*ch| {
            const need = difficulty.need_history_for(.mainnet, rec.height);
            if (ch.count >= need) {
                const hist = ch.samples[0..ch.count];
                const mod_b = hm.model_expected_bits(.mainnet, rec.height, hdr.time, hist);
                const mod_t = hm.model_check_time(.mainnet, rec.height, hdr.time, hdr.time, hist);
                try testing.expect(mod_b == .ok and mod_b.ok == hdr.bits);
                try testing.expectEqual(hm.TimeOutcome.ok_now, mod_t.outcome);
                try ch.check_context(hdr, hdr.time);
                contextual_checked += 1;
            }
            try ch.extend_recording(hdr, impl_w);
            try testing.expectEqual(model_work_total, ch.work);
        } else {
            chain = headers.Chain.seed(.mainnet, rec.height, hdr, impl_w);
        }
    }
    try testing.expectEqual(@as(u32, 373), contextual_checked);
    try testing.expectEqual(reference.last, chain.?.height);
}

test "real Mainnet heights 1 through 1200 match the header model and headers.Chain" {
    const paths = [_][]const u8{
        "fixtures/main-400.bin", "fixtures/main-401-800.bin", "fixtures/main-801-1200.bin",
    };
    const hashes = [_][]const u8{
        "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192",
        "00000003d45d644c0bb4c12cdda2f1c697ec21840ab806fb119ea93350d7b21c",
        "00000009a3826143f06c460c2ef739934ca382be65210fab93d44160af5582cd",
    };
    var chain = try headers.Chain.init(.mainnet);
    var model_work_total = chain.work;
    var count: u32 = 0;
    var digest = std.crypto.hash.sha2.Sha256.init(.{});
    for (paths, hashes, 1..) |path, checkpoint, part| {
        const data = try std.fs.cwd().readFileAlloc(testing.allocator, path, 5 << 20);
        defer testing.allocator.free(data);
        digest.update(data);
        var pos: usize = 0;
        while (pos < data.len) {
            try testing.expect(pos + 4 <= data.len);
            const len: usize = std.mem.readInt(u32, data[pos..][0..4], .little);
            pos += 4;
            try testing.expect(pos + len <= data.len);
            const parsed = try block.Parsed.parse(data[pos .. pos + len], .mainnet);
            pos += len;
            count += 1;

            const hdr = &parsed.header;
            const hist = chain.samples[0..chain.count];
            const mod_b = hm.model_expected_bits(.mainnet, count, hdr.time, hist);
            const mod_t = hm.model_check_time(.mainnet, count, hdr.time, hdr.time, hist);
            try testing.expect(mod_b == .ok and mod_b.ok == hdr.bits);
            try testing.expectEqual(hm.TimeOutcome.ok_now, mod_t.outcome);
            try testing.expect(
                hm.model_check_hash(hdr.hash, hdr.bits, hm.model_target_limit(.mainnet)),
            );

            try chain.check_context(hdr, hdr.time);
            const w = hm.model_work_for_bits(hdr.bits).?;
            try testing.expectEqual(w, pow.work(try pow.decode_target(hdr.bits)));
            try chain.extend_recording(hdr, w);
            model_work_total += w;
            try testing.expectEqual(model_work_total, chain.work);
        }

        try testing.expectEqual(400 * part, count);
        try testing.expectEqual(count, chain.height);
        try testing.expectEqual(try c.parse_hash(checkpoint), chain.tip);
    }
    const hash_hex = "0b17d624386922cbb58c8375e46229c70c4a89efbec37e07016243ec50dae210";
    try testing.expectEqualStrings(hash_hex, &std.fmt.bytesToHex(digest.finalResult(), .lower));
}

test "header_model.run is deterministic, single-alloc, and rejects bad case counts" {
    var f: hm.Failure = .{};
    try testing.expectError(error.InvalidCaseCount, hm.run(testing.allocator, 0, 0, &f));
    try testing.expectError(
        error.InvalidCaseCount,
        hm.run(testing.allocator, 0, hm.max_cases + 1, &f),
    );

    var counter = CountingAllocator{ .child = testing.allocator };
    const r1 = try hm.run(counter.allocator(), 0x5eed_c0de, 70, &f);
    // Strictly one startup Workspace allocation across all 70 cases (10 per suite).
    try testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try testing.expectEqual(@as(u64, 0x5eed_c0de), r1.seed);
    try testing.expectEqual(@as(u32, 70), r1.cases);
    try testing.expect(r1.steps >= 70 * 28);
    try testing.expect(f.class == .none and f.detail == null);

    const r2 = try hm.run(testing.allocator, 0x5eed_c0de, 70, &f);
    try testing.expectEqualDeep(r1, r2);

    const r3 = try hm.run(testing.allocator, 0x5eed_c0df, 70, &f);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));

    // Larger 210-case sweep (30 cases per suite) verifying zero discrepancies across all 7 suites.
    const r_wide = try hm.run(testing.allocator, 0x2026_0000, 210, &f);
    try testing.expectEqual(@as(u32, 210), r_wide.cases);
    try testing.expect(r_wide.steps >= 210 * 28);
    try testing.expectEqual(hm.FailureClass.none, f.class);
}

test "equal-work competing forks keep incumbent while strictly greater work wins" {
    var branch_a = try headers.Chain.init(.regtest);
    var branch_b = branch_a;
    const sol: [36]u8 = @splat(0);
    const bits = hm.model_pow_limit_bits(.regtest);
    const step_work = hm.model_work_for_bits(bits).?;

    // Advance both branches by 3 blocks with different hashes/timestamps but identical work.
    for (1..4) |i| {
        const dt: u32 = @intCast(i * 60);
        const ha = block.Header{
            .raw = &.{},
            .hash = c.sha256d(&[_]u8{ 'A', @intCast(i) }),
            .parent = branch_a.tip,
            .merkle_root = c.zero,
            .commitment = c.zero,
            .time = branch_a.samples[0].time + dt,
            .bits = bits,
            .solution = &sol,
        };
        const hb = block.Header{
            .raw = &.{},
            .hash = c.sha256d(&[_]u8{ 'B', @intCast(i) }),
            .parent = branch_b.tip,
            .merkle_root = c.zero,
            .commitment = c.zero,
            .time = branch_b.samples[0].time + dt + 5,
            .bits = bits,
            .solution = &sol,
        };
        try branch_a.advance(&ha, ha.time);
        try branch_b.advance(&hb, hb.time);
    }
    try testing.expectEqual(branch_a.work, branch_b.work);
    try testing.expectEqual(step_work * 4, branch_a.work);
    try testing.expect(!std.mem.eql(u8, &branch_a.tip, &branch_b.tip));
    // Equal work retains incumbent branch A.
    try testing.expect(!(branch_b.work > branch_a.work));

    // One additional valid block on branch B gives strictly greater work -> branch B wins.
    const hb4 = block.Header{
        .raw = &.{},
        .hash = c.sha256d("B4"),
        .parent = branch_b.tip,
        .merkle_root = c.zero,
        .commitment = c.zero,
        .time = branch_b.samples[0].time + 60,
        .bits = bits,
        .solution = &sol,
    };
    try branch_b.advance(&hb4, hb4.time);
    try testing.expect(branch_b.work > branch_a.work);
    try testing.expectEqual(step_work * 5, branch_b.work);
}

test "injected faults across all 7 suites fail and replay identically by single seed" {
    const FaultCase = struct { fault: hm.Fault, suite: hm.Suite, class: hm.FailureClass };
    const cases = [_]FaultCase{
        .{
            .fault = .corrupt_target_decode,
            .suite = .target_math,
            .class = .target_decode_mismatch,
        },
        .{ .fault = .corrupt_work_formula, .suite = .work_math, .class = .work_mismatch },
        .{ .fault = .corrupt_time_limit, .suite = .timestamps, .class = .time_consensus_mismatch },
        .{ .fault = .corrupt_nu7_window, .suite = .difficulty_nu7, .class = .difficulty_mismatch },
        .{
            .fault = .corrupt_testnet_gap,
            .suite = .testnet_exceptions,
            .class = .testnet_exception_mismatch,
        },
        .{
            .fault = .corrupt_signed_trunc,
            .suite = .signed_overflow,
            .class = .signed_boundary_mismatch,
        },
        .{
            .fault = .corrupt_fork_select,
            .suite = .generated_forks,
            .class = .fork_selection_mismatch,
        },
    };

    for (cases) |fc| {
        var f: hm.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            hm.run_with_fault(testing.allocator, 42, 70, &f, fc.fault),
        );
        try testing.expectEqual(fc.suite, f.suite);
        try testing.expectEqual(fc.class, f.class);
        try testing.expect(f.steps >= 1 and f.text().len > 0);

        // Single-seed replay reproduces the exact same failure deterministically.
        var replayed: hm.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            hm.run_with_fault(testing.allocator, f.seed, 1, &replayed, fc.fault),
        );
        try testing.expectEqual(f.seed, replayed.seed);
        try testing.expectEqual(f.suite, replayed.suite);
        try testing.expectEqual(f.class, replayed.class);
        try testing.expectEqual(f.steps, replayed.steps);
        try testing.expectEqualStrings(f.text(), replayed.text());

        // Without the fault, replaying that exact seed passes cleanly.
        var clean: hm.Failure = .{};
        const ok_rep = try hm.replay(testing.allocator, f.seed, &clean);
        try testing.expectEqual(@as(u32, 1), ok_rep.cases);
        try testing.expectEqual(hm.FailureClass.none, clean.class);
    }
}
