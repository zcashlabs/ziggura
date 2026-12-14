//! Difficulty for display only. Header replies describe that header. Node
//! status describes the next target, just as Zakura's ChainInfo does.
const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../chain/root.zig").rules;
const difficulty = @import("../consensus/root.zig").difficulty;
const pow = @import("../consensus/root.zig").pow;
const headers = @import("../consensus/root.zig").headers;

pub const Error = error{InvalidTarget};

pub fn from_bits(network: rules.Network, bits: u32) Error!f64 {
    const net: difficulty.Network = @enumFromInt(@intFromEnum(network));
    const limit = pow.decode_target(difficulty.pow_limit_bits(net)) catch unreachable;
    const target = pow.decode_target(bits) catch return error.InvalidTarget;
    assert(target != 0 and limit != 0);
    const ratio = compact_value(limit) / compact_value(target);
    assert(std.math.isFinite(ratio) and ratio > 0);
    return ratio;
}

// A nonzero compact target contains at most 23 significant bits. Remove the trailing
// zeroes, convert the significand exactly, then restore the exponent. This also handles
// noncanonical compact encodings after decode_target has truncated the low bytes.
// LLVM cannot lower a direct u256 to f64 conversion on all supported targets.
fn compact_value(target: u256) f64 {
    assert(target != 0);
    const shift: u8 = @intCast(@ctz(target));
    const significand: u32 = @intCast(target >> shift);
    assert(significand <= 0x007f_ffff);
    assert((@as(u256, significand) << shift) == target);
    return std.math.ldexp(@as(f64, @floatFromInt(significand)), shift);
}

// Offline callers can omit the clock. In that case use the tip time, clamped
// to the same template interval. Only Testnet's long-gap rule uses this time.
pub fn next(chain: *const headers.Chain, now: ?u32) Error!f64 {
    if (chain.count == 0 or chain.count > chain.samples.len) return error.InvalidTarget;
    const height = chain.next_height() catch return error.InvalidTarget;
    const net: difficulty.Network = @enumFromInt(@intFromEnum(chain.network));
    const history = chain.samples[0..chain.count];
    _ = pow.decode_target(history[0].bits) catch return error.InvalidTarget;
    const median = difficulty.median_time_past(height, history) catch return error.InvalidTarget;
    if (median == std.math.maxInt(u32)) return error.InvalidTarget;
    const ceiling = median +| difficulty.max_time_since_median_seconds;
    const time = std.math.clamp(now orelse history[0].time, median + 1, ceiling);
    assert(time > median and time <= ceiling);
    const bits = difficulty.expected_bits(net, height, time, history) catch
        return error.InvalidTarget;
    assert(bits != 0);
    return from_bits(chain.network, bits);
}

test "RPC Testnet next difficulty uses the candidate time and height" {
    const t = std.testing;
    var chain = try headers.Chain.init(.testnet);
    const tip = 1_800_000_000;
    const normal = 0x1e07_ffff;
    for ([_]u32{
        difficulty.testnet_min_difficulty_start_height,
        difficulty.testnet_blossom_activation_height,
        difficulty.testnet_nu7_activation_height,
    }, [_]u32{ 900, 450, 450 }) |height, gap| {
        chain.height = height - 1;
        chain.count = difficulty.need_history;
        const spacing = difficulty.target_spacing(.testnet, height);
        for (&chain.samples, 0..) |*sample, i| {
            sample.* = .{ .bits = normal, .time = tip - @as(u32, @intCast(i)) * spacing };
        }
        const standard = try next(&chain, null);
        try t.expect(standard > 1);
        try t.expectEqual(standard, try next(&chain, tip + gap));
        try t.expectEqual(@as(f64, 1), try next(&chain, tip + gap + 1));
        try t.expectEqual(@as(f64, 1), try next(&chain, std.math.maxInt(u32)));
        // A far-ahead tip can put the gap outside the template's legal interval.
        chain.samples[0].time += difficulty.max_time_since_median_seconds;
        try t.expectEqual(standard, try next(&chain, std.math.maxInt(u32)));
    }
}

test "RPC next target handles partial history, time overflow and a harder Regtest tip" {
    const t = std.testing;
    var chain = try headers.Chain.init(.mainnet);
    try t.expectEqual(@as(f64, 1), try next(&chain, 0));
    chain.height = 600;
    try t.expectError(error.InvalidTarget, next(&chain, 0));
    chain.height = 0;
    chain.samples[0].time = std.math.maxInt(u32);
    try t.expectError(error.InvalidTarget, next(&chain, 0));
    chain.count = 0;
    try t.expectError(error.InvalidTarget, next(&chain, null));
    chain.count = chain.samples.len + 1;
    try t.expectError(error.InvalidTarget, next(&chain, 0));
    chain = try headers.Chain.init(.regtest);
    chain.samples[0].bits = 0x1f07_ffff;
    try t.expect(try from_bits(.regtest, chain.samples[0].bits) > 1);
    try t.expectEqual(@as(f64, 1), try next(&chain, null));
    chain.height = std.math.maxInt(u32);
    try t.expectError(error.InvalidTarget, next(&chain, null));
}

test "RPC compact targets keep all significant bits across the full exponent range" {
    const t = std.testing;
    const cases = [_]struct { bits: u32, value: f64 }{
        .{ .bits = 0x0101_ffff, .value = 1 },
        .{ .bits = 0x0201_23ff, .value = 0x123 },
        .{ .bits = 0x037f_ffff, .value = 0x7f_ffff },
        .{ .bits = 0x0401_0000, .value = 0x1.0p24 },
        .{ .bits = 0x1f07_ffff, .value = 0x7_ffff * 0x1.0p224 },
        .{ .bits = 0x2100_ffff, .value = 0xffff * 0x1.0p240 },
        .{ .bits = 0x2200_0080, .value = 0x1.0p255 },
        .{ .bits = 0x2200_00ff, .value = 0xff * 0x1.0p248 },
    };
    for (cases) |case| {
        const target = try pow.decode_target(case.bits);
        try t.expectEqual(case.value, compact_value(target));
        const main_limit: f64 = 0x7_ffff * 0x1.0p224;
        try t.expectEqual(main_limit / case.value, try from_bits(.mainnet, case.bits));
    }
    try t.expectError(error.InvalidTarget, from_bits(.mainnet, 0));
    try t.expectError(error.InvalidTarget, from_bits(.mainnet, 0x2200_0100));
}
