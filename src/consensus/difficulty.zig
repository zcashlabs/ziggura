//! Contextual difficulty adjustment and timestamp validation for Zcash headers.
//!
//! Implements Zcash Protocol Specification §5.3, §7.6, §7.7.3, and §7.7.4 together with
//! ZIP 205 (Testnet minimum-difficulty blocks), ZIP 208 (Blossom 75-second spacing),
//! ZIP 218 / ZIP 259 (NU7 25-second spacing and 102-block averaging window), and the
//! local-clock delayed time eligibility check.

const std = @import("std");
const assert = std.debug.assert;
const pow = @import("pow.zig");

pub const Network = enum {
    mainnet,
    testnet,
    regtest,
};

/// Header timestamp and compact target from an ancestor block.
/// History slices are ordered newest-first (`history[0]` is the parent at `height - 1`).
pub const Sample = struct {
    time: u32,
    bits: u32,
};

/// Non-consensus local-clock eligibility for a header whose consensus time rules passed.
pub const TimeEligibility = union(enum) {
    now,
    retry_at: u64,
};

pub const Error = error{
    InsufficientHistory,
    HistoryExceedsHeight,
    InvalidTarget,
    TargetUnderflow,
    GenesisHasNoMedianTime,
    TimeNotGreaterThanMedian,
    TimeExceedsMaxSinceMedian,
};

pub const median_block_span: u32 = 11;
pub const pre_nu7_averaging_window: u32 = 17;
pub const post_nu7_averaging_window: u32 = 102;
pub const pre_nu7_need_history: u32 = pre_nu7_averaging_window + median_block_span;
pub const need_history: u32 = post_nu7_averaging_window + median_block_span;

pub const damping_factor: u32 = 4;
pub const max_adjust_up_percent: u32 = 16;
pub const max_adjust_down_percent: u32 = 32;

pub const pre_blossom_spacing_seconds: u32 = 150;
pub const post_blossom_spacing_seconds: u32 = 75;
pub const post_nu7_spacing_seconds: u32 = 25;

pub const max_time_since_median_seconds: u32 = 90 * 60;
pub const max_future_drift_seconds: u64 = 2 * 60 * 60;

pub const mainnet_blossom_activation_height: u32 = 653_600;
pub const testnet_blossom_activation_height: u32 = 584_000;
pub const mainnet_nu7_activation_height: u32 = 3_543_405;
pub const testnet_nu7_activation_height: u32 = 4_465_026;

pub const testnet_min_difficulty_start_height: u32 = 299_188;
pub const pre_nu7_testnet_min_difficulty_multiplier: u32 = 6;
pub const post_nu7_testnet_min_difficulty_multiplier: u32 = 18;

pub const mainnet_max_time_start_height: u32 = 2;
pub const testnet_max_time_start_height: u32 = 653_606;
pub const regtest_max_time_start_height: u32 = 2;

pub const pow_limit_mainnet: u256 = (@as(u256, 1) << 243) - 1;
pub const pow_limit_testnet: u256 = (@as(u256, 1) << 251) - 1;
pub const pow_limit_regtest: u256 =
    0x0f0f0f0f_0f0f0f0f_0f0f0f0f_0f0f0f0f_0f0f0f0f_0f0f0f0f_0f0f0f0f_0f0f0f0f;

pub const pow_limit_bits_mainnet: u32 = 0x1f07_ffff;
pub const pow_limit_bits_testnet: u32 = 0x2007_ffff;
pub const pow_limit_bits_regtest: u32 = 0x200f_0f0f;

const compact_sign_bit: u32 = 0x0080_0000;

comptime {
    // Verify history spans and activation ordering invariants at compile time.
    assert(pre_nu7_need_history == 28);
    assert(need_history == 113);
    assert(pre_nu7_averaging_window >= median_block_span);
    assert(post_nu7_averaging_window > pre_nu7_averaging_window);
    assert(mainnet_blossom_activation_height < mainnet_nu7_activation_height);
    assert(testnet_min_difficulty_start_height < testnet_blossom_activation_height);
    assert(testnet_blossom_activation_height < testnet_max_time_start_height);
    assert(testnet_max_time_start_height < testnet_nu7_activation_height);
    assert(mainnet_nu7_activation_height > need_history);
    assert(testnet_nu7_activation_height > need_history);

    // Verify exact timespan bounds across pre-Blossom, Blossom, and NU7 schedules.
    assert(@divExact(pre_nu7_averaging_window * pre_blossom_spacing_seconds * 84, 100) == 2142);
    assert(@divExact(pre_nu7_averaging_window * pre_blossom_spacing_seconds * 132, 100) == 3366);
    assert(@divExact(pre_nu7_averaging_window * post_blossom_spacing_seconds * 84, 100) == 1071);
    assert(@divExact(pre_nu7_averaging_window * post_blossom_spacing_seconds * 132, 100) == 1683);
    assert(@divExact(post_nu7_averaging_window * post_nu7_spacing_seconds * 84, 100) == 2142);
    assert(@divExact(post_nu7_averaging_window * post_nu7_spacing_seconds * 132, 100) == 3366);

    // Verify compact PoW limit encodings and wide-accumulator headroom.
    assert(encode_target(pow_limit_mainnet) == pow_limit_bits_mainnet);
    assert(encode_target(pow_limit_testnet) == pow_limit_bits_testnet);
    assert(encode_target(pow_limit_regtest) == pow_limit_bits_regtest);
    assert(
        @as(u320, post_nu7_averaging_window) * @as(u320, std.math.maxInt(u256)) <
            std.math.maxInt(u320),
    );
}

/// Returns the expanded `PoWLimit` target for `network`.
pub fn pow_limit(network: Network) u256 {
    const limit: u256 = switch (network) {
        .mainnet => pow_limit_mainnet,
        .testnet => pow_limit_testnet,
        .regtest => pow_limit_regtest,
    };
    assert(limit > 0);
    assert(limit < std.math.maxInt(u256));
    return limit;
}

/// Returns `ToCompact(PoWLimit)` for `network`.
pub fn pow_limit_bits(network: Network) u32 {
    const bits: u32 = switch (network) {
        .mainnet => pow_limit_bits_mainnet,
        .testnet => pow_limit_bits_testnet,
        .regtest => pow_limit_bits_regtest,
    };
    assert(bits != 0);
    assert((bits & compact_sign_bit) == 0);
    return bits;
}

/// Returns the active target block spacing in seconds for `network` at `height`.
pub fn target_spacing(network: Network, height: u32) u32 {
    const spacing: u32 = switch (network) {
        .mainnet => if (height < mainnet_blossom_activation_height)
            pre_blossom_spacing_seconds
        else if (height < mainnet_nu7_activation_height)
            post_blossom_spacing_seconds
        else
            post_nu7_spacing_seconds,
        .testnet => if (height < testnet_blossom_activation_height)
            pre_blossom_spacing_seconds
        else if (height < testnet_nu7_activation_height)
            post_blossom_spacing_seconds
        else
            post_nu7_spacing_seconds,
        // Default Regtest activates Blossom at height 1 and disables PoW retargeting.
        .regtest => if (height == 0) pre_blossom_spacing_seconds else post_blossom_spacing_seconds,
    };
    assert(spacing >= post_nu7_spacing_seconds);
    assert(spacing <= pre_blossom_spacing_seconds);
    return spacing;
}

/// Returns the active DigiShield averaging window in blocks for `network` at `height`.
pub fn averaging_window(network: Network, height: u32) u32 {
    const window: u32 = switch (network) {
        .mainnet => if (height < mainnet_nu7_activation_height)
            pre_nu7_averaging_window
        else
            post_nu7_averaging_window,
        .testnet => if (height < testnet_nu7_activation_height)
            pre_nu7_averaging_window
        else
            post_nu7_averaging_window,
        .regtest => pre_nu7_averaging_window,
    };
    assert(window == pre_nu7_averaging_window or window == post_nu7_averaging_window);
    assert(window >= median_block_span);
    return window;
}

/// Returns the first height at which the `nTime <= MTP + 90 minutes` rule applies.
pub fn max_time_start_height(network: Network) u32 {
    const start: u32 = switch (network) {
        .mainnet => mainnet_max_time_start_height,
        .testnet => testnet_max_time_start_height,
        .regtest => regtest_max_time_start_height,
    };
    assert(start >= 2);
    assert(start <= testnet_max_time_start_height);
    return start;
}

/// Returns the Testnet minimum-difficulty parent-time threshold in seconds, or `null`
/// before height 299,188. A block qualifies only when its timestamp is strictly greater
/// than `parent.time + gap`.
pub fn testnet_min_difficulty_gap(height: u32) ?u32 {
    if (height < testnet_min_difficulty_start_height) {
        return null;
    }

    const spacing = target_spacing(.testnet, height);
    const multiplier: u32 = if (height < testnet_nu7_activation_height)
        pre_nu7_testnet_min_difficulty_multiplier
    else
        post_nu7_testnet_min_difficulty_multiplier;

    const gap: u32 = spacing * multiplier;
    assert(gap == 450 or gap == 900);
    assert(gap > spacing);
    return gap;
}

/// Returns the number of newest-first ancestor samples needed to validate both
/// difficulty and timestamp rules for a candidate header at `(network, height)`.
pub fn need_history_for(network: Network, height: u32) u32 {
    if (height == 0) {
        return 0;
    }

    if (network == .regtest) {
        const needed = @min(height, median_block_span);
        assert(needed >= 1);
        assert(needed <= median_block_span);
        return needed;
    }

    const window = averaging_window(network, height);
    const needed: u32 = if (height <= window)
        @min(height, median_block_span)
    else
        @min(height, window + median_block_span);

    assert(needed <= height);
    assert(needed <= need_history);
    return needed;
}

/// Computes the expected compact target `nBits` for a candidate block at `height`
/// with header timestamp `time`, given newest-first ancestor `history`.
pub fn expected_bits(
    network: Network,
    height: u32,
    time: u32,
    history: []const Sample,
) Error!u32 {
    if (history.len > height) {
        return error.HistoryExceedsHeight;
    }

    if (network == .regtest) {
        return pow_limit_bits(.regtest);
    }

    const window = averaging_window(network, height);
    if (height <= window) {
        return pow_limit_bits(network);
    }

    const old_span: u32 = @min(height - window, median_block_span);
    const required: u32 = window + old_span;
    assert(old_span >= 1);
    assert(required <= need_history);
    if (history.len < required) {
        return error.InsufficientHistory;
    }

    // A long gap alone cannot make an incomplete ancestor context usable.
    if (network == .testnet and height >= testnet_min_difficulty_start_height and
        is_testnet_min_difficulty(height, time, history[0].time))
    {
        return pow_limit_bits(.testnet);
    }

    const mtp_new = median_sample_time(history[0..median_block_span]);
    const mtp_old = median_sample_time(history[window .. window + old_span]);
    const bounded_seconds = bounded_timespan_seconds(network, height, mtp_new, mtp_old);
    const target = try adjust_target(network, height, history[0..window], bounded_seconds);
    const bits = encode_target(target);
    const round_trip = decode_target(bits) catch unreachable;

    assert(bits != 0);
    assert((bits & compact_sign_bit) == 0);
    assert(round_trip <= target);
    assert(round_trip <= pow_limit(network));
    return bits;
}

/// Validates deterministic consensus timestamp rules and then evaluates local-clock
/// delayed eligibility (2-hour future drift limit). Consensus failures are returned
/// immediately as errors even when the header timestamp is also far in the future.
pub fn check_time(
    network: Network,
    height: u32,
    time: u32,
    now: u64,
    history: []const Sample,
) Error!TimeEligibility {
    try check_consensus_time(network, height, time, history);
    const eligibility = time_eligibility(time, now);

    switch (eligibility) {
        .now => assert(@as(u64, time) <= now +| max_future_drift_seconds),
        .retry_at => |retry_time| assert(retry_time > now),
    }
    return eligibility;
}

/// Validates deterministic consensus timestamp rules for a candidate header at `height`:
/// strictly greater than median-time-past (`height >= 1`), and at most `MTP + 90 minutes`
/// once the post-activation upper-bound rule is active for `network`.
pub fn check_consensus_time(
    network: Network,
    height: u32,
    time: u32,
    history: []const Sample,
) Error!void {
    if (history.len > height) {
        return error.HistoryExceedsHeight;
    }

    if (height == 0) {
        return;
    }

    const mtp = try median_time_past(height, history);
    if (time <= mtp) {
        return error.TimeNotGreaterThanMedian;
    }

    const upper_start = max_time_start_height(network);
    if (height >= upper_start) {
        const max_allowed: u64 = @as(u64, mtp) + @as(u64, max_time_since_median_seconds);
        if (@as(u64, time) > max_allowed) {
            return error.TimeExceedsMaxSinceMedian;
        }
        assert(@as(u64, time) <= max_allowed);
    }

    assert(time > mtp);
}

/// Evaluates the non-consensus 2-hour future-drift rule against local clock `now`.
/// A block with `block_time > now + 7200` is not consensus-invalid and becomes eligible
/// at `block_time - 7200`.
pub fn time_eligibility(block_time: u32, now: u64) TimeEligibility {
    const max_allowed: u64 = now +| max_future_drift_seconds;
    if (@as(u64, block_time) <= max_allowed) {
        return .now;
    }

    assert(@as(u64, block_time) > max_future_drift_seconds);
    const retry_time: u64 = @as(u64, block_time) - max_future_drift_seconds;
    assert(retry_time > now);
    assert(@as(u64, block_time) == retry_time + max_future_drift_seconds);
    return .{ .retry_at = retry_time };
}

/// Computes the median-time-past for a candidate block at `height >= 1`.
/// For short histories (`height < 11`), uses all `height` ancestors and picks the upper
/// middle element (`sorted[count / 2]`) on even lengths per Zcash specification §7.7.3.
pub fn median_time_past(height: u32, history: []const Sample) Error!u32 {
    if (history.len > height) {
        return error.HistoryExceedsHeight;
    }

    if (height == 0) {
        return error.GenesisHasNoMedianTime;
    }

    const span: u32 = @min(height, median_block_span);
    assert(span >= 1);
    assert(span <= median_block_span);
    if (history.len < span) {
        return error.InsufficientHistory;
    }

    return median_sample_time(history[0..span]);
}

fn is_testnet_min_difficulty(height: u32, time: u32, parent_time: u32) bool {
    assert(height >= testnet_min_difficulty_start_height);
    const gap = testnet_min_difficulty_gap(height).?;
    assert(gap == 450 or gap == 900);

    const delta_seconds: i64 = @as(i64, time) - @as(i64, parent_time);
    return delta_seconds > @as(i64, gap);
}

fn median_sample_time(samples: []const Sample) u32 {
    assert(samples.len >= 1);
    assert(samples.len <= median_block_span);

    var sorted: [median_block_span]u32 = undefined;
    const count: u32 = @intCast(samples.len);

    var index: u32 = 0;
    while (index < count) : (index += 1) {
        const value = samples[index].time;
        var pos: u32 = index;
        while (pos > 0 and sorted[pos - 1] > value) : (pos -= 1) {
            sorted[pos] = sorted[pos - 1];
        }
        sorted[pos] = value;
    }

    var check_index: u32 = 1;
    while (check_index < count) : (check_index += 1) {
        assert(sorted[check_index - 1] <= sorted[check_index]);
    }

    const middle: u32 = @divFloor(count, 2);
    assert(middle < count);
    return sorted[middle];
}

fn bounded_timespan_seconds(network: Network, height: u32, mtp_new: u32, mtp_old: u32) u32 {
    assert(network != .regtest);

    const window: u32 = averaging_window(network, height);
    const spacing: u32 = target_spacing(network, height);
    const averaging_timespan: u32 = window * spacing;
    const timespan_min: u32 = @divExact(averaging_timespan * (100 - max_adjust_up_percent), 100);
    const timespan_max: u32 = @divExact(averaging_timespan * (100 + max_adjust_down_percent), 100);
    assert(timespan_min < averaging_timespan);
    assert(averaging_timespan < timespan_max);

    const target_span_signed: i64 = @as(i64, averaging_timespan);
    const actual_signed: i64 = @as(i64, mtp_new) - @as(i64, mtp_old);
    const damped_signed: i64 = target_span_signed +
        @divTrunc(actual_signed - target_span_signed, @as(i64, damping_factor));
    const clamped_signed: i64 = std.math.clamp(
        damped_signed,
        @as(i64, timespan_min),
        @as(i64, timespan_max),
    );

    const bounded: u32 = @intCast(clamped_signed);
    assert(bounded >= timespan_min);
    assert(bounded <= timespan_max);
    return bounded;
}

fn adjust_target(
    network: Network,
    height: u32,
    window_samples: []const Sample,
    bounded_seconds: u32,
) Error!u256 {
    assert(network != .regtest);

    const window: u32 = averaging_window(network, height);
    assert(window_samples.len == window);
    assert(bounded_seconds > 0);

    // Accumulate in u320 because 102 post-NU7 Testnet PoWLimit targets exceed 2^256.
    var target_sum: u320 = 0;
    for (window_samples) |sample| {
        const sample_target = try decode_target(sample.bits);
        target_sum += @as(u320, sample_target);
    }

    const spacing: u32 = target_spacing(network, height);
    const averaging_timespan: u32 = window * spacing;
    const divisor: u320 = @as(u320, window) * @as(u320, averaging_timespan);
    assert(divisor > 0);

    // floor(floor(sum / W) / D) == floor(sum / (W * D)) for all integers sum >= 0, W, D > 0.
    const unit: u320 = @divFloor(target_sum, divisor);
    const adjusted: u320 = unit * @as(u320, bounded_seconds);
    const limit: u320 = @as(u320, pow_limit(network));
    const clamped: u256 = @intCast(@min(limit, adjusted));

    if (clamped == 0) {
        return error.TargetUnderflow;
    }

    assert(clamped > 0);
    assert(clamped <= pow_limit(network));
    return clamped;
}

fn decode_target(bits: u32) Error!u256 {
    const target = pow.decode_target(bits) catch |err| switch (err) {
        error.ZeroTarget,
        error.NegativeTarget,
        error.TargetOverflow,
        => return error.InvalidTarget,
        else => unreachable,
    };

    assert(target > 0);
    assert((bits & compact_sign_bit) == 0);
    return target;
}

fn encode_target(target: u256) u32 {
    assert(target > 0);

    const compact = pow.encode_target(target);
    assert(compact != 0);
    assert((compact & compact_sign_bit) == 0);
    return compact;
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

fn parse_header_sample(block_bytes: []const u8) Sample {
    assert(block_bytes.len >= 108);
    return .{
        .time = std.mem.readInt(u32, block_bytes[100..104], .little),
        .bits = std.mem.readInt(u32, block_bytes[104..108], .little),
    };
}

test "real mainnet blocks 0..9 difficulty and timestamp rules" {
    const raw_blocks = [10][]const u8{
        @embedFile("../testdata/mainnet/main-0.bin"),
        @embedFile("../testdata/mainnet/main-1.bin"),
        @embedFile("../testdata/mainnet/main-2.bin"),
        @embedFile("../testdata/mainnet/main-3.bin"),
        @embedFile("../testdata/mainnet/main-4.bin"),
        @embedFile("../testdata/mainnet/main-5.bin"),
        @embedFile("../testdata/mainnet/main-6.bin"),
        @embedFile("../testdata/mainnet/main-7.bin"),
        @embedFile("../testdata/mainnet/main-8.bin"),
        @embedFile("../testdata/mainnet/main-9.bin"),
    };

    var samples: [10]Sample = undefined;
    for (raw_blocks, 0..) |bytes, i| {
        samples[i] = parse_header_sample(bytes);
    }

    // Confirm block 1 exceeds MTP + 90m relative to genesis (30,236s gap) yet is valid.
    try testing.expectEqual(@as(u32, 1_477_641_360), samples[0].time);
    try testing.expectEqual(@as(u32, 1_477_671_596), samples[1].time);
    try testing.expect(samples[1].time - samples[0].time > max_time_since_median_seconds);

    var history_buf: [10]Sample = undefined;
    for (0..10) |h_usize| {
        const height: u32 = @intCast(h_usize);
        // Build newest-first history: history[0] = height - 1, ..., history[height-1] = 0.
        for (0..h_usize) |k| {
            history_buf[k] = samples[h_usize - 1 - k];
        }
        const history = history_buf[0..h_usize];
        const block = samples[h_usize];

        const bits = try expected_bits(.mainnet, height, block.time, history);
        try testing.expectEqual(block.bits, bits);
        try testing.expectEqual(pow_limit_bits_mainnet, bits);

        const eligibility = try check_time(
            .mainnet,
            height,
            block.time,
            @as(u64, block.time),
            history,
        );
        try testing.expectEqual(TimeEligibility.now, eligibility);

        if (height >= 1) {
            const mtp = try median_time_past(height, history);
            try testing.expectError(
                error.TimeNotGreaterThanMedian,
                check_consensus_time(.mainnet, height, mtp, history),
            );
            if (height >= mainnet_max_time_start_height) {
                try testing.expectError(
                    error.TimeExceedsMaxSinceMedian,
                    check_consensus_time(
                        .mainnet,
                        height,
                        mtp + max_time_since_median_seconds + 1,
                        history,
                    ),
                );
            }
        }
    }
}

test "median_time_past short histories pick upper middle on even lengths" {
    // Genesis has no MTP.
    try testing.expectError(error.GenesisHasNoMedianTime, median_time_past(0, &.{}));

    // Unsorted timestamps verify sorting and exact index `len / 2` selection.
    const raw = [_]Sample{
        .{ .time = 900, .bits = pow_limit_bits_mainnet },
        .{ .time = 100, .bits = pow_limit_bits_mainnet },
        .{ .time = 500, .bits = pow_limit_bits_mainnet },
        .{ .time = 300, .bits = pow_limit_bits_mainnet },
        .{ .time = 700, .bits = pow_limit_bits_mainnet },
        .{ .time = 200, .bits = pow_limit_bits_mainnet },
        .{ .time = 800, .bits = pow_limit_bits_mainnet },
        .{ .time = 400, .bits = pow_limit_bits_mainnet },
        .{ .time = 600, .bits = pow_limit_bits_mainnet },
        .{ .time = 1000, .bits = pow_limit_bits_mainnet },
        .{ .time = 150, .bits = pow_limit_bits_mainnet },
    };

    const expected_medians = [_]u32{
        900, // len 1: [900] -> [0] = 900
        900, // len 2: [100, 900] -> [1] = 900 (upper middle)
        500, // len 3: [100, 500, 900] -> [1] = 500
        500, // len 4: [100, 300, 500, 900] -> [2] = 500 (upper middle)
        500, // len 5: [100, 300, 500, 700, 900] -> [2] = 500
        500, // len 6: [100, 200, 300, 500, 700, 900] -> [3] = 500 (upper middle)
        500, // len 7: [100, 200, 300, 500, 700, 800, 900] -> [3] = 500
        500, // len 8: [100, 200, 300, 400, 500, 700, 800, 900] -> [4] = 500
        500, // len 9: [100, 200, 300, 400, 500, 600, 700, 800, 900] -> [4] = 500
        600, // len 10: [100..1000] -> [5] = 600 (upper middle)
        500, // len 11: [100, 150, 200..1000] -> [5] = 500
    };

    for (1..12) |len_usize| {
        const len: u32 = @intCast(len_usize);
        const mtp = try median_time_past(len, raw[0..len_usize]);
        try testing.expectEqual(expected_medians[len_usize - 1], mtp);
    }
}

test "known answer vectors: initial window, height 18..28, and truncation" {
    // Height 17 is still inside initial window (h <= 17 -> PoWLimit).
    var hist17: [17]Sample = undefined;
    for (0..17) |i| {
        const offset: u32 = @intCast(16 - i);
        hist17[i] = .{ .time = 1_500_000_000 + offset * 100, .bits = 0x1d00_ffff };
    }
    try testing.expectEqual(
        pow_limit_bits_mainnet,
        try expected_bits(.mainnet, 17, 1_500_002_000, &hist17),
    );

    // V1: Mainnet height 18 (first DigiShield adjustment), 100s spacing, PoWLimit ancestors.
    var hist18: [18]Sample = undefined;
    for (0..18) |i| {
        const h: u32 = @intCast(17 - i);
        hist18[i] = .{ .time = 1_500_000_000 + h * 100, .bits = pow_limit_bits_mainnet };
    }
    try testing.expectEqual(
        @as(u32, 0x1f06_f156),
        try expected_bits(.mainnet, 18, 1_500_001_800, &hist18),
    );

    // V2: Mainnet height 19 (old median length 2 -> picks upper middle 2000, not 1000).
    var hist19: [19]Sample = undefined;
    for (0..19) |i| {
        const h: u32 = @intCast(18 - i);
        const t: u32 = if (h == 0) 1000 else if (h == 1) 2000 else 2000 + (h - 1) * 120;
        hist19[i] = .{ .time = t, .bits = 0x1d00_ffff };
    }
    try testing.expectEqual(
        @as(u32, 0x1d00_e430),
        try expected_bits(.mainnet, 19, 4160, &hist19),
    );

    // Heights 18..28 require exact min(height, 28) history and reject one fewer sample.
    var hist28: [pre_nu7_need_history]Sample = undefined;
    for (0..pre_nu7_need_history) |i| {
        hist28[i] = .{
            .time = 1_600_000_000 - @as(u32, @intCast(i)) * 150,
            .bits = 0x1d00_ffff,
        };
    }
    for (18..29) |h_usize| {
        const h: u32 = @intCast(h_usize);
        try testing.expectEqual(h, need_history_for(.mainnet, h));
        _ = try expected_bits(.mainnet, h, 1_600_000_150, hist28[0..h_usize]);
        try testing.expectError(
            error.InsufficientHistory,
            expected_bits(.mainnet, h, 1_600_000_150, hist28[0 .. h_usize - 1]),
        );
    }

    // V3 / V3b: Truncation toward zero vs floor division on negative (actual - D).
    var hist_trunc: [28]Sample = undefined;
    for (0..17) |i| hist_trunc[i] = .{ .time = 12_547, .bits = 0x1c02_0000 };
    for (17..28) |i| hist_trunc[i] = .{ .time = 10_000, .bits = 0x1c02_0000 };
    try testing.expectEqual(
        @as(u32, 0x1c01_ffff),
        try expected_bits(.mainnet, 100, 12_700, &hist_trunc),
    );

    for (0..17) |i| hist_trunc[i].time = 12_545;
    try testing.expectEqual(
        @as(u32, 0x1c01_ffcc),
        try expected_bits(.mainnet, 100, 12_700, &hist_trunc),
    );
}

test "known answer vectors: Blossom, NU7, timespan clamping, and PoWLimit cap" {
    // V4a / V4b: Mainnet Blossom activation switch at 653,599 -> 653,600.
    var hist_blossom: [28]Sample = undefined;
    for (0..28) |i| {
        hist_blossom[i] = .{
            .time = 1_576_100_989 - @as(u32, @intCast(i)) * 150,
            .bits = 0x1c01_abbb,
        };
    }
    try testing.expectEqual(
        @as(u32, 0x1c01_abba),
        try expected_bits(.mainnet, 653_599, 1_576_101_005, &hist_blossom),
    );
    try testing.expectEqual(
        @as(u32, 0x1c02_1669),
        try expected_bits(.mainnet, 653_600, 1_576_101_005, &hist_blossom),
    );

    // V5a / V5b: Mainnet NU7 activation switch at 3,543,404 -> 3,543,405.
    var hist_nu7: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        hist_nu7[i] = .{
            .time = 1_797_000_000 - @as(u32, @intCast(i)) * 75,
            .bits = 0x1c01_8000,
        };
    }
    try testing.expectEqual(
        @as(u32, 0x1c01_7fff),
        try expected_bits(.mainnet, 3_543_404, 1_797_000_075, &hist_nu7),
    );
    try testing.expectEqual(
        @as(u32, 0x1c01_fae1),
        try expected_bits(.mainnet, 3_543_405, 1_797_000_075, &hist_nu7),
    );
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.mainnet, 3_543_405, 1_797_000_075, hist_nu7[0..pre_nu7_need_history]),
    );

    // V6: Testnet NU7 with 102 PoWLimit blocks (sum > 2^256, verifies u320 accumulator).
    var hist_tnu7: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        hist_tnu7[i] = .{
            .time = 1_800_000_000 - @as(u32, @intCast(i)) * 20,
            .bits = pow_limit_bits_testnet,
        };
    }
    try testing.expectEqual(
        @as(u32, 0x2007_99ff),
        try expected_bits(.testnet, testnet_nu7_activation_height, 1_800_000_020, &hist_tnu7),
    );
}

test "NU7 activation cross-check: Mainnet 3543405 window sensitivity" {
    // Non-uniform 113-sample newest-first history cross-checked against header.py expected().
    var hist: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        const idx: u32 = @intCast(i);
        hist[i] = .{
            .time = 1_800_000_000 - idx * 28 - ((idx * 7) % 13),
            .bits = 0x1c01_4000 + idx * 0x137,
        };
    }

    const pre_h = mainnet_nu7_activation_height - 1;
    const nu7_h = mainnet_nu7_activation_height;
    try testing.expectEqual(@as(u32, 28), need_history_for(.mainnet, pre_h));
    try testing.expectEqual(@as(u32, 113), need_history_for(.mainnet, nu7_h));
    try testing.expectEqual(
        @as(u32, 0x1c01_1641),
        try expected_bits(.mainnet, pre_h, 1_800_000_025, &hist),
    );
    try testing.expectEqual(
        @as(u32, 0x1c01_88b7),
        try expected_bits(.mainnet, nu7_h, 1_800_000_025, &hist),
    );
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.mainnet, nu7_h, 1_800_000_025, hist[0 .. need_history - 1]),
    );

    // Perturbing the 102nd ancestor target affects 3,543,405 but not 3,543,404.
    var hist_p1 = hist;
    hist_p1[101].bits = 0x1c05_0000;
    try testing.expectEqual(
        @as(u32, 0x1c01_1641),
        try expected_bits(.mainnet, pre_h, 1_800_000_025, &hist_p1),
    );
    try testing.expectEqual(
        @as(u32, 0x1c01_912b),
        try expected_bits(.mainnet, nu7_h, 1_800_000_025, &hist_p1),
    );

    // Perturbing the old median window [102..113] affects 3,543,405 but not 3,543,404.
    var hist_p2 = hist;
    for (102..113) |i| hist_p2[i].time -= 400;
    try testing.expectEqual(
        @as(u32, 0x1c01_1641),
        try expected_bits(.mainnet, pre_h, 1_800_000_025, &hist_p2),
    );
    try testing.expectEqual(
        @as(u32, 0x1c01_97ab),
        try expected_bits(.mainnet, nu7_h, 1_800_000_025, &hist_p2),
    );
}

test "NU7 activation cross-check: Testnet 4465026 window and min-difficulty" {
    var hist_t: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        const idx: u32 = @intCast(i);
        hist_t[i] = .{
            .time = 1_810_000_000 - idx * 26 - ((idx * 5) % 11),
            .bits = 0x1f02_0000 + idx * 0x211,
        };
    }

    const t_pre = testnet_nu7_activation_height - 1;
    const t_nu7 = testnet_nu7_activation_height;
    try testing.expectEqual(@as(u32, 28), need_history_for(.testnet, t_pre));
    try testing.expectEqual(@as(u32, 113), need_history_for(.testnet, t_nu7));
    try testing.expectEqual(
        @as(u32, 0x1f01_bbf7),
        try expected_bits(.testnet, t_pre, hist_t[0].time + 25, hist_t[0..pre_nu7_need_history]),
    );
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.testnet, t_nu7, hist_t[0].time + 25, hist_t[0 .. need_history - 1]),
    );
    for (pre_nu7_need_history..need_history) |n| {
        try testing.expectError(
            error.InsufficientHistory,
            expected_bits(.testnet, t_nu7, hist_t[0].time + 451, hist_t[0..n]),
        );
    }
    try testing.expectEqual(
        @as(u32, 0x1f02_6ea3),
        try expected_bits(.testnet, t_nu7, hist_t[0].time + 450, &hist_t),
    );
    try testing.expectEqual(
        pow_limit_bits_testnet,
        try expected_bits(.testnet, t_nu7, hist_t[0].time + 451, &hist_t),
    );
}

test "known answer vectors: timespan clamping and PoWLimit ceiling" {
    // Extreme slow PoWLimit blocks clamp back to PoWLimit without overflow.
    var hist_slow: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        hist_slow[i] = .{
            .time = 1_800_000_000 - @as(u32, @intCast(i)) * 200,
            .bits = pow_limit_bits_mainnet,
        };
    }
    try testing.expectEqual(
        pow_limit_bits_mainnet,
        try expected_bits(.mainnet, mainnet_nu7_activation_height, 1_800_000_100, &hist_slow),
    );

    // Extreme fast and slow timespans clamp to exact protocol bounds (84% and 132% of D).
    try testing.expectEqual(@as(u32, 2142), bounded_timespan_seconds(.mainnet, 100, 1000, 1000));
    try testing.expectEqual(@as(u32, 3366), bounded_timespan_seconds(.mainnet, 100, 100_000, 1000));
    try testing.expectEqual(
        @as(u32, 1071),
        bounded_timespan_seconds(.mainnet, mainnet_blossom_activation_height, 1000, 1000),
    );
    try testing.expectEqual(
        @as(u32, 1683),
        bounded_timespan_seconds(.mainnet, mainnet_blossom_activation_height, 100_000, 1000),
    );
}

test "real testnet minimum-difficulty vectors at ZIP 205 activation" {
    // Real historical Testnet blocks around ZIP 205 activation (299,187 -> 299,188 -> 299,189).
    const block_299187 = Sample{ .time = 1_538_654_401, .bits = 0x1e02_b4d5 };
    const block_299188 = Sample{ .time = 1_538_657_752, .bits = 0x2007_ffff };
    const block_299189 = Sample{ .time = 1_538_658_856, .bits = 0x2007_ffff };

    var hist: [pre_nu7_need_history]Sample = undefined;
    for (0..pre_nu7_need_history) |i| {
        hist[i] = .{
            .time = block_299187.time - @as(u32, @intCast(i)) * 150,
            .bits = block_299187.bits,
        };
    }

    // Height 299,187: rule not yet active even with a 3,351-second gap.
    const bits_299187 = try expected_bits(.testnet, 299_187, block_299187.time + 3351, &hist);
    try testing.expect(bits_299187 != pow_limit_bits_testnet);

    // Height 299,188: real 3,351-second gap triggers PoWLimit (0x2007ffff).
    try testing.expectEqual(
        block_299188.bits,
        try expected_bits(.testnet, 299_188, block_299188.time, &hist),
    );

    // Exact pre-Blossom boundary: 900s does NOT trigger, 901s DOES trigger.
    const at_900 = try expected_bits(.testnet, 299_188, block_299187.time + 900, &hist);
    try testing.expect(at_900 != pow_limit_bits_testnet);
    try testing.expectEqual(
        pow_limit_bits_testnet,
        try expected_bits(.testnet, 299_188, block_299187.time + 901, &hist),
    );

    // Negative delta (block time < parent time) must not underflow or trigger min-difficulty.
    const neg_delta = try expected_bits(.testnet, 299_188, block_299187.time - 10, &hist);
    try testing.expect(neg_delta != pow_limit_bits_testnet);

    // Height 299,189: real 1,104-second gap after 299,188 also triggers PoWLimit.
    hist[0] = block_299188;
    try testing.expectEqual(
        block_299189.bits,
        try expected_bits(.testnet, 299_189, block_299189.time, &hist),
    );
    for (1..pre_nu7_need_history) |n| {
        try testing.expectError(
            error.InsufficientHistory,
            expected_bits(.testnet, 299_189, block_299189.time, hist[0..n]),
        );
    }
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.testnet, testnet_nu7_activation_height, block_299189.time, &hist),
    );
}

test "real testnet minimum-difficulty vectors across Blossom and NU7" {
    // Real Testnet Blossom boundary (583,999 -> 584,000): gap drops from 900s to 450s.
    const block_583999 = Sample{ .time = 1_566_831_713, .bits = 0x1f7f_84ac };
    const block_584000 = Sample{ .time = 1_566_832_871, .bits = 0x2007_ffff };
    var hist: [need_history]Sample = undefined;
    for (0..need_history) |i| {
        hist[i] = .{
            .time = block_583999.time - @as(u32, @intCast(i)) * 75,
            .bits = block_583999.bits,
        };
    }

    // At 583,999: 451s does NOT trigger (gap is still 900s).
    const pre_451 = try expected_bits(
        .testnet,
        583_999,
        block_583999.time + 451,
        hist[0..pre_nu7_need_history],
    );
    try testing.expect(pre_451 != pow_limit_bits_testnet);

    // At 584,000: 450s does NOT trigger, 451s and real 1,158s DO trigger.
    const blossom_450 = try expected_bits(
        .testnet,
        584_000,
        block_583999.time + 450,
        hist[0..pre_nu7_need_history],
    );
    try testing.expect(blossom_450 != pow_limit_bits_testnet);
    try testing.expectEqual(
        pow_limit_bits_testnet,
        try expected_bits(
            .testnet,
            584_000,
            block_583999.time + 451,
            hist[0..pre_nu7_need_history],
        ),
    );
    try testing.expectEqual(
        block_584000.bits,
        try expected_bits(.testnet, 584_000, block_584000.time, hist[0..pre_nu7_need_history]),
    );

    // At Testnet NU7 (4,465,026): threshold stays 450s (18 * 25s).
    const nu7_h = testnet_nu7_activation_height;
    const nu7_450 = try expected_bits(.testnet, nu7_h, block_583999.time + 450, &hist);
    try testing.expect(nu7_450 != pow_limit_bits_testnet);
    try testing.expectEqual(
        pow_limit_bits_testnet,
        try expected_bits(.testnet, nu7_h, block_583999.time + 451, &hist),
    );

    // Mainnet never uses Testnet min-difficulty rule at any height.
    for (0..pre_nu7_need_history) |i| {
        hist[i] = .{ .time = 1_600_000_000 - @as(u32, @intCast(i)) * 75, .bits = 0x1c01_8000 };
    }
    const mainnet_slow = try expected_bits(
        .mainnet,
        700_000,
        1_600_010_000,
        hist[0..pre_nu7_need_history],
    );
    try testing.expect(mainnet_slow != pow_limit_bits_mainnet);
}

test "post-activation time limits and delayed time eligibility" {
    var hist: [median_block_span]Sample = undefined;
    for (0..median_block_span) |i| {
        hist[i] = .{ .time = 1_700_000_000 - @as(u32, @intCast(i)) * 60, .bits = 0x1d00_ffff };
    }
    // Sorted times are [1699999400 .. 1700000000] step 60; median at index 5 is 1,699,999,700.
    const mtp: u32 = 1_699_999_700;
    try testing.expectEqual(mtp, try median_time_past(653_605, &hist));

    // Testnet height 653,605: MTP + 90m rule NOT yet active.
    const far_after_mtp: u32 = mtp + max_time_since_median_seconds + 10_000;
    try check_consensus_time(.testnet, 653_605, far_after_mtp, &hist);

    // Testnet height 653,606: MTP + 90m rule activates; exact boundary passes, +1 fails.
    try check_consensus_time(.testnet, 653_606, mtp + max_time_since_median_seconds, &hist);
    try testing.expectError(
        error.TimeExceedsMaxSinceMedian,
        check_consensus_time(.testnet, 653_606, mtp + max_time_since_median_seconds + 1, &hist),
    );

    // Delayed time eligibility: exact 7200s drift is `.now`, 7201s is `.retry_at`.
    const candidate_time: u32 = mtp + 100;
    const now_exact: u64 = @as(u64, candidate_time) - max_future_drift_seconds;
    try testing.expectEqual(
        TimeEligibility.now,
        try check_time(.mainnet, 100, candidate_time, now_exact, &hist),
    );

    const now_early: u64 = now_exact - 1;
    const delayed = try check_time(.mainnet, 100, candidate_time, now_early, &hist);
    try testing.expectEqual(TimeEligibility{ .retry_at = now_exact }, delayed);

    // Re-checking at `retry_at` must become immediately eligible.
    try testing.expectEqual(
        TimeEligibility.now,
        try check_time(.mainnet, 100, candidate_time, delayed.retry_at, &hist),
    );

    // Consensus failure takes precedence over delayed clock eligibility.
    const bad_future_time: u32 = mtp + max_time_since_median_seconds + 500;
    try testing.expectError(
        error.TimeExceedsMaxSinceMedian,
        check_time(.mainnet, 100, bad_future_time, 0, &hist),
    );

    // Saturating clock boundary near maxInt(u64) and u32 timestamp near maxInt(u32).
    try testing.expectEqual(
        TimeEligibility.now,
        time_eligibility(std.math.maxInt(u32), std.math.maxInt(u64)),
    );
    var high_hist: [median_block_span]Sample = undefined;
    for (0..median_block_span) |i| {
        high_hist[i] = .{
            .time = std.math.maxInt(u32) - 100 - @as(u32, @intCast(i)),
            .bits = pow_limit_bits_mainnet,
        };
    }
    try check_consensus_time(.mainnet, 100, std.math.maxInt(u32), &high_hist);
}

test "Regtest template target and timestamp rules" {
    try testing.expectEqual(pow_limit_bits_regtest, try expected_bits(.regtest, 0, 1000, &.{}));
    try testing.expectEqual(pow_limit_bits_regtest, try expected_bits(.regtest, 100, 1000, &.{}));

    // Regtest height 1 has no MTP + 90m cap; height 2 enforces it.
    const genesis = [_]Sample{.{ .time = 1000, .bits = pow_limit_bits_regtest }};
    try check_consensus_time(.regtest, 1, 1000 + max_time_since_median_seconds + 5000, &genesis);

    const two = [_]Sample{
        .{ .time = 2000, .bits = pow_limit_bits_regtest },
        .{ .time = 1000, .bits = pow_limit_bits_regtest },
    };
    try check_consensus_time(.regtest, 2, 2000 + max_time_since_median_seconds, &two);
    try testing.expectError(
        error.TimeExceedsMaxSinceMedian,
        check_consensus_time(.regtest, 2, 2000 + max_time_since_median_seconds + 1, &two),
    );
}

test "malformed histories and length errors fail closed" {
    var hist: [pre_nu7_need_history]Sample = undefined;
    for (0..pre_nu7_need_history) |i| {
        hist[i] = .{ .time = 1_700_000_000 - @as(u32, @intCast(i)) * 150, .bits = 0x1d00_ffff };
    }

    // History exceeding height must be rejected.
    try testing.expectError(
        error.HistoryExceedsHeight,
        expected_bits(.mainnet, 0, 100, hist[0..1]),
    );
    try testing.expectError(
        error.HistoryExceedsHeight,
        expected_bits(.mainnet, 5, 100, hist[0..6]),
    );
    try testing.expectError(
        error.HistoryExceedsHeight,
        check_consensus_time(.mainnet, 0, 100, hist[0..1]),
    );
    try testing.expectError(
        error.HistoryExceedsHeight,
        median_time_past(3, hist[0..4]),
    );

    // Truncated histories must be rejected.
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.mainnet, 18, 1_700_000_150, hist[0..17]),
    );
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.mainnet, 28, 1_700_000_150, hist[0..27]),
    );
    try testing.expectError(
        error.InsufficientHistory,
        median_time_past(11, hist[0..10]),
    );
    try testing.expectError(
        error.InsufficientHistory,
        expected_bits(.testnet, testnet_min_difficulty_start_height, 1_700_000_000, &.{}),
    );
}

test "malformed compact targets and target underflow fail closed" {
    var hist: [pre_nu7_need_history]Sample = undefined;
    for (0..pre_nu7_need_history) |i| {
        hist[i] = .{ .time = 1_700_000_000 - @as(u32, @intCast(i)) * 150, .bits = 0x1d00_ffff };
    }

    // Invalid compact bits (zero, negative sign bit, underflowed small exponent, 256-bit overflow).
    const bad_bits = [_]u32{
        0x0000_0000,
        0x0000_0001,
        0x0100_ffff,
        0x0200_00ff,
        0x0300_0000,
        0x0380_0001,
        0x1d80_ffff,
        0x2101_0000,
        0x2200_0100,
        0x2300_0001,
        0xffff_ffff,
    };
    for (bad_bits) |bad| {
        try testing.expectError(error.InvalidTarget, decode_target(bad));
        var bad_hist = hist;
        bad_hist[7].bits = bad;
        try testing.expectError(
            error.InvalidTarget,
            expected_bits(.mainnet, 100, 1_700_000_150, &bad_hist),
        );
    }

    // Target underflow when all ancestor targets are tiny (target = 1 < averaging_timespan).
    var tiny_hist = hist;
    for (0..pre_nu7_need_history) |i| {
        tiny_hist[i].bits = 0x0101_0000;
    }
    try testing.expectError(
        error.TargetUnderflow,
        expected_bits(.mainnet, 100, 1_700_000_150, &tiny_hist),
    );
}

test "compact target round-trip and boundary encodings" {
    const vectors = [_]struct { bits: u32, target: u256 }{
        .{ .bits = 0x0101_0000, .target = 1 },
        .{ .bits = 0x017f_0000, .target = 0x7f },
        .{ .bits = 0x0200_8000, .target = 0x80 },
        .{ .bits = 0x0200_ff00, .target = 0xff },
        .{ .bits = 0x037f_ffff, .target = 0x7f_ffff },
        .{ .bits = 0x0400_8000, .target = 0x80_0000 },
        .{ .bits = 0x1d00_ffff, .target = @as(u256, 0xffff) << 208 },
        .{ .bits = pow_limit_bits_mainnet, .target = @as(u256, 0x07_ffff) << 224 },
        .{ .bits = pow_limit_bits_testnet, .target = @as(u256, 0x07_ffff) << 232 },
        .{ .bits = pow_limit_bits_regtest, .target = @as(u256, 0x0f_0f0f) << 232 },
        .{ .bits = 0x2001_0000, .target = @as(u256, 1) << 248 },
        .{ .bits = 0x2100_ffff, .target = @as(u256, 0xffff) << 240 },
    };

    for (vectors) |v| {
        try testing.expectEqual(v.target, try decode_target(v.bits));
        try testing.expectEqual(v.bits, encode_target(v.target));
    }

    // Non-canonical inputs decode to the same target and re-encode canonically.
    try testing.expectEqual(@as(u256, 1), try decode_target(0x0300_0001));
    try testing.expectEqual(@as(u32, 0x0101_0000), encode_target(1));
    try testing.expectEqual(@as(u256, 1) << 248, try decode_target(0x2200_0001));
    try testing.expectEqual(@as(u32, 0x2001_0000), encode_target(@as(u256, 1) << 248));
}

test "seeded property tests: median invariance and compact target idempotence" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_2026);
    const rng = prng.random();

    // Median permutation invariance and order-statistic property for lengths 1..11.
    for (0..300) |_| {
        const count: u32 = rng.intRangeAtMost(u32, 1, median_block_span);
        var original: [median_block_span]Sample = undefined;
        var shuffled: [median_block_span]Sample = undefined;
        for (0..count) |i| {
            const sample = Sample{ .time = rng.int(u32), .bits = pow_limit_bits_mainnet };
            original[i] = sample;
            shuffled[i] = sample;
        }
        rng.shuffle(Sample, shuffled[0..count]);

        const m1 = try median_time_past(count, original[0..count]);
        const m2 = try median_time_past(count, shuffled[0..count]);
        try testing.expectEqual(m1, m2);

        var less_count: u32 = 0;
        var le_count: u32 = 0;
        for (original[0..count]) |s| {
            if (s.time < m1) less_count += 1;
            if (s.time <= m1) le_count += 1;
        }
        const idx: u32 = @divFloor(count, 2);
        try testing.expect(less_count <= idx);
        try testing.expect(le_count > idx);
    }

    // Compact target encoding truncates downward and is idempotent after one round-trip.
    for (0..500) |_| {
        const bits_len: u8 = rng.intRangeAtMost(u8, 1, 255);
        const shift_down: u8 = @intCast(@as(u16, 256) - @as(u16, bits_len));
        const raw_target: u256 = (@as(u256, 1) << bits_len) | (rng.int(u256) >> shift_down);
        const compact = encode_target(raw_target);
        const decoded = try decode_target(compact);
        try testing.expect(decoded <= raw_target);
        try testing.expectEqual(compact, encode_target(decoded));
    }
}

test "seeded property tests: DigiShield monotonicity and PoWLimit bounds" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_7777);
    const rng = prng.random();

    const test_cases = [_]struct { net: Network, height: u32 }{
        .{ .net = .mainnet, .height = 18 },
        .{ .net = .mainnet, .height = 24 },
        .{ .net = .mainnet, .height = 653_599 },
        .{ .net = .mainnet, .height = 653_600 },
        .{ .net = .mainnet, .height = 3_543_404 },
        .{ .net = .mainnet, .height = 3_543_405 },
        .{ .net = .testnet, .height = 299_188 },
        .{ .net = .testnet, .height = 584_000 },
        .{ .net = .testnet, .height = 4_465_026 },
    };

    for (test_cases) |tc| {
        const needed = need_history_for(tc.net, tc.height);
        for (0..25) |_| {
            const base_exp: u32 = rng.intRangeAtMost(u32, 0x18, 0x1e);
            const base_mant: u32 = rng.intRangeAtMost(u32, 0x01_0000, 0x07_ffff);
            const base_bits: u32 = (base_exp << 24) | base_mant;
            const fast_step: u32 = rng.intRangeAtMost(u32, 1, 120);
            const slow_step: u32 = fast_step + rng.intRangeAtMost(u32, 1, 200);

            var fast_hist: [need_history]Sample = undefined;
            var slow_hist: [need_history]Sample = undefined;
            const anchor_time: u32 = 1_800_000_000;
            for (0..needed) |i| {
                const offset: u32 = @intCast(i);
                fast_hist[i] = .{ .time = anchor_time - offset * fast_step, .bits = base_bits };
                slow_hist[i] = .{ .time = anchor_time - offset * slow_step, .bits = base_bits };
            }

            const fast_bits = try expected_bits(
                tc.net,
                tc.height,
                anchor_time + 10,
                fast_hist[0..needed],
            );
            const slow_bits = try expected_bits(
                tc.net,
                tc.height,
                anchor_time + 10,
                slow_hist[0..needed],
            );

            const fast_target = try decode_target(fast_bits);
            const slow_target = try decode_target(slow_bits);
            const limit = pow_limit(tc.net);
            try testing.expect(fast_target <= limit);
            try testing.expect(slow_target <= limit);
            try testing.expect(slow_target >= fast_target);
        }
    }
}

test "seeded property tests: time eligibility boundary consistency" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_9999);
    const rng = prng.random();

    for (0..300) |_| {
        const block_time = rng.int(u32);
        const now = rng.intRangeAtMost(u64, 0, @as(u64, std.math.maxInt(u32)) + 100_000);
        const elig = time_eligibility(block_time, now);
        switch (elig) {
            .now => try testing.expect(@as(u64, block_time) <= now +| max_future_drift_seconds),
            .retry_at => |retry_time| {
                try testing.expect(retry_time > now);
                try testing.expectEqual(
                    TimeEligibility.now,
                    time_eligibility(block_time, retry_time),
                );
                try testing.expect(time_eligibility(block_time, retry_time - 1) == .retry_at);
            },
        }
    }
}
