//! Independent deterministic reference model and seeded property harness for Zcash
//! header consensus: compact target arithmetic, exact 256-bit work, timestamp rules,
//! DigiShield v3 / Blossom / NU7 difficulty transitions, Testnet exception logic,
//! signed boundary/overflow handling, and generated header forks.
//!
//! Protocol specification and provenance:
//! - Zcash Protocol Specification §§5.3, 7.5, 7.7.2–7.7.5 (MIT license):
//!   `PoWLimit`, `ToTarget`, `ToCompact`, `MedianTime`, `ActualTimespan`,
//!   `ActualTimespanDamped`, `ActualTimespanBounded`, `MeanTarget`, `ThresholdBits`,
//!   and `Work = floor(2^256 / (ToTarget(nBits) + 1))`.
//! - ZIP 205 / ZIP 208 (Testnet minimum-difficulty blocks, Blossom 75s spacing) and
//!   ZIP 218 (NU7 25s spacing, 102-block averaging window, 18x Testnet min-difficulty gap).
//! - Local stock Zakura reference (`../zakura`, Apache-2.0 / MIT):
//!   `zakura-chain/src/work/difficulty.rs`, `zakura-chain/src/parameters/network_upgrade.rs`,
//!   `zakura-chain/src/parameters/network.rs`, `zakura-chain/src/parameters/network/testnet.rs`,
//!   `zakura-header-chain/src/validation/contextual/{adjusted_difficulty,constants,validate}.rs`,
//!   and `zakura-header-chain/src/validation/context_free/{target,hash_filter,future_time}.rs`.
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//!
//! Independence rule:
//! - Model functions are derived directly from the Zcash spec and stock `../zakura` using
//!   independent algorithms (32-byte big-endian target assembly/scan, exact `u257` work
//!   division, `u256` quotient+remainder mean, sign-magnitude truncating division, selection
//!   sort median) without adapting the model to match `pow.zig`, `difficulty.zig`, or
//!   `headers.zig`.
//! - Zero wall-clock reads, zero recursion, bounded loops, one startup workspace allocation
//!   per `run`, zero allocations in hot paths.

const std = @import("std");
const assert = std.debug.assert;
const block = @import("../../consensus/root.zig").block;
const c = @import("../../common/root.zig").codec;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const pow = @import("../../consensus/root.zig").pow;
const rules = @import("../../chain/root.zig").rules;
const seed_mod = @import("../../common/root.zig").seed;

pub const Network = difficulty.Network;
pub const Sample = difficulty.Sample;

pub const max_cases: u32 = 65_536;
pub const max_history: u32 = 113;
pub const median_span: u32 = 11;
pub const max_fork_nodes: u32 = 40;
pub const max_fork_branches: u32 = 5;

const sign_bit_mask: u32 = 0x0080_0000;
const mantissa_mask: u32 = 0x007f_ffff;
const max_time_since_median: u64 = 90 * 60;
const max_future_drift: u64 = 2 * 60 * 60;

const mainnet_blossom: u32 = 653_600;
const testnet_blossom: u32 = 584_000;
const mainnet_nu7: u32 = 3_543_405;
const testnet_nu7: u32 = 4_465_026;
const testnet_min_diff_start: u32 = 299_188;
const testnet_max_time_start: u32 = 653_606;

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const Suite = enum(u8) {
    target_math,
    work_math,
    timestamps,
    difficulty_nu7,
    testnet_exceptions,
    signed_overflow,
    generated_forks,
};

pub const FailureClass = enum(u8) {
    none,
    target_decode_mismatch,
    target_encode_mismatch,
    target_roundtrip_mismatch,
    hash_filter_mismatch,
    work_mismatch,
    work_monotone_mismatch,
    time_consensus_mismatch,
    time_eligibility_mismatch,
    mtp_mismatch,
    difficulty_mismatch,
    testnet_exception_mismatch,
    signed_boundary_mismatch,
    fork_accept_mismatch,
    fork_work_mismatch,
    fork_selection_mismatch,
    fork_mutation_rollback,
};

pub const Fault = enum(u8) {
    none,
    corrupt_target_decode,
    corrupt_work_formula,
    corrupt_time_limit,
    corrupt_nu7_window,
    corrupt_testnet_gap,
    corrupt_signed_trunc,
    corrupt_fork_select,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible counterexample populated when `run` returns `error.PropertyFailed`.
/// `detail` points into `storage` while `Failure` stays pinned; `text()` is always safe.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    suite: Suite = .target_math,
    class: FailureClass = .none,
    case_index: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert((self.class == .none) == (self.detail_len == 0));
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, summary: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s}: {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

pub const TimeOutcome = enum(u8) {
    ok_now,
    ok_delayed,
    invalid_history,
    genesis_no_mtp,
    time_too_early,
    time_too_late,
};

pub const TimeVerdict = struct {
    outcome: TimeOutcome,
    retry_at: u64 = 0,
    mtp: u32 = 0,
};

pub const TargetError = enum(u8) {
    invalid_history,
    invalid_target,
    target_underflow,
};

pub const TargetVerdict = union(enum) {
    ok: u32,
    err: TargetError,
};

// =============================================================================
// Independent Reference Model (Zcash Spec §§5.3, 7.5, 7.7.2-7.7.5 + ../zakura)
// =============================================================================

/// Returns compact `ToCompact(PoWLimit)` for `network`.
pub fn model_pow_limit_bits(network: Network) u32 {
    const bits: u32 = switch (network) {
        .mainnet => 0x1f07_ffff,
        .testnet => 0x2007_ffff,
        .regtest => 0x200f_0f0f,
    };
    assert(bits != 0);
    assert((bits & sign_bit_mask) == 0);
    return bits;
}

/// Returns compact-rounded `target_difficulty_limit` matching stock `../zakura`
/// `ParameterDifficulty::target_difficulty_limit` (`ToTarget(ToCompact(PoWLimit))`).
pub fn model_target_limit(network: Network) u256 {
    const bits = model_pow_limit_bits(network);
    const expanded = model_decode_target(bits).?;
    assert(expanded > 0);
    assert(model_encode_target(expanded) == bits);
    return expanded;
}

/// Independent `ToTarget(bits)` via 32-byte big-endian placement.
/// Matches Zcash Spec §7.7.4 and `zakura-chain/src/work/difficulty.rs:197-260`.
pub fn model_decode_target(bits: u32) ?u256 {
    if ((bits & sign_bit_mask) != 0) return null;
    const size: u8 = @intCast(bits >> 24);
    const mant: u32 = bits & mantissa_mask;
    assert(mant <= mantissa_mask);
    if (mant == 0) return null;

    var bytes: [32]u8 = @splat(0);
    const mant_bytes = [3]u8{
        @intCast((mant >> 16) & 0xff),
        @intCast((mant >> 8) & 0xff),
        @intCast(mant & 0xff),
    };
    const start_pos: i32 = 32 - @as(i32, size);
    var any_nonzero = false;
    for (mant_bytes, 0..) |byte_val, idx| {
        const pos: i32 = start_pos + @as(i32, @intCast(idx));
        if (pos < 0) {
            if (byte_val != 0) return null;
        } else if (pos < 32) {
            bytes[@intCast(pos)] = byte_val;
            if (byte_val != 0) any_nonzero = true;
        }
    }
    if (!any_nonzero) return null;
    const out = std.mem.readInt(u256, &bytes, .big);
    assert(out > 0);
    return out;
}

/// Independent `ToCompact(target)` via 32-byte big-endian scan.
/// Matches Zcash Spec §7.7.4 and `zakura-chain/src/work/difficulty.rs:475-522`.
pub fn model_encode_target(target: u256) u32 {
    if (target == 0) return 0;
    var bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &bytes, target, .big);

    var first: u32 = 0;
    while (first < 32 and bytes[first] == 0) : (first += 1) {}
    assert(first < 32);
    assert(bytes[first] != 0);

    var size: u32 = 32 - first;
    var mant: u32 = @as(u32, bytes[first]) << 16;
    if (first + 1 < 32) mant |= @as(u32, bytes[first + 1]) << 8;
    if (first + 2 < 32) mant |= @as(u32, bytes[first + 2]);

    if ((bytes[first] & 0x80) != 0) {
        mant >>= 8;
        size += 1;
    }
    assert(size >= 1 and size <= 33);
    assert(mant > 0 and mant <= mantissa_mask);
    return (size << 24) | mant;
}

/// Independent exact work `floor(2^256 / (target + 1))` using `u257` arithmetic.
/// Matches Zcash Spec §7.7.5 and `zakura-chain/src/work/difficulty.rs:401-422`.
pub fn model_work(target: u256) ?u256 {
    if (target == 0) return null;
    const numerator: u257 = @as(u257, 1) << 256;
    const denominator: u257 = @as(u257, target) + 1;
    assert(denominator >= 2);
    const quotient: u257 = numerator / denominator;
    assert(quotient >= 1 and quotient <= (@as(u257, 1) << 255));
    return @intCast(quotient);
}

/// Computes block work directly from compact `bits`, returning `null` if invalid.
pub fn model_work_for_bits(bits: u32) ?u256 {
    const target = model_decode_target(bits) orelse return null;
    const out = model_work(target).?;
    assert(out >= 1);
    assert(target > 0);
    return out;
}

/// Independent little-endian hash-against-target filter matching Spec §7.7.2 and
/// `zakura-header-chain/src/validation/context_free/{target,hash_filter}.rs`.
pub fn model_check_hash(hash: [32]u8, bits: u32, limit: u256) bool {
    const target = model_decode_target(bits) orelse return false;
    assert(target > 0);
    if (target > limit) return false;
    const hash_int = std.mem.readInt(u256, &hash, .little);
    assert(target <= limit);
    return hash_int <= target;
}

/// Stock `../zakura` Regtest (`disable_pow() == true`) contextual compact-target rule:
/// accepts any valid compact target with `to_work().is_some()` and `target <= limit`.
pub fn model_regtest_accepts_bits(bits: u32) bool {
    const target = model_decode_target(bits) orelse return false;
    assert(target > 0);
    const limit = model_target_limit(.regtest);
    assert(limit > 0);
    return target <= limit and model_work(target) != null;
}

pub fn model_averaging_window(network: Network, height: u32) u32 {
    const win: u32 = switch (network) {
        .mainnet => if (height >= mainnet_nu7) 102 else 17,
        .testnet => if (height >= testnet_nu7) 102 else 17,
        .regtest => 17,
    };
    assert(win == 17 or win == 102);
    assert(win >= median_span);
    return win;
}

pub fn model_target_spacing(network: Network, height: u32) u32 {
    const sp: u32 = switch (network) {
        .mainnet => if (height >= mainnet_nu7) 25 else if (height >= mainnet_blossom) 75 else 150,
        .testnet => if (height >= testnet_nu7) 25 else if (height >= testnet_blossom) 75 else 150,
        .regtest => if (height == 0) 150 else 75,
    };
    assert(sp == 25 or sp == 75 or sp == 150);
    assert(sp <= 150);
    return sp;
}

pub fn model_min_difficulty_gap(network: Network, height: u32) ?u32 {
    if (network != .testnet or height < testnet_min_diff_start) return null;
    const spacing = model_target_spacing(.testnet, height);
    const mult: u32 = if (height >= testnet_nu7) 18 else 6;
    const gap = spacing * mult;
    assert(gap == 450 or gap == 900);
    assert(gap > spacing);
    return gap;
}

/// Independent selection-sort median matching Spec §7.7.3 `sorted(S)[len / 2]`.
pub fn model_median_time(times: []const u32) u32 {
    assert(times.len >= 1 and times.len <= median_span);
    var buf: [median_span]u32 = undefined;
    const n: usize = times.len;
    @memcpy(buf[0..n], times);

    var i: usize = 0;
    while (i < n) : (i += 1) {
        var min_idx: usize = i;
        var j: usize = i + 1;
        while (j < n) : (j += 1) {
            if (buf[j] < buf[min_idx]) min_idx = j;
        }
        const tmp = buf[i];
        buf[i] = buf[min_idx];
        buf[min_idx] = tmp;
    }
    const mid: usize = n / 2;
    assert(mid < n);
    return buf[mid];
}

/// Independent `u256`-only quotient+remainder exact mean matching stock `../zakura`
/// `AdjustedDifficulty::mean_target_difficulty` (`adjusted_difficulty.rs:258-287`).
pub fn model_mean_target(targets: []const u256) u256 {
    assert(targets.len == 17 or targets.len == 102);
    const divisor: u256 = targets.len;
    var q_sum: u256 = 0;
    var r_sum: u256 = 0;
    for (targets) |t| {
        q_sum += t / divisor;
        r_sum += t % divisor;
    }
    const mean = q_sum + (r_sum / divisor);
    assert(r_sum < divisor * divisor);
    return mean;
}

/// Independent sign-magnitude truncating division toward zero for Spec §7.7.3 damping.
pub fn model_trunc_div(num: i64, den: i64) i64 {
    assert(den > 0);
    assert(num > std.math.minInt(i64));
    if (num >= 0) {
        const q = @divFloor(num, den);
        assert(q * den <= num);
        return q;
    }
    const mag: u64 = @intCast(-num);
    const q_mag: u64 = mag / @as(u64, @intCast(den));
    const q: i64 = -@as(i64, @intCast(q_mag));
    assert(q * den >= num);
    return q;
}

pub fn model_bounded_timespan(
    network: Network,
    height: u32,
    mtp_new: u32,
    mtp_old: u32,
) u32 {
    assert(network != .regtest);
    const win = model_averaging_window(network, height);
    const sp = model_target_spacing(network, height);
    const d_u32: u32 = win * sp;
    const d_i64: i64 = d_u32;
    const actual: i64 = @as(i64, mtp_new) - @as(i64, mtp_old);
    const damped: i64 = d_i64 + model_trunc_div(actual - d_i64, 4);
    const lo: i64 = @divExact(d_u32 * 84, 100);
    const hi: i64 = @divExact(d_u32 * 132, 100);
    const clamped: i64 = if (damped < lo) lo else if (damped > hi) hi else damped;
    assert(clamped >= lo and clamped <= hi);
    return @intCast(clamped);
}

/// Independent `ThresholdBits` + ZIP 205/208/218 Testnet exception model.
/// Enforces full active context length (`window + min(height - window, 11)`) before
/// Testnet min-difficulty evaluation, matching `zakura` `AdjustedDifficulty`.
pub fn model_expected_bits(
    network: Network,
    height: u32,
    time: u32,
    history: []const Sample,
) TargetVerdict {
    if (history.len > height) return .{ .err = .invalid_history };
    if (network == .regtest) return .{ .ok = model_pow_limit_bits(.regtest) };

    const win = model_averaging_window(network, height);
    if (height <= win) return .{ .ok = model_pow_limit_bits(network) };

    const old_span: u32 = @min(height - win, median_span);
    const required: u32 = win + old_span;
    assert(old_span >= 1 and required <= max_history);
    if (history.len < required) return .{ .err = .invalid_history };

    if (model_min_difficulty_gap(network, height)) |gap| {
        const delta: i64 = @as(i64, time) - @as(i64, history[0].time);
        if (delta > @as(i64, gap)) return .{ .ok = model_pow_limit_bits(.testnet) };
    }

    var new_times: [median_span]u32 = undefined;
    for (0..median_span) |i| new_times[i] = history[i].time;
    var old_times: [median_span]u32 = undefined;
    for (0..old_span) |i| old_times[i] = history[win + i].time;

    const mtp_new = model_median_time(&new_times);
    const mtp_old = model_median_time(old_times[0..old_span]);
    const bounded = model_bounded_timespan(network, height, mtp_new, mtp_old);
    return model_scale_window_targets(network, height, history[0..win], bounded);
}

fn model_scale_window_targets(
    network: Network,
    height: u32,
    window_samples: []const Sample,
    bounded: u32,
) TargetVerdict {
    const win = model_averaging_window(network, height);
    assert(window_samples.len == win);
    assert(bounded > 0);
    var targets: [102]u256 = undefined;
    for (0..win) |i| {
        targets[i] = model_decode_target(window_samples[i].bits) orelse {
            return .{ .err = .invalid_target };
        };
    }
    const mean = model_mean_target(targets[0..win]);
    const d_u256: u256 = @as(u256, win) * @as(u256, model_target_spacing(network, height));
    const scaled_mean: u256 = mean / d_u256;
    const limit: u256 = model_target_limit(network);
    const b_u256: u256 = bounded;
    const threshold: u256 = if (scaled_mean > limit / b_u256)
        limit
    else
        @min(limit, scaled_mean * b_u256);

    if (threshold == 0) return .{ .err = .target_underflow };
    const bits = model_encode_target(threshold);
    assert(bits != 0);
    return .{ .ok = bits };
}

/// Independent consensus + local-clock timestamp validator matching Zcash Spec §7.5
/// and `zakura-header-chain/src/validation/contextual/validate.rs`.
pub fn model_check_time(
    network: Network,
    height: u32,
    time: u32,
    now: u64,
    history: []const Sample,
) TimeVerdict {
    if (history.len > height) return .{ .outcome = .invalid_history };
    var mtp: u32 = 0;
    if (height >= 1) {
        const span: u32 = @min(height, median_span);
        assert(span >= 1 and span <= median_span);
        if (history.len < span) return .{ .outcome = .invalid_history };
        var times: [median_span]u32 = undefined;
        for (0..span) |i| times[i] = history[i].time;
        mtp = model_median_time(times[0..span]);
        if (time <= mtp) return .{ .outcome = .time_too_early, .mtp = mtp };

        const max_start: u32 = if (network == .testnet) testnet_max_time_start else 2;
        if (height >= max_start) {
            const cap: u64 = @as(u64, mtp) + max_time_since_median;
            if (@as(u64, time) > cap) return .{ .outcome = .time_too_late, .mtp = mtp };
        }
    }
    const future_cap: u64 = now +| max_future_drift;
    if (@as(u64, time) <= future_cap) {
        return .{ .outcome = .ok_now, .mtp = mtp };
    }
    const retry: u64 = @as(u64, time) - max_future_drift;
    assert(retry > now);
    return .{ .outcome = .ok_delayed, .retry_at = retry, .mtp = mtp };
}

// =============================================================================
// Deterministic Property Test Runner (reuses seed.zig, single-alloc Workspace)
// =============================================================================

const ModelBranch = struct {
    network: Network = .mainnet,
    height: u32 = 0,
    tip: c.Hash = c.zero,
    work: u256 = 0,
    samples: [max_history]Sample = undefined,
    count: u32 = 0,

    fn seed_from(
        network: Network,
        height: u32,
        header: *const block.Header,
        work: u256,
    ) ModelBranch {
        assert(work > 0);
        var b = ModelBranch{
            .network = network,
            .height = height,
            .tip = header.hash,
            .work = work,
            .count = 1,
        };
        b.samples[0] = .{ .time = header.time, .bits = header.bits };
        assert(b.count == 1);
        return b;
    }

    fn push(self: *ModelBranch, header: *const block.Header, work: u256) bool {
        assert(self.count >= 1 and self.count <= max_history);
        if (!std.mem.eql(u8, &header.parent, &self.tip)) return false;
        const next_h = std.math.add(u32, self.height, 1) catch return false;
        const next_w = std.math.add(u256, self.work, work) catch return false;
        const keep: u32 = @min(self.count, max_history - 1);
        std.mem.copyBackwards(Sample, self.samples[1 .. keep + 1], self.samples[0..keep]);
        self.samples[0] = .{ .time = header.time, .bits = header.bits };
        self.count = keep + 1;
        self.height = next_h;
        self.tip = header.hash;
        self.work = next_w;
        assert(self.count <= max_history);
        return true;
    }
};

const Workspace = struct {
    history: [max_history]Sample = undefined,
    chains: [max_fork_branches]headers.Chain = undefined,
    models: [max_fork_branches]ModelBranch = undefined,
    reg_solution: [36]u8 = @splat(0),
    pub_solution: [1344]u8 = @splat(0),
    fault: Fault = .none,
};

const CaseResult = struct {
    ok: bool,
    steps: u32 = 0,
    digest: c.Hash = c.zero,
};

/// Maps any case seed deterministically to one of the 7 header property suites.
/// Re-running `run(alloc, failure.seed, 1, &f)` always replays the exact same suite.
pub fn suite_for_seed(case_seed: u64) Suite {
    comptime assert(std.meta.fields(Suite).len == 7);
    const out: Suite = @enumFromInt(case_seed % 7);
    assert(@intFromEnum(out) < 7);
    return out;
}

/// Runs `cases` deterministic header property cases starting at `seed`.
/// Allocates one `Workspace` up front and performs zero heap allocations per case.
pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

/// Replays a single failing seed deterministically (`cases = 1`).
pub fn replay(
    allocator: std.mem.Allocator,
    failing_seed: u64,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Failure) >= 256);
    assert(max_cases >= 1);
    return run_with_fault(allocator, failing_seed, 1, failure, .none);
}

/// Runs `cases` deterministic cases with an optional internal fault injection hook
/// to verify failure detection, class reporting, and single-seed replay.
pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const ws = try allocator.create(Workspace);
    defer allocator.destroy(ws);
    ws.fault = fault;
    ws.reg_solution = @splat(0);
    ws.pub_solution = @splat(0);

    var hasher = c.hash_init("ZakuraHdrMod0001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        const outcome = run_suite(ws, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&outcome.digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var digest_out: [32]u8 = undefined;
    hasher.final(&digest_out);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = digest_out };
}

const CaseCtx = struct {
    failure: *Failure,
    seed: u64,
    index: u32,
    suite: Suite,

    fn fail(self: CaseCtx, class: FailureClass, steps: u32, summary: []const u8) CaseResult {
        assert(class != .none);
        assert(steps >= 1);
        self.failure.* = .{
            .seed = self.seed,
            .steps = steps,
            .suite = self.suite,
            .class = class,
            .case_index = self.index,
        };
        self.failure.set_detail(summary);
        return .{ .ok = false, .steps = steps };
    }
};

fn run_suite(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseResult {
    assert(case_index < max_cases);
    assert(@intFromEnum(suite) < 7);
    const ctx = CaseCtx{
        .failure = failure,
        .seed = case_seed,
        .index = case_index,
        .suite = suite,
    };
    return switch (suite) {
        .target_math => eval_target_math(ws, ctx),
        .work_math => eval_work_math(ws, ctx),
        .timestamps => eval_timestamps(ws, ctx),
        .difficulty_nu7 => eval_difficulty_nu7(ws, ctx),
        .testnet_exceptions => eval_testnet_exceptions(ws, ctx),
        .signed_overflow => eval_signed_overflow(ws, ctx),
        .generated_forks => eval_generated_forks(ws, ctx),
    };
}

fn mix_u64(hasher: *std.crypto.hash.blake2.Blake2b256, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == value);
    hasher.update(&buf);
}

fn finish_case(hasher: *std.crypto.hash.blake2.Blake2b256, steps: u32) CaseResult {
    assert(steps >= 1);
    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return .{ .ok = true, .steps = steps, .digest = out };
}

// -----------------------------------------------------------------------------
// Suite 0: Target Arithmetic (decode, encode, round-trip, hash filter)
// -----------------------------------------------------------------------------

fn pick_adversarial_bits(rng: *seed_mod.Random, step: u32) u32 {
    assert(step < 64);
    const special = [_]u32{
        0x0000_0000, 0x007f_ffff, 0x0080_0000, 0x0100_00ff, 0x0101_0000, 0x017f_ffff,
        0x0180_0000, 0x0180_00ff, 0x0200_8000, 0x027f_ffff, 0x037f_ffff, 0x0380_0000,
        0x0400_8000, 0x0480_0000, 0x1d00_ffff, 0x1f07_ffff, 0x1f08_0000, 0x2007_ffff,
        0x2008_0000, 0x200f_0f0f, 0x200f_0f10, 0x207f_ffff, 0x2100_ffff, 0x2101_0000,
        0x2200_00ff, 0x2200_0100, 0x2300_0001, 0xff7f_ffff, 0xffff_ffff,
    };
    if (step < special.len) return special[step];
    const size: u32 = switch (rng.below(6)) {
        0 => @intCast(rng.below(4)),
        1 => @intCast(4 + rng.below(29)),
        2 => 33,
        3 => 34,
        4 => 35,
        else => @intCast(rng.below(256)),
    };
    const sign: u32 = if (rng.below(5) == 0) sign_bit_mask else 0;
    const mant: u32 = switch (rng.below(4)) {
        0 => 0,
        1 => @intCast(rng.below(0x102)),
        2 => @intCast(rng.below(0x1_0002)),
        else => @intCast(rng.next() & mantissa_mask),
    };
    const out = (size << 24) | sign | mant;
    assert((out >> 24) == size);
    return out;
}

fn pick_target_u256(rng: *seed_mod.Random, step: u32) u256 {
    assert(step < 64);
    if (step == 0) return 0;
    if (step == 1) return 1;
    if (step == 2) return 0x80;
    if (step == 3) return 0x0080_0000;
    if (step == 4) return std.math.maxInt(u256);
    const bit_pos: u8 = @intCast(rng.below(256));
    var raw_bytes: [32]u8 = undefined;
    rng.fill(&raw_bytes);
    const rand_val = std.mem.readInt(u256, &raw_bytes, .little);
    const mask: u256 = if (bit_pos == 255)
        std.math.maxInt(u256)
    else
        (@as(u256, 1) << @intCast(bit_pos + 1)) - 1;
    const out = rand_val & mask;
    assert(out <= mask);
    return out;
}

fn eval_target_math(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x1001 };
    var hasher = c.hash_init("HdrSuite00Target".*);
    var detail: [128]u8 = undefined;

    for (0..48) |idx| {
        const step: u32 = @intCast(idx + 1);
        const bits = pick_adversarial_bits(&rng, @intCast(idx));
        const mod_dec = model_decode_target(bits);
        var impl_dec: ?u256 = pow.decode_target(bits) catch null;
        if (ws.fault == .corrupt_target_decode and impl_dec != null) impl_dec = impl_dec.? ^ 1;
        if (mod_dec != impl_dec) {
            const msg = std.fmt.bufPrint(&detail, "bits=0x{x:0>8}", .{bits}) catch "decode";
            return ctx.fail(.target_decode_mismatch, step, msg);
        }
        if (mod_dec) |target| {
            const re_enc = pow.encode_target(target);
            const re_dec = pow.decode_target(re_enc) catch null;
            if (re_enc != model_encode_target(target) or re_dec != target) {
                const msg = std.fmt.bufPrint(&detail, "rt bits=0x{x:0>8}", .{bits}) catch "rt";
                return ctx.fail(.target_roundtrip_mismatch, step, msg);
            }
            if (!check_hash_boundaries(bits, target, &rng)) {
                const msg = std.fmt.bufPrint(&detail, "hash bits=0x{x:0>8}", .{bits}) catch "hash";
                return ctx.fail(.hash_filter_mismatch, step, msg);
            }
        }
        const t = pick_target_u256(&rng, @intCast(idx));
        const mod_enc = model_encode_target(t);
        const impl_enc = pow.encode_target(t);
        if (mod_enc != impl_enc) {
            const msg = std.fmt.bufPrint(&detail, "enc step={d}", .{step}) catch "enc";
            return ctx.fail(.target_encode_mismatch, step, msg);
        }
        mix_u64(&hasher, bits);
        mix_u64(&hasher, mod_enc);
    }
    assert(ws.fault != .corrupt_target_decode);
    assert(ctx.suite == .target_math);
    return finish_case(&hasher, 48);
}

fn check_hash_boundaries(bits: u32, target: u256, rng: *seed_mod.Random) bool {
    assert(target > 0);
    const limit: u256 = switch (rng.below(3)) {
        0 => model_target_limit(.mainnet),
        1 => model_target_limit(.testnet),
        else => std.math.maxInt(u256),
    };
    const probes = [4]u256{
        target - 1,
        target,
        if (target < std.math.maxInt(u256)) target + 1 else target,
        limit,
    };
    assert(probes[0] < target);
    for (probes) |h_val| {
        var h_bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &h_bytes, h_val, .little);
        const mod_ok = model_check_hash(h_bytes, bits, limit);
        const impl_ok = if (pow.check_hash(h_bytes, bits, limit)) |_| true else |_| false;
        if (mod_ok != impl_ok) return false;
    }
    return true;
}

// -----------------------------------------------------------------------------
// Suite 1: Work Arithmetic (exact u257 division, inequalities, monotonicity)
// -----------------------------------------------------------------------------

fn eval_work_math(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x2002 };
    var hasher = c.hash_init("HdrSuite01Work00".*);
    var detail: [128]u8 = undefined;

    for (0..48) |idx| {
        const step: u32 = @intCast(idx + 1);
        const t = pick_work_target(&rng, @intCast(idx));
        const mod_w = model_work(t).?;
        var impl_w = pow.work(t);
        if (ws.fault == .corrupt_work_formula and idx == 5) impl_w ^= 1;
        if (mod_w != impl_w) {
            const msg = std.fmt.bufPrint(&detail, "work step={d}", .{step}) catch "work";
            return ctx.fail(.work_mismatch, step, msg);
        }
        // Verify exact mathematical definition: w*(T+1) <= 2^256 < (w+1)*(T+1) in u512.
        const t1: u512 = @as(u512, t) + 1;
        const two256: u512 = @as(u512, 1) << 256;
        const lo_prod: u512 = @as(u512, mod_w) * t1;
        const hi_prod: u512 = (@as(u512, mod_w) + 1) * t1;
        if (lo_prod > two256 or hi_prod <= two256) {
            return ctx.fail(.work_mismatch, step, "ineq");
        }
        if (t < std.math.maxInt(u256)) {
            const next_w = pow.work(t + 1);
            if (next_w > impl_w) return ctx.fail(.work_monotone_mismatch, step, "monotone");
        }
        mix_u64(&hasher, @truncate(mod_w));
        mix_u64(&hasher, @truncate(mod_w >> 192));
    }
    assert(pow.work(0) == 0);
    assert(model_work(0) == null);
    return finish_case(&hasher, 48);
}

fn pick_work_target(rng: *seed_mod.Random, step: u32) u256 {
    assert(step < 64);
    const fixed = [_]u256{
        1,
        2,
        0x7f_ffff,
        (@as(u256, 1) << 128) - 1,
        @as(u256, 1) << 128,
        (@as(u256, 1) << 243) - 1,
        (@as(u256, 1) << 251) - 1,
        @as(u256, 1) << 255,
        std.math.maxInt(u256) - 1,
        std.math.maxInt(u256),
    };
    if (step < fixed.len) return fixed[step];
    const t = pick_target_u256(rng, step);
    const out: u256 = if (t == 0) 1 else t;
    assert(out >= 1);
    return out;
}

// -----------------------------------------------------------------------------
// Suite 2: Timestamp Rules (MTP, max-since-median, future-clock, precedence)
// -----------------------------------------------------------------------------

fn pick_network(rng: *seed_mod.Random) Network {
    const v = rng.below(3);
    assert(v < 3);
    const net: Network = @enumFromInt(v);
    assert(@intFromEnum(net) == v);
    return net;
}

fn fill_time_history(ws: *Workspace, rng: *seed_mod.Random, len: u32, base: u32) []const Sample {
    assert(len <= max_history);
    for (0..len) |i| {
        const jitter: i64 = @as(i64, @intCast(rng.below(1200))) - 600;
        const raw: i64 = @as(i64, base) + jitter;
        const clamped: u32 = if (raw < 0)
            0
        else if (raw > std.math.maxInt(u32))
            std.math.maxInt(u32)
        else
            @intCast(raw);
        ws.history[i] = .{ .time = clamped, .bits = model_pow_limit_bits(.mainnet) };
    }
    assert(ws.history[0..len].len == len);
    return ws.history[0..len];
}

fn eval_timestamps(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x3003 };
    var hasher = c.hash_init("HdrSuite02Time00".*);
    var detail: [128]u8 = undefined;
    const key_heights = [_]u32{ 0, 1, 2, 3, 4, 10, 11, 12, 653_605, 653_606, 653_607 };

    for (0..36) |idx| {
        const step: u32 = @intCast(idx + 1);
        const net = pick_network(&rng);
        const height: u32 = if (idx < key_heights.len) key_heights[idx] else rng.below(1_000_000);
        const need: u32 = @min(height, median_span);
        const hist_len: u32 = switch (rng.below(6)) {
            0 => if (need > 0) need - 1 else 0,
            1 => @min(max_history, height + 1),
            else => @min(max_history, need + rng.below(4)),
        };
        const base: u32 = switch (rng.below(4)) {
            0 => 100,
            1 => std.math.maxInt(u32) - 500,
            else => 1_700_000_000 + rng.below(10_000_000),
        };
        const hist = fill_time_history(ws, &rng, hist_len, base);

        const mtp_opt: ?u32 = difficulty.median_time_past(height, hist) catch null;
        const expected_mtp: ?u32 = if (height == 0 or hist.len > height or hist.len < need)
            null
        else blk: {
            var buf: [median_span]u32 = undefined;
            for (0..need) |k| buf[k] = hist[k].time;
            break :blk model_median_time(buf[0..need]);
        };
        if (mtp_opt != expected_mtp) {
            const msg = std.fmt.bufPrint(&detail, "mtp h={d} len={d}", .{ height, hist.len }) catch
                "mtp";
            return ctx.fail(.mtp_mismatch, step, msg);
        }

        const cand_time = pick_candidate_time(&rng, expected_mtp orelse base);
        const now = pick_local_now(&rng, cand_time);
        var mod_v = model_check_time(net, height, cand_time, now, hist);
        if (ws.fault == .corrupt_time_limit and mod_v.outcome == .time_too_late) {
            mod_v.outcome = .ok_now;
        }
        const impl_v = wrap_impl_check_time(net, height, cand_time, now, hist);
        if (mod_v.outcome != impl_v.outcome or mod_v.retry_at != impl_v.retry_at) {
            const msg = std.fmt.bufPrint(&detail, "{s} h={d} t={d}", .{
                @tagName(net), height, cand_time,
            }) catch "time";
            const is_delay = mod_v.outcome == .ok_delayed or impl_v.outcome == .ok_delayed;
            return ctx.fail(
                if (is_delay) .time_eligibility_mismatch else .time_consensus_mismatch,
                step,
                msg,
            );
        }
        mix_u64(&hasher, (@as(u64, height) << 8) | @intFromEnum(mod_v.outcome));
        mix_u64(&hasher, mod_v.retry_at);
    }
    assert(ctx.suite == .timestamps);
    assert(key_heights.len == 11);
    return finish_case(&hasher, 36);
}

fn pick_candidate_time(rng: *seed_mod.Random, mtp: u32) u32 {
    const choice = rng.below(8);
    assert(choice < 8);
    const mtp64: u64 = mtp;
    const raw: u64 = switch (choice) {
        0 => if (mtp64 > 0) mtp64 - 1 else 0,
        1 => mtp64,
        2 => @min(std.math.maxInt(u32), mtp64 + 1),
        3 => @min(std.math.maxInt(u32), mtp64 + max_time_since_median),
        4 => @min(std.math.maxInt(u32), mtp64 + max_time_since_median + 1),
        5 => std.math.maxInt(u32),
        6 => 0,
        else => @min(std.math.maxInt(u32), mtp64 + rng.below(10_000)),
    };
    assert(raw <= std.math.maxInt(u32));
    return @intCast(raw);
}

fn pick_local_now(rng: *seed_mod.Random, cand_time: u32) u64 {
    const choice = rng.below(6);
    assert(choice < 6);
    const t64: u64 = cand_time;
    const out: u64 = switch (choice) {
        0 => t64,
        1 => if (t64 >= max_future_drift) t64 - max_future_drift else 0,
        2 => if (t64 > max_future_drift) t64 - max_future_drift - 1 else 0,
        3 => 0,
        4 => std.math.maxInt(u64) - @as(u64, rng.below(8000)),
        else => t64 + rng.below(20_000),
    };
    assert(out <= std.math.maxInt(u64));
    return out;
}

fn wrap_impl_check_time(
    net: Network,
    height: u32,
    time: u32,
    now: u64,
    hist: []const Sample,
) TimeVerdict {
    assert(hist.len <= max_history);
    const res = difficulty.check_time(net, height, time, now, hist) catch |err| {
        const outcome: TimeOutcome = switch (err) {
            error.InsufficientHistory, error.HistoryExceedsHeight => .invalid_history,
            error.GenesisHasNoMedianTime => .genesis_no_mtp,
            error.TimeNotGreaterThanMedian => .time_too_early,
            error.TimeExceedsMaxSinceMedian => .time_too_late,
            else => unreachable,
        };
        assert(outcome != .ok_now);
        return .{ .outcome = outcome };
    };
    return switch (res) {
        .now => .{ .outcome = .ok_now },
        .retry_at => |retry| .{ .outcome = .ok_delayed, .retry_at = retry },
    };
}

// -----------------------------------------------------------------------------
// Suite 3: DigiShield v3 / Blossom / NU7 Difficulty Transitions
// -----------------------------------------------------------------------------

fn fill_difficulty_history(
    ws: *Workspace,
    rng: *seed_mod.Random,
    net: Network,
    len: u32,
    spacing_hint: u32,
) []const Sample {
    assert(len <= max_history);
    assert(spacing_hint >= 1);
    const limit_bits = model_pow_limit_bits(net);
    const mode = rng.below(5);
    var t: u32 = 1_850_000_000 + @as(u32, @intCast(rng.below(5_000_000)));
    for (0..len) |i| {
        const step_sec: u32 = switch (mode) {
            0 => spacing_hint,
            1 => 1 + @as(u32, @intCast(rng.below(spacing_hint * 2 + 5))),
            2 => if (i % 3 == 0) 2 else spacing_hint * 3,
            3 => 5,
            else => spacing_hint * 4,
        };
        t = t -| step_sec;
        const bits: u32 = switch (mode) {
            0 => limit_bits,
            1 => 0x1c01_0000 + @as(u32, @intCast(rng.below(0x0007_0000))),
            2 => if (i % 2 == 0) 0x1e0f_fff0 else 0x1e0a_2000,
            3 => limit_bits,
            else => 0x1d00_8000 + @as(u32, @intCast(rng.below(0x0002_0000))),
        };
        ws.history[i] = .{ .time = t, .bits = bits };
    }
    return ws.history[0..len];
}

fn wrap_impl_expected_bits(
    net: Network,
    height: u32,
    time: u32,
    hist: []const Sample,
) TargetVerdict {
    assert(hist.len <= max_history);
    const bits = difficulty.expected_bits(net, height, time, hist) catch |err| {
        const mapped: TargetError = switch (err) {
            error.InsufficientHistory, error.HistoryExceedsHeight => .invalid_history,
            error.InvalidTarget => .invalid_target,
            error.TargetUnderflow => .target_underflow,
            else => unreachable,
        };
        assert(@intFromEnum(mapped) <= @intFromEnum(TargetError.target_underflow));
        return .{ .err = mapped };
    };
    assert(bits != 0);
    return .{ .ok = bits };
}

fn verdicts_equal(a: TargetVerdict, b: TargetVerdict) bool {
    assert(@sizeOf(TargetVerdict) >= 4);
    assert(@sizeOf(TargetError) == 1);
    return switch (a) {
        .ok => |av| switch (b) {
            .ok => |bv| av == bv,
            .err => false,
        },
        .err => |ae| switch (b) {
            .ok => false,
            .err => |be| ae == be,
        },
    };
}

fn eval_difficulty_nu7(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x4004 };
    var hasher = c.hash_init("HdrSuite03Diff00".*);
    var detail: [128]u8 = undefined;

    const heights = [_]u32{
        0,         1,         17,        18,        19,      27,      28,        29,
        583_999,   584_000,   584_001,   653_599,   653_600, 653_601, 3_543_404, 3_543_405,
        3_543_406, 4_465_025, 4_465_026, 4_465_027,
    };

    for (0..30) |idx| {
        const step: u32 = @intCast(idx + 1);
        const net: Network = if (rng.below(2) == 0) .mainnet else .testnet;
        const height: u32 = if (idx < heights.len) heights[idx] else rng.below(5_000_000);
        const win = model_averaging_window(net, height);
        const req: u32 = if (height <= win)
            @min(height, median_span)
        else
            @min(height, win + median_span);
        const len: u32 = if (rng.below(5) == 0 and req > 0)
            req - 1
        else
            @min(height, @min(max_history, req + rng.below(4)));

        const sp = model_target_spacing(net, height);
        const hist = fill_difficulty_history(ws, &rng, net, len, sp);
        // Keep candidate time within normal spacing so this suite isolates retargeting.
        const cand_time: u32 = if (hist.len > 0) hist[0].time +| sp else 1_850_000_000;

        var mod_v = model_expected_bits(net, height, cand_time, hist);
        if (ws.fault == .corrupt_nu7_window and height >= mainnet_nu7) {
            if (mod_v == .ok) mod_v = .{ .ok = mod_v.ok ^ 1 };
        }
        const impl_v = wrap_impl_expected_bits(net, height, cand_time, hist);
        if (!verdicts_equal(mod_v, impl_v)) {
            const msg = std.fmt.bufPrint(&detail, "{s} h={d} len={d}", .{
                @tagName(net), height, len,
            }) catch "diff";
            return ctx.fail(.difficulty_mismatch, step, msg);
        }
        mix_u64(&hasher, height);
        mix_u64(&hasher, switch (mod_v) {
            .ok => |b| b,
            .err => |e| @as(u64, 0x1_0000_0000) | @intFromEnum(e),
        });
    }
    assert(ctx.suite == .difficulty_nu7);
    assert(heights[15] == mainnet_nu7);
    return finish_case(&hasher, 30);
}

// -----------------------------------------------------------------------------
// Suite 4: Testnet Minimum-Difficulty & Post-Activation Exceptions
// -----------------------------------------------------------------------------

fn eval_testnet_exceptions(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x5005 };
    var hasher = c.hash_init("HdrSuite04Testnt".*);
    var detail: [128]u8 = undefined;

    const heights = [_]u32{
        299_187, 299_188, 299_189,   583_999,   584_000,   584_001,
        653_605, 653_606, 4_465_025, 4_465_026, 4_465_027,
    };
    const gaps = [_]i64{ -500, -1, 0, 150, 151, 449, 450, 451, 899, 900, 901, 2000 };

    for (0..32) |idx| {
        const step: u32 = @intCast(idx + 1);
        const height = heights[idx % heights.len];
        const gap = gaps[rng.below(gaps.len)];
        const sp = model_target_spacing(.testnet, height);
        const hist = fill_difficulty_history(ws, &rng, .testnet, max_history, sp);
        // Ensure non-PoWLimit targets in window so min-difficulty switch is observable.
        for (0..max_history) |k| ws.history[k].bits = 0x1e0b_4000;
        const cand_i64: i64 = @as(i64, hist[0].time) + gap;
        const cand_t: u32 = if (cand_i64 < 0) 0 else @intCast(@min(cand_i64, std.math.maxInt(u32)));

        var mod_tn = model_expected_bits(.testnet, height, cand_t, hist);
        if (ws.fault == .corrupt_testnet_gap and height >= testnet_nu7 and gap == 151) {
            mod_tn = .{ .ok = model_pow_limit_bits(.testnet) };
        }
        const impl_tn = wrap_impl_expected_bits(.testnet, height, cand_t, hist);
        if (!verdicts_equal(mod_tn, impl_tn)) {
            const msg = std.fmt.bufPrint(&detail, "tn h={d} gap={d}", .{ height, gap }) catch "tn";
            return ctx.fail(.testnet_exception_mismatch, step, msg);
        }
        // Mainnet must never trigger Testnet min-difficulty at the same height and gap.
        const mod_mn = model_expected_bits(.mainnet, height, cand_t, hist);
        const impl_mn = wrap_impl_expected_bits(.mainnet, height, cand_t, hist);
        if (!verdicts_equal(mod_mn, impl_mn)) {
            const msg = std.fmt.bufPrint(&detail, "mn h={d} gap={d}", .{ height, gap }) catch "mn";
            return ctx.fail(.testnet_exception_mismatch, step, msg);
        }
        mix_u64(&hasher, height);
        mix_u64(&hasher, switch (mod_tn) {
            .ok => |b| b,
            .err => |e| @intFromEnum(e),
        });
    }
    assert(heights[1] == testnet_min_diff_start);
    assert(ctx.suite == .testnet_exceptions);
    return finish_case(&hasher, 32);
}

// -----------------------------------------------------------------------------
// Suite 5: Signed Boundaries, Truncation-Toward-Zero, Overflow & Underflow
// -----------------------------------------------------------------------------

fn eval_signed_overflow(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x6006 };
    var hasher = c.hash_init("HdrSuite05Signed".*);
    var detail: [128]u8 = undefined;

    const deltas = [_]i64{ -10_000, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 10_000 };
    const eras = [_]struct { net: Network, height: u32 }{
        .{ .net = .mainnet, .height = 100 },
        .{ .net = .mainnet, .height = mainnet_blossom },
        .{ .net = .mainnet, .height = mainnet_nu7 },
        .{ .net = .testnet, .height = testnet_nu7 },
    };

    for (0..28) |idx| {
        const step: u32 = @intCast(idx + 1);
        const era = eras[idx % eras.len];
        const win = model_averaging_window(era.net, era.height);
        const sp = model_target_spacing(era.net, era.height);
        const d_span: i64 = @as(i64, win) * @as(i64, sp);

        const mode = idx % 4;
        const base_bits: u32 = switch (mode) {
            0 => 0x1d01_2345,
            1 => model_pow_limit_bits(era.net), // Tests 102x Testnet PoWLimit > 2^256
            2 => 0x0101_0000, // Target = 1 -> TargetUnderflow
            else => 0x1c02_0000,
        };
        const delta = deltas[rng.below(deltas.len)];
        const mtp_old: u32 = if (mode == 3) std.math.maxInt(u32) - 10 else 100_000;
        const mtp_new: u32 = if (mode == 3) 10 else blk: {
            const raw: i64 = @as(i64, mtp_old) + d_span + delta;
            break :blk if (raw < 0) 0 else @intCast(@min(raw, std.math.maxInt(u32)));
        };

        for (0..win) |k| ws.history[k] = .{ .time = mtp_new, .bits = base_bits };
        for (win..win + median_span) |k| ws.history[k] = .{ .time = mtp_old, .bits = base_bits };
        const hist = ws.history[0 .. win + median_span];
        const cand_t = mtp_new +| sp;

        var mod_v = model_expected_bits(era.net, era.height, cand_t, hist);
        if (ws.fault == .corrupt_signed_trunc and delta < 0 and mod_v == .ok) {
            mod_v = .{ .ok = mod_v.ok ^ 1 };
        }
        const impl_v = wrap_impl_expected_bits(era.net, era.height, cand_t, hist);
        if (!verdicts_equal(mod_v, impl_v)) {
            const msg = std.fmt.bufPrint(&detail, "mode={d} h={d} d={d}", .{
                mode, era.height, delta,
            }) catch "signed";
            return ctx.fail(.signed_boundary_mismatch, step, msg);
        }
        mix_u64(&hasher, era.height);
        mix_u64(&hasher, switch (mod_v) {
            .ok => |b| b,
            .err => |e| @as(u64, 0x2_0000_0000) | @intFromEnum(e),
        });
    }
    assert(model_trunc_div(-3, 4) == 0);
    assert(model_trunc_div(-4, 4) == -1);
    return finish_case(&hasher, 28);
}

// -----------------------------------------------------------------------------
// Suite 6: Generated Forks (multi-branch work selection, mutations, rollback)
// -----------------------------------------------------------------------------

fn make_synth_header(
    ws: *const Workspace,
    net: Network,
    parent: c.Hash,
    time: u32,
    bits: u32,
    tag: u64,
) block.Header {
    var seed_buf: [48]u8 = undefined;
    @memcpy(seed_buf[0..32], &parent);
    std.mem.writeInt(u32, seed_buf[32..36], time, .little);
    std.mem.writeInt(u32, seed_buf[36..40], bits, .little);
    std.mem.writeInt(u64, seed_buf[40..48], tag, .little);
    const hash = c.sha256d(&seed_buf);
    const sol: []const u8 = if (net == .regtest) &ws.reg_solution else &ws.pub_solution;
    assert(sol.len == 36 or sol.len == 1344);
    assert(!std.mem.eql(u8, &hash, &parent));
    return .{
        .raw = &.{},
        .hash = hash,
        .parent = parent,
        .merkle_root = c.zero,
        .commitment = c.zero,
        .time = time,
        .bits = bits,
        .solution = sol,
    };
}

fn seed_fork_anchor(
    ws: *Workspace,
    rng: *seed_mod.Random,
    net: Network,
    start_height: u32,
    seed_count: u32,
) void {
    assert(seed_count >= 1 and seed_count <= max_history);
    const rnet: rules.Network = @enumFromInt(@intFromEnum(net));
    const sp = model_target_spacing(net, start_height + seed_count);
    var t: u32 = 1_800_000_000 + @as(u32, @intCast(rng.below(10_000)));
    const init_bits: u32 = if (net == .regtest) model_pow_limit_bits(.regtest) else 0x1e0c_8000;
    const init_work = model_work_for_bits(init_bits).?;

    var anchor_h = make_synth_header(ws, net, c.zero, t, init_bits, rng.next());
    ws.chains[0] = headers.Chain.seed(rnet, start_height, &anchor_h, init_work);
    ws.models[0] = ModelBranch.seed_from(net, start_height, &anchor_h, init_work);

    var i: u32 = 1;
    while (i < seed_count) : (i += 1) {
        t += sp;
        anchor_h = make_synth_header(ws, net, ws.chains[0].tip, t, init_bits, rng.next());
        ws.chains[0].extend_recording(&anchor_h, init_work) catch unreachable;
        assert(ws.models[0].push(&anchor_h, init_work));
    }
    assert(ws.chains[0].count == seed_count);
}

fn apply_fork_step(
    ws: *Workspace,
    branch: usize,
    rng: *seed_mod.Random,
    mutate: bool,
) struct { cls: FailureClass, accepted: bool } {
    assert(branch < max_fork_branches);
    const ch = &ws.chains[branch];
    const md = &ws.models[branch];
    const next_h = ch.height + 1;
    const hist = md.samples[0..md.count];
    const sp = model_target_spacing(md.network, next_h);
    const mtp = model_median_time(blk: {
        const n = @min(md.count, median_span);
        var buf: [median_span]u32 = undefined;
        for (0..n) |k| buf[k] = hist[k].time;
        break :blk buf[0..n];
    });
    const base_time: u32 = @max(mtp + 1, hist[0].time + @as(u32, @intCast(1 + rng.below(sp * 2))));
    const exp_bits = model_expected_bits(md.network, next_h, base_time, hist).ok;

    var cand_parent = md.tip;
    var cand_time = base_time;
    var cand_bits = exp_bits;
    var now: u64 = base_time;
    if (mutate) {
        switch (rng.below(5)) {
            0 => cand_bits ^= 1,
            1 => cand_time = mtp,
            2 => cand_time = mtp + @as(u32, @intCast(max_time_since_median + 1)),
            3 => now = cand_time -| (max_future_drift + 1),
            else => cand_parent[0] ^= 0x80,
        }
    }
    const hdr = make_synth_header(ws, md.network, cand_parent, cand_time, cand_bits, rng.next());

    const mod_parent_ok = std.mem.eql(u8, &hdr.parent, &md.tip);
    const mod_bits_v = model_expected_bits(md.network, next_h, hdr.time, hist);
    const mod_time_v = model_check_time(md.network, next_h, hdr.time, now, hist);
    const bits_ok = if (md.network == .regtest)
        model_regtest_accepts_bits(hdr.bits)
    else
        mod_bits_v == .ok and mod_bits_v.ok == hdr.bits;
    const mod_ok = mod_parent_ok and bits_ok and mod_time_v.outcome == .ok_now;

    const snap = ch.*;
    const impl_ok = if (md.network == .regtest)
        if (ch.advance(&hdr, now)) |_| true else |_| false
    else blk: {
        ch.check_context(&hdr, now) catch break :blk false;
        const w = pow.work(pow.decode_target(hdr.bits) catch break :blk false);
        ch.extend_recording(&hdr, w) catch break :blk false;
        break :blk true;
    };

    if (mod_ok != impl_ok) return .{ .cls = .fork_accept_mismatch, .accepted = false };
    if (!impl_ok) {
        const same_tip = std.mem.eql(u8, &ch.tip, &snap.tip);
        if (ch.height != snap.height or ch.work != snap.work or !same_tip) {
            return .{ .cls = .fork_mutation_rollback, .accepted = false };
        }
        return .{ .cls = .none, .accepted = false };
    }
    const w = model_work_for_bits(hdr.bits).?;
    assert(md.push(&hdr, w));
    if (ch.work != md.work or ch.height != md.height) {
        return .{ .cls = .fork_work_mismatch, .accepted = false };
    }
    return .{ .cls = .none, .accepted = true };
}

fn eval_generated_forks(ws: *Workspace, ctx: CaseCtx) CaseResult {
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x7007 };
    var hasher = c.hash_init("HdrSuite06Forks0".*);

    const net = pick_network(&rng);
    const start_h: u32 = switch (net) {
        .mainnet => if (rng.below(2) == 0) mainnet_nu7 - 118 else mainnet_blossom - 118,
        .testnet => switch (rng.below(3)) {
            0 => testnet_nu7 - 118,
            1 => testnet_max_time_start - 118,
            else => testnet_min_diff_start - 118,
        },
        .regtest => 0,
    };
    const seed_len: u32 = if (net == .regtest) 12 else max_history;
    seed_fork_anchor(ws, &rng, net, start_h, seed_len);

    const branch_count: usize = 2 + @as(usize, @intCast(rng.below(max_fork_branches - 1)));
    for (1..branch_count) |b| {
        ws.chains[b] = ws.chains[0];
        ws.models[b] = ws.models[0];
    }

    var steps: u32 = 0;
    for (0..max_fork_nodes) |node_idx| {
        steps = @intCast(node_idx + 1);
        const b: usize = @intCast(rng.below(@intCast(branch_count)));
        const mutate = (rng.below(4) == 0);
        const res = apply_fork_step(ws, b, &rng, mutate);
        if (res.cls != .none) return ctx.fail(res.cls, steps, "step");
        mix_u64(&hasher, @truncate(ws.chains[b].work));
    }

    // Best-branch selection: strictly greater cumulative work wins; ties keep incumbent.
    var best_impl: usize = 0;
    var best_mod: usize = 0;
    for (1..branch_count) |b| {
        if (ws.chains[b].work > ws.chains[best_impl].work) best_impl = b;
        if (ws.models[b].work > ws.models[best_mod].work) best_mod = b;
    }
    if (ws.fault == .corrupt_fork_select) best_impl = (best_impl + 1) % branch_count;
    if (best_impl != best_mod) return ctx.fail(.fork_selection_mismatch, steps, "best-branch");
    assert(ws.chains[best_impl].work == ws.models[best_mod].work);
    assert(ctx.suite == .generated_forks);
    mix_u64(&hasher, best_impl);
    return finish_case(&hasher, steps);
}

test {
    _ = @import("header_test.zig");
}
