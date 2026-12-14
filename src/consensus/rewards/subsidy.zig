//! Zcash block subsidy, issuance, Founders Reward, funding stream schedule,
//! fee allocation, and NU7 Network Sustainability Mechanism (NSM) reserve math.
//!
//! Covers Mainnet, Testnet, and Regtest across slow start, Blossom, halvings,
//! Canopy, NU6, NU6.1, and NU7 (ZIP 207, 214, 218, 234, 235, 236, 271, 1014-1016).
//! Zero heap allocation, zero I/O, bounded loops, explicit error sets.
const std = @import("std");
const codec = @import("../../common/root.zig").codec;
const assert = std.debug.assert;

pub const Network = enum(u8) {
    mainnet,
    testnet,
    regtest,
};

pub const Error = error{
    HeightOutOfRange,
    InvalidAmount,
    MissingReserveState,
    Overflow,
};

pub const max_height: u32 = 0x7fff_ffff;
pub const coin: u64 = 100_000_000;
pub const max_money: u64 = @intCast(codec.max_money);
pub const max_block_subsidy: u64 = 1_250_000_000;

pub const pre_blossom_spacing_s: u32 = 150;
pub const post_blossom_spacing_s: u32 = 75;
pub const post_nu7_spacing_s: u32 = 25;
pub const blossom_spacing_ratio: u32 = 2;
pub const nu7_spacing_ratio: u32 = 3;

pub const founders_divisor: u64 = 5;
pub const funding_denominator: u64 = 100;
pub const funding_address_periods_per_halving: u32 = 48;
pub const post_nu6_stream_blocks: u32 = 420_000;

pub const lockbox_disbursement_chunks: u8 = 10;
pub const lockbox_disbursement_total: u64 = 78_750 * coin;
pub const lockbox_disbursement_chunk: u64 = lockbox_disbursement_total /
    lockbox_disbursement_chunks;

pub const nsm_fee_numerator: u64 = 6;
pub const nsm_fee_denominator: u64 = 10;
pub const reissuance_ln2_scaled: u128 = 6_931_680_000;
pub const reissuance_denominator: u128 = 10_000_000_000;
pub const reissuance_start_halving: u32 = 3;

pub const Params = struct {
    slow_start_interval: u32,
    slow_start_shift: u32,
    pre_blossom_halving_interval: u32,
    post_blossom_halving_interval: u32,
    overwinter: u32,
    sapling: u32,
    blossom: u32,
    heartwood: u32,
    canopy: u32,
    nu5: ?u32,
    nu6: ?u32,
    nu6_1: ?u32,
    nu6_2: ?u32,
    nu6_3: ?u32,
    nu7: ?u32,
    first_halving: u32,
    initial_nsm_reserve: u64,
};

pub const ReserveState = struct {
    balance: u64 = 0,

    pub fn seed(network: Network) ReserveState {
        const balance = params(network).initial_nsm_reserve;
        assert(balance <= max_money);
        assert((network == .regtest) == (balance == 0));
        return .{ .balance = balance };
    }
};

pub const ReserveTransition = struct {
    removed: u64,
    reissued: u64,
    next: ?ReserveState,
};

pub const FeeSplit = struct {
    miner: u64,
    nsm_removed: u64,
};

pub const StreamEra = enum(u8) {
    none,
    zip214_rev0,
    nu6_zip1015,
    nu6_1_zip1016,
};

pub const StreamRange = struct {
    era: StreamEra,
    start: u32,
    end: u32,
};

pub const Split = struct {
    scheduled_subsidy: u64,
    reissuance_bonus: u64,
    total_subsidy: u64,
    miner: u64,
    founders_reward: u64,
    ecc: u64,
    zcash_foundation: u64,
    major_grants: u64,
    deferred_deposit: u64,
    deferred_disbursement: u64,
    deferred_delta: i64,
};

const mainnet_params: Params = .{
    .slow_start_interval = 20_000,
    .slow_start_shift = 10_000,
    .pre_blossom_halving_interval = 840_000,
    .post_blossom_halving_interval = 1_680_000,
    .overwinter = 347_500,
    .sapling = 419_200,
    .blossom = 653_600,
    .heartwood = 903_000,
    .canopy = 1_046_400,
    .nu5 = 1_687_104,
    .nu6 = 2_726_400,
    .nu6_1 = 3_146_400,
    .nu6_2 = 3_364_600,
    .nu6_3 = 3_428_143,
    .nu7 = 3_543_405,
    .first_halving = 1_046_400,
    .initial_nsm_reserve = 36_858_445_520,
};

const testnet_params: Params = .{
    .slow_start_interval = 20_000,
    .slow_start_shift = 10_000,
    .pre_blossom_halving_interval = 840_000,
    .post_blossom_halving_interval = 1_680_000,
    .overwinter = 207_500,
    .sapling = 280_000,
    .blossom = 584_000,
    .heartwood = 903_800,
    .canopy = 1_028_500,
    .nu5 = 1_842_420,
    .nu6 = 2_976_000,
    .nu6_1 = 3_536_500,
    .nu6_2 = 4_052_000,
    .nu6_3 = 4_134_000,
    .nu7 = 4_465_026,
    .first_halving = 1_116_000,
    .initial_nsm_reserve = 55_768_414_957,
};

const regtest_params: Params = .{
    .slow_start_interval = 0,
    .slow_start_shift = 0,
    .pre_blossom_halving_interval = 144,
    .post_blossom_halving_interval = 288,
    .overwinter = 1,
    .sapling = 1,
    .blossom = 1,
    .heartwood = 1,
    .canopy = 1,
    .nu5 = null,
    .nu6 = null,
    .nu6_1 = null,
    .nu6_2 = null,
    .nu6_3 = null,
    .nu7 = null,
    .first_halving = 287,
    .initial_nsm_reserve = 0,
};

const mainnet_reissuance_height: ?u32 = compute_reissuance_height(.mainnet);
const testnet_reissuance_height: ?u32 = compute_reissuance_height(.testnet);
const regtest_reissuance_height: ?u32 = compute_reissuance_height(.regtest);

comptime {
    assert(max_height == std.math.maxInt(i32));
    assert(max_money == 21_000_000 * coin);
    assert(max_block_subsidy == (25 * coin) / 2);
    assert(pre_blossom_spacing_s == post_blossom_spacing_s * blossom_spacing_ratio);
    assert(post_blossom_spacing_s == post_nu7_spacing_s * nu7_spacing_ratio);
    assert(lockbox_disbursement_chunk * lockbox_disbursement_chunks ==
        lockbox_disbursement_total);
    assert(mainnet_params.slow_start_interval == 2 * mainnet_params.slow_start_shift);
    assert(testnet_params.slow_start_interval == 2 * testnet_params.slow_start_shift);
    assert(mainnet_params.post_blossom_halving_interval ==
        mainnet_params.pre_blossom_halving_interval * blossom_spacing_ratio);
    assert(testnet_params.post_blossom_halving_interval ==
        testnet_params.pre_blossom_halving_interval * blossom_spacing_ratio);
    assert(regtest_params.post_blossom_halving_interval ==
        regtest_params.pre_blossom_halving_interval * blossom_spacing_ratio);
    assert(mainnet_params.post_blossom_halving_interval %
        funding_address_periods_per_halving == 0);
    assert(testnet_params.post_blossom_halving_interval %
        funding_address_periods_per_halving == 0);
    assert(regtest_params.post_blossom_halving_interval %
        funding_address_periods_per_halving == 0);
    assert(mainnet_reissuance_height == 8_939_664);
    assert(testnet_reissuance_height == 7_305_222);
    assert(regtest_reissuance_height == null);
}

pub fn params(network: Network) Params {
    const result = switch (network) {
        .mainnet => mainnet_params,
        .testnet => testnet_params,
        .regtest => regtest_params,
    };
    assert(result.pre_blossom_halving_interval > 0);
    assert(result.blossom <= result.canopy);
    return result;
}

pub fn target_spacing_s(network: Network, height: u32) Error!u32 {
    if (height > max_height) return error.HeightOutOfRange;
    const spacing = target_spacing_unchecked(network, height);
    assert(spacing == pre_blossom_spacing_s or
        spacing == post_blossom_spacing_s or
        spacing == post_nu7_spacing_s);
    assert(pre_blossom_spacing_s % spacing == 0);
    return spacing;
}

fn target_spacing_unchecked(network: Network, height: u32) u32 {
    assert(height <= max_height);
    const p = params(network);
    if (p.nu7) |nu7| {
        if (height >= nu7) return post_nu7_spacing_s;
    }
    const spacing: u32 = if (height >= p.blossom)
        post_blossom_spacing_s
    else
        pre_blossom_spacing_s;
    assert(spacing > 0);
    return spacing;
}

pub fn halving(network: Network, height: u32) Error!u32 {
    if (height > max_height) return error.HeightOutOfRange;
    const index = halving_unchecked(network, height);
    assert(index <= height);
    assert(height >= params(network).slow_start_shift or index == 0);
    return index;
}

fn halving_unchecked(network: Network, height: u32) u32 {
    assert(height <= max_height);
    const p = params(network);
    if (height < p.slow_start_shift) return 0;

    // Sum block-seconds across spacing eras so every era shares one integer denominator.
    var total_seconds: i64 = -@as(i64, p.slow_start_shift) * @as(i64, pre_blossom_spacing_s);
    const era0_end = @min(height, p.blossom);
    total_seconds += @as(i64, era0_end) * @as(i64, pre_blossom_spacing_s);

    if (height > p.blossom) {
        const era1_end = if (p.nu7) |nu7| @min(height, nu7) else height;
        assert(era1_end >= p.blossom);
        total_seconds += @as(i64, era1_end - p.blossom) * @as(i64, post_blossom_spacing_s);
    }
    if (p.nu7) |nu7| {
        if (height > nu7) {
            total_seconds += @as(i64, height - nu7) * @as(i64, post_nu7_spacing_s);
        }
    }

    if (total_seconds <= 0) return 0;
    const denom: i64 = @as(i64, p.pre_blossom_halving_interval) * @as(i64, pre_blossom_spacing_s);
    assert(denom > 0);
    return @intCast(@divTrunc(total_seconds, denom));
}

pub fn halving_divisor(network: Network, height: u32) Error!?u64 {
    const index = try halving(network, height);
    if (index >= 64) return null;
    const divisor: u64 = @as(u64, 1) << @intCast(index);
    assert(divisor >= 1);
    assert((divisor & (divisor - 1)) == 0);
    return divisor;
}

pub fn height_for_halving(network: Network, halving_index: u32) ?u32 {
    if (halving_index == 0) return 0;
    if (halving_unchecked(network, max_height) < halving_index) return null;

    var low: u32 = 0;
    var high: u32 = max_height;
    for (0..32) |_| {
        if (low == high) break;
        const mid = low + (high - low) / 2;
        if (halving_unchecked(network, mid) < halving_index) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    assert(low == high);
    assert(halving_unchecked(network, low) == halving_index);
    assert(low == 0 or halving_unchecked(network, low - 1) < halving_index);
    return low;
}

pub fn nu7_adjusted_height(network: Network, pre_nu7_height: u32) Error!u32 {
    if (pre_nu7_height > max_height) return error.HeightOutOfRange;
    const nu7 = params(network).nu7 orelse return pre_nu7_height;
    if (pre_nu7_height <= nu7) return pre_nu7_height;

    const delta: u64 = @as(u64, pre_nu7_height - nu7) * @as(u64, nu7_spacing_ratio);
    const moved: u64 = @as(u64, nu7) + delta;
    if (moved > max_height) return error.HeightOutOfRange;
    assert(moved > pre_nu7_height);
    assert(moved <= max_height);
    return @intCast(moved);
}

pub fn scheduled_subsidy(network: Network, height: u32) Error!u64 {
    if (height > max_height) return error.HeightOutOfRange;
    const result = scheduled_subsidy_unchecked(network, height);
    assert(result <= max_block_subsidy);
    assert(result <= max_money);
    return result;
}

fn scheduled_subsidy_unchecked(network: Network, height: u32) u64 {
    assert(height <= max_height);
    const index = halving_unchecked(network, height);
    if (index >= 64) return 0;
    const divisor: u64 = @as(u64, 1) << @intCast(index);
    const p = params(network);

    if (height < p.slow_start_interval) {
        const rate = @divExact(max_block_subsidy, p.slow_start_interval);
        const factor: u64 = if (height < p.slow_start_shift) height else height + 1;
        const result = rate * factor;
        assert(result <= max_block_subsidy);
        return result;
    }

    const spacing = target_spacing_unchecked(network, height);
    const spacing_divisor: u128 = @divExact(pre_blossom_spacing_s, spacing);
    const total_divisor: u128 = spacing_divisor * @as(u128, divisor);
    const result: u64 = @intCast(@divFloor(@as(u128, max_block_subsidy), total_divisor));
    assert(result <= max_block_subsidy);
    return result;
}

pub fn scheduled_issuance(network: Network, height: u32) Error!u128 {
    if (height > max_height) return error.HeightOutOfRange;
    const total = scheduled_issuance_unchecked(network, height);
    assert(height > 0 or total == 0);
    assert(total <= @as(u128, height) * @as(u128, max_block_subsidy));
    return total;
}

fn sum_one_through(n: u128) u128 {
    assert(n <= @as(u128, max_height) + 1);
    const result = @divExact(n * (n + 1), 2);
    assert(result >= n);
    return result;
}

fn scheduled_issuance_unchecked(network: Network, height: u32) u128 {
    assert(height <= max_height);
    if (height == 0) return 0;
    const p = params(network);
    var total: u128 = 0;

    if (p.slow_start_interval > 0) {
        assert(p.slow_start_shift > 0);
        assert(p.slow_start_interval < p.first_halving);
        const rate: u128 = @divExact(max_block_subsidy, p.slow_start_interval);
        const slow_end: u128 = @min(height, p.slow_start_interval - 1);
        const phase1_end = @min(slow_end, @as(u128, p.slow_start_shift - 1));
        total += sum_one_through(phase1_end) * rate;
        if (slow_end >= p.slow_start_shift) {
            const phase2 = sum_one_through(slow_end + 1) - sum_one_through(p.slow_start_shift);
            total += phase2 * rate;
        }
    }

    var block: u32 = @max(p.slow_start_interval, 1);
    for (0..70) |_| {
        if (block > height) break;
        if (halving_unchecked(network, block) >= 64) break;
        const sub: u128 = scheduled_subsidy_unchecked(network, block);
        const next_boundary = next_subsidy_boundary(network, block);
        const run_end: u32 = if (next_boundary) |b| @min(b - 1, height) else height;
        assert(run_end >= block);
        total += @as(u128, run_end - block + 1) * sub;
        if (run_end == height) break;
        block = run_end + 1;
    } else unreachable;

    return total;
}

fn next_subsidy_boundary(network: Network, height: u32) ?u32 {
    assert(height <= max_height);
    const p = params(network);
    const next_spacing: ?u32 = if (height < p.blossom)
        p.blossom
    else if (p.nu7 != null and height < p.nu7.?)
        p.nu7.?
    else
        null;

    const current_halving = halving_unchecked(network, height);
    const next_halving = if (current_halving < std.math.maxInt(u32))
        height_for_halving(network, current_halving + 1)
    else
        null;

    const result: ?u32 = if (next_spacing != null and next_halving != null)
        @min(next_spacing.?, next_halving.?)
    else
        next_spacing orelse next_halving;
    if (result) |b| assert(b > height);
    return result;
}

pub fn expected_issued_supply(network: Network, height: u32) Error!u64 {
    const total = try scheduled_issuance(network, height);
    const clamped: u64 = @intCast(@min(total, @as(u128, max_money)));
    assert(clamped <= max_money);
    assert(height > 0 or clamped == 0);
    return clamped;
}

pub fn reissuance_numerator(network: Network) u128 {
    const p = params(network);
    const nu7_interval: u128 = @as(u128, p.post_blossom_halving_interval) *
        @as(u128, nu7_spacing_ratio);
    assert(nu7_interval > 0);
    const numerator = reissuance_ln2_scaled / nu7_interval;
    assert(numerator > 0);
    assert(numerator < reissuance_denominator);
    return numerator;
}

fn compute_reissuance_height(network: Network) ?u32 {
    @setEvalBranchQuota(10_000);
    const nu7 = params(network).nu7 orelse return null;
    const third_halving = height_for_halving(network, reissuance_start_halving) orelse return null;
    const run_end: u32 = if (height_for_halving(network, reissuance_start_halving + 1)) |fourth|
        fourth - 1
    else
        max_height;

    const first_candidate: u32 = @max(third_halving + 1, nu7);
    if (first_candidate > run_end) return null;

    const supply_before = scheduled_issuance_unchecked(network, first_candidate - 1);
    const sub: u128 = scheduled_subsidy_unchecked(network, first_candidate);
    if (sub == 0) return null;

    const numerator = reissuance_numerator(network);
    const max_reserve: u128 = ((sub - 1) * reissuance_denominator) / numerator;
    const reserve: u128 = if (@as(u128, max_money) > supply_before)
        @as(u128, max_money) - supply_before
    else
        0;
    const excess: u128 = if (reserve > max_reserve) reserve - max_reserve else 0;
    const blocks_until: u128 = if (excess == 0) 0 else (excess - 1) / sub + 1;
    const crossing: u128 = @as(u128, first_candidate) + blocks_until;
    if (crossing > run_end) return null;

    const result: u32 = @intCast(crossing);
    assert(result >= first_candidate);
    assert(result <= run_end);
    return result;
}

pub fn nsm_reissuance_height(network: Network) ?u32 {
    const result = switch (network) {
        .mainnet => mainnet_reissuance_height,
        .testnet => testnet_reissuance_height,
        .regtest => regtest_reissuance_height,
    };
    if (result) |h| {
        assert(h <= max_height);
        assert(params(network).nu7 != null);
    }
    return result;
}

pub fn is_reissuance_active(network: Network, height: u32) Error!bool {
    if (height > max_height) return error.HeightOutOfRange;
    const start = nsm_reissuance_height(network) orelse return false;
    const active = height >= start;
    assert(!active or params(network).nu7 != null);
    assert(!active or height >= params(network).nu7.?);
    return active;
}

pub fn reissuance_bonus(network: Network, parent_reserve: ReserveState) Error!u64 {
    if (parent_reserve.balance > max_money) return error.InvalidAmount;
    if (parent_reserve.balance == 0) return 0;

    const numerator = reissuance_numerator(network);
    const product: u128 = @as(u128, parent_reserve.balance) * numerator;
    const bonus_u128: u128 = (product + reissuance_denominator - 1) / reissuance_denominator;
    if (bonus_u128 > max_money) return error.Overflow;

    const bonus: u64 = @intCast(bonus_u128);
    assert(bonus >= 1);
    assert(bonus <= parent_reserve.balance);
    return bonus;
}

pub fn subsidy(network: Network, height: u32, parent_reserve: ?ReserveState) Error!u64 {
    const scheduled = try scheduled_subsidy(network, height);
    if (!try is_reissuance_active(network, height)) {
        if (parent_reserve) |reserve| {
            if (reserve.balance > max_money) return error.InvalidAmount;
        }
        return scheduled;
    }

    const reserve = parent_reserve orelse return error.MissingReserveState;
    const bonus = try reissuance_bonus(network, reserve);
    const total: u128 = @as(u128, scheduled) + @as(u128, bonus);
    if (total > max_money) return error.Overflow;

    const result: u64 = @intCast(total);
    assert(result >= scheduled);
    assert(result <= max_money);
    return result;
}

pub fn fee_split(network: Network, height: u32, block_fees: u64) Error!FeeSplit {
    if (height > max_height) return error.HeightOutOfRange;
    if (block_fees > max_money) return error.InvalidAmount;

    const nu7 = params(network).nu7;
    if (nu7 == null or height < nu7.?) {
        return .{ .miner = block_fees, .nsm_removed = 0 };
    }

    const removed_u128: u128 = (@as(u128, block_fees) * @as(u128, nsm_fee_numerator)) /
        @as(u128, nsm_fee_denominator);
    const removed: u64 = @intCast(removed_u128);
    assert(removed <= block_fees);
    const miner = block_fees - removed;
    assert(miner + removed == block_fees);
    return .{ .miner = miner, .nsm_removed = removed };
}

pub fn advance_reserve(
    network: Network,
    height: u32,
    block_fees: u64,
    parent_reserve: ?ReserveState,
) Error!ReserveTransition {
    const fees = try fee_split(network, height, block_fees);
    const reissuing = try is_reissuance_active(network, height);
    const nu7 = params(network).nu7;

    if (parent_reserve) |reserve| {
        if (reserve.balance > max_money) return error.InvalidAmount;
    }
    if (nu7 == null or height < nu7.?) {
        assert(fees.nsm_removed == 0);
        assert(!reissuing);
        return .{ .removed = 0, .reissued = 0, .next = parent_reserve };
    }

    const reissued: u64 = if (reissuing) blk: {
        const reserve = parent_reserve orelse return error.MissingReserveState;
        break :blk try reissuance_bonus(network, reserve);
    } else 0;

    const next: ?ReserveState = if (parent_reserve) |reserve| blk: {
        assert(reissued <= reserve.balance);
        const after_reissue: u128 = @as(u128, reserve.balance) - @as(u128, reissued);
        const updated: u128 = after_reissue + @as(u128, fees.nsm_removed);
        if (updated > max_money) return error.Overflow;
        break :blk .{ .balance = @intCast(updated) };
    } else null;

    if (next) |state| assert(state.balance <= max_money);
    return .{ .removed = fees.nsm_removed, .reissued = reissued, .next = next };
}

pub fn founders_reward(network: Network, height: u32) Error!u64 {
    if (height > max_height) return error.HeightOutOfRange;
    if (height == 0) return 0;
    const p = params(network);
    if (height >= p.canopy or halving_unchecked(network, height) >= 1) return 0;

    const scheduled = scheduled_subsidy_unchecked(network, height);
    const reward = @divExact(scheduled, founders_divisor);
    assert(reward * founders_divisor == scheduled);
    assert(reward <= scheduled);
    return reward;
}

pub fn stream_range(network: Network, height: u32) Error!?StreamRange {
    if (height > max_height) return error.HeightOutOfRange;
    const p = params(network);
    if (height < p.canopy) return null;

    const result: ?StreamRange = switch (network) {
        .regtest => null,
        .mainnet => select_stream(height, .{
            .{ .era = .zip214_rev0, .start = 1_046_400, .end = 2_726_400 },
            .{
                .era = .nu6_zip1015,
                .start = 2_726_400,
                .end = 2_726_400 + post_nu6_stream_blocks,
            },
            .{
                .era = .nu6_1_zip1016,
                .start = 3_146_400,
                .end = try nu7_adjusted_height(.mainnet, 4_406_400),
            },
        }),
        .testnet => select_stream(height, .{
            .{ .era = .zip214_rev0, .start = 1_028_500, .end = 2_796_000 },
            .{
                .era = .nu6_zip1015,
                .start = 2_976_000,
                .end = 2_976_000 + post_nu6_stream_blocks,
            },
            .{
                .era = .nu6_1_zip1016,
                .start = 3_536_500,
                .end = try nu7_adjusted_height(.testnet, 4_476_000),
            },
        }),
    };
    if (result) |range| {
        assert(height >= range.start);
        assert(height < range.end);
    }
    return result;
}

fn select_stream(height: u32, ranges: [3]StreamRange) ?StreamRange {
    assert(ranges[0].end <= ranges[1].start);
    assert(ranges[1].end <= ranges[2].start);
    for (ranges) |range| {
        assert(range.start < range.end);
        if (height >= range.start and height < range.end) return range;
    }
    return null;
}

pub fn funding_stream_address_period(network: Network, height: u32) Error!i64 {
    if (height > max_height) return error.HeightOutOfRange;
    const p = params(network);
    const interval: i64 = @divExact(
        p.post_blossom_halving_interval,
        funding_address_periods_per_halving,
    );
    assert(interval > 0);

    if (p.nu7) |nu7| {
        if (height >= nu7) {
            const offset = period_offset(nu7, p);
            const ratio: i64 = nu7_spacing_ratio;
            const num = ratio * offset + (@as(i64, height) - @as(i64, nu7));
            const result = @divFloor(num, ratio * interval);
            assert(result >= @divFloor(offset, interval));
            return result;
        }
    }

    const offset = period_offset(height, p);
    return @divFloor(offset, interval);
}

fn period_offset(height: u32, p: Params) i64 {
    assert(height <= max_height);
    assert(p.post_blossom_halving_interval > 0);
    return @as(i64, height) - @as(i64, p.first_halving) +
        @as(i64, p.post_blossom_halving_interval);
}

pub fn split(network: Network, height: u32, parent_reserve: ?ReserveState) Error!Split {
    const scheduled = try scheduled_subsidy(network, height);
    const total = try subsidy(network, height, parent_reserve);
    assert(total >= scheduled);
    const bonus = total - scheduled;

    const fr = try founders_reward(network, height);
    const active_stream = if (total > 0) try stream_range(network, height) else null;

    var ecc: u64 = 0;
    var zf: u64 = 0;
    var mg: u64 = 0;
    var deferred: u64 = 0;
    if (active_stream) |range| {
        switch (range.era) {
            .zip214_rev0 => {
                ecc = stream_share(total, 7);
                zf = stream_share(total, 5);
                mg = stream_share(total, 8);
            },
            .nu6_zip1015, .nu6_1_zip1016 => {
                deferred = stream_share(total, 12);
                mg = stream_share(total, 8);
            },
            .none => unreachable,
        }
    }

    const nu6_1 = params(network).nu6_1;
    const disbursement: u64 = if (nu6_1 != null and height == nu6_1.?)
        lockbox_disbursement_total
    else
        0;
    const non_miner = fr + ecc + zf + mg + deferred;
    assert(non_miner <= total);
    const miner = total - non_miner;
    const deferred_delta: i64 = @as(i64, @intCast(deferred)) -
        @as(i64, @intCast(disbursement));

    assert(miner + fr + ecc + zf + mg + deferred == total);
    return .{
        .scheduled_subsidy = scheduled,
        .reissuance_bonus = bonus,
        .total_subsidy = total,
        .miner = miner,
        .founders_reward = fr,
        .ecc = ecc,
        .zcash_foundation = zf,
        .major_grants = mg,
        .deferred_deposit = deferred,
        .deferred_disbursement = disbursement,
        .deferred_delta = deferred_delta,
    };
}

fn stream_share(total_subsidy: u64, numerator: u64) u64 {
    assert(total_subsidy <= max_money);
    assert(numerator <= funding_denominator);
    const value: u128 = (@as(u128, total_subsidy) * @as(u128, numerator)) /
        @as(u128, funding_denominator);
    const result: u64 = @intCast(value);
    assert(result <= total_subsidy);
    return result;
}

test "mainnet known subsidy, halving, slow start, Blossom, and NU7 boundaries" {
    try std.testing.expectEqual(@as(u64, 0), try scheduled_subsidy(.mainnet, 0));
    try std.testing.expectEqual(@as(u64, 62_500), try scheduled_subsidy(.mainnet, 1));
    try std.testing.expectEqual(@as(u64, 624_937_500), try scheduled_subsidy(.mainnet, 9_999));
    try std.testing.expectEqual(@as(u64, 625_062_500), try scheduled_subsidy(.mainnet, 10_000));
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try scheduled_subsidy(.mainnet, 19_999));
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try scheduled_subsidy(.mainnet, 20_000));
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try scheduled_subsidy(.mainnet, 653_599));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.mainnet, 653_600));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.mainnet, 1_046_399));
    try std.testing.expectEqual(@as(u64, 312_500_000), try scheduled_subsidy(.mainnet, 1_046_400));
    try std.testing.expectEqual(@as(u64, 156_250_000), try scheduled_subsidy(.mainnet, 2_726_400));
    try std.testing.expectEqual(@as(u64, 156_250_000), try scheduled_subsidy(.mainnet, 3_543_404));
    try std.testing.expectEqual(@as(u64, 52_083_333), try scheduled_subsidy(.mainnet, 3_543_405));
    try std.testing.expectEqual(@as(u64, 52_083_333), try scheduled_subsidy(.mainnet, 6_132_389));
    try std.testing.expectEqual(@as(u64, 26_041_666), try scheduled_subsidy(.mainnet, 6_132_390));
    try std.testing.expectEqual(@as(u64, 13_020_833), try scheduled_subsidy(.mainnet, 11_172_390));
    try std.testing.expectEqual(@as(?u32, 1_046_400), height_for_halving(.mainnet, 1));
    try std.testing.expectEqual(@as(?u32, 2_726_400), height_for_halving(.mainnet, 2));
    try std.testing.expectEqual(@as(?u32, 6_132_390), height_for_halving(.mainnet, 3));
    try std.testing.expectEqual(@as(?u32, 11_172_390), height_for_halving(.mainnet, 4));
    // Floor(1_250_000_000 / (6 * 2^27)) == 1, then 0 at halving 28.
    const h27 = height_for_halving(.mainnet, 27).?;
    const h28 = height_for_halving(.mainnet, 28).?;
    try std.testing.expectEqual(@as(u64, 1), try scheduled_subsidy(.mainnet, h27));
    try std.testing.expectEqual(@as(u64, 0), try scheduled_subsidy(.mainnet, h28));
    try std.testing.expectEqual(@as(u64, 0), try scheduled_subsidy(.mainnet, max_height));
}

test "testnet and regtest known subsidy and halving boundaries" {
    try std.testing.expectEqual(@as(u64, 0), try scheduled_subsidy(.testnet, 0));
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try scheduled_subsidy(.testnet, 583_999));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.testnet, 584_000));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.testnet, 1_028_500));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.testnet, 1_115_999));
    try std.testing.expectEqual(@as(u64, 312_500_000), try scheduled_subsidy(.testnet, 1_116_000));
    try std.testing.expectEqual(@as(u64, 156_250_000), try scheduled_subsidy(.testnet, 2_796_000));
    try std.testing.expectEqual(@as(u64, 156_250_000), try scheduled_subsidy(.testnet, 4_465_025));
    try std.testing.expectEqual(@as(u64, 52_083_333), try scheduled_subsidy(.testnet, 4_465_026));
    try std.testing.expectEqual(@as(u64, 52_083_333), try scheduled_subsidy(.testnet, 4_497_947));
    try std.testing.expectEqual(@as(u64, 26_041_666), try scheduled_subsidy(.testnet, 4_497_948));
    try std.testing.expectEqual(@as(?u32, 1_116_000), height_for_halving(.testnet, 1));
    try std.testing.expectEqual(@as(?u32, 2_796_000), height_for_halving(.testnet, 2));
    try std.testing.expectEqual(@as(?u32, 4_497_948), height_for_halving(.testnet, 3));
    try std.testing.expectEqual(@as(?u32, 9_537_948), height_for_halving(.testnet, 4));

    // Regtest has no slow start and 144-block pre-Blossom halving interval (Blossom at 1).
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try scheduled_subsidy(.regtest, 0));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.regtest, 1));
    try std.testing.expectEqual(@as(u64, 625_000_000), try scheduled_subsidy(.regtest, 286));
    try std.testing.expectEqual(@as(u64, 312_500_000), try scheduled_subsidy(.regtest, 287));
    try std.testing.expectEqual(@as(?u32, 287), height_for_halving(.regtest, 1));
    try std.testing.expectEqual(@as(u128, 0), try scheduled_issuance(.regtest, 0));
    try std.testing.expectEqual(@as(u128, 625_000_000), try scheduled_issuance(.regtest, 1));
}

test "mainnet pre-NU6 and NU7 scheduled issuance and NSM crossing exact match" {
    // At last pre-NU6 height 2,726,399, halving schedule issued exactly 15,750,000 ZEC.
    try std.testing.expectEqual(
        @as(u128, 15_750_000 * coin),
        try scheduled_issuance(.mainnet, 2_726_399),
    );
    // Exact NU6.1..third-halving sum from ZIP 218 oracle.
    const stream_sum = try scheduled_issuance(.mainnet, 6_132_389) -
        try scheduled_issuance(.mainnet, 3_146_399);
    try std.testing.expectEqual(@as(u128, 196_874_999_137_005), stream_sum);

    // Independently check the crossing condition at crossing - 1 vs crossing on both networks.
    for ([_]Network{ .mainnet, .testnet }) |network| {
        const crossing = nsm_reissuance_height(network).?;
        const sub = try scheduled_subsidy(network, crossing);
        const before_supply = try scheduled_issuance(network, crossing - 2);
        const at_supply = try scheduled_issuance(network, crossing - 1);
        const before_res = ReserveState{
            .balance = @intCast(@as(u128, max_money) - before_supply),
        };
        const at_res = ReserveState{
            .balance = @intCast(@as(u128, max_money) - at_supply),
        };
        try std.testing.expect(try reissuance_bonus(network, before_res) >= sub);
        try std.testing.expect(try reissuance_bonus(network, at_res) < sub);
    }
}

test "split payouts across all mainnet and testnet eras including NU6.1 and NU7" {
    // Mainnet slow start block 1.
    const m1 = try split(.mainnet, 1, null);
    try std.testing.expectEqual(@as(u64, 50_000), m1.miner);
    try std.testing.expectEqual(@as(u64, 12_500), m1.founders_reward);

    // Mainnet Canopy activation.
    const mc = try split(.mainnet, 1_046_400, null);
    try std.testing.expectEqual(@as(u64, 250_000_000), mc.miner);
    try std.testing.expectEqual(@as(u64, 21_875_000), mc.ecc);
    try std.testing.expectEqual(@as(u64, 15_625_000), mc.zcash_foundation);
    try std.testing.expectEqual(@as(u64, 25_000_000), mc.major_grants);

    // Mainnet NU6.1 activation (includes one-time 78,750 ZEC lockbox disbursement).
    const m61 = try split(.mainnet, 3_146_400, null);
    try std.testing.expectEqual(@as(u64, 125_000_000), m61.miner);
    try std.testing.expectEqual(@as(u64, 12_500_000), m61.major_grants);
    try std.testing.expectEqual(@as(u64, 18_750_000), m61.deferred_deposit);
    try std.testing.expectEqual(lockbox_disbursement_total, m61.deferred_disbursement);
    try std.testing.expectEqual(
        @as(i64, 18_750_000) - @as(i64, @intCast(lockbox_disbursement_total)),
        m61.deferred_delta,
    );

    // Mainnet NU7 activation.
    const m7 = try split(.mainnet, 3_543_405, null);
    try std.testing.expectEqual(@as(u64, 52_083_333), m7.total_subsidy);
    try std.testing.expectEqual(@as(u64, 41_666_668), m7.miner);
    try std.testing.expectEqual(@as(u64, 4_166_666), m7.major_grants);
    try std.testing.expectEqual(@as(u64, 6_249_999), m7.deferred_deposit);

    // Mainnet NU7 reissuance crossing requires parent reserve state.
    try std.testing.expectError(
        error.MissingReserveState,
        split(.mainnet, 8_939_664, null),
    );
    const seed_state = ReserveState.seed(.mainnet);
    const mr = try split(.mainnet, 8_939_664, seed_state);
    try std.testing.expectEqual(@as(u64, 26_041_666), mr.scheduled_subsidy);
    try std.testing.expectEqual(@as(u64, 5_069), mr.reissuance_bonus);
    try std.testing.expectEqual(@as(u64, 26_046_735), mr.miner);

    // Testnet Canopy (pre-halving 6.25 ZEC funding streams) and post-NU6 gap.
    const tc = try split(.testnet, 1_028_500, null);
    try std.testing.expectEqual(@as(u64, 500_000_000), tc.miner);
    try std.testing.expectEqual(@as(u64, 43_750_000), tc.ecc);
    try std.testing.expectEqual(@as(u64, 31_250_000), tc.zcash_foundation);
    try std.testing.expectEqual(@as(u64, 50_000_000), tc.major_grants);
    const tgap = try split(.testnet, 2_796_000, null);
    try std.testing.expectEqual(@as(u64, 156_250_000), tgap.miner);
    try std.testing.expectEqual(@as(u64, 0), tgap.deferred_deposit);
}

test "fee split, reserve transitions, address periods, and error boundaries" {
    const pre = try fee_split(.mainnet, 3_543_404, 17);
    try std.testing.expectEqual(@as(u64, 17), pre.miner);
    try std.testing.expectEqual(@as(u64, 0), pre.nsm_removed);

    const post = try fee_split(.mainnet, 3_543_405, 17);
    try std.testing.expectEqual(@as(u64, 7), post.miner);
    try std.testing.expectEqual(@as(u64, 10), post.nsm_removed);

    const max_split = try fee_split(.mainnet, 3_543_405, max_money);
    try std.testing.expectEqual(@as(u64, 840_000_000_000_000), max_split.miner);
    try std.testing.expectEqual(@as(u64, 1_260_000_000_000_000), max_split.nsm_removed);

    // Reserve progression at NU7 activation and at reissuance crossing.
    const seed = ReserveState.seed(.mainnet);
    const step1 = try advance_reserve(.mainnet, 3_543_405, 300_000, seed);
    try std.testing.expectEqual(@as(u64, 180_000), step1.removed);
    try std.testing.expectEqual(@as(u64, 0), step1.reissued);
    try std.testing.expectEqual(seed.balance + 180_000, step1.next.?.balance);

    const step2 = try advance_reserve(.mainnet, 8_939_664, 100_000, step1.next.?);
    try std.testing.expectEqual(@as(u64, 60_000), step2.removed);
    try std.testing.expectEqual(@as(u64, 5_069), step2.reissued);
    try std.testing.expectEqual(step1.next.?.balance + 60_000 - 5_069, step2.next.?.balance);

    // Address period ZIP 218 rotation boundary on Mainnet.
    const p_start = try funding_stream_address_period(.mainnet, 3_146_400);
    const p_before_rot = try funding_stream_address_period(.mainnet, 3_612_389);
    const p_at_rot = try funding_stream_address_period(.mainnet, 3_612_390);
    const p_last = try funding_stream_address_period(.mainnet, 6_132_389);
    try std.testing.expectEqual(p_start + 11, p_before_rot);
    try std.testing.expectEqual(p_start + 12, p_at_rot);
    try std.testing.expectEqual(p_start + 35, p_last);

    // Reject invalid heights, amounts, and overflowing reserves cleanly.
    const bad_height = max_height + 1;
    try std.testing.expectError(error.HeightOutOfRange, scheduled_subsidy(.mainnet, bad_height));
    try std.testing.expectError(error.InvalidAmount, fee_split(.mainnet, 3_543_405, max_money + 1));
    try std.testing.expectError(
        error.InvalidAmount,
        reissuance_bonus(.mainnet, .{ .balance = max_money + 1 }),
    );
    try std.testing.expectError(
        error.Overflow,
        advance_reserve(.mainnet, 3_543_405, 10, .{ .balance = max_money }),
    );
}

test "seeded property checks for issuance monotonicity, conservation, and reissuance" {
    var prng = std.Random.DefaultPrng.init(0x5a63_6173_685f_3230);
    const random = prng.random();

    for ([_]Network{ .mainnet, .testnet, .regtest }) |network| {
        // Direct block-by-block oracle over slow start and early halving transitions.
        var running: u128 = 0;
        const limit: u32 = if (network == .regtest) 1_000 else 20_500;
        for (0..limit) |h_usize| {
            const h: u32 = @intCast(h_usize);
            if (h > 0) running += try scheduled_subsidy(network, h);
            try std.testing.expectEqual(running, try scheduled_issuance(network, h));
        }

        // Seeded randomized checks across the full height and money domains.
        for (0..512) |_| {
            const h = random.intRangeAtMost(u32, 0, max_height);
            const reserve_val = random.intRangeAtMost(u64, 0, max_money);
            const fees = random.intRangeAtMost(u64, 0, max_money);

            const reserve = ReserveState{ .balance = reserve_val };
            const s = try split(network, h, reserve);
            try std.testing.expectEqual(
                s.total_subsidy,
                s.miner + s.founders_reward + s.ecc + s.zcash_foundation +
                    s.major_grants + s.deferred_deposit,
            );
            try std.testing.expectEqual(s.total_subsidy, s.scheduled_subsidy + s.reissuance_bonus);

            const fs = try fee_split(network, h, fees);
            try std.testing.expectEqual(fees, fs.miner + fs.nsm_removed);
            try std.testing.expect(fs.nsm_removed <= fees);

            const bonus = try reissuance_bonus(network, reserve);
            try std.testing.expect(bonus <= reserve_val);
            try std.testing.expect((reserve_val == 0) == (bonus == 0));

            if (h < max_height) {
                try std.testing.expect(try halving(network, h) <= try halving(network, h + 1));
                const issued_now = try scheduled_issuance(network, h);
                const issued_next = try scheduled_issuance(network, h + 1);
                try std.testing.expectEqual(
                    issued_next,
                    issued_now + try scheduled_subsidy(network, h + 1),
                );
            }
        }
    }
}
