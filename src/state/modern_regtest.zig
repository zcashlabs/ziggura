//! Standalone pure adapter for the modern Regtest profile used by
//! `../zakura-clean-room/phase7/tools/regtest.py`.
//!
//! The profile extends the Zakura phase 7 schedule with draft NU9 at height 256.
//! - Activation heights: NU6.3 = 1, NU7 = 1 (with implicit Overwinter..NU6.2 at 1), NU8 = 25
//! - Halving schedule: slow_start = 0, pre-Blossom = 144, post-Blossom = 288, post-NU7 = 864
//!   (ordinary Regtest's first halving at 287 migrates under ZIP 218 3x scaling to 859)
//! - Funding streams: none (empty list, matching Regtest default)
//! - NU6.1 one-time lockbox disbursement at height 1:
//!   `[{ address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8", amount = 0 }]`
//! - Initial NSM reserve seed before NU7 (height 0): `1_000_000_000` zatoshis (10 ZEC)
//! - NSM reissuance numerator: `floor(6_931_680_000 / 864) = 8_022_777` (no crossing <= halving 4)
//!
//! Provenance and licenses:
//! - Zakura `Parameters::new_regtest`, `subsidy.rs`, `v7_coinbase.rs`, `fees.rs`, `check.rs`,
//!   `block.rs` (MIT / Apache-2.0) and `../zakura-clean-room/phase7/tools/regtest.py`.
//! - Zcash ZIPs 207, 214, 218, 219, 233, 234, 235, 236, 248, 258, 259, 271, 273, 280,
//!   1015, 1016, 1018, 2003 (MIT License).
//!
//! Reuses `funding.zig`, `subsidy.zig`, `rules.zig`, `transaction.zig`, `codec.zig`, and `v7.zig`
//! without modifying them. Zero heap allocation, zero I/O, zero floats, zero recursion.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const funding = @import("../consensus/root.zig").funding;
const subsidy = funding.subsidy;
const v7 = @import("../chain/root.zig").v7;

pub const Error = funding.Error || v7.Error || error{
    GenesisHeight,
    UnsupportedVersion,
    WrongBranch,
    WrongExpiry,
    InvalidConfig,
    BurnNotActive,
    NegativePoolBalance,
    SupplyMismatch,
    V7CoinbaseHeightMismatch,
    V7CoinbaseSubsidyMismatch,
    V7CoinbaseLockboxMismatch,
    V7CoinbaseFeesMismatch,
    V7CoinbaseDeltaMismatch,
    UnsupportedLockboxDisbursementInV7,
};

pub const max_lockbox_disbursements: u8 = 10;

pub const default_nu6_3_height: u32 = 1;
pub const default_nu7_height: u32 = 1;
pub const default_nu8_height: u32 = 25;
// Leave the NU8 fixtures and NU8 admission simulations on their original branch.
pub const default_nu9_height: u32 = 256;
pub const default_pre_blossom_halving_interval: u32 = 144;
pub const default_post_blossom_halving_interval: u32 = 288;
pub const default_post_nu7_halving_interval: u32 = 864;
pub const ordinary_regtest_first_halving: u32 = 287;
pub const default_first_halving: u32 = 859;
pub const default_initial_nsm_reserve: u64 = 1_000_000_000;
pub const default_lockbox_address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8";
pub const default_reissuance_numerator: u128 = 8_022_777;
pub const default_max_block_time_start_height: u32 = 2;

pub const regtest_genesis_hash_hex =
    "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";

pub const LockboxDisbursement = struct {
    script: funding.Script,
    amount: u64,
};

pub const ReserveTransition = struct {
    fee_removed: u64,
    explicit_burn: u64,
    total_removed: u64,
    reissued: u64,
    next: ?subsidy.ReserveState,
};

pub const CoinbaseReport = struct {
    active_epoch: rules.Epoch,
    is_v7: bool,
    split: subsidy.Split,
    fees: subsidy.FeeSplit,
    coinbase_burn: u64,
    other_tx_burns: u64,
    reserve: ReserveTransition,
    transparent_output_value: u64,
    pq_output_value: u64,
    shielded_output_value: u64,
    total_output_value: i64,
    total_input_value: u64,
    unclaimed_value: u64,
};

/// Seven monetary pools: [transparent, sprout, sapling, orchard, ironwood, deferred, fdldf].
pub const Pools = [7]i64;
pub const PoolDeltas = [7]i128;

pub const MonetaryStep = struct {
    pools: Pools,
    nsm_delta: i64,
    reserve: ?subsidy.ReserveState,
};

const default_disbursement_script: funding.Script = blk: {
    @setEvalBranchQuota(50_000);
    const s = funding.decode_base58check_script(default_lockbox_address, .testnet) catch
        @compileError("invalid modern_regtest lockbox disbursement address");
    assert(s.kind == .p2sh);
    assert(s.len == funding.p2sh_script_len);
    break :blk s;
};

fn default_disbursement_array() [max_lockbox_disbursements]LockboxDisbursement {
    var list: [max_lockbox_disbursements]LockboxDisbursement = @splat(.{
        .script = default_disbursement_script,
        .amount = 0,
    });
    list[0] = .{ .script = default_disbursement_script, .amount = 0 };
    assert(list[0].script.kind == .p2sh);
    assert(list[0].amount == 0);
    return list;
}

pub const Profile = struct {
    pre_blossom_halving_interval: u32 = default_pre_blossom_halving_interval,
    blossom: u32 = 1,
    canopy: u32 = 1,
    nu6: u32 = 1,
    nu6_1: u32 = 1,
    nu6_3: u32 = default_nu6_3_height,
    nu7: u32 = default_nu7_height,
    nu8: u32 = default_nu8_height,
    nu9: u32 = default_nu9_height,
    initial_nsm_reserve: u64 = default_initial_nsm_reserve,
    lockbox_disbursements: [max_lockbox_disbursements]LockboxDisbursement =
        default_disbursement_array(),
    lockbox_disbursement_len: u8 = 1,
    test_reissuance_height: ?u32 = null,
    // Reference Regtest behavior flags (exposed for coordinator integration).
    disable_pow: bool = true,
    allow_unshielded_coinbase_spends: bool = true,
    max_block_time_start_height: u32 = default_max_block_time_start_height,

    pub fn phase7_default() Profile {
        const p: Profile = .{};
        assert(p.nu6_3 == 1 and p.nu7 == 1 and p.nu8 == 25);
        assert(p.initial_nsm_reserve == 1_000_000_000);
        return p;
    }

    pub fn disbursements(self: *const Profile) []const LockboxDisbursement {
        assert(self.lockbox_disbursement_len <= max_lockbox_disbursements);
        assert(self.nu6_1 >= 1);
        return self.lockbox_disbursements[0..self.lockbox_disbursement_len];
    }

    pub fn seed_reserve(self: *const Profile) Error!subsidy.ReserveState {
        try self.validate();
        assert(self.initial_nsm_reserve <= subsidy.max_money);
        assert(self.nu7 >= 1);
        return .{ .balance = self.initial_nsm_reserve };
    }

    pub fn validate(self: *const Profile) Error!void {
        if (self.pre_blossom_halving_interval == 0) return error.InvalidConfig;
        if (@as(u64, self.pre_blossom_halving_interval) *
            subsidy.blossom_spacing_ratio * subsidy.nu7_spacing_ratio >
            subsidy.reissuance_ln2_scaled)
        {
            return error.InvalidConfig;
        }
        const heights = [_]u32{
            self.blossom, self.canopy, self.nu6, self.nu6_1,
            self.nu6_3,   self.nu7,    self.nu8, self.nu9,
        };
        if (heights[0] == 0 or heights[heights.len - 1] > subsidy.max_height) {
            return error.InvalidConfig;
        }
        for (heights[1..], heights[0 .. heights.len - 1]) |cur, prev| {
            if (cur < prev) return error.InvalidConfig;
        }
        if (self.initial_nsm_reserve > subsidy.max_money) return error.InvalidAmount;
        if (self.lockbox_disbursement_len > max_lockbox_disbursements) {
            return error.InvalidConfig;
        }
        if (self.lockbox_disbursement_len == 0) return error.InvalidConfig;
        if (self.test_reissuance_height) |rh| {
            if (rh > subsidy.max_height) return error.HeightOutOfRange;
        }
        var total_disb: u128 = 0;
        for (self.disbursements()) |item| {
            if (item.script.kind != .p2sh or item.script.len != funding.p2sh_script_len) {
                return error.InvalidConfig;
            }
            if (item.amount > subsidy.max_money) return error.InvalidAmount;
            total_disb += item.amount;
            if (total_disb > subsidy.max_money) return error.InvalidAmount;
        }
        assert(self.nu6_1 <= self.nu7 and self.nu7 <= self.nu8);
        assert(self.pre_blossom_halving_interval > 0);
    }

    pub fn post_blossom_halving_interval(self: *const Profile) u64 {
        assert(self.pre_blossom_halving_interval > 0);
        const interval = @as(u64, self.pre_blossom_halving_interval) *
            subsidy.blossom_spacing_ratio;
        assert(interval == @as(u64, self.pre_blossom_halving_interval) * 2);
        return interval;
    }

    pub fn post_nu7_halving_interval(self: *const Profile) u64 {
        const post_blossom = self.post_blossom_halving_interval();
        const interval = post_blossom * subsidy.nu7_spacing_ratio;
        assert(interval == @as(u64, self.pre_blossom_halving_interval) * 6);
        assert(interval > 0);
        return interval;
    }

    pub fn reissuance_numerator(self: *const Profile) Error!u128 {
        try self.validate();
        const nu7_interval: u128 = self.post_nu7_halving_interval();
        const numerator = subsidy.reissuance_ln2_scaled / nu7_interval;
        if (numerator == 0) return error.InvalidConfig;
        assert(numerator < subsidy.reissuance_denominator);
        assert(numerator > 0);
        return numerator;
    }
};

comptime {
    const p = Profile.phase7_default();
    assert(p.pre_blossom_halving_interval == 144);
    assert(p.nu6_3 == 1 and p.nu7 == 1 and p.nu8 == 25);
    assert(subsidy.reissuance_ln2_scaled / default_post_nu7_halving_interval ==
        default_reissuance_numerator);
}

pub fn default_epoch(height: u32) rules.Epoch {
    comptime assert(default_nu8_height < default_nu9_height);
    comptime assert(rules.Epoch.nu9.branch() == v7.nu9_branch_id);
    if (height == 0) return .sprout;
    if (height >= default_nu9_height) return .nu9;
    return if (height >= default_nu8_height) .nu8 else .nu7;
}

pub fn epoch(profile: *const Profile, height: u32) Error!rules.Epoch {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    if (height == 0) return .sprout;
    const active: rules.Epoch = if (height >= profile.nu9)
        .nu9
    else if (height >= profile.nu8)
        .nu8
    else if (height >= profile.nu7)
        .nu7
    else if (height >= profile.nu6_3)
        .nu6_3
    else if (height >= profile.nu6_1)
        .nu6_1
    else if (height >= profile.nu6)
        .nu6
    else if (height >= profile.canopy)
        .canopy
    else if (height >= profile.blossom)
        .blossom
    else
        .sprout;
    assert(height == 0 or active != .sprout or height < profile.blossom);
    assert(height < profile.nu8 or active.at_least(.nu8));
    return active;
}

pub fn target_spacing_s(profile: *const Profile, height: u32) Error!u32 {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const spacing = target_spacing_unchecked(profile, height);
    assert(spacing == subsidy.pre_blossom_spacing_s or
        spacing == subsidy.post_blossom_spacing_s or
        spacing == subsidy.post_nu7_spacing_s);
    assert(subsidy.pre_blossom_spacing_s % spacing == 0);
    return spacing;
}

fn target_spacing_unchecked(profile: *const Profile, height: u32) u32 {
    assert(height <= subsidy.max_height);
    if (height >= profile.nu7) return subsidy.post_nu7_spacing_s;
    const spacing: u32 = if (height >= profile.blossom)
        subsidy.post_blossom_spacing_s
    else
        subsidy.pre_blossom_spacing_s;
    assert(spacing > 0);
    return spacing;
}

pub fn halving(profile: *const Profile, height: u32) Error!u32 {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const index = halving_unchecked(profile, height);
    assert(index <= height);
    assert(height > 0 or index == 0);
    return index;
}

fn halving_unchecked(profile: *const Profile, height: u32) u32 {
    assert(height <= subsidy.max_height);
    if (height == 0) return 0;

    // Regtest has slow_start_shift = 0; sum block-seconds across spacing eras.
    const era0_end: u64 = @min(height, profile.blossom);
    var total_seconds: u128 = @as(u128, era0_end) * subsidy.pre_blossom_spacing_s;

    if (height > profile.blossom) {
        const era1_end: u64 = @min(height, profile.nu7);
        assert(era1_end >= profile.blossom);
        total_seconds += @as(u128, era1_end - profile.blossom) * subsidy.post_blossom_spacing_s;
    }
    if (height > profile.nu7) {
        total_seconds += @as(u128, height - profile.nu7) * subsidy.post_nu7_spacing_s;
    }

    const denom: u128 = @as(u128, profile.pre_blossom_halving_interval) *
        subsidy.pre_blossom_spacing_s;
    assert(denom > 0);
    return @intCast(total_seconds / denom);
}

pub fn height_for_halving(profile: *const Profile, halving_index: u32) Error!?u32 {
    try profile.validate();
    if (halving_index == 0) return 0;
    if (halving_unchecked(profile, subsidy.max_height) < halving_index) return null;

    var low: u32 = 0;
    var high: u32 = subsidy.max_height;
    for (0..32) |_| {
        if (low == high) break;
        const mid = low + (high - low) / 2;
        if (halving_unchecked(profile, mid) < halving_index) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    assert(low == high);
    assert(halving_unchecked(profile, low) == halving_index);
    return low;
}

pub fn nu7_adjusted_height(profile: *const Profile, pre_nu7_height: u32) Error!u32 {
    try profile.validate();
    if (pre_nu7_height > subsidy.max_height) return error.HeightOutOfRange;
    if (pre_nu7_height <= profile.nu7) return pre_nu7_height;

    const delta: u64 = @as(u64, pre_nu7_height - profile.nu7) * subsidy.nu7_spacing_ratio;
    const moved: u64 = @as(u64, profile.nu7) + delta;
    if (moved > subsidy.max_height) return error.HeightOutOfRange;
    assert(moved > pre_nu7_height);
    assert(moved <= subsidy.max_height);
    return @intCast(moved);
}

pub fn scheduled_subsidy(profile: *const Profile, height: u32) Error!u64 {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const result = scheduled_subsidy_unchecked(profile, height);
    assert(result <= subsidy.max_block_subsidy);
    assert(result <= subsidy.max_money);
    return result;
}

fn scheduled_subsidy_unchecked(profile: *const Profile, height: u32) u64 {
    assert(height <= subsidy.max_height);
    const index = halving_unchecked(profile, height);
    if (index >= 64) return 0;
    const divisor: u128 = @as(u128, 1) << @intCast(index);
    const spacing = target_spacing_unchecked(profile, height);
    const spacing_divisor: u128 = @divExact(subsidy.pre_blossom_spacing_s, spacing);
    const result: u64 = @intCast(
        @divFloor(@as(u128, subsidy.max_block_subsidy), spacing_divisor * divisor),
    );
    assert(result <= subsidy.max_block_subsidy);
    return result;
}

pub fn scheduled_issuance(profile: *const Profile, height: u32) Error!u128 {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const total = scheduled_issuance_unchecked(profile, height);
    assert(height > 0 or total == 0);
    assert(total <= @as(u128, height) * subsidy.max_block_subsidy);
    return total;
}

fn scheduled_issuance_unchecked(profile: *const Profile, height: u32) u128 {
    assert(height <= subsidy.max_height);
    if (height == 0) return 0;

    var total: u128 = 0;
    var block: u32 = 1;
    for (0..70) |_| {
        if (block > height) break;
        if (halving_unchecked(profile, block) >= 64) break;
        const sub: u128 = scheduled_subsidy_unchecked(profile, block);
        const next_boundary = next_subsidy_boundary(profile, block);
        const run_end: u32 = if (next_boundary) |b| @min(b - 1, height) else height;
        assert(run_end >= block);
        total += @as(u128, run_end - block + 1) * sub;
        if (run_end == height) break;
        block = run_end + 1;
    } else unreachable;
    return total;
}

fn next_subsidy_boundary(profile: *const Profile, height: u32) ?u32 {
    assert(height <= subsidy.max_height);
    const next_spacing: ?u32 = if (height < profile.blossom)
        profile.blossom
    else if (height < profile.nu7)
        profile.nu7
    else
        null;

    const current_halving = halving_unchecked(profile, height);
    const next_halving: ?u32 = if (current_halving < std.math.maxInt(u32))
        height_for_halving_unchecked(profile, current_halving + 1)
    else
        null;

    const result: ?u32 = if (next_spacing != null and next_halving != null)
        @min(next_spacing.?, next_halving.?)
    else
        next_spacing orelse next_halving;
    if (result) |b| assert(b > height);
    return result;
}

fn height_for_halving_unchecked(profile: *const Profile, halving_index: u32) ?u32 {
    assert(halving_index > 0);
    if (halving_unchecked(profile, subsidy.max_height) < halving_index) return null;
    var low: u32 = 0;
    var high: u32 = subsidy.max_height;
    for (0..32) |_| {
        if (low == high) break;
        const mid = low + (high - low) / 2;
        if (halving_unchecked(profile, mid) < halving_index) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    assert(low == high);
    return low;
}

pub fn nsm_reissuance_height(profile: *const Profile) Error!?u32 {
    try profile.validate();
    if (profile.test_reissuance_height) |test_h| {
        const clamped = @max(test_h, profile.nu7);
        assert(clamped >= profile.nu7);
        return clamped;
    }
    const third = (try height_for_halving(profile, subsidy.reissuance_start_halving)) orelse {
        return null;
    };
    const fourth_halving = try height_for_halving(profile, subsidy.reissuance_start_halving + 1);
    const run_end: u32 = if (fourth_halving) |f| f - 1 else subsidy.max_height;
    const first_candidate = @max(third + 1, profile.nu7);
    if (first_candidate > run_end) return null;

    const supply_before = scheduled_issuance_unchecked(profile, first_candidate - 1);
    const sub: u128 = scheduled_subsidy_unchecked(profile, first_candidate);
    if (sub == 0) return null;

    const numerator = try profile.reissuance_numerator();
    const max_reserve: u128 = ((sub - 1) * subsidy.reissuance_denominator) / numerator;
    const reserve: u128 = if (@as(u128, subsidy.max_money) > supply_before)
        @as(u128, subsidy.max_money) - supply_before
    else
        0;
    const excess: u128 = if (reserve > max_reserve) reserve - max_reserve else 0;
    const blocks_until: u128 = if (excess == 0) 0 else (excess - 1) / sub + 1;
    const crossing: u128 = @as(u128, first_candidate) + blocks_until;
    if (crossing > run_end) return null;

    const result: u32 = @intCast(crossing);
    assert(result >= first_candidate and result <= run_end);
    return result;
}

pub fn is_reissuance_active(profile: *const Profile, height: u32) Error!bool {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const start = (try nsm_reissuance_height(profile)) orelse return false;
    const active = height >= start;
    assert(!active or height >= profile.nu7);
    assert(start >= profile.nu7);
    return active;
}

pub fn reissuance_bonus(
    profile: *const Profile,
    parent_reserve: subsidy.ReserveState,
) Error!u64 {
    try profile.validate();
    if (parent_reserve.balance > subsidy.max_money) return error.InvalidAmount;
    if (parent_reserve.balance == 0) return 0;

    const numerator = try profile.reissuance_numerator();
    const product: u128 = @as(u128, parent_reserve.balance) * numerator;
    const bonus_u128 = (product + subsidy.reissuance_denominator - 1) /
        subsidy.reissuance_denominator;
    if (bonus_u128 > subsidy.max_money) return error.Overflow;

    const bonus: u64 = @intCast(bonus_u128);
    assert(bonus >= 1);
    assert(bonus <= parent_reserve.balance);
    return bonus;
}

pub fn total_subsidy(
    profile: *const Profile,
    height: u32,
    parent_reserve: ?subsidy.ReserveState,
) Error!u64 {
    const scheduled = try scheduled_subsidy(profile, height);
    if (!try is_reissuance_active(profile, height)) {
        if (parent_reserve) |reserve| {
            if (reserve.balance > subsidy.max_money) return error.InvalidAmount;
        }
        return scheduled;
    }

    const reserve = parent_reserve orelse return error.MissingReserveState;
    const bonus = try reissuance_bonus(profile, reserve);
    const total: u128 = @as(u128, scheduled) + @as(u128, bonus);
    if (total > subsidy.max_money) return error.Overflow;
    const result: u64 = @intCast(total);
    assert(result >= scheduled);
    assert(result <= subsidy.max_money);
    return result;
}

pub fn fee_split(profile: *const Profile, height: u32, block_fees: u64) Error!subsidy.FeeSplit {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    if (block_fees > subsidy.max_money) return error.InvalidAmount;
    if (height < profile.nu7) return .{ .miner = block_fees, .nsm_removed = 0 };

    const removed = v7.nsm_fee_contribution(block_fees);
    assert(removed <= block_fees);
    const miner = block_fees - removed;
    assert(miner + removed == block_fees);
    return .{ .miner = miner, .nsm_removed = removed };
}

pub fn lockbox_disbursement_total(profile: *const Profile, height: u32) Error!u64 {
    try profile.validate();
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    if (height != profile.nu6_1) return 0;

    var total: u64 = 0;
    for (profile.disbursements()) |item| {
        total += item.amount;
        assert(total <= subsidy.max_money);
    }
    assert(total <= subsidy.max_money);
    return total;
}

pub fn split(
    profile: *const Profile,
    height: u32,
    parent_reserve: ?subsidy.ReserveState,
) Error!subsidy.Split {
    const scheduled = try scheduled_subsidy(profile, height);
    const total = try total_subsidy(profile, height, parent_reserve);
    assert(total >= scheduled);
    const bonus = total - scheduled;
    const disbursement = try lockbox_disbursement_total(profile, height);
    const deferred_delta: i64 = -@as(i64, @intCast(disbursement));
    assert(deferred_delta <= 0);
    return .{
        .scheduled_subsidy = scheduled,
        .reissuance_bonus = bonus,
        .total_subsidy = total,
        .miner = total,
        .founders_reward = 0,
        .ecc = 0,
        .zcash_foundation = 0,
        .major_grants = 0,
        .deferred_deposit = 0,
        .deferred_disbursement = disbursement,
        .deferred_delta = deferred_delta,
    };
}

pub fn advance_reserve(
    profile: *const Profile,
    height: u32,
    block_fees: u64,
    explicit_burn: u64,
    parent_reserve: ?subsidy.ReserveState,
) Error!ReserveTransition {
    const fees = try fee_split(profile, height, block_fees);
    if (explicit_burn > subsidy.max_money) return error.InvalidAmount;
    if (explicit_burn > 0 and height < profile.nu8) return error.BurnNotActive;
    const reissuing = try is_reissuance_active(profile, height);

    if (parent_reserve) |reserve| {
        if (reserve.balance > subsidy.max_money) return error.InvalidAmount;
    }
    if (height < profile.nu7) {
        assert(fees.nsm_removed == 0 and explicit_burn == 0);
        assert(!reissuing);
        return .{
            .fee_removed = 0,
            .explicit_burn = 0,
            .total_removed = 0,
            .reissued = 0,
            .next = parent_reserve,
        };
    }

    const total_removed_u128: u128 = @as(u128, fees.nsm_removed) + @as(u128, explicit_burn);
    if (total_removed_u128 > subsidy.max_money) return error.Overflow;
    const total_removed: u64 = @intCast(total_removed_u128);

    const reissued: u64 = if (reissuing) blk: {
        const reserve = parent_reserve orelse return error.MissingReserveState;
        break :blk try reissuance_bonus(profile, reserve);
    } else 0;

    const next: ?subsidy.ReserveState = if (parent_reserve) |reserve| blk: {
        assert(reissued <= reserve.balance);
        const updated: u128 = @as(u128, reserve.balance) - @as(u128, reissued) + total_removed;
        if (updated > subsidy.max_money) return error.Overflow;
        break :blk .{ .balance = @intCast(updated) };
    } else null;

    if (next) |state| assert(state.balance <= subsidy.max_money);
    return .{
        .fee_removed = fees.nsm_removed,
        .explicit_burn = explicit_burn,
        .total_removed = total_removed,
        .reissued = reissued,
        .next = next,
    };
}

/// Validate a pre-v7 (v5/v6) coinbase transaction under the modern Regtest profile.
/// At NU8 (height >= 25), v5/v6 coinbases remain valid but cannot produce Sapling outputs.
pub fn validate_legacy_coinbase(
    profile: *const Profile,
    height: u32,
    coinbase: *const tx.Tx,
    block_fees: u64,
    other_tx_burns: u64,
    parent_reserve: ?subsidy.ReserveState,
) Error!CoinbaseReport {
    if (height == 0) return error.GenesisHeight;
    const active = try epoch(profile, height);
    if (!active.permits(coinbase.version)) return error.UnsupportedVersion;
    if (coinbase.version >= 5 and coinbase.branch != active.branch()) return error.WrongBranch;
    if (active.at_least(.nu5) and coinbase.expiry != height) return error.WrongExpiry;

    const shielded_out = try check_legacy_coinbase_structure(profile, active, height, coinbase);
    const reward = try split(profile, height, parent_reserve);
    const fees = try fee_split(profile, height, block_fees);
    const reserve = try advance_reserve(
        profile,
        height,
        block_fees,
        other_tx_burns,
        parent_reserve,
    );
    const transparent_out = try scan_legacy_outputs(profile, height, coinbase);

    const claimed = try check_coinbase_totals(
        profile,
        height,
        transparent_out,
        shielded_out,
        0,
        reward,
        fees,
    );
    assert(claimed.unclaimed == 0 or height < profile.nu6);
    assert(claimed.total_out <= claimed.total_in);
    return .{
        .active_epoch = active,
        .is_v7 = false,
        .split = reward,
        .fees = fees,
        .coinbase_burn = 0,
        .other_tx_burns = other_tx_burns,
        .reserve = reserve,
        .transparent_output_value = transparent_out,
        .pq_output_value = 0,
        .shielded_output_value = shielded_out,
        .total_output_value = @intCast(claimed.total_out),
        .total_input_value = claimed.total_in,
        .unclaimed_value = claimed.unclaimed,
    };
}

/// Validate a ZIP 248 v7 coinbase transaction at NU8+ (height >= profile.nu8).
pub fn validate_v7_coinbase(
    profile: *const Profile,
    height: u32,
    block_time: u32,
    view: *const v7.View,
    block_fees: u64,
    other_tx_burns: u64,
    parent_reserve: ?subsidy.ReserveState,
) Error!CoinbaseReport {
    if (height == 0) return error.GenesisHeight;
    const active = try epoch(profile, height);
    if (!active.at_least(.nu8)) return error.UnsupportedVersion;

    if (view.branch != active.branch()) return error.Branch;
    try v7.check_registered(view);
    try v7.check_block_context(view, height, block_time, true);

    const reward = try split(profile, height, parent_reserve);
    const fees = try fee_split(profile, height, block_fees);
    try check_v7_coinbase_fields(view, height, reward, fees, block_fees);

    const legacy_out = try scan_v7_legacy_outputs(profile, height, &view.transparent);
    const pq_out = view.transparent.pq_output_value;
    const transparent_total_u128: u128 = @as(u128, legacy_out) + @as(u128, pq_out);
    if (transparent_total_u128 > subsidy.max_money) return error.InvalidAmount;
    const transparent_total: u64 = @intCast(transparent_total_u128);

    const shielded_out = try v7_shielded_output_value(view);
    const coinbase_burn: u64 = @intCast(-@as(i128, view.deltas.nsm));
    const total_burn_u128: u128 = @as(u128, coinbase_burn) + @as(u128, other_tx_burns);
    if (total_burn_u128 > subsidy.max_money) return error.Overflow;
    const reserve = try advance_reserve(
        profile,
        height,
        block_fees,
        @intCast(total_burn_u128),
        parent_reserve,
    );

    const claimed = try check_coinbase_totals(
        profile,
        height,
        transparent_total,
        shielded_out,
        coinbase_burn,
        reward,
        fees,
    );
    assert(claimed.unclaimed == 0);
    assert(claimed.total_out == claimed.total_in);
    return .{
        .active_epoch = active,
        .is_v7 = true,
        .split = reward,
        .fees = fees,
        .coinbase_burn = coinbase_burn,
        .other_tx_burns = other_tx_burns,
        .reserve = reserve,
        .transparent_output_value = legacy_out,
        .pq_output_value = pq_out,
        .shielded_output_value = shielded_out,
        .total_output_value = @intCast(claimed.total_out),
        .total_input_value = claimed.total_in,
        .unclaimed_value = claimed.unclaimed,
    };
}

/// Apply 7-pool block deltas and verify supply conservation + NSM value balance delta
/// (matching Zakura `Block::chain_value_pool_change` and `nsm_value_balance_change`).
pub fn apply_monetary_step(
    profile: *const Profile,
    height: u32,
    parent_pools: Pools,
    tx_deltas: PoolDeltas,
    report: *const CoinbaseReport,
) Error!MonetaryStep {
    try profile.validate();
    if (height == 0 or height > subsidy.max_height) return error.HeightOutOfRange;

    var deltas = tx_deltas;
    deltas[5] = report.split.deferred_delta;
    deltas[6] = 0;

    var next: Pools = undefined;
    var sum_deltas: i128 = 0;
    var total_supply: i128 = 0;
    for (parent_pools, deltas, &next) |prev, delta, *out| {
        if (prev < 0 or prev > codec.max_money) return error.NegativePoolBalance;
        const updated = @as(i128, prev) + delta;
        if (updated < 0 or updated > codec.max_money) return error.NegativePoolBalance;
        out.* = @intCast(updated);
        sum_deltas += delta;
        total_supply += updated;
    }
    if (total_supply > codec.max_money) return error.NegativePoolBalance;

    const expected_issued: i128 = @as(i128, report.split.total_subsidy) -
        @as(i128, report.unclaimed_value) -
        @as(i128, report.reserve.total_removed);
    if (sum_deltas != expected_issued) return error.SupplyMismatch;

    const nsm_delta_i128: i128 = if (height < profile.nu7)
        0
    else
        @as(i128, report.split.scheduled_subsidy) - sum_deltas;
    if (nsm_delta_i128 < -codec.max_money or nsm_delta_i128 > codec.max_money) {
        return error.Overflow;
    }
    const nsm_delta: i64 = @intCast(nsm_delta_i128);
    if (height >= profile.nu7) {
        const expected_nsm: i128 = @as(i128, report.reserve.total_removed) -
            @as(i128, report.reserve.reissued) +
            @as(i128, report.unclaimed_value);
        assert(nsm_delta_i128 == expected_nsm);
    }
    assert(total_supply >= 0 and total_supply <= codec.max_money);
    return .{
        .pools = next,
        .nsm_delta = nsm_delta,
        .reserve = report.reserve.next,
    };
}

fn check_legacy_coinbase_structure(
    profile: *const Profile,
    active: rules.Epoch,
    height: u32,
    coinbase: *const tx.Tx,
) Error!u64 {
    assert(height > 0);
    const encoded = try funding.parse_coinbase_height(coinbase);
    if (encoded != height) return error.InvalidCoinbaseHeight;

    if (coinbase.joinsplits.len != 0) return error.CoinbaseHasJoinSplits;
    if (coinbase.sapling.spend_count != 0) return error.CoinbaseHasShieldedSpends;
    if (coinbase.orchard.count > 0 and (coinbase.orchard.flags & 0x01) != 0) {
        return error.CoinbaseHasShieldedSpends;
    }
    if (coinbase.ironwood.count > 0 and (coinbase.ironwood.flags & 0x01) != 0) {
        return error.CoinbaseHasShieldedSpends;
    }
    if (height >= profile.nu6_3 and coinbase.orchard.count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }
    if (height < profile.nu6_3 and coinbase.ironwood.count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }
    // ZIP 219 closes Sapling deposits from NU8 onward.
    if (active.at_least(.nu8) and coinbase.sapling.output_count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }

    const balances = [_]i64{
        coinbase.sapling.balance,
        coinbase.orchard.balance,
        coinbase.ironwood.balance,
    };
    var shielded_out: u128 = 0;
    for (balances) |balance| {
        if (balance > 0 or balance < -codec.max_money) return error.InvalidShieldedBalance;
        shielded_out += @intCast(-@as(i128, balance));
    }
    if (shielded_out > subsidy.max_money) return error.InvalidShieldedBalance;
    const result: u64 = @intCast(shielded_out);
    assert(result <= subsidy.max_money);
    return result;
}

fn scan_legacy_outputs(profile: *const Profile, height: u32, coinbase: *const tx.Tx) Error!u64 {
    if (coinbase.output_count > funding.max_coinbase_outputs) return error.MalformedOutputs;
    var reader = codec.Reader.init(coinbase.outputs) catch return error.MalformedOutputs;
    const check_disb = height == profile.nu6_1;
    const expected = profile.disbursements();
    var matched: [max_lockbox_disbursements]bool = @splat(false);
    var scanned: u64 = 0;

    for (0..coinbase.output_count) |_| {
        const out = tx.Output.read(&reader) catch return error.MalformedOutputs;
        const val: u64 = @intCast(out.value);
        if (val > subsidy.max_money - scanned) return error.MalformedOutputs;
        scanned += val;
        if (check_disb) match_one_disbursement(expected, &matched, val, out.script);
    }
    if (reader.left() != 0) return error.MalformedOutputs;
    if (@as(i64, @intCast(scanned)) != coinbase.output_value) return error.MalformedOutputs;

    if (check_disb) {
        for (0..expected.len) |idx| {
            if (!matched[idx]) return error.LockboxDisbursementNotFound;
        }
    }
    assert(scanned <= subsidy.max_money);
    assert(!check_disb or expected.len > 0);
    return scanned;
}

fn scan_v7_legacy_outputs(
    profile: *const Profile,
    height: u32,
    t: *const v7.Transparent,
) Error!u64 {
    if (t.output_value_overflow or t.pq_output_overflow) return error.InvalidAmount;
    const check_disb = height == profile.nu6_1;
    const expected = profile.disbursements();
    if (check_disb) {
        for (expected) |item| {
            if (item.amount != 0) return error.UnsupportedLockboxDisbursementInV7;
        }
    }

    var reader = codec.Reader.init(t.outputs) catch return error.MalformedOutputs;
    var matched: [max_lockbox_disbursements]bool = @splat(false);
    var scanned: u64 = 0;
    for (0..t.output_count) |_| {
        const out = v7.read_legacy_output(&reader) catch return error.MalformedOutputs;
        const val: u64 = @intCast(out.value);
        if (val > subsidy.max_money - scanned) return error.MalformedOutputs;
        scanned += val;
        if (check_disb) match_one_disbursement(expected, &matched, val, out.script);
    }
    if (reader.left() != 0) return error.MalformedOutputs;
    if (scanned != t.output_value) return error.MalformedOutputs;

    if (check_disb) {
        for (0..expected.len) |idx| {
            if (!matched[idx]) return error.LockboxDisbursementNotFound;
        }
    }
    assert(scanned <= subsidy.max_money);
    assert(scanned == t.output_value);
    return scanned;
}

fn match_one_disbursement(
    expected: []const LockboxDisbursement,
    matched: *[max_lockbox_disbursements]bool,
    val: u64,
    script: []const u8,
) void {
    assert(expected.len <= max_lockbox_disbursements);
    for (expected, 0..) |item, idx| {
        if (!matched[idx] and val == item.amount and item.script.eql(script)) {
            matched[idx] = true;
            assert(matched[idx]);
            return;
        }
    }
}

fn check_v7_coinbase_fields(
    view: *const v7.View,
    height: u32,
    reward: subsidy.Split,
    fees: subsidy.FeeSplit,
    block_fees: u64,
) Error!void {
    assert(view.coinbase.present);
    if (view.coinbase.block_height != height) return error.V7CoinbaseHeightMismatch;
    if (view.coinbase.block_subsidy != reward.total_subsidy) {
        return error.V7CoinbaseSubsidyMismatch;
    }
    if (view.coinbase.lockbox_count != 0 or view.coinbase.lockbox_total != 0) {
        return error.V7CoinbaseLockboxMismatch;
    }
    if (view.deltas.fee != @as(i64, @intCast(block_fees))) return error.V7CoinbaseFeesMismatch;
    const expected_cb_delta: i128 = @as(i128, reward.total_subsidy) -
        @as(i128, fees.nsm_removed);
    if (@as(i128, view.deltas.coinbase) != expected_cb_delta) {
        return error.V7CoinbaseDeltaMismatch;
    }
    assert(view.deltas.nsm <= 0);
}

fn v7_shielded_output_value(view: *const v7.View) Error!u64 {
    const balances = [_]i64{ view.deltas.sapling, view.deltas.orchard, view.deltas.ironwood };
    var shielded_out: u128 = 0;
    for (balances) |balance| {
        if (balance > 0 or balance < -codec.max_money) return error.InvalidShieldedBalance;
        shielded_out += @intCast(-@as(i128, balance));
    }
    if (shielded_out > subsidy.max_money) return error.InvalidShieldedBalance;
    const result: u64 = @intCast(shielded_out);
    assert(result <= subsidy.max_money);
    assert(view.deltas.sapling == 0 and view.deltas.orchard == 0);
    return result;
}

const ClaimedTotals = struct {
    total_out: u64,
    total_in: u64,
    unclaimed: u64,
};

fn check_coinbase_totals(
    profile: *const Profile,
    height: u32,
    transparent_out: u64,
    shielded_out: u64,
    coinbase_burn: u64,
    reward: subsidy.Split,
    fees: subsidy.FeeSplit,
) Error!ClaimedTotals {
    const total_out_i128: i128 = @as(i128, transparent_out) +
        @as(i128, shielded_out) +
        @as(i128, reward.deferred_delta) +
        @as(i128, coinbase_burn);
    const total_in_u128: u128 = @as(u128, reward.total_subsidy) + @as(u128, fees.miner);
    if (total_in_u128 > subsidy.max_money) return error.Overflow;
    if (total_out_i128 < 0 or total_out_i128 > subsidy.max_money) {
        return error.CoinbaseOverclaims;
    }

    const total_out: u64 = @intCast(total_out_i128);
    const total_in: u64 = @intCast(total_in_u128);
    if (total_out > total_in) return error.CoinbaseOverclaims;
    if (height >= profile.nu6 and total_out < total_in) return error.CoinbaseUnderclaims;

    const unclaimed = total_in - total_out;
    assert(total_out + unclaimed == total_in);
    assert(unclaimed == 0 or height < profile.nu6);
    return .{ .total_out = total_out, .total_in = total_in, .unclaimed = unclaimed };
}

test "modern_regtest full test suite" {
    _ = @import("modern_regtest_test.zig");
}
