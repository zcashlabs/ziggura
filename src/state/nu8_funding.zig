//! Public-network NU8 funding, ZIP 218 / ZIP 1018 Major Grants -> FDLDF redirect,
//! v5/v6 and v7 coinbase validation, ZIP 233/234/235 NSM reserve progression, and
//! 7-pool monetary accounting (transparent, Sprout, Sapling, Orchard, Ironwood,
//! deferred lockbox, and FDLDF lockbox).
//!
//! Scope:
//! - Public networks only (`funding.Network.mainnet` / `.testnet`). Regtest is rejected
//!   (`error.UnsupportedNetwork`; callers use `modern_regtest.zig` for Regtest).
//! - Public Mainnet activates NU8 at height `3_685_000` and Public Testnet activates NU8
//!   at height `4_726_000` (branch `0x42e13092`, ZIP 280). Pre-NU8 heights fail closed
//!   (`error.Nu8NotActive`).
//! - On public Testnet, ZIP 218 moved the 3rd halving (and the Revision 2 funding stream
//!   end) from `4_476_000` to `4_497_948`, which precedes Testnet NU8 (`4_726_000`). When
//!   NU8 activates inside an active Revision 2 stream (`nu8_height < stream_end`), ZIP 1018
//!   redirects the 8% Major Grants share from transparent coinbase outputs into the FDLDF
//!   lockbox (`v7.lockbox_fdldf = 1`) while keeping the 12% Deferred lockbox (`0`).
//! - Zero heap allocation, zero I/O, zero recursion, zero floats; no import of `ledger.zig`.
//!
//! Provenance and licenses:
//! - Zcash Protocol Specification §3.9, §7.1.2, §7.8, §7.10; ZIP 214 Rev 3, ZIP 218,
//!   ZIP 219, ZIP 233, ZIP 234, ZIP 235, ZIP 236, ZIP 248, ZIP 273, ZIP 280, ZIP 1015,
//!   ZIP 1016, ZIP 1018 (MIT License).
//! - Cross-checked against local `../zakura/crates/zakura-chain/src/{block.rs,parameters/
//!   {constants.rs,network_upgrade.rs,network/{testnet.rs,subsidy.rs,subsidy/v7_coinbase.rs,
//!   subsidy/constants/{mainnet,testnet}.rs}}}` and `../zakura/crates/zakura-consensus/src/
//!   block/check.rs` (dual-licensed MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const funding = @import("../consensus/root.zig").funding;
const subsidy = funding.subsidy;
const pools = @import("pools.zig");
const v7 = @import("../chain/root.zig").v7;
const v7_bridge = @import("v7/bridge.zig");

/// Public Mainnet NU8 activation height (ZIP 280, matching `rules.zig` and `zakura-chain`).
pub const mainnet_nu8_height: u32 = 3_685_000;
/// Public Testnet NU8 activation height (ZIP 280, matching `rules.zig` and `zakura-chain`).
pub const testnet_nu8_height: u32 = 4_726_000;

/// Explicit fail-closed error set for public NU8 coinbase and 7-pool settlement.
pub const Error = funding.Error || v7_bridge.Error || pools.Error || error{
    UnsupportedNetwork,
    Nu8NotActive,
    UnsupportedVersion,
    WrongBranch,
    WrongExpiry,
    CoinbaseSubsidyMismatch,
    CoinbaseLockboxMismatch,
    CoinbaseFeesMismatch,
    CoinbaseDeltaMismatch,
    UnsupportedLockboxDisbursement,
};

/// Settled 7-pool balances and optional NSM reserve state for an authorized NU8 block.
pub const Result = struct {
    balances: pools.Balances,
    fdldf: i64,
    reserve: ?funding.ReserveState,
};

/// NU8 block subsidy split after applying ZIP 1018 Major Grants -> FDLDF redirect.
pub const Split = struct {
    base: funding.Split,
    fdldf_deposit: u64,
};

/// NU8 NSM reserve transition including ZIP 235 fee removal and ZIP 233 explicit burns.
pub const ReserveTransition = struct {
    fee_removed: u64,
    explicit_burn: u64,
    total_removed: u64,
    reissued: u64,
    next: ?funding.ReserveState,
};

const LockboxTotals = struct {
    deferred: u64 = 0,
    fdldf: u64 = 0,
};

comptime {
    assert(mainnet_nu8_height == v7.nu8_mainnet_activation);
    assert(testnet_nu8_height == v7.nu8_testnet_activation);
    assert(rules.epoch(.mainnet, mainnet_nu8_height - 1) == .nu7);
    assert(rules.epoch(.mainnet, mainnet_nu8_height) == .nu8);
    assert(rules.epoch(.testnet, testnet_nu8_height - 1) == .nu7);
    assert(rules.epoch(.testnet, testnet_nu8_height) == .nu8);
    assert(rules.Epoch.nu8.branch() == v7.nu8_branch_id);
    assert((subsidy.nu7_adjusted_height(.testnet, 4_476_000) catch unreachable) == 4_497_948);
    assert((subsidy.nu7_adjusted_height(.mainnet, 4_406_400) catch unreachable) == 6_132_390);
    assert(subsidy.nsm_reissuance_height(.testnet).? == 7_305_222);
    assert(v7.lockbox_deferred == 0 and v7.lockbox_fdldf == 1);
}

/// Returns the public NU8 activation height for `network`, or `null` if unsupported.
pub fn nu8_activation(network: funding.Network) ?u32 {
    const start: ?u32 = switch (network) {
        .mainnet => mainnet_nu8_height,
        .testnet => testnet_nu8_height,
        .regtest => null,
    };
    assert((start == null) == (network == .regtest));
    assert(network != .mainnet or start.? == mainnet_nu8_height);
    return start;
}

/// Returns whether public NU8 settlement is active on `network` at `height`.
pub fn is_active(network: funding.Network, height: u32) bool {
    if (network == .regtest) return false;
    const start = nu8_activation(network) orelse return false;
    const active = height >= start and height <= subsidy.max_height;
    assert(!active or network != .regtest);
    assert(!active or height >= start);
    return active;
}

/// Computes the NU8 subsidy split for `network` at `height`, redirecting any active
/// Revision 2 Major Grants share to the FDLDF lockbox per ZIP 1018.
pub fn split(
    network: funding.Network,
    height: u32,
    parent_reserve: ?funding.ReserveState,
) Error!Split {
    const start = try require_public_nu8(network, height);
    const out = try split_with_activation(network, height, start, parent_reserve);
    assert(out.base.major_grants == 0);
    assert(out.base.deferred_disbursement == 0);
    return out;
}

/// Computes the NU8 NSM reserve transition for `network` at `height` including both
/// ZIP 235 fee removal (`floor(6 * fees / 10)`) and ZIP 233 explicit burns.
pub fn advance_reserve(
    network: funding.Network,
    height: u32,
    fees: u64,
    explicit_burn: u64,
    parent_reserve: ?funding.ReserveState,
) Error!ReserveTransition {
    _ = try require_public_nu8(network, height);
    const transition = try advance_reserve_at(network, height, fees, explicit_burn, parent_reserve);
    assert(transition.total_removed == transition.fee_removed + transition.explicit_burn);
    assert(transition.total_removed <= subsidy.max_money);
    return transition;
}

/// Pure validation of a public NU8 coinbase (v5/v6 or v7) without mutating pool deltas.
pub fn validate_coinbase(
    network: funding.Network,
    height: u32,
    coinbase: *const v7_bridge.LedgerTx,
    fees: u64,
    other_burns: u64,
    parent_reserve: ?funding.ReserveState,
) Error!Split {
    const start = try require_public_nu8(network, height);
    if (fees > subsidy.max_money or other_burns > subsidy.max_money) return error.InvalidAmount;
    const reward = try split_with_activation(network, height, start, parent_reserve);
    const fee_part = try subsidy.fee_split(network, height, fees);
    const coinbase_burn: u64 = switch (coinbase.*) {
        .legacy => |*cb| blk: {
            try validate_legacy_coinbase(height, cb, reward, fee_part);
            break :blk 0;
        },
        .v7 => |*cb| try validate_v7_coinbase(height, cb, reward, fee_part, fees),
    };
    const explicit_burn_u128: u128 = @as(u128, coinbase_burn) + @as(u128, other_burns);
    if (explicit_burn_u128 > subsidy.max_money) return error.Overflow;
    _ = try advance_reserve_at(network, height, fees, @intCast(explicit_burn_u128), parent_reserve);
    assert(reward.base.major_grants == 0);
    assert(reward.base.miner + reward.base.deferred_deposit + reward.fdldf_deposit ==
        reward.base.total_subsidy);
    return reward;
}

/// Validates an authorized public NU8 block's coinbase (v5/v6 or v7), ZIP 218/1018 lockbox
/// deposits, ZIP 233/234/235 NSM reserve progression, and 7-pool monetary supply conservation.
///
/// Leaves `delta` unchanged on error. On success sets `delta.amounts[5]` to the deferred
/// lockbox delta and returns the updated 6 standard pools, FDLDF pool, and NSM reserve.
pub fn settle(
    network: funding.Network,
    height: u32,
    coinbase: *const v7_bridge.LedgerTx,
    fees: u64,
    other_burns: u64,
    parent_reserve: ?funding.ReserveState,
    prior: pools.Balances,
    fdldf: i64,
    delta: *pools.Delta,
) Error!Result {
    const start = try require_public_nu8(network, height);
    const settled = try settle_with_activation(
        network,
        height,
        start,
        coinbase,
        fees,
        other_burns,
        parent_reserve,
        prior,
        fdldf,
        delta,
    );
    assert(settled.fdldf >= 0 and settled.fdldf <= c.max_money);
    assert(delta.amounts[5] >= 0);
    return settled;
}

fn require_public_nu8(network: funding.Network, height: u32) Error!u32 {
    if (network == .regtest) return error.UnsupportedNetwork;
    if (height == 0 or height > subsidy.max_height) return error.HeightOutOfRange;
    const start = nu8_activation(network) orelse return error.Nu8NotActive;
    if (height < start) return error.Nu8NotActive;
    assert(network == .mainnet or network == .testnet);
    assert(height >= start);
    return start;
}

fn split_with_activation(
    network: funding.Network,
    height: u32,
    nu8_height: u32,
    parent_reserve: ?funding.ReserveState,
) Error!Split {
    if (network == .regtest) return error.UnsupportedNetwork;
    if (height == 0 or height > subsidy.max_height) return error.HeightOutOfRange;
    const nu7 = subsidy.params(network).nu7 orelse return error.Nu8NotActive;
    if (nu8_height <= nu7 or nu8_height > subsidy.max_height) return error.Nu8NotActive;
    if (height < nu8_height) return error.Nu8NotActive;

    var base = try subsidy.split(network, height, parent_reserve);
    if (base.deferred_disbursement != 0) return error.UnsupportedLockboxDisbursement;
    // ZIP 1018: from NU8 activation onward, an active Revision 2 Major Grants stream
    // deposits into the FDLDF lockbox instead of requiring a transparent coinbase output.
    const fdldf_deposit = base.major_grants;
    base.major_grants = 0;
    assert(base.founders_reward == 0 and base.ecc == 0 and base.zcash_foundation == 0);
    assert(base.miner + base.deferred_deposit + fdldf_deposit == base.total_subsidy);
    return .{ .base = base, .fdldf_deposit = fdldf_deposit };
}

fn settle_with_activation(
    network: funding.Network,
    height: u32,
    nu8_height: u32,
    coinbase: *const v7_bridge.LedgerTx,
    fees: u64,
    other_burns: u64,
    parent_reserve: ?funding.ReserveState,
    prior: pools.Balances,
    fdldf: i64,
    delta: *pools.Delta,
) Error!Result {
    if (fees > subsidy.max_money or other_burns > subsidy.max_money) return error.InvalidAmount;
    const reward = try split_with_activation(network, height, nu8_height, parent_reserve);
    const fee_part = try subsidy.fee_split(network, height, fees);

    const coinbase_burn: u64 = switch (coinbase.*) {
        .legacy => |*cb| blk: {
            try validate_legacy_coinbase(height, cb, reward, fee_part);
            break :blk 0;
        },
        .v7 => |*cb| try validate_v7_coinbase(height, cb, reward, fee_part, fees),
    };

    const explicit_burn_u128: u128 = @as(u128, coinbase_burn) + @as(u128, other_burns);
    if (explicit_burn_u128 > subsidy.max_money) return error.Overflow;
    const explicit_burn: u64 = @intCast(explicit_burn_u128);
    const reserve = try advance_reserve_at(network, height, fees, explicit_burn, parent_reserve);

    const settled = try apply_seven_pools(
        prior,
        fdldf,
        delta,
        reward,
        reserve.total_removed,
    );
    assert(settled.fdldf == fdldf + @as(i64, @intCast(reward.fdldf_deposit)));
    assert(delta.amounts[5] == reward.base.deferred_delta);
    return .{
        .balances = settled.balances,
        .fdldf = settled.fdldf,
        .reserve = reserve.next,
    };
}

fn advance_reserve_at(
    network: funding.Network,
    height: u32,
    fees: u64,
    explicit_burn: u64,
    parent_reserve: ?funding.ReserveState,
) Error!ReserveTransition {
    assert(network != .regtest);
    assert(height > 0 and height <= subsidy.max_height);
    if (fees > subsidy.max_money or explicit_burn > subsidy.max_money) return error.InvalidAmount;
    if (parent_reserve) |reserve| {
        if (reserve.balance > subsidy.max_money) return error.InvalidAmount;
    }

    const fee_part = try subsidy.fee_split(network, height, fees);
    const total_removed_u128: u128 = @as(u128, fee_part.nsm_removed) + @as(u128, explicit_burn);
    if (total_removed_u128 > subsidy.max_money) return error.Overflow;
    const total_removed: u64 = @intCast(total_removed_u128);

    const reissuing = try subsidy.is_reissuance_active(network, height);
    const reissued: u64 = if (reissuing) blk: {
        const reserve = parent_reserve orelse return error.MissingReserveState;
        break :blk try subsidy.reissuance_bonus(network, reserve);
    } else 0;

    const next: ?funding.ReserveState = if (parent_reserve) |reserve| blk: {
        assert(reissued <= reserve.balance);
        const updated: u128 = @as(u128, reserve.balance) - @as(u128, reissued) + total_removed;
        if (updated > subsidy.max_money) return error.Overflow;
        break :blk .{ .balance = @intCast(updated) };
    } else null;

    if (next) |state| assert(state.balance <= subsidy.max_money);
    return .{
        .fee_removed = fee_part.nsm_removed,
        .explicit_burn = explicit_burn,
        .total_removed = total_removed,
        .reissued = reissued,
        .next = next,
    };
}

fn validate_legacy_coinbase(
    height: u32,
    coinbase: *const tx.Tx,
    reward: Split,
    fee_part: funding.FeeSplit,
) Error!void {
    assert(height > 0 and height <= subsidy.max_height);
    if (coinbase.version != 5 and coinbase.version != 6) return error.UnsupportedVersion;
    if (coinbase.branch != rules.Epoch.nu8.branch()) return error.WrongBranch;
    if (coinbase.expiry != height) return error.WrongExpiry;

    const encoded = try funding.parse_coinbase_height(coinbase);
    if (encoded != height) return error.InvalidCoinbaseHeight;
    const shielded_out = try check_legacy_shielded(coinbase);
    const transparent_out = try scan_legacy_outputs(coinbase);

    const claimed: u128 = @as(u128, transparent_out) +
        @as(u128, shielded_out) +
        @as(u128, reward.base.deferred_deposit) +
        @as(u128, reward.fdldf_deposit);
    const avail: u128 = @as(u128, reward.base.total_subsidy) + @as(u128, fee_part.miner);
    try check_claim_exact(claimed, avail);
    assert(claimed == avail);
}

fn check_legacy_shielded(coinbase: *const tx.Tx) Error!u64 {
    assert(coinbase.version == 5 or coinbase.version == 6);
    if (coinbase.joinsplits.len != 0) return error.CoinbaseHasJoinSplits;
    if (coinbase.sapling.spend_count != 0) return error.CoinbaseHasShieldedSpends;
    // ZIP 219 closes Sapling deposits from NU8 onward; NU6.3+ closes Orchard deposits.
    if (coinbase.sapling.output_count != 0) return error.CoinbaseHasDisallowedShieldedOutputs;
    if (coinbase.sapling.balance != 0) return error.InvalidShieldedBalance;
    if (coinbase.orchard.count != 0) return error.CoinbaseHasDisallowedShieldedOutputs;
    if (coinbase.orchard.balance != 0) return error.InvalidShieldedBalance;

    if (coinbase.ironwood.count > 0) {
        if ((coinbase.ironwood.flags & 0x01) != 0) return error.CoinbaseHasShieldedSpends;
        if ((coinbase.ironwood.flags & 0x02) == 0 and coinbase.ironwood.balance < 0) {
            return error.InvalidShieldedBalance;
        }
    } else if (coinbase.ironwood.balance != 0) {
        return error.InvalidShieldedBalance;
    }
    if (coinbase.ironwood.balance > 0 or coinbase.ironwood.balance < -c.max_money) {
        return error.InvalidShieldedBalance;
    }
    const shielded_out: u64 = @intCast(-coinbase.ironwood.balance);
    assert(shielded_out <= subsidy.max_money);
    return shielded_out;
}

fn scan_legacy_outputs(coinbase: *const tx.Tx) Error!u64 {
    if (coinbase.output_count > funding.max_coinbase_outputs) return error.MalformedOutputs;
    var reader = c.Reader.init(coinbase.outputs) catch return error.MalformedOutputs;
    var scanned: u64 = 0;
    for (0..coinbase.output_count) |_| {
        const out = tx.Output.read(&reader) catch return error.MalformedOutputs;
        const val: u64 = @intCast(out.value);
        if (val > subsidy.max_money - scanned) return error.MalformedOutputs;
        scanned += val;
    }
    if (reader.left() != 0) return error.MalformedOutputs;
    if (@as(i64, @intCast(scanned)) != coinbase.output_value) return error.MalformedOutputs;
    assert(scanned <= subsidy.max_money);
    assert(reader.left() == 0);
    return scanned;
}

fn validate_v7_coinbase(
    height: u32,
    coinbase: *const v7_bridge.V7Tx,
    reward: Split,
    fee_part: funding.FeeSplit,
    gross_fees: u64,
) Error!u64 {
    assert(height > 0 and height <= subsidy.max_height);
    const view = &coinbase.view;
    if (view.version != v7.tx_version) return error.Version;
    if (view.header.len != v7.header_len) return error.Truncated;
    try v7.check_nu8(view);
    if (!view.is_coinbase() or !view.coinbase.present) return error.NotCoinbase;
    if (view.coinbase.block_height != height) return error.InvalidCoinbaseHeight;
    if (view.expiry != height) return error.WrongExpiry;

    try check_v7_coinbase_bundle(view, reward, fee_part, gross_fees);
    const legacy_out = try scan_v7_legacy_outputs(&view.transparent);
    const pq_out = view.transparent.pq_output_value;
    if (view.deltas.sapling != 0 or view.deltas.orchard != 0) return error.InvalidShieldedBalance;
    if (view.deltas.ironwood > 0 or view.deltas.ironwood < -c.max_money) {
        return error.InvalidShieldedBalance;
    }
    const shielded_out: u64 = @intCast(-view.deltas.ironwood);
    if (view.deltas.nsm > 0 or view.deltas.nsm < -c.max_money) return error.InvalidAmount;
    const coinbase_burn: u64 = @intCast(-view.deltas.nsm);

    const claimed: u128 = @as(u128, legacy_out) + @as(u128, pq_out) + @as(u128, shielded_out) +
        @as(u128, reward.base.deferred_deposit) + @as(u128, reward.fdldf_deposit) +
        @as(u128, coinbase_burn);
    const avail: u128 = @as(u128, reward.base.total_subsidy) + @as(u128, fee_part.miner);
    try check_claim_exact(claimed, avail);
    assert(coinbase_burn <= subsidy.max_money);
    return coinbase_burn;
}

fn check_v7_coinbase_bundle(
    view: *const v7.View,
    reward: Split,
    fee_part: funding.FeeSplit,
    gross_fees: u64,
) Error!void {
    assert(view.coinbase.present);
    assert(gross_fees <= subsidy.max_money);
    const cb = &view.coinbase;
    if (cb.block_subsidy != reward.base.total_subsidy) return error.CoinbaseSubsidyMismatch;

    const lockboxes = try decode_v7_lockboxes(cb);
    if (lockboxes.deferred != reward.base.deferred_deposit or
        lockboxes.fdldf != reward.fdldf_deposit)
    {
        return error.CoinbaseLockboxMismatch;
    }
    if (view.deltas.fee != @as(i64, @intCast(gross_fees))) return error.CoinbaseFeesMismatch;

    // ZIP 248 + ZIP 235 + ZIP 1018: coinbase delta may be negative when fee removal exceeds
    // the subsidy left after lockbox deposits.
    const expected_cb_delta: i128 = @as(i128, reward.base.total_subsidy) -
        @as(i128, reward.base.deferred_deposit) -
        @as(i128, reward.fdldf_deposit) -
        @as(i128, fee_part.nsm_removed);
    if (@as(i128, view.deltas.coinbase) != expected_cb_delta) return error.CoinbaseDeltaMismatch;
}

fn decode_v7_lockboxes(cb: *const v7.Coinbase) Error!LockboxTotals {
    assert(cb.present);
    var reader = try c.Reader.init(cb.lockbox_raw);
    var totals: LockboxTotals = .{};
    var prev_id: u32 = 0;
    for (0..cb.lockbox_count) |i| {
        const id_raw = reader.compact() catch return error.CoinbaseLockboxMismatch;
        if (id_raw > v7.max_bundle_id) return error.CoinbaseLockboxMismatch;
        const id: u32 = @intCast(id_raw);
        const value = reader.int(u64) catch return error.CoinbaseLockboxMismatch;
        if (i > 0 and id <= prev_id) return error.CoinbaseLockboxMismatch;
        prev_id = id;
        if (value == 0) return error.CoinbaseLockboxMismatch;
        if (id == v7.lockbox_deferred) {
            totals.deferred = value;
        } else if (id == v7.lockbox_fdldf) {
            totals.fdldf = value;
        } else {
            return error.CoinbaseLockboxMismatch;
        }
    }
    if (reader.left() != 0) return error.CoinbaseLockboxMismatch;
    if (@as(u128, totals.deferred) + @as(u128, totals.fdldf) != cb.lockbox_total) {
        return error.CoinbaseLockboxMismatch;
    }
    assert(totals.deferred + totals.fdldf == cb.lockbox_total);
    return totals;
}

fn scan_v7_legacy_outputs(t: *const v7.Transparent) Error!u64 {
    if (t.output_value_overflow or t.pq_output_overflow) return error.InvalidAmount;
    if (t.output_count > funding.max_coinbase_outputs) return error.MalformedOutputs;
    var reader = c.Reader.init(t.outputs) catch return error.MalformedOutputs;
    var scanned: u64 = 0;
    for (0..t.output_count) |_| {
        const out = v7.read_legacy_output(&reader) catch return error.MalformedOutputs;
        const val: u64 = @intCast(out.value);
        if (val > subsidy.max_money - scanned) return error.MalformedOutputs;
        scanned += val;
    }
    if (reader.left() != 0 or scanned != t.output_value) return error.MalformedOutputs;
    assert(scanned <= subsidy.max_money);
    assert(reader.left() == 0);
    return scanned;
}

fn check_claim_exact(claimed: u128, avail: u128) Error!void {
    if (avail > subsidy.max_money) return error.Overflow;
    if (claimed > avail) return error.CoinbaseOverclaims;
    if (claimed < avail) return error.CoinbaseUnderclaims;
    assert(claimed == avail);
    assert(claimed <= subsidy.max_money);
}

const PoolStep = struct {
    balances: pools.Balances,
    fdldf: i64,
};

fn apply_seven_pools(
    prior: pools.Balances,
    fdldf: i64,
    delta: *pools.Delta,
    reward: Split,
    total_removed: u64,
) Error!PoolStep {
    assert(reward.base.deferred_delta >= 0);
    assert(total_removed <= subsidy.max_money);
    if (fdldf < 0 or fdldf > c.max_money) return error.BadPoolBalance;

    var next: pools.Balances = undefined;
    var sum_six: i128 = 0;
    var total_seven: i128 = 0;
    for (prior, 0..) |value, i| {
        if (value < 0 or value > c.max_money) return error.BadPoolBalance;
        const change: i128 = if (i == 5) reward.base.deferred_delta else delta.amounts[i];
        if (change < -c.max_money or change > c.max_money) return error.BadPoolBalance;
        const updated = @as(i128, value) + change;
        if (updated < 0 or updated > c.max_money) return error.BadPoolBalance;
        next[i] = @intCast(updated);
        sum_six += change;
        total_seven += updated;
    }

    const next_fdldf_i128: i128 = @as(i128, fdldf) + @as(i128, reward.fdldf_deposit);
    if (next_fdldf_i128 < 0 or next_fdldf_i128 > c.max_money) return error.BadPoolBalance;
    const next_fdldf: i64 = @intCast(next_fdldf_i128);
    total_seven += next_fdldf_i128;
    if (total_seven > c.max_money) return error.BadPoolBalance;

    // 7-pool supply conservation: sum(pool_deltas[0..7]) == total_subsidy - total_removed.
    const expected_issued: i128 = @as(i128, reward.base.total_subsidy) -
        @as(i128, total_removed);
    if (sum_six + @as(i128, reward.fdldf_deposit) != expected_issued) return error.SupplyMismatch;

    // Mutate `delta` only after every monetary and supply check has succeeded.
    delta.amounts[5] = reward.base.deferred_delta;
    assert(total_seven >= 0 and total_seven <= c.max_money);
    return .{ .balances = next, .fdldf = next_fdldf };
}

test "ZIP 1018 Major Grants -> FDLDF redirect inside active Revision 2 stream" {
    // Exercise the internal activation-parameterized path for both Testnet NU7 stream
    // [4_465_026, 4_497_948) and Mainnet NU7 stream [3_543_405, 6_132_390), matching
    // `zakura-chain::subsidy::FundingStreams::with_fdldf_split` and ZIP 1018.
    const cases = [_]struct {
        net: funding.Network,
        nu8_h: u32,
        active_h: u32,
        end_h: u32,
    }{
        .{ .net = .testnet, .nu8_h = 4_480_000, .active_h = 4_497_947, .end_h = 4_497_948 },
        .{ .net = .mainnet, .nu8_h = 4_000_000, .active_h = 6_132_389, .end_h = 6_132_390 },
    };
    for (cases) |tc| {
        const active_split = try split_with_activation(tc.net, tc.active_h, tc.nu8_h, null);
        try std.testing.expectEqual(@as(u64, 52_083_333), active_split.base.total_subsidy);
        try std.testing.expectEqual(@as(u64, 41_666_668), active_split.base.miner);
        try std.testing.expectEqual(@as(u64, 0), active_split.base.major_grants);
        try std.testing.expectEqual(@as(u64, 6_249_999), active_split.base.deferred_deposit);
        try std.testing.expectEqual(@as(u64, 4_166_666), active_split.fdldf_deposit);

        // At the ZIP 218 moved 3rd halving, both lockbox streams end cleanly.
        const post_split = try split_with_activation(tc.net, tc.end_h, tc.nu8_h, null);
        try std.testing.expectEqual(@as(u64, 26_041_666), post_split.base.total_subsidy);
        try std.testing.expectEqual(@as(u64, 26_041_666), post_split.base.miner);
        try std.testing.expectEqual(@as(u64, 0), post_split.base.deferred_deposit);
        try std.testing.expectEqual(@as(u64, 0), post_split.fdldf_deposit);

        // Pre-NU8 height fails closed.
        try std.testing.expectError(
            error.Nu8NotActive,
            split_with_activation(tc.net, tc.nu8_h - 1, tc.nu8_h, null),
        );
    }
}

fn test_encode_v5_coinbase(buf: []u8, height: u32, amount: u64) !v7_bridge.LedgerTx {
    var w = c.Writer{ .bytes = buf };
    var hbuf: [6]u8 = undefined;
    const hpush = rules.height_script(height, &hbuf);
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(hpush.len);
    try w.put(hpush);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos <= buf.len);
    assert(w.pos >= 10);
    return v7_bridge.LedgerTx.decode(w.written());
}

fn test_put_v7_delta(w: *c.Writer, kind: u32, value: i64) !void {
    assert(value != 0);
    try w.compact(kind);
    try w.compact(0);
    try w.int(i64, value);
    assert(w.pos >= 10);
}

fn test_put_v7_bundle(w: *c.Writer, kind: u32, payload: []const u8) !void {
    assert(payload.len > 0);
    try w.compact(kind);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn test_encode_v7_lockbox_coinbase(
    buf: []u8,
    height: u32,
    sub: u64,
    deferred_dep: u64,
    fdldf_dep: u64,
    fees: u64,
    cb_burn: u64,
    out_val: u64,
) !v7_bridge.LedgerTx {
    const nsm_fee = v7.nsm_fee_contribution(fees);
    const cb_delta: i64 = @intCast(
        @as(i128, sub) - @as(i128, deferred_dep) - @as(i128, fdldf_dep) - @as(i128, nsm_fee),
    );
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, height);
    const dcount: u32 = @as(u32, @intFromBool(out_val != 0)) +
        @as(u32, @intFromBool(cb_delta != 0)) +
        @as(u32, @intFromBool(fees != 0)) +
        @as(u32, @intFromBool(cb_burn != 0));
    try w.compact(dcount);
    if (out_val != 0) {
        try test_put_v7_delta(&w, v7.bundle_transparent, -@as(i64, @intCast(out_val)));
    }
    if (cb_delta != 0) try test_put_v7_delta(&w, v7.bundle_coinbase, cb_delta);
    if (fees != 0) try test_put_v7_delta(&w, v7.bundle_fee, @intCast(fees));
    if (cb_burn != 0) try test_put_v7_delta(&w, v7.bundle_nsm, -@as(i64, @intCast(cb_burn)));

    var t_buf: [32]u8 = undefined;
    var tw = c.Writer{ .bytes = &t_buf };
    try tw.put(&.{ 0, 1 });
    try tw.int(u64, out_val);
    try tw.put(&.{ 1, 0x51, 0, 0 });

    var cb_buf: [64]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, height);
    try cw.int(u64, sub);
    const lb_count: u32 = @as(u32, @intFromBool(deferred_dep != 0)) +
        @as(u32, @intFromBool(fdldf_dep != 0));
    try cw.compact(lb_count);
    if (deferred_dep != 0) {
        try cw.compact(v7.lockbox_deferred);
        try cw.int(u64, deferred_dep);
    }
    if (fdldf_dep != 0) {
        try cw.compact(v7.lockbox_fdldf);
        try cw.int(u64, fdldf_dep);
    }
    try cw.put(&.{ 0, 0 });

    try w.compact(2);
    try test_put_v7_bundle(&w, v7.bundle_transparent, tw.written());
    try test_put_v7_bundle(&w, v7.bundle_coinbase, cw.written());
    try w.compact(0);
    assert(w.pos <= buf.len);
    assert(w.pos >= v7.header_len + 3);
    return v7_bridge.LedgerTx.decode(w.written());
}

test "ZIP 1018 active FDLDF lockbox settlement for v5 and v7 coinbases" {
    const height: u32 = 4_480_000;
    const nu8_h: u32 = 4_480_000;
    const fees: u64 = 17; // ZIP 235: nsm_removed = 10, miner = 7
    const miner_claim: u64 = 41_666_668 + 7;
    const deferred_dep: u64 = 6_249_999;
    const fdldf_dep: u64 = 4_166_666;
    const prior: pools.Balances = .{ 1_000_000, 0, 0, 0, 0, 500 };

    // 1. Legacy v5 coinbase paying only miner (no transparent Major Grants output).
    var raw_v5: [256]u8 = undefined;
    const ltx_v5 = try test_encode_v5_coinbase(&raw_v5, height, miner_claim);
    var delta_v5 = pools.Delta{};
    delta_v5.amounts[0] = @as(i128, miner_claim) - @as(i128, fees);
    const res_v5 = try settle_with_activation(
        .testnet,
        height,
        nu8_h,
        &ltx_v5,
        fees,
        0,
        .{ .balance = 100 },
        prior,
        2_000,
        &delta_v5,
    );
    try std.testing.expectEqual(@as(i64, 500 + deferred_dep), res_v5.balances[5]);
    try std.testing.expectEqual(@as(i64, 2_000 + fdldf_dep), res_v5.fdldf);
    try std.testing.expectEqual(@as(u64, 110), res_v5.reserve.?.balance);

    // 2. V7 coinbase encoding both lockboxes [(0, 6_249_999), (1, 4_166_666)] and burns.
    const cb_burn: u64 = 500;
    const other_burn: u64 = 250;
    const v7_out: u64 = miner_claim - cb_burn;
    var raw_v7: [512]u8 = undefined;
    const ltx_v7 = try test_encode_v7_lockbox_coinbase(
        &raw_v7,
        height,
        52_083_333,
        deferred_dep,
        fdldf_dep,
        fees,
        cb_burn,
        v7_out,
    );
    var delta_v7 = pools.Delta{};
    delta_v7.amounts[0] = @as(i128, v7_out) - @as(i128, fees) - @as(i128, other_burn);
    const res_v7 = try settle_with_activation(
        .testnet,
        height,
        nu8_h,
        &ltx_v7,
        fees,
        other_burn,
        .{ .balance = 100 },
        prior,
        2_000,
        &delta_v7,
    );
    try std.testing.expectEqual(@as(i64, 500 + deferred_dep), res_v7.balances[5]);
    try std.testing.expectEqual(@as(i64, 2_000 + fdldf_dep), res_v7.fdldf);
    try std.testing.expectEqual(
        @as(u64, 100 + 10 + cb_burn + other_burn),
        res_v7.reserve.?.balance,
    );

    // 3. Claiming the FDLDF share in v5 coinbase MUST fail closed (`CoinbaseOverclaims`).
    var raw_bad: [256]u8 = undefined;
    const bad_v5 = try test_encode_v5_coinbase(&raw_bad, height, miner_claim + fdldf_dep);
    var bad_delta = pools.Delta{};
    bad_delta.amounts[0] = @as(i128, miner_claim + fdldf_dep) - @as(i128, fees);
    try std.testing.expectError(
        error.CoinbaseOverclaims,
        settle_with_activation(
            .testnet,
            height,
            nu8_h,
            &bad_v5,
            fees,
            0,
            null,
            prior,
            0,
            &bad_delta,
        ),
    );
    try std.testing.expectEqual(@as(i128, 0), bad_delta.amounts[5]);

    // 4. V7 coinbase omitting FDLDF lockbox entry fails closed (`CoinbaseLockboxMismatch`).
    var raw_bad_v7: [512]u8 = undefined;
    const bad_v7 = try test_encode_v7_lockbox_coinbase(
        &raw_bad_v7,
        height,
        52_083_333,
        deferred_dep,
        0,
        fees,
        0,
        miner_claim + fdldf_dep,
    );
    var bad_v7_delta = pools.Delta{};
    bad_v7_delta.amounts[0] = @as(i128, miner_claim + fdldf_dep) - @as(i128, fees);
    try std.testing.expectError(
        error.CoinbaseLockboxMismatch,
        settle_with_activation(
            .testnet,
            height,
            nu8_h,
            &bad_v7,
            fees,
            0,
            null,
            prior,
            0,
            &bad_v7_delta,
        ),
    );
    try std.testing.expectEqual(@as(i128, 0), bad_v7_delta.amounts[5]);
}

test {
    _ = @import("nu8_funding_test.zig");
}
