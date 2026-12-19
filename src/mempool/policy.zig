//! Non-binding mempool admission, relay, eviction, and block-template fee policy.
//!
//! Distinct from block consensus: blocks that ignore these policies remain valid
//! under consensus rules. No wall clock, network I/O, heap allocation, or floats.
//!
//! Provenance and licenses of protocol constants and formulas:
//! - ZIP 317 (MIT License): Proportional Transfer Fee Mechanism, Revisions 0..3
//!   (marginal_fee, grace_actions, standard transparent input/output sizes,
//!   logical action contributions, unpaid_actions, weight_ratio, block limit).
//! - ZIP 2009 (MIT License): Revision 2 fee reduction (marginal_fee = 1000,
//!   weight_ratio_cap = 10) at FEE_REDUCTION_HEIGHT (Mainnet 3590000,
//!   Testnet 4465026).
//! - ZIP 258 (MIT License): NU6.3 activation introducing the Ironwood pool
//!   (Mainnet 3428143, Testnet 4134000, matching src/chain/rules.zig).
//! - ZIP 248 / ZIP 273 (MIT License): NU8 Revision 3 transparent input weight
//!   (160 legacy bytes or 800 PQ bytes per action, 42-byte PQ outputs,
//!   Testnet NU8 activation 4726000, matching src/chain/rules.zig).
//! - ZIP 401 (MIT License): Mempool DoS cost floor (10000), low-fee eviction
//!   penalty (40000), default cost limit (80000000), eviction memory (40000).
//! - zcashd / zebra relay floor: 100 zatoshis/kB clamped to [100, 1000].

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;

pub const Error = error{
    UnsupportedVersion,
    UnsupportedPool,
    InvalidTransaction,
    InvalidPolicy,
    InvalidMoney,
    Coinbase,
    Overflow,
};

pub const max_money: u64 = @intCast(codec.max_money);

pub const mainnet_nu6_3_height: u32 = 3_428_143;
pub const mainnet_fee_reduction_height: u32 = 3_590_000;
pub const mainnet_nu8_height: u32 = 3_685_000;
pub const testnet_nu6_3_height: u32 = 4_134_000;
pub const testnet_fee_reduction_height: u32 = 4_465_026;
pub const testnet_nu8_height: u32 = 4_726_000;

pub const zip401_min_tx_cost: u64 = 10_000;
pub const zip401_low_fee_penalty: u64 = 40_000;
pub const zip401_mempool_tx_cost_limit: u64 = 80_000_000;
pub const zip401_eviction_memory_entries: u32 = 40_000;
pub const zip401_eviction_memory_minutes: u32 = 60;

pub const pq_output_bytes: u32 = 42;
pub const pq_input_weight_denominator: u32 = 800;
pub const pq_legacy_input_multiplier: u32 = 5;

const v4_joinsplit_bytes: u32 = 1698;
const legacy_joinsplit_bytes: u32 = 1802;
const min_input_bytes: u32 = 41;
const min_output_bytes: u32 = 9;
const min_tx_bytes: u32 = 10;

pub const Revision = enum(u8) {
    rev0,
    rev1,
    rev2,
    rev3,
    rev4,

    pub fn modern(active: rules.Epoch) Revision {
        comptime assert(@intFromEnum(Revision.rev4) == 4);
        comptime assert(@intFromEnum(rules.Epoch.nu9) > @intFromEnum(rules.Epoch.nu8));
        if (active.at_least(.nu9)) return .rev4;
        return if (active.at_least(.nu8)) .rev3 else .rev2;
    }

    fn has_pq(self: Revision) bool {
        comptime assert(@intFromEnum(Revision.rev3) == 3);
        comptime assert(@intFromEnum(Revision.rev4) == 4);
        return self == .rev3 or self == .rev4;
    }
};

pub const Policy = struct {
    revision: Revision,
    marginal_fee: u64,
    grace_actions: u32,
    p2pkh_input_size: u32,
    p2pkh_output_size: u32,
    weight_ratio_cap: u32,
    unpaid_action_limit: u32,
    include_ironwood: bool,
    min_tx_cost: u64,
    low_fee_penalty: u64,
    min_relay_fee_per_kb: u64,
    relay_fee_min: u64,
    relay_fee_cap: u64,

    pub fn for_revision(rev: Revision) Policy {
        comptime assert(@intFromEnum(Revision.rev0) == 0);
        comptime assert(@intFromEnum(Revision.rev3) == 3);
        const policy: Policy = .{
            .revision = rev,
            .marginal_fee = if (@intFromEnum(rev) >= @intFromEnum(Revision.rev2)) 1_000 else 5_000,
            .grace_actions = 2,
            .p2pkh_input_size = if (rev.has_pq()) 160 else 150,
            .p2pkh_output_size = 34,
            .weight_ratio_cap = if (@intFromEnum(rev) >= @intFromEnum(Revision.rev2)) 10 else 4,
            .unpaid_action_limit = 50,
            .include_ironwood = rev != .rev0,
            .min_tx_cost = zip401_min_tx_cost,
            .low_fee_penalty = zip401_low_fee_penalty,
            .min_relay_fee_per_kb = 100,
            .relay_fee_min = 100,
            .relay_fee_cap = 1_000,
        };
        assert(policy.revision == rev);
        assert(policy.marginal_fee > 0);
        return policy;
    }

    pub fn validate(self: Policy) Error!void {
        comptime assert(max_money == 2_100_000_000_000_000);
        if (self.marginal_fee == 0 or self.marginal_fee > max_money) return error.InvalidPolicy;
        if (self.grace_actions == 0 or self.grace_actions > codec.max_block) {
            return error.InvalidPolicy;
        }
        if (self.p2pkh_input_size == 0 or self.p2pkh_output_size == 0) {
            return error.InvalidPolicy;
        }
        if (self.weight_ratio_cap == 0) return error.InvalidPolicy;
        if (self.min_tx_cost == 0 or self.min_tx_cost > zip401_mempool_tx_cost_limit) {
            return error.InvalidPolicy;
        }
        if (self.low_fee_penalty > zip401_mempool_tx_cost_limit) return error.InvalidPolicy;
        if (self.min_relay_fee_per_kb > max_money) return error.InvalidPolicy;
        if (self.relay_fee_min > self.relay_fee_cap or self.relay_fee_cap > max_money) {
            return error.InvalidPolicy;
        }
        if (self.revision.has_pq() and
            @as(u64, self.p2pkh_input_size) * pq_legacy_input_multiplier !=
                pq_input_weight_denominator)
        {
            return error.InvalidPolicy;
        }
        assert(self.marginal_fee > 0);
    }
};

/// Exact strictly-positive rational weight ratio in lowest terms (num / den).
pub const Ratio = struct {
    num: u64,
    den: u64,

    pub fn make(num: u64, den: u64) Ratio {
        assert(num > 0);
        assert(den > 0);
        const g = gcd(num, den);
        const result: Ratio = .{ .num = num / g, .den = den / g };
        assert(result.num > 0);
        assert(result.den > 0);
        return result;
    }

    pub fn order(self: Ratio, other: Ratio) std.math.Order {
        assert(self.den > 0 and other.den > 0);
        assert(self.num > 0 and other.num > 0);
        const lhs = @as(u128, self.num) * @as(u128, other.den);
        const rhs = @as(u128, other.num) * @as(u128, self.den);
        return std.math.order(lhs, rhs);
    }

    pub fn eql(self: Ratio, other: Ratio) bool {
        assert(self.den > 0 and other.den > 0);
        assert(self.num > 0 and other.num > 0);
        return self.order(other) == .eq;
    }

    /// Exact floor((num * scale) / den) for deterministic integer sampling.
    pub fn scaled(self: Ratio, scale: u64) Error!u64 {
        assert(self.den > 0);
        assert(self.num > 0);
        const wide = (@as(u128, self.num) * @as(u128, scale)) / @as(u128, self.den);
        if (wide > std.math.maxInt(u64)) return error.Overflow;
        return @intCast(wide);
    }
};

pub const Counts = struct {
    tx_size: u32,
    transparent_in_bytes: u32 = 0,
    transparent_out_bytes: u32 = 0,
    pq_in_bytes: u32 = 0,
    pq_out_count: u32 = 0,
    joinsplit_count: u32 = 0,
    sapling_spends: u32 = 0,
    sapling_outputs: u32 = 0,
    orchard_actions: u32 = 0,
    ironwood_actions: u32 = 0,
    delivery_len: u32 = 0,
};

pub const Actions = struct {
    transparent_in: u32,
    transparent_out: u32,
    transparent: u32,
    sprout: u32,
    sapling: u32,
    orchard: u32,
    ironwood: u32,
    logical: u32,
    billable: u32,
};

pub const Report = struct {
    revision: Revision,
    is_coinbase: bool,
    tx_size: u32,
    actions: Actions,
    paid_fee: u64,
    conventional_fee: u64,
    min_relay_fee: u64,
    unpaid_actions: u32,
    weight_ratio: Ratio,
    weight_ratio_capped: bool,
    cost: u64,
    eviction_weight: u64,
    pays_conventional_fee: bool,
    within_unpaid_limit: bool,
    meets_relay_fee: bool,
    mempool_admissible: bool,
};

/// Bounded block-template accumulator enforcing ZIP 317 unpaid action and size limits.
pub const TemplateBudget = struct {
    unpaid_limit: u32 = 50,
    unpaid_actions: u32 = 0,
    total_size: u64 = 0,
    total_fees: u64 = 0,

    pub fn try_add(self: *TemplateBudget, report: *const Report, max_block_size: u64) Error!bool {
        if (report.is_coinbase) return error.Coinbase;
        if (report.tx_size == 0 or report.tx_size > codec.max_block) {
            return error.InvalidTransaction;
        }
        _ = try check_money(report.paid_fee);
        assert(self.unpaid_actions <= self.unpaid_limit);
        assert(self.total_fees <= max_money);

        const next_size = std.math.add(u64, self.total_size, report.tx_size) catch {
            return error.Overflow;
        };
        if (next_size > max_block_size) return false;

        const next_unpaid = std.math.add(u32, self.unpaid_actions, report.unpaid_actions) catch {
            return false;
        };
        if (next_unpaid > self.unpaid_limit) return false;

        const next_fees = std.math.add(u64, self.total_fees, report.paid_fee) catch {
            return error.InvalidMoney;
        };
        if (next_fees > max_money) return error.InvalidMoney;

        self.total_size = next_size;
        self.unpaid_actions = next_unpaid;
        self.total_fees = next_fees;
        return true;
    }
};

pub fn revision_for(network: rules.Network, next_height: u32) Revision {
    comptime assert(mainnet_nu6_3_height < mainnet_fee_reduction_height);
    comptime assert(mainnet_fee_reduction_height < mainnet_nu8_height);
    comptime assert(testnet_nu6_3_height < testnet_fee_reduction_height);
    comptime assert(testnet_fee_reduction_height < testnet_nu8_height);
    return switch (network) {
        .mainnet => if (next_height >= mainnet_nu8_height)
            .rev3
        else if (next_height >= mainnet_fee_reduction_height)
            .rev2
        else if (next_height >= mainnet_nu6_3_height)
            .rev1
        else
            .rev0,
        .testnet => if (next_height >= testnet_nu8_height)
            .rev3
        else if (next_height >= testnet_fee_reduction_height)
            .rev2
        else if (next_height >= testnet_nu6_3_height)
            .rev1
        else
            .rev0,
        .regtest => .rev0,
    };
}

pub fn policy_for(network: rules.Network, next_height: u32) Policy {
    const rev = revision_for(network, next_height);
    const policy = Policy.for_revision(rev);
    assert(policy.revision == rev);
    assert(policy.grace_actions == 2);
    return policy;
}

/// Assess a decoded transaction under active ZIP 317 Revision 1 (NU6.3 / NU7 pre-reduction).
/// Use `assess_for` or `assess_with` to select Revision 0, Revision 2 (ZIP 2009), Revision 3
/// (NU8), or a local operator policy.
pub fn assess(t: *const tx.Tx, paid: u64) Error!Report {
    comptime assert(Policy.for_revision(.rev1).marginal_fee == 5_000);
    comptime assert(Policy.for_revision(.rev1).include_ironwood);
    return assess_with(t, paid, Policy.for_revision(.rev1));
}

pub fn assess_for(
    t: *const tx.Tx,
    paid: u64,
    network: rules.Network,
    next_height: u32,
) Error!Report {
    const policy = policy_for(network, next_height);
    assert(policy.revision == revision_for(network, next_height));
    assert(policy.marginal_fee > 0);
    return assess_with(t, paid, policy);
}

pub fn assess_with(t: *const tx.Tx, paid: u64, p: Policy) Error!Report {
    const extracted = try extract_tx(t);
    const report = try assess_counts(extracted.counts, paid, extracted.is_coinbase, p);
    assert(report.tx_size == extracted.counts.tx_size);
    assert(report.is_coinbase == extracted.is_coinbase);
    return report;
}

pub fn assess_counts(
    counts: Counts,
    paid: u64,
    is_coinbase: bool,
    p: Policy,
) Error!Report {
    try p.validate();
    _ = try check_money(paid);
    try validate_counts(counts, p);

    const actions = compute_actions(counts, p);
    const conv_wide = @as(u128, p.marginal_fee) * @as(u128, actions.billable);
    if (conv_wide > max_money) return error.Overflow;
    const conventional_fee: u64 = @intCast(conv_wide);
    assert(conventional_fee >= p.marginal_fee);

    const unpaid = compute_unpaid(actions.billable, paid, is_coinbase, p.marginal_fee);
    const weight = compute_weight_ratio(paid, conventional_fee, p.weight_ratio_cap);
    const min_relay = compute_min_relay_fee(counts.tx_size, p);
    const cost = @max(@as(u64, counts.tx_size), p.min_tx_cost);
    const pays_conv = paid >= conventional_fee;
    const eviction_weight = if (is_coinbase or pays_conv) cost else cost + p.low_fee_penalty;
    const within_unpaid = unpaid <= p.unpaid_action_limit;
    const meets_relay = paid >= min_relay;

    assert(eviction_weight >= cost);
    return .{
        .revision = p.revision,
        .is_coinbase = is_coinbase,
        .tx_size = counts.tx_size,
        .actions = actions,
        .paid_fee = paid,
        .conventional_fee = conventional_fee,
        .min_relay_fee = min_relay,
        .unpaid_actions = unpaid,
        .weight_ratio = weight.ratio,
        .weight_ratio_capped = weight.capped,
        .cost = cost,
        .eviction_weight = eviction_weight,
        .pays_conventional_fee = pays_conv,
        .within_unpaid_limit = within_unpaid,
        .meets_relay_fee = meets_relay,
        .mempool_admissible = !is_coinbase and within_unpaid and meets_relay,
    };
}

pub fn check_money(amount: u64) Error!u64 {
    comptime assert(max_money == 21_000_000 * 100_000_000);
    if (amount > max_money) return error.InvalidMoney;
    assert(amount <= max_money);
    return amount;
}

pub fn check_signed_balance(balance: i64) Error!i64 {
    comptime assert(codec.max_money == 21_000_000 * 100_000_000);
    if (balance < -codec.max_money or balance > codec.max_money) return error.InvalidMoney;
    assert(balance >= -codec.max_money and balance <= codec.max_money);
    return balance;
}

pub fn transparent_input_sum(amounts: []const u64) Error!u64 {
    var total: u64 = 0;
    for (amounts) |amount| {
        const checked = try check_money(amount);
        const next = std.math.add(u64, total, checked) catch return error.InvalidMoney;
        if (next > max_money) return error.InvalidMoney;
        total = next;
    }
    assert(total <= max_money);
    assert(amounts.len > 0 or total == 0);
    return total;
}

/// Pure checked fee calculation for a non-coinbase transaction:
///   fee = transparent_inputs + sprout_balance + sapling + orchard + ironwood - transparent_outputs
pub fn paid_fee(t: *const tx.Tx, transparent_inputs: u64) Error!u64 {
    const extracted = try extract_tx(t);
    if (extracted.is_coinbase) return error.Coinbase;
    const t_in = try check_money(transparent_inputs);
    if (t.input_count == 0 and t_in != 0) return error.InvalidMoney;

    const sprout_bal = try sprout_value_balance(t, extracted.joinsplit_stride);
    const sapling_bal = try check_signed_balance(t.sapling.balance);
    const orchard_bal = try check_signed_balance(t.orchard.balance);
    const ironwood_bal = try check_signed_balance(t.ironwood.balance);
    const t_out: u64 = @intCast(t.output_value);
    assert(t_out <= max_money);

    const net: i128 = @as(i128, t_in) +
        sprout_bal +
        @as(i128, sapling_bal) +
        @as(i128, orchard_bal) +
        @as(i128, ironwood_bal) -
        @as(i128, t_out);
    if (net < 0 or net > max_money) return error.InvalidMoney;
    assert(net >= 0 and net <= max_money);
    return @intCast(net);
}

const Extracted = struct {
    counts: Counts,
    is_coinbase: bool,
    joinsplit_stride: u32,
};

fn extract_tx(t: *const tx.Tx) Error!Extracted {
    if (t.version == 0 or t.version > 6) return error.UnsupportedVersion;
    if (t.raw.len < min_tx_bytes or t.raw.len > codec.max_block) return error.InvalidTransaction;
    if (t.inputs.len >= t.raw.len or t.outputs.len >= t.raw.len) return error.InvalidTransaction;
    if (t.input_count == 0 and t.inputs.len != 0) return error.InvalidTransaction;
    if (t.input_count > 0 and t.inputs.len < @as(u64, t.input_count) * min_input_bytes) {
        return error.InvalidTransaction;
    }
    if (t.output_count == 0 and t.outputs.len != 0) return error.InvalidTransaction;
    if (t.output_count > 0 and t.outputs.len < @as(u64, t.output_count) * min_output_bytes) {
        return error.InvalidTransaction;
    }
    if (t.output_value < 0 or t.output_value > codec.max_money) return error.InvalidMoney;
    _ = try check_signed_balance(t.sapling.balance);
    _ = try check_signed_balance(t.orchard.balance);
    _ = try check_signed_balance(t.ironwood.balance);

    const js = try extract_joinsplit_count(t);
    try check_pool_versions(t);

    assert(t.raw.len <= codec.max_block);
    assert(t.inputs.len < t.raw.len);
    const is_cb = t.is_coinbase();
    return .{
        .counts = .{
            .tx_size = @intCast(t.raw.len),
            .transparent_in_bytes = @intCast(t.inputs.len),
            .transparent_out_bytes = @intCast(t.outputs.len),
            .joinsplit_count = js.count,
            .sapling_spends = t.sapling.spend_count,
            .sapling_outputs = t.sapling.output_count,
            .orchard_actions = t.orchard.count,
            .ironwood_actions = t.ironwood.count,
        },
        .is_coinbase = is_cb,
        .joinsplit_stride = js.stride,
    };
}

const JoinSplitMeta = struct {
    count: u32,
    stride: u32,
};

fn extract_joinsplit_count(t: *const tx.Tx) Error!JoinSplitMeta {
    assert(t.version >= 1 and t.version <= 6);
    if (t.joinsplits.len > t.raw.len) return error.InvalidTransaction;
    const stride: u32 = switch (t.version) {
        2, 3 => legacy_joinsplit_bytes,
        4 => v4_joinsplit_bytes,
        else => 0,
    };
    if (stride == 0) {
        if (t.joinsplits.len != 0) return error.InvalidTransaction;
        return .{ .count = 0, .stride = 0 };
    }
    if (t.joinsplits.len % stride != 0) return error.InvalidTransaction;
    const count: u32 = @intCast(t.joinsplits.len / stride);
    assert(count <= codec.max_block / v4_joinsplit_bytes);
    return .{ .count = count, .stride = stride };
}

fn check_pool_versions(t: *const tx.Tx) Error!void {
    assert(t.version >= 1 and t.version <= 6);
    if (t.version < 4 and (t.sapling.spend_count != 0 or t.sapling.output_count != 0)) {
        return error.InvalidTransaction;
    }
    if (t.version < 5 and t.orchard.count != 0) return error.InvalidTransaction;
    if (t.version < 6 and t.ironwood.count != 0) return error.InvalidTransaction;
    if (t.sapling.spend_count > codec.max_block / 96) return error.InvalidTransaction;
    if (t.sapling.output_count > codec.max_block / 756) return error.InvalidTransaction;
    if (t.orchard.count > codec.max_block / 820) return error.InvalidTransaction;
    if (t.ironwood.count > codec.max_block / 820) return error.InvalidTransaction;
    assert(t.orchard.count <= codec.max_block / 820);
}

fn sprout_value_balance(t: *const tx.Tx, stride: u32) Error!i128 {
    if (t.joinsplits.len == 0) return 0;
    assert(stride == legacy_joinsplit_bytes or stride == v4_joinsplit_bytes);
    assert(t.joinsplits.len % stride == 0);
    const count = t.joinsplits.len / stride;
    var balance: i128 = 0;
    for (0..count) |i| {
        const base = i * stride;
        const vpub_old = std.mem.readInt(u64, t.joinsplits[base..][0..8], .little);
        const vpub_new = std.mem.readInt(u64, t.joinsplits[base + 8 ..][0..8], .little);
        if (vpub_old > max_money or vpub_new > max_money) return error.InvalidMoney;
        balance += @as(i128, vpub_new) - @as(i128, vpub_old);
    }
    return balance;
}

fn validate_counts(counts: Counts, p: Policy) Error!void {
    if (counts.tx_size == 0 or counts.tx_size > codec.max_block) return error.InvalidTransaction;
    if (counts.transparent_in_bytes > counts.tx_size) return error.InvalidTransaction;
    if (counts.transparent_out_bytes > counts.tx_size) return error.InvalidTransaction;
    if (counts.pq_in_bytes > counts.tx_size) return error.InvalidTransaction;
    if (@as(u64, counts.pq_out_count) * pq_output_bytes > counts.tx_size) {
        return error.InvalidTransaction;
    }
    if ((counts.pq_in_bytes != 0 or counts.pq_out_count != 0) and !p.revision.has_pq()) {
        return error.UnsupportedPool;
    }
    if (counts.ironwood_actions != 0 and !p.include_ironwood) return error.UnsupportedPool;
    if (counts.joinsplit_count > codec.max_block / v4_joinsplit_bytes) {
        return error.InvalidTransaction;
    }
    if (counts.sapling_spends > codec.max_block / 96) return error.InvalidTransaction;
    if (counts.sapling_outputs > codec.max_block / 756) return error.InvalidTransaction;
    if (counts.orchard_actions > codec.max_block / 820) return error.InvalidTransaction;
    if (counts.delivery_len > 0) {
        if (p.revision != .rev4) return error.UnsupportedPool;
        if (counts.ironwood_actions == 0) return error.InvalidTransaction;
        if (counts.delivery_len > @import("../chain/root.zig").v7.max_delivery_len) {
            return error.InvalidTransaction;
        }
    }
    if (counts.ironwood_actions > codec.max_block / 820) return error.InvalidTransaction;
    assert(counts.tx_size <= codec.max_block);
    assert(counts.pq_in_bytes <= counts.tx_size);
}

fn compute_actions(counts: Counts, p: Policy) Actions {
    assert(p.p2pkh_input_size > 0 and p.p2pkh_output_size > 0);
    assert(p.grace_actions > 0);

    const t_in = if (p.revision.has_pq())
        div_ceil_u64(
            @as(u64, pq_legacy_input_multiplier) * @as(u64, counts.transparent_in_bytes) +
                @as(u64, counts.pq_in_bytes),
            pq_input_weight_denominator,
        )
    else
        div_ceil_u64(counts.transparent_in_bytes, p.p2pkh_input_size);

    const total_out_bytes: u64 = @as(u64, counts.transparent_out_bytes) +
        @as(u64, counts.pq_out_count) * pq_output_bytes;
    const t_out = div_ceil_u64(total_out_bytes, p.p2pkh_output_size);
    const transparent = @max(t_in, t_out);
    const sprout = 2 * counts.joinsplit_count;
    const sapling = @max(counts.sapling_spends, counts.sapling_outputs);
    const orchard = counts.orchard_actions;
    // ZIP 317 rev 4 charges each entry per 500-byte unit. ZIP 218 counts real actions only.
    const extra = div_ceil_u64(counts.delivery_len, 500);
    const ironwood = counts.ironwood_actions * (1 + extra);
    const logical = transparent + sprout + sapling + orchard + ironwood;
    const billable = @max(p.grace_actions, logical);

    assert(billable >= logical);
    assert(billable >= p.grace_actions);
    return .{
        .transparent_in = t_in,
        .transparent_out = t_out,
        .transparent = transparent,
        .sprout = sprout,
        .sapling = sapling,
        .orchard = orchard,
        .ironwood = ironwood,
        .logical = logical,
        .billable = billable,
    };
}

fn compute_unpaid(billable: u32, paid: u64, is_coinbase: bool, marginal_fee: u64) u32 {
    assert(marginal_fee > 0);
    assert(billable > 0);
    if (is_coinbase) return 0;
    const paid_actions = paid / marginal_fee;
    if (paid_actions >= billable) return 0;
    const unpaid: u32 = billable - @as(u32, @intCast(paid_actions));
    assert(unpaid <= billable);
    return unpaid;
}

const WeightResult = struct {
    ratio: Ratio,
    capped: bool,
};

fn compute_weight_ratio(paid: u64, conventional_fee: u64, cap: u32) WeightResult {
    assert(conventional_fee > 0);
    assert(cap > 0);
    const effective = @max(@as(u64, 1), paid);
    const cap_fee = @as(u128, conventional_fee) * @as(u128, cap);
    if (@as(u128, effective) >= cap_fee) {
        return .{ .ratio = .{ .num = cap, .den = 1 }, .capped = true };
    }
    const ratio = Ratio.make(effective, conventional_fee);
    assert(ratio.order(.{ .num = cap, .den = 1 }) == .lt);
    return .{ .ratio = ratio, .capped = false };
}

fn compute_min_relay_fee(tx_size: u32, p: Policy) u64 {
    assert(tx_size > 0);
    assert(p.relay_fee_min <= p.relay_fee_cap);
    const raw = (@as(u128, tx_size) * @as(u128, p.min_relay_fee_per_kb)) / 1_000;
    const bounded = @min(raw, @as(u128, p.relay_fee_cap));
    const clamped = @max(bounded, @as(u128, p.relay_fee_min));
    assert(clamped >= p.relay_fee_min and clamped <= p.relay_fee_cap);
    return @intCast(clamped);
}

fn div_ceil_u64(n: u64, d: u64) u32 {
    assert(d > 0);
    assert(n <= @as(u64, std.math.maxInt(u32)) * d);
    if (n == 0) return 0;
    const q = (n - 1) / d + 1;
    assert(q <= std.math.maxInt(u32));
    return @intCast(q);
}

fn gcd(a_in: u64, b_in: u64) u64 {
    assert(a_in > 0);
    assert(b_in > 0);
    var a = a_in;
    var b = b_in;
    // Worst-case Euclidean steps for u64 is <= 92 (consecutive Fibonacci numbers).
    for (0..96) |_| {
        if (b == 0) break;
        const rem = a % b;
        a = b;
        b = rem;
    }
    assert(b == 0);
    assert(a > 0);
    return a;
}

// ---------------------------------------------------------------------------
// Tests (fixtures and runtime file loading are restricted to test blocks only)
// ---------------------------------------------------------------------------

test "revision and policy activation schedule edges across mainnet, testnet, and regtest" {
    try std.testing.expectEqual(Revision.rev0, revision_for(.mainnet, 0));
    try std.testing.expectEqual(Revision.rev0, revision_for(.mainnet, mainnet_nu6_3_height - 1));
    try std.testing.expectEqual(Revision.rev1, revision_for(.mainnet, mainnet_nu6_3_height));
    try std.testing.expectEqual(Revision.rev1, revision_for(.mainnet, 3_543_405));
    try std.testing.expectEqual(
        Revision.rev1,
        revision_for(.mainnet, mainnet_fee_reduction_height - 1),
    );
    try std.testing.expectEqual(
        Revision.rev2,
        revision_for(.mainnet, mainnet_fee_reduction_height),
    );
    try std.testing.expectEqual(Revision.rev2, revision_for(.mainnet, mainnet_nu8_height - 1));
    try std.testing.expectEqual(Revision.rev3, revision_for(.mainnet, mainnet_nu8_height));

    try std.testing.expectEqual(Revision.rev0, revision_for(.testnet, testnet_nu6_3_height - 1));
    try std.testing.expectEqual(Revision.rev1, revision_for(.testnet, testnet_nu6_3_height));
    try std.testing.expectEqual(
        Revision.rev1,
        revision_for(.testnet, testnet_fee_reduction_height - 1),
    );
    try std.testing.expectEqual(
        Revision.rev2,
        revision_for(.testnet, testnet_fee_reduction_height),
    );
    try std.testing.expectEqual(Revision.rev2, revision_for(.testnet, testnet_nu8_height - 1));
    try std.testing.expectEqual(Revision.rev3, revision_for(.testnet, testnet_nu8_height));

    try std.testing.expectEqual(Revision.rev0, revision_for(.regtest, 0));
    try std.testing.expectEqual(Revision.rev0, revision_for(.regtest, 10_000_000));

    for ([_]Revision{ .rev0, .rev1, .rev2, .rev3 }) |rev| {
        const p = Policy.for_revision(rev);
        try p.validate();
    }
    try std.testing.expectEqual(@as(u64, 5_000), policy_for(.mainnet, 3_543_405).marginal_fee);
    try std.testing.expectEqual(@as(u32, 4), policy_for(.mainnet, 3_543_405).weight_ratio_cap);
    try std.testing.expectEqual(@as(u64, 1_000), policy_for(.mainnet, 3_590_000).marginal_fee);
    try std.testing.expectEqual(@as(u32, 10), policy_for(.mainnet, 3_590_000).weight_ratio_cap);
    try std.testing.expectEqual(@as(u32, 160), policy_for(.mainnet, 3_685_000).p2pkh_input_size);
    try std.testing.expectEqual(@as(u32, 160), policy_for(.testnet, 4_726_000).p2pkh_input_size);
}

test "ZIP 317 transparent, shielded, grace, unpaid, weight ratio, and ZIP 401 vectors" {
    const rev1 = Policy.for_revision(.rev1);
    const rev2 = Policy.for_revision(.rev2);

    // Transparent input size boundary (150 vs 151 bytes) and output boundary (34 vs 35 bytes).
    const r_150 = try assess_counts(.{
        .tx_size = 500,
        .transparent_in_bytes = 150,
        .transparent_out_bytes = 34,
    }, 10_000, false, rev1);
    try std.testing.expectEqual(@as(u32, 1), r_150.actions.transparent_in);
    try std.testing.expectEqual(@as(u32, 1), r_150.actions.transparent_out);
    try std.testing.expectEqual(@as(u32, 1), r_150.actions.logical);
    try std.testing.expectEqual(@as(u32, 2), r_150.actions.billable);
    try std.testing.expectEqual(@as(u64, 10_000), r_150.conventional_fee);
    try std.testing.expectEqual(@as(u32, 0), r_150.unpaid_actions);
    try std.testing.expect(r_150.weight_ratio.eql(.{ .num = 1, .den = 1 }));
    try std.testing.expect(!r_150.weight_ratio_capped);
    try std.testing.expectEqual(@as(u64, 10_000), r_150.cost);
    try std.testing.expectEqual(@as(u64, 10_000), r_150.eviction_weight);
    try std.testing.expectEqual(@as(u64, 100), r_150.min_relay_fee);
    try std.testing.expect(r_150.mempool_admissible);

    const r_301 = try assess_counts(.{
        .tx_size = 500,
        .transparent_in_bytes = 301,
        .transparent_out_bytes = 35,
    }, 14_999, false, rev1);
    try std.testing.expectEqual(@as(u32, 3), r_301.actions.transparent_in);
    try std.testing.expectEqual(@as(u32, 2), r_301.actions.transparent_out);
    try std.testing.expectEqual(@as(u32, 3), r_301.actions.billable);
    try std.testing.expectEqual(@as(u64, 15_000), r_301.conventional_fee);
    try std.testing.expectEqual(@as(u32, 1), r_301.unpaid_actions);
    try std.testing.expect(!r_301.pays_conventional_fee);
    try std.testing.expectEqual(@as(u64, 50_000), r_301.eviction_weight);

    // Mixed: Sprout (2*1=2) + Sapling max(3,1)=3 + Orchard 2 + Ironwood 4 + Transparent 1 = 12.
    const mixed = try assess_counts(.{
        .tx_size = 12_345,
        .transparent_in_bytes = 148,
        .transparent_out_bytes = 34,
        .joinsplit_count = 1,
        .sapling_spends = 3,
        .sapling_outputs = 1,
        .orchard_actions = 2,
        .ironwood_actions = 4,
    }, 60_000, false, rev1);
    try std.testing.expectEqual(@as(u32, 12), mixed.actions.logical);
    try std.testing.expectEqual(@as(u64, 60_000), mixed.conventional_fee);
    try std.testing.expectEqual(@as(u64, 12_345), mixed.cost);
    try std.testing.expectEqual(@as(u64, 12_345), mixed.eviction_weight);
    try std.testing.expectEqual(@as(u64, 1_000), mixed.min_relay_fee);

    // Weight ratio at paid = 0 substitutes 1 zatoshi; cap is 4x under Rev 1 and 10x under Rev 2.
    const zero_fee = try assess_counts(.{ .tx_size = 9_165, .orchard_actions = 2 }, 0, false, rev1);
    try std.testing.expect(zero_fee.weight_ratio.eql(.{ .num = 1, .den = 10_000 }));
    try std.testing.expectEqual(@as(u32, 2), zero_fee.unpaid_actions);
    try std.testing.expectEqual(@as(u64, 10_000), zero_fee.cost);
    try std.testing.expectEqual(@as(u64, 50_000), zero_fee.eviction_weight);
    try std.testing.expect(!zero_fee.meets_relay_fee);
    try std.testing.expect(!zero_fee.mempool_admissible);

    // ZIP 2009: old 10000-zatoshi fee is 5x new 2000-zatoshi conventional fee and NOT capped at 10.
    const old_wallet_rev2 = try assess_counts(
        .{ .tx_size = 9_165, .orchard_actions = 2 },
        10_000,
        false,
        rev2,
    );
    try std.testing.expectEqual(@as(u64, 2_000), old_wallet_rev2.conventional_fee);
    try std.testing.expect(old_wallet_rev2.weight_ratio.eql(.{ .num = 5, .den = 1 }));
    try std.testing.expect(!old_wallet_rev2.weight_ratio_capped);

    const capped_rev1 = try assess_counts(
        .{ .tx_size = 500, .orchard_actions = 2 },
        40_000,
        false,
        rev1,
    );
    try std.testing.expect(capped_rev1.weight_ratio.eql(.{ .num = 4, .den = 1 }));
    try std.testing.expect(capped_rev1.weight_ratio_capped);

    const capped_rev2 = try assess_counts(
        .{ .tx_size = 500, .orchard_actions = 2 },
        20_000,
        false,
        rev2,
    );
    try std.testing.expect(capped_rev2.weight_ratio.eql(.{ .num = 10, .den = 1 }));
    try std.testing.expect(capped_rev2.weight_ratio_capped);
    const scaled_rev2 = try capped_rev2.weight_ratio.scaled(1_000_000);
    try std.testing.expectEqual(@as(u64, 10_000_000), scaled_rev2);
    try std.testing.expectError(
        error.Overflow,
        capped_rev2.weight_ratio.scaled(std.math.maxInt(u64)),
    );
}

test "ZIP 317 Revision 3 (NU8) legacy 160-byte and post-quantum input/output vectors" {
    const rev3 = Policy.for_revision(.rev3);

    // Legacy 160-byte input boundary: 320 bytes = 2 actions, 321 bytes = 3 actions.
    const leg_320 = try assess_counts(
        .{ .tx_size = 500, .transparent_in_bytes = 320 },
        2_000,
        false,
        rev3,
    );
    try std.testing.expectEqual(@as(u32, 2), leg_320.actions.transparent_in);
    try std.testing.expectEqual(@as(u64, 2_000), leg_320.conventional_fee);

    const leg_321 = try assess_counts(
        .{ .tx_size = 500, .transparent_in_bytes = 321 },
        3_000,
        false,
        rev3,
    );
    try std.testing.expectEqual(@as(u32, 3), leg_321.actions.transparent_in);
    try std.testing.expectEqual(@as(u64, 3_000), leg_321.conventional_fee);

    // ZIP 317 exact example: 179 legacy + 1505 PQ bytes = 3 actions; +1 PQ byte = 4 actions.
    const pq_3 = try assess_counts(.{
        .tx_size = 2_000,
        .transparent_in_bytes = 179,
        .pq_in_bytes = 1_505,
    }, 3_000, false, rev3);
    try std.testing.expectEqual(@as(u32, 3), pq_3.actions.transparent_in);
    try std.testing.expectEqual(@as(u64, 3_000), pq_3.conventional_fee);

    const pq_4 = try assess_counts(.{
        .tx_size = 2_000,
        .transparent_in_bytes = 179,
        .pq_in_bytes = 1_506,
    }, 4_000, false, rev3);
    try std.testing.expectEqual(@as(u32, 4), pq_4.actions.transparent_in);
    try std.testing.expectEqual(@as(u64, 4_000), pq_4.conventional_fee);

    // ZIP 317 / ZIP 273: single-key Bonsai input (7903 bytes) = 10 actions.
    const bonsai = try assess_counts(
        .{ .tx_size = 8_200, .pq_in_bytes = 7_903 },
        10_000,
        false,
        rev3,
    );
    try std.testing.expectEqual(@as(u32, 10), bonsai.actions.transparent_in);
    try std.testing.expectEqual(@as(u64, 10_000), bonsai.conventional_fee);

    // 5 PQ outputs (5 * 42 = 210 bytes -> ceil(210 / 34) = 7 actions).
    const pq_outs = try assess_counts(.{ .tx_size = 500, .pq_out_count = 5 }, 7_000, false, rev3);
    try std.testing.expectEqual(@as(u32, 7), pq_outs.actions.transparent_out);
    try std.testing.expectEqual(@as(u64, 7_000), pq_outs.conventional_fee);

    // Unpaid action limit boundary (50 admissible, 51 rejected for mempool).
    const limit_50 = try assess_counts(
        .{ .tx_size = 100_000, .orchard_actions = 50 },
        100,
        false,
        rev3,
    );
    try std.testing.expectEqual(@as(u32, 50), limit_50.unpaid_actions);
    try std.testing.expect(limit_50.within_unpaid_limit);

    const limit_51 = try assess_counts(
        .{ .tx_size = 100_000, .orchard_actions = 51 },
        100,
        false,
        rev3,
    );
    try std.testing.expectEqual(@as(u32, 51), limit_51.unpaid_actions);
    try std.testing.expect(!limit_51.within_unpaid_limit);
    try std.testing.expect(!limit_51.mempool_admissible);
}

test "pure money helpers, TemplateBudget, and negative rejection cases" {
    try std.testing.expectEqual(@as(u64, 0), try check_money(0));
    try std.testing.expectEqual(max_money, try check_money(max_money));
    try std.testing.expectError(error.InvalidMoney, check_money(max_money + 1));

    try std.testing.expectEqual(
        @as(i64, -codec.max_money),
        try check_signed_balance(-codec.max_money),
    );
    try std.testing.expectEqual(
        @as(i64, codec.max_money),
        try check_signed_balance(codec.max_money),
    );
    try std.testing.expectError(error.InvalidMoney, check_signed_balance(codec.max_money + 1));
    try std.testing.expectError(error.InvalidMoney, check_signed_balance(-codec.max_money - 1));

    try std.testing.expectEqual(@as(u64, 0), try transparent_input_sum(&.{}));
    try std.testing.expectEqual(@as(u64, 300), try transparent_input_sum(&.{ 100, 200 }));
    try std.testing.expectError(
        error.InvalidMoney,
        transparent_input_sum(&.{ max_money, 1 }),
    );

    // Invalid Tx fields, unsupported pools, invalid policy, and overflow fail closed.
    var bad_tx: tx.Tx = .{};
    try std.testing.expectError(error.UnsupportedVersion, assess(&bad_tx, 0));
    bad_tx.version = 7;
    try std.testing.expectError(error.UnsupportedVersion, assess(&bad_tx, 0));

    var raw_buf: [64]u8 = @splat(0);
    bad_tx = .{ .version = 5, .raw = raw_buf[0..9] };
    try std.testing.expectError(error.InvalidTransaction, assess(&bad_tx, 0));

    bad_tx = .{ .version = 5, .raw = &raw_buf, .input_count = 1, .inputs = raw_buf[0..40] };
    try std.testing.expectError(error.InvalidTransaction, assess(&bad_tx, 0));

    bad_tx = .{ .version = 5, .raw = &raw_buf, .output_count = 1, .outputs = raw_buf[0..8] };
    try std.testing.expectError(error.InvalidTransaction, assess(&bad_tx, 0));

    bad_tx = .{ .version = 5, .raw = &raw_buf, .ironwood = .{ .count = 1 } };
    try std.testing.expectError(error.InvalidTransaction, assess(&bad_tx, 0));

    const rev0 = Policy.for_revision(.rev0);
    const rev1 = Policy.for_revision(.rev1);
    const rev2 = Policy.for_revision(.rev2);

    // Ironwood under Revision 0 and PQ under Revision 1/2 are rejected.
    try std.testing.expectError(
        error.UnsupportedPool,
        assess_counts(.{ .tx_size = 500, .ironwood_actions = 1 }, 10_000, false, rev0),
    );
    try std.testing.expectError(
        error.UnsupportedPool,
        assess_counts(.{ .tx_size = 500, .pq_in_bytes = 100 }, 10_000, false, rev1),
    );
    try std.testing.expectError(
        error.UnsupportedPool,
        assess_counts(.{ .tx_size = 500, .pq_out_count = 1 }, 10_000, false, rev2),
    );

    // Paid fee exceeding max_money and invalid custom policies fail closed.
    try std.testing.expectError(
        error.InvalidMoney,
        assess_counts(.{ .tx_size = 500 }, max_money + 1, false, rev1),
    );
    var bad_policy = rev1;
    bad_policy.marginal_fee = 0;
    try std.testing.expectError(
        error.InvalidPolicy,
        assess_counts(.{ .tx_size = 500 }, 10_000, false, bad_policy),
    );
    var huge_policy = rev1;
    huge_policy.marginal_fee = max_money;
    try std.testing.expectError(
        error.Overflow,
        assess_counts(.{ .tx_size = 500 }, 0, false, huge_policy),
    );

    // TemplateBudget enforces unpaid action limit and block size without mutating on reject.
    var budget: TemplateBudget = .{ .unpaid_limit = 2 };
    const r_ok = try assess_counts(.{ .tx_size = 500, .orchard_actions = 2 }, 5_000, false, rev1);
    const r_cb = try assess_counts(.{ .tx_size = 500, .orchard_actions = 2 }, 0, true, rev1);
    try std.testing.expectError(error.Coinbase, budget.try_add(&r_cb, codec.max_block));
    try std.testing.expect(try budget.try_add(&r_ok, 1_200));
    try std.testing.expect(try budget.try_add(&r_ok, 1_200));
    try std.testing.expect(!(try budget.try_add(&r_ok, 1_200)));
    try std.testing.expectEqual(@as(u32, 2), budget.unpaid_actions);
    try std.testing.expectEqual(@as(u64, 1_000), budget.total_size);
    try std.testing.expectEqual(@as(u64, 10_000), budget.total_fees);
}

test "Sprout JoinSplit paid_fee and action counts across v2 and v4 strides" {
    var v4_raw: [v4_joinsplit_bytes + 64]u8 = @splat(0);
    var v4_js: [v4_joinsplit_bytes]u8 = @splat(0);
    std.mem.writeInt(u64, v4_js[0..8], 50_000, .little); // vpub_old
    std.mem.writeInt(u64, v4_js[8..16], 75_000, .little); // vpub_new

    const v4_tx: tx.Tx = .{
        .version = 4,
        .raw = &v4_raw,
        .output_count = 1,
        .outputs = v4_raw[0..34],
        .output_value = 15_000,
        .joinsplits = &v4_js,
    };
    const fee = try paid_fee(&v4_tx, 0);
    try std.testing.expectEqual(@as(u64, 10_000), fee);
    const rep = try assess(&v4_tx, fee);
    try std.testing.expectEqual(@as(u32, 2), rep.actions.sprout);
    try std.testing.expectEqual(@as(u32, 1), rep.actions.transparent);
    try std.testing.expectEqual(@as(u32, 3), rep.actions.logical);
    try std.testing.expectEqual(@as(u64, 15_000), rep.conventional_fee);
    try std.testing.expectEqual(@as(u32, 1), rep.unpaid_actions);

    // Negative fee (outputs exceed inputs + shielded balance) fails closed.
    var neg_tx = v4_tx;
    neg_tx.output_value = 30_000;
    try std.testing.expectError(error.InvalidMoney, paid_fee(&neg_tx, 0));

    // Misaligned JoinSplit byte length and excessive vpub_old fail closed.
    var misaligned = v4_tx;
    misaligned.joinsplits = v4_js[0 .. v4_joinsplit_bytes - 1];
    try std.testing.expectError(error.InvalidTransaction, assess(&misaligned, 0));

    std.mem.writeInt(u64, v4_js[0..8], max_money + 1, .little);
    try std.testing.expectError(error.InvalidMoney, paid_fee(&v4_tx, 0));

    // v2 JoinSplit uses 1802-byte stride.
    var v2_raw: [legacy_joinsplit_bytes + 64]u8 = @splat(0);
    var v2_js: [legacy_joinsplit_bytes]u8 = @splat(0);
    std.mem.writeInt(u64, v2_js[8..16], 20_000, .little);
    const v2_tx: tx.Tx = .{
        .version = 2,
        .raw = &v2_raw,
        .joinsplits = &v2_js,
    };
    try std.testing.expectEqual(@as(u64, 20_000), try paid_fee(&v2_tx, 0));
    const v2_rep = try assess(&v2_tx, 20_000);
    try std.testing.expectEqual(@as(u32, 2), v2_rep.actions.sprout);
    try std.testing.expect(v2_rep.pays_conventional_fee);
}

test "real embedded mainnet blocks and coinbase/ordinary fee checks" {
    const block = @import("../consensus/root.zig").block;
    inline for (.{ 0, 1, 3543338, 3543405, 3543691 }) |height| {
        const raw = @embedFile(
            std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{height}),
        );
        const parsed = try block.Parsed.parse(raw, .mainnet);
        var reader = try codec.Reader.init(parsed.transactions);
        const cb = try tx.Tx.read(&reader);
        const report = try assess_for(&cb, 0, .mainnet, height);
        try std.testing.expect(report.is_coinbase);
        try std.testing.expectEqual(@as(u32, 0), report.unpaid_actions);
        try std.testing.expect(!report.mempool_admissible);
        try std.testing.expectError(error.Coinbase, paid_fee(&cb, 0));
    }
}

test "all 401 recorded mainnet NU6.3/NU7 blocks in fixtures/nu7.zref with real paid fees" {
    const block = @import("../consensus/root.zig").block;
    const digest = @import("../chain/root.zig").digest;
    const reference = @import("../testing/root.zig").reference;

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);

    const OutKey = struct { id: codec.Hash, index: u32 };
    var utxos = std.AutoHashMap(OutKey, u64).init(std.testing.allocator);
    defer utxos.deinit();

    var coin_reader = try codec.Reader.init(ref_reader.coins);
    while (coin_reader.left() > 0) {
        const coin = try reference.Coin.read(&coin_reader);
        try utxos.put(.{ .id = coin.id, .index = coin.index }, @intCast(coin.amount));
    }

    var total_txs: u32 = 0;
    var post_activation_non_cb: u32 = 0;
    var saw_transparent: u32 = 0;
    var saw_sapling: u32 = 0;
    var saw_orchard: u32 = 0;
    var saw_ironwood: u32 = 0;
    var saw_conventional_paid: u32 = 0;
    var saw_underpaid: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        const post_act = rec.height > reference.activation;
        var block_budget: TemplateBudget = .{};

        for (0..parsed.count) |tx_index| {
            const t = try tx.Tx.read(&tx_reader);
            const txid = digest.ids(&t).txid;
            total_txs += 1;

            if (!post_act) {
                if (tx_index == 0) {
                    const cb_rep = try assess(&t, 0);
                    try std.testing.expect(cb_rep.is_coinbase);
                    try std.testing.expectEqual(@as(u32, 0), cb_rep.unpaid_actions);
                } else if (t.input_count == 0) {
                    const fee = try paid_fee(&t, 0);
                    const rep = try assess_for(&t, fee, .mainnet, rec.height);
                    try std.testing.expect(!rep.is_coinbase);
                } else {
                    const probe = try assess(&t, 0);
                    const paid_probe = try assess(&t, probe.conventional_fee);
                    try std.testing.expect(paid_probe.pays_conventional_fee);
                    try std.testing.expectEqual(@as(u32, 0), paid_probe.unpaid_actions);
                }
                continue;
            }

            var t_in_sum: u64 = 0;
            if (tx_index > 0) {
                var in_reader = try codec.Reader.init(t.inputs);
                for (0..t.input_count) |_| {
                    const input = try tx.Input.read(&in_reader);
                    const prev_val = utxos.fetchRemove(.{
                        .id = input.prev.hash,
                        .index = input.prev.index,
                    }) orelse return error.MissingTestUtxo;
                    t_in_sum += prev_val.value;
                }
            }

            var out_reader = try codec.Reader.init(t.outputs);
            for (0..t.output_count) |out_idx| {
                const output = try tx.Output.read(&out_reader);
                try utxos.put(.{ .id = txid, .index = @intCast(out_idx) }, @intCast(output.value));
            }

            if (tx_index == 0) {
                const cb_rep = try assess(&t, 0);
                try std.testing.expect(cb_rep.is_coinbase);
                try std.testing.expectEqual(@as(u32, 0), cb_rep.unpaid_actions);
                try std.testing.expect(!cb_rep.mempool_admissible);
                continue;
            }

            post_activation_non_cb += 1;
            const fee = try paid_fee(&t, t_in_sum);
            const rep1 = try assess(&t, fee);
            const rep_sched = try assess_for(&t, fee, .mainnet, rec.height);
            const rep2 = try assess_with(&t, fee, Policy.for_revision(.rev2));
            const rep3 = try assess_with(&t, fee, Policy.for_revision(.rev3));

            try std.testing.expectEqual(rep1, rep_sched);
            try std.testing.expect(!rep1.is_coinbase);
            try std.testing.expectEqual(rep1.actions.billable, rep2.actions.billable);
            try std.testing.expectEqual(rep1.conventional_fee, rep2.conventional_fee * 5);
            try std.testing.expect(rep3.actions.billable <= rep2.actions.billable);
            try std.testing.expect(rep2.unpaid_actions <= rep1.unpaid_actions);
            _ = try block_budget.try_add(&rep1, codec.max_block);

            if (rep1.actions.transparent > 0) saw_transparent += 1;
            if (rep1.actions.sapling > 0) saw_sapling += 1;
            if (rep1.actions.orchard > 0) saw_orchard += 1;
            if (rep1.actions.ironwood > 0) saw_ironwood += 1;
            if (rep1.pays_conventional_fee) saw_conventional_paid += 1 else saw_underpaid += 1;
        }
        try std.testing.expect(block_budget.unpaid_actions <= 50);
        try std.testing.expect(block_budget.total_size <= codec.max_block);
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
    }

    try std.testing.expect(total_txs > 401);
    try std.testing.expect(post_activation_non_cb > 0);
    try std.testing.expect(saw_transparent > 0);
    try std.testing.expect(saw_sapling > 0);
    try std.testing.expect(saw_orchard > 0);
    try std.testing.expect(saw_ironwood > 0);
    try std.testing.expect(saw_conventional_paid > 0);
    try std.testing.expectEqual(post_activation_non_cb, saw_conventional_paid + saw_underpaid);
}

test "deterministic seeded property checks for monotonicity, caps, and invariants" {
    var prng = std.Random.DefaultPrng.init(0x5a49_5033_3137_2009);
    const rng = prng.random();

    for (0..512) |_| {
        const tx_size = rng.intRangeAtMost(u32, 60, 200_000);
        const t_in = rng.intRangeAtMost(u32, 0, @min(tx_size, 20_000));
        const t_out = rng.intRangeAtMost(u32, 0, @min(tx_size, 20_000));
        const js = rng.intRangeAtMost(u32, 0, 8);
        const s_sp = rng.intRangeAtMost(u32, 0, 64);
        const s_out = rng.intRangeAtMost(u32, 0, 64);
        const orch = rng.intRangeAtMost(u32, 0, 64);
        const iron = rng.intRangeAtMost(u32, 0, 64);
        const paid = rng.intRangeAtMost(u64, 0, 2_000_000);
        const extra_paid = rng.intRangeAtMost(u64, 0, 500_000);

        const base: Counts = .{
            .tx_size = tx_size,
            .transparent_in_bytes = t_in,
            .transparent_out_bytes = t_out,
            .joinsplit_count = js,
            .sapling_spends = s_sp,
            .sapling_outputs = s_out,
            .orchard_actions = orch,
            .ironwood_actions = iron,
        };
        const r1 = try assess_counts(base, paid, false, Policy.for_revision(.rev1));
        const r1_hi = try assess_counts(base, paid + extra_paid, false, Policy.for_revision(.rev1));
        const r2 = try assess_counts(base, paid, false, Policy.for_revision(.rev2));
        const r3 = try assess_counts(base, paid, false, Policy.for_revision(.rev3));

        // Exact Rev1 vs Rev2 5x relationship and Rev3 <= Rev2 (160 >= 150 input bytes/action).
        try std.testing.expectEqual(r1.conventional_fee, r2.conventional_fee * 5);
        try std.testing.expect(r3.conventional_fee <= r2.conventional_fee);

        // Monotonicity in paid fee.
        try std.testing.expect(r1_hi.unpaid_actions <= r1.unpaid_actions);
        try std.testing.expect(r1_hi.weight_ratio.order(r1.weight_ratio) != .lt);
        try std.testing.expect(r1_hi.eviction_weight <= r1.eviction_weight);

        // Exact unpaid / conventional equivalence and weight ratio bounds.
        try std.testing.expectEqual(r1.pays_conventional_fee, r1.unpaid_actions == 0);
        try std.testing.expect(r1.weight_ratio.order(.{ .num = 4, .den = 1 }) != .gt);
        try std.testing.expect(r2.weight_ratio.order(.{ .num = 10, .den = 1 }) != .gt);
        try std.testing.expect(r1.cost >= zip401_min_tx_cost);

        // Monotonicity when adding one more Orchard action.
        var larger = base;
        larger.orchard_actions += 1;
        const r1_more = try assess_counts(larger, paid, false, Policy.for_revision(.rev1));
        try std.testing.expect(r1_more.actions.billable >= r1.actions.billable);
        try std.testing.expect(r1_more.conventional_fee >= r1.conventional_fee);
        try std.testing.expect(r1_more.unpaid_actions >= r1.unpaid_actions);
    }
}

test "ZIP 317 revision 4 charges delivery per action at chunk boundaries" {
    const sizes = [_]u32{ 0, 1, 499, 500, 501, 1088, 1120, 1188, 2048 };
    const expected = [_]u32{ 2, 4, 4, 4, 6, 8, 8, 8, 12 };
    for (sizes, expected) |len, actions| {
        const counts = Counts{ .tx_size = 18000, .ironwood_actions = 2, .delivery_len = len };
        const report = try assess_counts(counts, 2000, false, Policy.for_revision(.rev4));
        try std.testing.expectEqual(actions, report.actions.logical);
        try std.testing.expectEqual(actions * 1000, report.conventional_fee);
        try std.testing.expectEqual(actions - 2, report.unpaid_actions);
        if (len != 0) try std.testing.expectError(
            error.UnsupportedPool,
            assess_counts(counts, 2000, false, Policy.for_revision(.rev3)),
        );
    }
}
