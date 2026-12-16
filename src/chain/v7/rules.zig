//! Draft NU8 / ZIP 248 / ZIP 280 / ZIP 273 / ZIP 219 / ZIP 233 / ZIP 2002 v7 validation rules.
//! Strictly deterministic, bounded loops, zero heap allocation, zero recursion.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const env = @import("envelope.zig");
const bun = @import("bundles.zig");

const Error = env.Error;
const View = bun.View;

// ZIP 235 removes 60% of collected block fees from circulation, rounded down.
pub fn nsm_fee_contribution(gross_fees: u64) u64 {
    const money_max: u64 = @intCast(c.max_money);
    assert(gross_fees <= money_max);
    comptime assert(@as(u128, @intCast(c.max_money)) * 6 <= std.math.maxInt(u64));
    const contribution = @divFloor(gross_fees * 6, 10);
    assert(contribution <= gross_fees);
    return contribution;
}

// ZIP 273: PQ output j occupies shared transparent outpoint index legacy_output_count + j.
pub fn pq_output_index(legacy_output_count: u32, pq_index: u32) Error!u32 {
    const sum = @addWithOverflow(legacy_output_count, pq_index);
    if (sum[1] != 0) return error.IndexOutOfRange;
    assert(sum[0] >= legacy_output_count);
    assert(sum[0] >= pq_index);
    return sum[0];
}

// Check all draft-NU8 bundle-local and transaction-local consensus rules for one v7 View.
pub fn check_nu8(view: *const View) Error!void {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    if (view.branch != env.nu8_branch_id) return error.Branch;
    try check_registered(view);
}

// Context-free checks. Block and admission callers must also match the active branch.
pub fn check_registered(view: *const View) Error!void {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    if (view.branch != env.nu8_branch_id and view.branch != env.nu9_branch_id) return error.Branch;
    if (view.ironwood.delivery != null) {
        if (view.branch != env.nu9_branch_id) return error.UnregisteredBundle;
        if (view.is_coinbase()) return error.CoinbaseRule;
    }
    if (view.unexpected_map_count != 0) return error.UnexpectedBundleMap;
    if (view.has_opaque_bundles()) return error.UnregisteredBundle;
    if (view.deltas.has_out_of_range) return error.Money;
    if (view.has_non_v0_sighash()) return error.SighashInfo;

    try check_bundle_presence(view);
    try check_shielded_rules(view);
    try check_coinbase_and_fee(view);
    try check_transparent_rules(view);
    try check_io_and_balance(view);
}

// Check block-contextual rules for a v7 transaction at (height, block_time, first).
pub fn check_block_context(
    view: *const View,
    height: u32,
    block_time: u32,
    first: bool,
) Error!void {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    if (first != view.is_coinbase()) return error.CoinbaseRule;
    if (first) {
        if (!view.coinbase.present) return error.CoinbaseRule;
        if (view.coinbase.block_height != height) return error.CoinbaseRule;
        if (view.expiry != height) return error.Expiry;
        return;
    }
    if (view.expiry > env.max_expiry_height) return error.Expiry;
    if (view.expiry > 0 and height > view.expiry) return error.Expiry;
    try check_lock_time_finality(&view.transparent, height, block_time);
}

fn check_bundle_presence(view: *const View) Error!void {
    assert(view.branch == env.nu8_branch_id or view.branch == env.nu9_branch_id);
    if (view.transparent.present) {
        if (view.transparent.has_inputs() and !view.transparent.auth_present) {
            return error.MissingAuth;
        }
        if (!view.transparent.has_inputs() and view.transparent.auth_present) {
            return error.UnexpectedAuth;
        }
    }
    if (view.sapling.present and !view.sapling.auth_present) return error.MissingAuth;
    if (view.orchard.present and !view.orchard.auth_present) return error.MissingAuth;
    if (view.ironwood.present and !view.ironwood.auth_present) return error.MissingAuth;

    if (view.deltas.transparent != 0 and !view.transparent.present) return error.DeltaWithoutBundle;
    if (view.deltas.coinbase != 0 and !view.coinbase.present) return error.DeltaWithoutBundle;
    if (view.deltas.sapling != 0 and !view.sapling.present) return error.DeltaWithoutBundle;
    if (view.deltas.orchard != 0 and !view.orchard.present) return error.DeltaWithoutBundle;
    if (view.deltas.ironwood != 0 and !view.ironwood.present) return error.DeltaWithoutBundle;
    assert(view.deltas.opaque_count == 0);
}

fn check_shielded_rules(view: *const View) Error!void {
    assert(view.deltas.present_mask <= 0x7f);
    // ZIP 219 (NU8) closes Sapling deposits; NU6.3+ closes Orchard deposits.
    if (view.deltas.sapling < 0) return error.BadBalance;
    if (view.deltas.orchard < 0) return error.BadBalance;
    if (view.deltas.nsm > 0) return error.BadBalance;
    if (view.sapling.present) {
        if (view.sapling.spend_count == 0 and view.deltas.sapling > 0) return error.BadBalance;
        if (view.sapling.output_count == 0 and view.deltas.sapling < 0) return error.BadBalance;
    }
    try check_actions_bundle(&view.orchard, view.deltas.orchard, false);
    try check_actions_bundle(&view.ironwood, view.deltas.ironwood, true);
    assert(!view.orchard.present or view.orchard.auth_present);
}

fn check_actions_bundle(a: *const bun.Actions, delta: i64, ironwood: bool) Error!void {
    if (!a.present) return;
    assert(a.count > 0);
    assert(a.auth_present);
    const allowed: u8 = if (ironwood) env.ironwood_flag_mask else env.orchard_flag_mask;
    if (a.flags & ~allowed != 0) return error.Flags;
    if (a.flags & 0x03 == 0) return error.Flags;
    if (a.flags & 1 == 0 and delta > 0) return error.BadBalance;
    if (a.flags & 2 == 0 and delta < 0) return error.BadBalance;
    const expected_proof: u32 = env.halo2_proof_base + env.halo2_proof_per_action * a.count;
    if (a.proof.len != expected_proof) return error.ProofLength;
}

fn check_coinbase_and_fee(view: *const View) Error!void {
    assert(!view.deltas.has_out_of_range);
    if (!view.coinbase.present) {
        if (view.is_coinbase()) return error.CoinbaseRule;
        if (view.expiry > env.max_expiry_height) return error.Expiry;
        if (view.deltas.fee > 0) return error.BadBalance;
        return;
    }
    const cb = &view.coinbase;
    if (!cb.fields_valid) return error.CoinbaseField;
    if (cb.has_unassigned_lockbox) return error.CoinbaseRule;
    if (view.deltas.fee < 0) return error.CoinbaseRule;
    const gross_fees: u64 = @intCast(view.deltas.fee);
    const expected_delta: i128 = @as(i128, cb.block_subsidy) -
        @as(i128, cb.lockbox_total) -
        @as(i128, nsm_fee_contribution(gross_fees));
    if (@as(i128, view.deltas.coinbase) != expected_delta) return error.CoinbaseRule;
    if (view.expiry != cb.block_height) return error.Expiry;
    if (view.transparent.has_inputs()) return error.CoinbaseRule;
    if (view.sapling.spend_count > 0 or view.sapling.output_count > 0) return error.CoinbaseRule;
    if (view.orchard.present) return error.CoinbaseRule;
    if (view.ironwood.present and (view.ironwood.flags & 1 != 0)) return error.CoinbaseRule;
    assert(cb.block_height > 0);
}

fn check_transparent_rules(view: *const View) Error!void {
    const t = &view.transparent;
    assert(t.input_count <= env.max_input_count);
    assert(t.pq_input_count <= env.max_input_count);
    if (t.max_pq_script_len > env.max_pq_input_script) return error.PqInputScriptSize;

    const total_out = try combined_output_total(t);
    const delta: i128 = view.deltas.transparent;
    if (delta < -@as(i128, total_out)) return error.BadBalance;
    if (!t.has_inputs() and delta != -@as(i128, total_out)) return error.BadBalance;

    try check_null_prevouts(t);
    try check_unique_prevouts(t);
}

fn combined_output_total(t: *const bun.Transparent) Error!u64 {
    if (t.output_value_overflow or t.pq_output_overflow) return error.Money;
    const money_max: u64 = @intCast(c.max_money);
    const added = @addWithOverflow(t.output_value, t.pq_output_value);
    if (added[1] != 0 or added[0] > money_max) return error.Money;
    assert(added[0] <= money_max);
    assert(added[0] >= t.output_value);
    return added[0];
}

fn check_null_prevouts(t: *const bun.Transparent) Error!void {
    assert(t.inputs.len == t.input_count * 40);
    assert(t.pq_inputs.len == t.pq_input_count * 40);
    for (0..t.input_count) |index| {
        const input = t.legacy_input(@intCast(index));
        if (input.prev.is_null()) return error.NullPrevout;
    }
    for (0..t.pq_input_count) |index| {
        const input = t.pq_input(@intCast(index));
        if (input.prev.is_null()) return error.NullPrevout;
    }
}

pub fn check_unique_prevouts(t: *const bun.Transparent) Error!void {
    const total = t.input_count + t.pq_input_count;
    assert(total <= env.max_block_inputs);
    if (total <= 1) return;
    if (total <= 128) {
        for (0..total) |i| {
            const left = prevout_bytes(t, @intCast(i));
            for (i + 1..total) |j| {
                if (std.mem.eql(u8, left, prevout_bytes(t, @intCast(j)))) {
                    return error.DuplicatePrevout;
                }
            }
        }
        assert(total <= 128);
        return;
    }
    return check_unique_prevouts_sorted(t, total);
}

// Cold path for >128 inputs: bounded iterative heapsort in O(n log n) with zero heap allocation.
noinline fn check_unique_prevouts_sorted(t: *const bun.Transparent, total: u32) Error!void {
    assert(total > 128);
    assert(total <= env.max_block_inputs);
    var indices: [env.max_block_inputs]u16 = undefined;
    for (0..total) |i| indices[i] = @intCast(i);

    const heap = indices[0..total];
    var build: u32 = total / 2;
    for (0..total / 2) |_| {
        build -= 1;
        sift_down(t, heap, build, total);
    }
    var end: u32 = total;
    for (0..total - 1) |_| {
        end -= 1;
        std.mem.swap(u16, &heap[0], &heap[end]);
        sift_down(t, heap, 0, end);
    }
    for (1..total) |j| {
        const order = prevout_order(t, heap[j - 1], heap[j]);
        assert(order != .gt);
        if (order == .eq) return error.DuplicatePrevout;
    }
}

fn sift_down(t: *const bun.Transparent, heap: []u16, start_pos: u32, end_pos: u32) void {
    assert(end_pos <= heap.len);
    assert(start_pos < end_pos);
    var root: u32 = start_pos;
    // Heap height for <= 50,000 entries is at most 16.
    for (0..17) |_| {
        const left = root * 2 + 1;
        if (left >= end_pos) break;
        var largest = root;
        if (prevout_order(t, heap[largest], heap[left]) == .lt) largest = left;
        const right = left + 1;
        if (right < end_pos and prevout_order(t, heap[largest], heap[right]) == .lt) {
            largest = right;
        }
        if (largest == root) break;
        std.mem.swap(u16, &heap[root], &heap[largest]);
        root = largest;
    }
}

fn prevout_bytes(t: *const bun.Transparent, flat_index: u32) *const [36]u8 {
    assert(flat_index < t.input_count + t.pq_input_count);
    if (flat_index < t.input_count) {
        return t.inputs[flat_index * 40 ..][0..36];
    }
    const pq_index = flat_index - t.input_count;
    assert(pq_index < t.pq_input_count);
    return t.pq_inputs[pq_index * 40 ..][0..36];
}

fn prevout_order(t: *const bun.Transparent, a: u16, b: u16) std.math.Order {
    assert(a < t.input_count + t.pq_input_count);
    assert(b < t.input_count + t.pq_input_count);
    return std.mem.order(u8, prevout_bytes(t, a), prevout_bytes(t, b));
}

fn check_io_and_balance(view: *const View) Error!void {
    const has_inputs = view.coinbase.present or
        view.transparent.has_inputs() or
        view.sapling.spend_count > 0 or
        (view.orchard.present and (view.orchard.flags & 1 != 0)) or
        (view.ironwood.present and (view.ironwood.flags & 1 != 0));
    if (!has_inputs) return error.NoInputs;

    const has_outputs = view.transparent.output_count > 0 or
        view.transparent.pq_output_count > 0 or
        view.sapling.output_count > 0 or
        (view.orchard.present and (view.orchard.flags & 2 != 0)) or
        (view.ironwood.present and (view.ironwood.flags & 2 != 0)) or
        view.deltas.nsm < 0;
    if (!has_outputs) return error.NoOutputs;

    const total = view.deltas.sum();
    if (total != 0) return error.Unbalanced;
    assert(has_inputs);
    assert(has_outputs);
}

fn check_lock_time_finality(t: *const bun.Transparent, height: u32, block_time: u32) Error!void {
    assert(t.inputs.len == t.input_count * 40);
    assert(t.pq_inputs.len == t.pq_input_count * 40);
    if (!t.has_lock_time or t.lock_time == 0) return;
    const target: u32 = if (t.lock_time < 500_000_000) height else block_time;
    if (t.lock_time < target) return;
    for (0..t.input_count) |index| {
        if (t.legacy_input(@intCast(index)).sequence != 0xffff_ffff) return error.Locked;
    }
    for (0..t.pq_input_count) |index| {
        if (t.pq_input(@intCast(index)).sequence != 0xffff_ffff) return error.Locked;
    }
}
