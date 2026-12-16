//! Tests for `modern_regtest.zig`: exact phase7 regtest.py defaults, height 1/25/287/859
//! transitions, lockbox disbursements, ZIP 233/234/235/236/248/273 coinbases (v5/v6 and v7),
//! 7-pool monetary accounting, fixtures/nu7.zref cross-checks, and seeded property checks.

const std = @import("std");
const codec = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const funding = @import("../consensus/root.zig").funding;
const subsidy = funding.subsidy;
const v7 = @import("../chain/root.zig").v7;
const mr = @import("modern_regtest.zig");

const miner_p2pkh = [_]u8{
    0x76, 0xa9, 0x14,
    0x11, 0x22, 0x33,
    0x44, 0x55, 0x66,
    0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc,
    0xdd, 0xee, 0xff,
    0x01, 0x02, 0x03,
    0x04, 0x05, 0x88,
    0xac,
};

const LegacyOutputSpec = struct {
    value: u64,
    script: []const u8,
};

fn build_v5_coinbase(
    buf: []u8,
    version: u32,
    branch: u32,
    height: u32,
    expiry: u32,
    outputs: []const LegacyOutputSpec,
) ![]const u8 {
    var hbuf: [6]u8 = undefined;
    const hprefix = rules.height_script(height, &hbuf);
    var w: codec.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0000 | version);
    try w.int(u32, tx.groups[version]);
    try w.int(u32, branch);
    try w.int(u32, 0); // lock_time
    try w.int(u32, expiry);
    // Transparent inputs: single coinbase input.
    try w.compact(1);
    try w.put(&codec.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(hprefix.len + 1);
    try w.put(hprefix);
    try w.int(u8, 0x00);
    try w.int(u32, 0xffff_ffff);
    // Transparent outputs.
    try w.compact(outputs.len);
    for (outputs) |out| {
        try w.int(u64, out.value);
        try w.compact(out.script.len);
        try w.put(out.script);
    }
    // Empty Sapling (spends=0, outputs=0), empty Orchard (actions=0).
    try w.compact(0);
    try w.compact(0);
    try w.compact(0);
    if (version == 6) try w.compact(0); // Empty Ironwood.
    return w.written();
}

const V7CoinbaseSpec = struct {
    branch: u32 = v7.nu8_branch_id,
    height: u32,
    expiry: u32,
    block_subsidy: u64,
    lockbox_id: ?u32 = null,
    lockbox_amount: u64 = 0,
    gross_fees: u64 = 0,
    coinbase_burn: u64 = 0,
    legacy_outputs: []const LegacyOutputSpec = &.{},
    pq_output_value: ?u64 = null,
    override_coinbase_delta: ?i64 = null,
    override_fee_delta: ?i64 = null,
};

fn encode_v7_transparent_effects(buf: []u8, spec: V7CoinbaseSpec) ![]const u8 {
    var tw: codec.Writer = .{ .bytes = buf };
    try tw.compact(0); // legacy inputs
    try tw.compact(spec.legacy_outputs.len);
    for (spec.legacy_outputs) |out| {
        try tw.int(u64, out.value);
        try tw.compact(out.script.len);
        try tw.put(out.script);
    }
    try tw.compact(0); // pq inputs
    if (spec.pq_output_value) |pq_val| {
        try tw.compact(1);
        try tw.int(u64, pq_val);
        try tw.int(u8, v7.pq_format_0);
        try tw.int(u8, v7.pq_scheme_bonsai);
        try tw.put(&@as(codec.Hash, @splat(0x42)));
    } else {
        try tw.compact(0);
    }
    return tw.written();
}

fn encode_v7_coinbase_effects(buf: []u8, spec: V7CoinbaseSpec) ![]const u8 {
    var cw: codec.Writer = .{ .bytes = buf };
    try cw.int(u32, spec.height);
    try cw.int(u64, spec.block_subsidy);
    if (spec.lockbox_id) |lid| {
        try cw.compact(1);
        try cw.compact(lid);
        try cw.int(u64, spec.lockbox_amount);
    } else {
        try cw.compact(0);
    }
    try cw.compact(2); // coinbase data
    try cw.put("ok");
    try cw.compact(0); // signals
    return cw.written();
}

fn build_v7_coinbase(buf: []u8, spec: V7CoinbaseSpec) ![]const u8 {
    var trans_buf: [256]u8 = undefined;
    const trans_bytes = try encode_v7_transparent_effects(&trans_buf, spec);
    var cb_buf: [128]u8 = undefined;
    const cb_bytes = try encode_v7_coinbase_effects(&cb_buf, spec);

    var legacy_total: u64 = 0;
    for (spec.legacy_outputs) |out| legacy_total += out.value;
    const pq_total: u64 = spec.pq_output_value orelse 0;
    const t_delta: i64 = -@as(i64, @intCast(legacy_total + pq_total));
    const fee_delta: i64 = spec.override_fee_delta orelse @as(i64, @intCast(spec.gross_fees));
    const nsm_fee = v7.nsm_fee_contribution(spec.gross_fees);
    const lb_total: u64 = if (spec.lockbox_id != null) spec.lockbox_amount else 0;
    const cb_delta: i64 = spec.override_coinbase_delta orelse @as(i64, @intCast(
        @as(i128, spec.block_subsidy) - @as(i128, lb_total) - @as(i128, nsm_fee),
    ));
    const nsm_delta: i64 = -@as(i64, @intCast(spec.coinbase_burn));

    const deltas = [_]struct { id: u32, val: i64 }{
        .{ .id = v7.bundle_transparent, .val = t_delta },
        .{ .id = v7.bundle_coinbase, .val = cb_delta },
        .{ .id = v7.bundle_fee, .val = fee_delta },
        .{ .id = v7.bundle_nsm, .val = nsm_delta },
    };
    var delta_count: u32 = 0;
    for (deltas) |d| delta_count += @intFromBool(d.val != 0);
    const has_t_bundle = spec.legacy_outputs.len > 0 or spec.pq_output_value != null;

    var w: codec.Writer = .{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, spec.branch);
    try w.int(u32, spec.expiry);
    try w.compact(delta_count);
    for (deltas) |d| {
        if (d.val == 0) continue;
        try w.compact(d.id);
        try w.compact(0);
        try w.int(i64, d.val);
    }
    try w.compact(1 + @as(u32, @intFromBool(has_t_bundle)));
    if (has_t_bundle) {
        try w.compact(v7.bundle_transparent);
        try w.compact(0);
        try w.compact(trans_bytes.len);
        try w.put(trans_bytes);
    }
    try w.compact(v7.bundle_coinbase);
    try w.compact(0);
    try w.compact(cb_bytes.len);
    try w.put(cb_bytes);
    try w.compact(0); // auth bundles
    return w.written();
}

test "phase7 regtest.py defaults and migration across heights 1, 25, 287, and 859" {
    const p = mr.Profile.phase7_default();
    try p.validate();

    // Epochs and branch IDs.
    try std.testing.expectEqual(rules.Epoch.sprout, try mr.epoch(&p, 0));
    try std.testing.expectEqual(rules.Epoch.nu7, try mr.epoch(&p, 1));
    try std.testing.expectEqual(rules.Epoch.nu7, try mr.epoch(&p, 24));
    try std.testing.expectEqual(rules.Epoch.nu8, try mr.epoch(&p, 25));
    try std.testing.expectEqual(rules.Epoch.nu8, try mr.epoch(&p, p.nu9 - 1));
    try std.testing.expectEqual(rules.Epoch.nu9, try mr.epoch(&p, p.nu9));
    try std.testing.expectEqual(@as(u32, 0x77190ad9), (try mr.epoch(&p, 1)).branch());
    try std.testing.expectEqual(@as(u32, 0x42e13092), (try mr.epoch(&p, 25)).branch());

    // Target spacing and halving migration from ordinary Regtest (287 -> 859).
    try std.testing.expectEqual(@as(u32, 150), try mr.target_spacing_s(&p, 0));
    try std.testing.expectEqual(@as(u32, 25), try mr.target_spacing_s(&p, 1));
    try std.testing.expectEqual(@as(u32, 25), try mr.target_spacing_s(&p, 25));

    try std.testing.expectEqual(@as(?u32, 287), subsidy.height_for_halving(.regtest, 1));
    try std.testing.expectEqual(@as(u32, 859), try mr.nu7_adjusted_height(&p, 287));
    try std.testing.expectEqual(@as(?u32, 859), try mr.height_for_halving(&p, 1));
    try std.testing.expectEqual(@as(?u32, 1_723), try mr.height_for_halving(&p, 2));
    try std.testing.expectEqual(@as(?u32, 2_587), try mr.height_for_halving(&p, 3));
    try std.testing.expectEqual(@as(?u32, 3_451), try mr.height_for_halving(&p, 4));

    // Exact subsidies across 0, 1, 25, 286, 287 (no longer a halving!), 858, 859, 1723, 2587.
    try std.testing.expectEqual(@as(u64, 1_250_000_000), try mr.scheduled_subsidy(&p, 0));
    try std.testing.expectEqual(@as(u64, 208_333_333), try mr.scheduled_subsidy(&p, 1));
    try std.testing.expectEqual(@as(u64, 208_333_333), try mr.scheduled_subsidy(&p, 25));
    try std.testing.expectEqual(@as(u64, 208_333_333), try mr.scheduled_subsidy(&p, 286));
    try std.testing.expectEqual(@as(u64, 208_333_333), try mr.scheduled_subsidy(&p, 287));
    try std.testing.expectEqual(@as(u64, 208_333_333), try mr.scheduled_subsidy(&p, 858));
    try std.testing.expectEqual(@as(u64, 104_166_666), try mr.scheduled_subsidy(&p, 859));
    try std.testing.expectEqual(@as(u64, 52_083_333), try mr.scheduled_subsidy(&p, 1_723));
    try std.testing.expectEqual(@as(u64, 26_041_666), try mr.scheduled_subsidy(&p, 2_587));

    // Tail zeroing at halving 27 (1 zat) -> halving 28 (0 zat).
    const h27 = (try mr.height_for_halving(&p, 27)).?;
    const h28 = (try mr.height_for_halving(&p, 28)).?;
    try std.testing.expectEqual(@as(u32, 23_323), h27);
    try std.testing.expectEqual(@as(u32, 24_187), h28);
    try std.testing.expectEqual(@as(u64, 1), try mr.scheduled_subsidy(&p, h27));
    try std.testing.expectEqual(@as(u64, 0), try mr.scheduled_subsidy(&p, h28));

    // Reissuance numerator matches Zakura (8_022_777), no crossing on 144-block interval.
    try std.testing.expectEqual(@as(u128, 8_022_777), try p.reissuance_numerator());
    try std.testing.expectEqual(@as(?u32, null), try mr.nsm_reissuance_height(&p));
    try std.testing.expectEqual(@as(u64, 1_000_000_000), (try p.seed_reserve()).balance);

    // Reissuance decay check over 864 blocks matches Zakura subsidy/tests.rs oracle.
    var remaining: u64 = 10_000_000_000;
    for (0..864) |_| {
        remaining -= try mr.reissuance_bonus(&p, .{ .balance = remaining });
    }
    const diff = if (remaining > 5_000_000_000)
        remaining - 5_000_000_000
    else
        5_000_000_000 - remaining;
    try std.testing.expect(diff < 2_000_000);
}

test "v5/v6 coinbase verification at height 1 lockbox, height 25 NU8, 287, and 859" {
    const p = mr.Profile.phase7_default();
    const lb_script = p.disbursements()[0].script.slice();
    const seed = try p.seed_reserve();
    var buf: [512]u8 = undefined;

    // Height 1: requires 0-zatoshi lockbox P2SH output + exact 208_333_333 miner output.
    const h1_bytes = try build_v5_coinbase(&buf, 5, rules.Epoch.nu7.branch(), 1, 1, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
        .{ .value = 0, .script = lb_script },
    });
    const h1_tx = try tx.Tx.decode(h1_bytes);
    const h1_rep = try mr.validate_legacy_coinbase(&p, 1, &h1_tx, 0, 0, seed);
    try std.testing.expectEqual(rules.Epoch.nu7, h1_rep.active_epoch);
    try std.testing.expectEqual(@as(u64, 208_333_333), h1_rep.transparent_output_value);
    try std.testing.expectEqual(@as(u64, 0), h1_rep.unclaimed_value);
    try std.testing.expectEqual(@as(u64, 1_000_000_000), h1_rep.reserve.next.?.balance);

    // Height 1 without lockbox disbursement output fails closed.
    const h1_no_lb = try build_v5_coinbase(&buf, 5, rules.Epoch.nu7.branch(), 1, 1, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
    });
    try std.testing.expectError(
        error.LockboxDisbursementNotFound,
        mr.validate_legacy_coinbase(&p, 1, &try tx.Tx.decode(h1_no_lb), 0, 0, seed),
    );

    // Height 1 underclaim and overclaim fail closed (ZIP 236 exact claim).
    const h1_under = try build_v5_coinbase(&buf, 5, rules.Epoch.nu7.branch(), 1, 1, &.{
        .{ .value = 208_333_332, .script = &miner_p2pkh },
        .{ .value = 0, .script = lb_script },
    });
    try std.testing.expectError(
        error.CoinbaseUnderclaims,
        mr.validate_legacy_coinbase(&p, 1, &try tx.Tx.decode(h1_under), 0, 0, seed),
    );
    const h1_over = try build_v5_coinbase(&buf, 5, rules.Epoch.nu7.branch(), 1, 1, &.{
        .{ .value = 208_333_334, .script = &miner_p2pkh },
        .{ .value = 0, .script = lb_script },
    });
    try std.testing.expectError(
        error.CoinbaseOverclaims,
        mr.validate_legacy_coinbase(&p, 1, &try tx.Tx.decode(h1_over), 0, 0, seed),
    );

    // Height 2: v6 coinbase with 17 zat fees (10 removed to NSM, 7 miner), no lockbox required.
    const h2_bytes = try build_v5_coinbase(&buf, 6, rules.Epoch.nu7.branch(), 2, 2, &.{
        .{ .value = 208_333_333 + 7, .script = &miner_p2pkh },
    });
    const h2_rep = try mr.validate_legacy_coinbase(&p, 2, &try tx.Tx.decode(h2_bytes), 17, 0, seed);
    try std.testing.expectEqual(@as(u64, 10), h2_rep.fees.nsm_removed);
    try std.testing.expectEqual(@as(u64, 7), h2_rep.fees.miner);
    try std.testing.expectEqual(@as(u64, 1_000_000_010), h2_rep.reserve.next.?.balance);

    // Explicit burn before NU8 (height 24) fails closed.
    const h24_bytes = try build_v5_coinbase(&buf, 6, rules.Epoch.nu7.branch(), 24, 24, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
    });
    try std.testing.expectError(
        error.BurnNotActive,
        mr.validate_legacy_coinbase(&p, 24, &try tx.Tx.decode(h24_bytes), 0, 1, seed),
    );

    // Height 25: NU8 branch required; NU7 branch rejected.
    const h25_bad = try build_v5_coinbase(&buf, 6, rules.Epoch.nu7.branch(), 25, 25, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
    });
    try std.testing.expectError(
        error.WrongBranch,
        mr.validate_legacy_coinbase(&p, 25, &try tx.Tx.decode(h25_bad), 0, 0, seed),
    );

    // Height 287 stays at 208_333_333 (ordinary regtest's 312_500_000 rejected); 859 halves.
    const h287_ok = try build_v5_coinbase(&buf, 6, rules.Epoch.nu9.branch(), 287, 287, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
    });
    _ = try mr.validate_legacy_coinbase(&p, 287, &try tx.Tx.decode(h287_ok), 0, 0, seed);

    const h287_ordinary = try build_v5_coinbase(&buf, 6, rules.Epoch.nu9.branch(), 287, 287, &.{
        .{ .value = 312_500_000, .script = &miner_p2pkh },
    });
    try std.testing.expectError(
        error.CoinbaseOverclaims,
        mr.validate_legacy_coinbase(&p, 287, &try tx.Tx.decode(h287_ordinary), 0, 0, seed),
    );

    const h859_ok = try build_v5_coinbase(&buf, 6, rules.Epoch.nu9.branch(), 859, 859, &.{
        .{ .value = 104_166_666, .script = &miner_p2pkh },
    });
    const h859_tx = try tx.Tx.decode(h859_ok);
    const h859_rep = try mr.validate_legacy_coinbase(&p, 859, &h859_tx, 0, 0, seed);
    try std.testing.expectEqual(@as(u64, 104_166_666), h859_rep.split.total_subsidy);

    // Height 1 rejects v4 (ZIP 2003); height 25 rejects Sapling coinbase outputs (ZIP 219).
    var v4_cb = h1_tx;
    v4_cb.version = 4;
    try std.testing.expectError(
        error.UnsupportedVersion,
        mr.validate_legacy_coinbase(&p, 1, &v4_cb, 0, 0, seed),
    );
    var nu8_sapling = h859_tx;
    nu8_sapling.sapling.output_count = 1;
    try std.testing.expectError(
        error.CoinbaseHasDisallowedShieldedOutputs,
        mr.validate_legacy_coinbase(&p, 859, &nu8_sapling, 0, 0, seed),
    );
}

test "v7 NU8 coinbase verification with fees, ZIP 233 burns, PQ outputs, and 7-pool step" {
    const p = mr.Profile.phase7_default();
    const seed = try p.seed_reserve();
    var buf: [512]u8 = undefined;

    // Height 24 rejects v7 coinbase (NU8 not active yet).
    const h24_raw = try build_v7_coinbase(&buf, .{
        .height = 24,
        .expiry = 24,
        .block_subsidy = 208_333_333,
        .legacy_outputs = &.{.{ .value = 208_333_333, .script = &miner_p2pkh }},
    });
    const h24_view = try v7.decode(h24_raw);
    try std.testing.expectError(
        error.UnsupportedVersion,
        mr.validate_v7_coinbase(&p, 24, 1_700_000_000, &h24_view, 0, 0, seed),
    );

    // Height 25: v7 coinbase with 100_000 gross fees (60_000 NSM, 40_000 miner),
    // 50_000 coinbase ZIP 233 burn, 30_000 other-tx ZIP 233 burn, legacy + PQ outputs.
    const h25_raw = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_333,
        .gross_fees = 100_000,
        .coinbase_burn = 50_000,
        .legacy_outputs = &.{.{ .value = 108_323_333, .script = &miner_p2pkh }},
        .pq_output_value = 100_000_000,
    });
    const h25_view = try v7.decode(h25_raw);
    const h25_rep = try mr.validate_v7_coinbase(
        &p,
        25,
        1_700_000_000,
        &h25_view,
        100_000,
        30_000,
        seed,
    );
    try std.testing.expect(h25_rep.is_v7);
    try std.testing.expectEqual(@as(u64, 60_000), h25_rep.fees.nsm_removed);
    try std.testing.expectEqual(@as(u64, 40_000), h25_rep.fees.miner);
    try std.testing.expectEqual(@as(u64, 50_000), h25_rep.coinbase_burn);
    try std.testing.expectEqual(@as(u64, 30_000), h25_rep.other_tx_burns);
    try std.testing.expectEqual(@as(u64, 140_000), h25_rep.reserve.total_removed);
    try std.testing.expectEqual(@as(u64, 1_000_140_000), h25_rep.reserve.next.?.balance);
    try std.testing.expectEqual(@as(u64, 108_323_333), h25_rep.transparent_output_value);
    try std.testing.expectEqual(@as(u64, 100_000_000), h25_rep.pq_output_value);

    // 7-pool monetary step conservation: other tx spent 130_000 (100_000 fee + 30_000 burn)
    // from transparent, coinbase added 208_323_333 to transparent -> net delta = +208_193_333.
    const parent_pools: mr.Pools = .{ 500_000_000, 0, 0, 0, 0, 0, 0 };
    const deltas: mr.PoolDeltas = .{ 208_323_333 - 130_000, 0, 0, 0, 0, 0, 0 };
    const step = try mr.apply_monetary_step(&p, 25, parent_pools, deltas, &h25_rep);
    try std.testing.expectEqual(@as(i64, 140_000), step.nsm_delta);
    try std.testing.expectEqual(@as(i64, 708_193_333), step.pools[0]);

    // Corrupted pool delta fails closed with SupplyMismatch.
    var bad_deltas = deltas;
    bad_deltas[0] += 1;
    try std.testing.expectError(
        error.SupplyMismatch,
        mr.apply_monetary_step(&p, 25, parent_pools, bad_deltas, &h25_rep),
    );

    // Negative coinbase delta is valid when ZIP 235 fee contribution exceeds block subsidy.
    const big_fees: u64 = 500_000_000; // 60% = 300_000_000 > 208_333_333 -> cb_delta = -91_666_667
    const miner_share = big_fees - v7.nsm_fee_contribution(big_fees); // 200_000_000
    const neg_cb_raw = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_333,
        .gross_fees = big_fees,
        .legacy_outputs = &.{.{ .value = 208_333_333 + miner_share, .script = &miner_p2pkh }},
    });
    const neg_cb_view = try v7.decode(neg_cb_raw);
    try std.testing.expect(neg_cb_view.deltas.coinbase < 0);
    const neg_rep = try mr.validate_v7_coinbase(
        &p,
        25,
        1_700_000_000,
        &neg_cb_view,
        big_fees,
        0,
        seed,
    );
    try std.testing.expectEqual(@as(u64, 300_000_000), neg_rep.fees.nsm_removed);

    // Negative v7 mismatches fail closed with distinct errors.
    const bad_sub = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_334,
        .legacy_outputs = &.{.{ .value = 208_333_334, .script = &miner_p2pkh }},
    });
    try std.testing.expectError(
        error.V7CoinbaseSubsidyMismatch,
        mr.validate_v7_coinbase(&p, 25, 1_700_000_000, &try v7.decode(bad_sub), 0, 0, seed),
    );

    const bad_lb = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_333,
        .lockbox_id = v7.lockbox_deferred,
        .lockbox_amount = 1_000,
        .legacy_outputs = &.{.{ .value = 208_332_333, .script = &miner_p2pkh }},
    });
    try std.testing.expectError(
        error.V7CoinbaseLockboxMismatch,
        mr.validate_v7_coinbase(&p, 25, 1_700_000_000, &try v7.decode(bad_lb), 0, 0, seed),
    );

    const bad_fee = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_333,
        .gross_fees = 10_000,
        .legacy_outputs = &.{.{ .value = 208_337_333, .script = &miner_p2pkh }},
    });
    try std.testing.expectError(
        error.V7CoinbaseFeesMismatch,
        mr.validate_v7_coinbase(&p, 25, 1_700_000_000, &try v7.decode(bad_fee), 20_000, 0, seed),
    );
}

test "reissuance test hook, invalid configs, and non-zero lockbox disbursement in v7" {
    var reiss_p = mr.Profile.phase7_default();
    reiss_p.test_reissuance_height = 26;
    const seed = try reiss_p.seed_reserve();
    try std.testing.expectError(
        error.MissingReserveState,
        mr.total_subsidy(&reiss_p, 26, null),
    );
    const bonus = try mr.reissuance_bonus(&reiss_p, seed);
    // ceil(1_000_000_000 * 8_022_777 / 10_000_000_000) = ceil(802_277.7) = 802_278.
    try std.testing.expectEqual(@as(u64, 802_278), bonus);
    const rep_split = try mr.split(&reiss_p, 26, seed);
    try std.testing.expectEqual(@as(u64, 208_333_333 + 802_278), rep_split.total_subsidy);

    // Invalid profile configurations fail closed.
    var bad_p = mr.Profile.phase7_default();
    bad_p.nu8 = 0;
    try std.testing.expectError(error.InvalidConfig, bad_p.validate());
    bad_p = mr.Profile.phase7_default();
    bad_p.lockbox_disbursement_len = 0;
    try std.testing.expectError(error.InvalidConfig, bad_p.validate());
    bad_p = mr.Profile.phase7_default();
    bad_p.pre_blossom_halving_interval = 0;
    try std.testing.expectError(error.InvalidConfig, bad_p.validate());

    // Genesis height rejected for coinbase validation.
    var buf: [256]u8 = undefined;
    const g_raw = try build_v5_coinbase(&buf, 5, rules.Epoch.nu7.branch(), 1, 1, &.{
        .{ .value = 208_333_333, .script = &miner_p2pkh },
    });
    const p = mr.Profile.phase7_default();
    try std.testing.expectError(
        error.GenesisHeight,
        mr.validate_legacy_coinbase(&p, 0, &try tx.Tx.decode(g_raw), 0, 0, seed),
    );

    // Non-zero lockbox disbursement at an NU8 height cannot be paid by a v7 coinbase.
    var disb_p = mr.Profile.phase7_default();
    disb_p.nu6_1 = 25;
    disb_p.nu6_3 = 25;
    disb_p.nu7 = 25;
    disb_p.nu8 = 25;
    disb_p.lockbox_disbursements[0].amount = 1_000;
    const v7_disb_raw = try build_v7_coinbase(&buf, .{
        .height = 25,
        .expiry = 25,
        .block_subsidy = 208_333_333,
        .legacy_outputs = &.{.{ .value = 208_333_333, .script = &miner_p2pkh }},
    });
    const v7_disb_view = try v7.decode(v7_disb_raw);
    try std.testing.expectError(
        error.UnsupportedLockboxDisbursementInV7,
        mr.validate_v7_coinbase(&disb_p, 25, 1_700_000_000, &v7_disb_view, 0, 0, seed),
    );
}

test "real stock modern Regtest blocks across heights 1, 2, 24, 25, 26 and shielded Ironwood" {
    const block = @import("../consensus/root.zig").block;
    const digest = @import("../chain/root.zig").digest;

    const p = mr.Profile.phase7_default();
    const seed = try p.seed_reserve();
    const genesis_hash = try codec.parse_hash(mr.regtest_genesis_hash_hex);

    const cases = .{
        .{
            .height = @as(u32, 1),
            .raw = @embedFile("../testdata/regtest/modern-1.bin"),
            .hash = "c3aa35a8594d9b0a472028c9be459024ef9f06322ea96f426f1eb2ed9b42a4d7",
            .parent = mr.regtest_genesis_hash_hex,
            .is_v7 = false,
            .shielded = false,
        },
        .{
            .height = @as(u32, 2),
            .raw = @embedFile("../testdata/regtest/modern-2.bin"),
            .hash = "a5573e02a63bac097fc7033e9cc6cf87cc8ab0540e4fcbef2a5788d32d2ac57d",
            .parent = "c3aa35a8594d9b0a472028c9be459024ef9f06322ea96f426f1eb2ed9b42a4d7",
            .is_v7 = false,
            .shielded = false,
        },
        .{
            .height = @as(u32, 24),
            .raw = @embedFile("../testdata/regtest/modern-24.bin"),
            .hash = "d1dbe32b70ccf95bd6d1288e0d42aac9329b11032b1c06c3234a07e4f5d76e8d",
            .parent = "d44974cb8f30ec04b96b74f8106c7a95babbfdee42e741dc901a8cc0511c2d1c",
            .is_v7 = false,
            .shielded = false,
        },
        .{
            .height = @as(u32, 25),
            .raw = @embedFile("../testdata/regtest/modern-25.bin"),
            .hash = "4d0cc38ab8390f912eaae91c688b0c05c3d1a8e7d3d169ccf26380a91ceb4046",
            .parent = "d1dbe32b70ccf95bd6d1288e0d42aac9329b11032b1c06c3234a07e4f5d76e8d",
            .is_v7 = true,
            .shielded = false,
        },
        .{
            .height = @as(u32, 26),
            .raw = @embedFile("../testdata/regtest/modern-26.bin"),
            .hash = "89ce53b7689899973d5a221b7a6b100ec583b693c08d9d0947853cf9220b4edb",
            .parent = "4d0cc38ab8390f912eaae91c688b0c05c3d1a8e7d3d169ccf26380a91ceb4046",
            .is_v7 = true,
            .shielded = false,
        },
        .{
            .height = @as(u32, 1),
            .raw = @embedFile("../testdata/regtest/modern-shielded-1.bin"),
            .hash = "0f0b6ef1c3d1b61b1e3399eae0afcfc83171e8c7ce205173185bf34a43a84a26",
            .parent = mr.regtest_genesis_hash_hex,
            .is_v7 = false,
            .shielded = true,
        },
        .{
            .height = @as(u32, 2),
            .raw = @embedFile("../testdata/regtest/modern-shielded-2.bin"),
            .hash = "36dd9aa931ec1f153cbbbccf868737d037fea887501e4fe5c7664ee37423bc76",
            .parent = "0f0b6ef1c3d1b61b1e3399eae0afcfc83171e8c7ce205173185bf34a43a84a26",
            .is_v7 = false,
            .shielded = true,
        },
    };

    inline for (cases) |tc| {
        const parsed = try block.Parsed.parse(tc.raw, .regtest);
        try std.testing.expectEqualStrings(tc.hash, &codec.display(parsed.header.hash));
        try std.testing.expectEqualStrings(tc.parent, &codec.display(parsed.header.parent));
        try std.testing.expectEqual(@as(u32, 1), parsed.count);

        var r = try codec.Reader.init(parsed.transactions);
        try std.testing.expectEqual(tc.is_v7, v7.is_v7_prefix(&r));
        if (tc.is_v7) {
            const view = try v7.read(&r);
            try std.testing.expectEqual(@as(u32, 0), r.left());
            try std.testing.expectEqual(parsed.header.merkle_root, (try v7.ids(&view)).txid);
            const rep = try mr.validate_v7_coinbase(
                &p,
                tc.height,
                parsed.header.time,
                &view,
                0,
                0,
                seed,
            );
            try std.testing.expect(rep.is_v7);
            try std.testing.expectEqual(rules.Epoch.nu8, rep.active_epoch);
            try std.testing.expectEqual(@as(u64, 208_333_333), rep.transparent_output_value);
            const step = try mr.apply_monetary_step(
                &p,
                tc.height,
                @splat(0),
                .{ 208_333_333, 0, 0, 0, 0, 0, 0 },
                &rep,
            );
            try std.testing.expectEqual(@as(i64, 0), step.nsm_delta);
        } else {
            const cb = try tx.Tx.read(&r);
            try std.testing.expectEqual(@as(u32, 0), r.left());
            try std.testing.expectEqual(@as(u32, 6), cb.version);
            try std.testing.expectEqual(parsed.header.merkle_root, digest.ids(&cb).txid);
            const rep = try mr.validate_legacy_coinbase(&p, tc.height, &cb, 0, 0, seed);
            try std.testing.expect(!rep.is_v7);
            try std.testing.expectEqual(rules.Epoch.nu7, rep.active_epoch);
            if (tc.shielded) {
                try std.testing.expectEqual(@as(u64, 0), rep.transparent_output_value);
                try std.testing.expectEqual(@as(u64, 208_333_333), rep.shielded_output_value);
                try std.testing.expectEqual(@as(u32, 1), cb.ironwood.count);
                try std.testing.expectEqual(
                    @as(u32, if (tc.height == 1) 1 else 0),
                    cb.output_count,
                );
                const step = try mr.apply_monetary_step(
                    &p,
                    tc.height,
                    @splat(0),
                    .{ 0, 0, 0, 0, 208_333_333, 0, 0 },
                    &rep,
                );
                try std.testing.expectEqual(@as(i64, 208_333_333), step.pools[4]);
            } else {
                try std.testing.expectEqual(@as(u64, 208_333_333), rep.transparent_output_value);
                try std.testing.expectEqual(@as(u64, 0), rep.shielded_output_value);
                try std.testing.expectEqual(
                    @as(u32, if (tc.height == 1) 2 else 1),
                    cb.output_count,
                );
            }
        }
    }

    // Negative checks on real stock modern-1.bin and modern-25.bin bytes.
    var corrupt_h1 = @embedFile("../testdata/regtest/modern-1.bin").*;
    const p1 = try block.Parsed.parse(&corrupt_h1, .regtest);
    try std.testing.expectEqual(genesis_hash, p1.header.parent);
    corrupt_h1[corrupt_h1.len - 10] ^= 0x01; // Flip 1 bit inside lockbox P2SH hash160.
    var r1 = try codec.Reader.init(p1.transactions);
    try std.testing.expectError(
        error.LockboxDisbursementNotFound,
        mr.validate_legacy_coinbase(&p, 1, &try tx.Tx.read(&r1), 0, 0, seed),
    );

    const p25 = try block.Parsed.parse(@embedFile("../testdata/regtest/modern-25.bin"), .regtest);
    var r25 = try codec.Reader.init(p25.transactions);
    const v25 = try v7.read(&r25);
    try std.testing.expectError(
        error.UnsupportedVersion,
        mr.validate_v7_coinbase(&p, 24, p25.header.time, &v25, 0, 0, seed),
    );
    try std.testing.expectError(
        error.V7CoinbaseFeesMismatch,
        mr.validate_v7_coinbase(&p, 25, p25.header.time, &v25, 1_000, 0, seed),
    );
}

test "real fixtures/nu7.zref NU7 coinbase height parsing and ZIP 235 fee split parity" {
    const block = @import("../consensus/root.zig").block;
    const reference = @import("../testing/root.zig").reference;

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);
    const p = mr.Profile.phase7_default();
    var checked_nu7_blocks: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        if (rec.height < reference.activation) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        const cb = try tx.Tx.read(&tx_reader);

        // Verify reused funding.parse_coinbase_height matches every real NU7 block height.
        try std.testing.expectEqual(rec.height, try funding.parse_coinbase_height(&cb));

        // Real Mainnet NU7 coinbase at height >= 3_543_405 fails modern_regtest NU8 check
        // (wrong branch 0x77190ad9 != 0x42e13092), confirming strict profile separation.
        try std.testing.expectError(
            error.WrongBranch,
            mr.validate_legacy_coinbase(&p, rec.height, &cb, 0, 0, try p.seed_reserve()),
        );

        // ZIP 235 fee split parity between Mainnet NU7 and modern_regtest NU7.
        const sample_fee: u64 = @as(u64, parsed.count) * 10_000 + 7;
        try std.testing.expectEqual(
            try subsidy.fee_split(.mainnet, rec.height, sample_fee),
            try mr.fee_split(&p, 1, sample_fee),
        );
        checked_nu7_blocks += 1;
    }
    try std.testing.expectEqual(@as(u32, 287), checked_nu7_blocks);
}

test "seeded property checks for issuance, halving migration, reserve, and 7-pool conservation" {
    const p = mr.Profile.phase7_default();

    // Direct block-by-block issuance oracle across heights 0..2000 (crosses 1, 25, 287, 859, 1723).
    var running: u128 = 0;
    for (0..2_000) |h_usize| {
        const h: u32 = @intCast(h_usize);
        if (h > 0) running += try mr.scheduled_subsidy(&p, h);
        try std.testing.expectEqual(running, try mr.scheduled_issuance(&p, h));
    }

    var prng = std.Random.DefaultPrng.init(0x7265_6774_6573_7438);
    const rng = prng.random();
    var reserve = try p.seed_reserve();
    var pools: mr.Pools = @splat(0);

    // Deterministic 100-block monetary progression from height 1 through 100 (crossing NU8 at 25).
    for (1..101) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const fees = rng.intRangeAtMost(u64, 0, 50_000);
        const explicit_burn: u64 = if (h >= p.nu8) rng.intRangeAtMost(u64, 0, 25_000) else 0;
        const reward = try mr.split(&p, h, reserve);
        const fsplit = try mr.fee_split(&p, h, fees);
        const rtrans = try mr.advance_reserve(&p, h, fees, explicit_burn, reserve);

        const rep: mr.CoinbaseReport = .{
            .active_epoch = try mr.epoch(&p, h),
            .is_v7 = h >= p.nu8,
            .split = reward,
            .fees = fsplit,
            .coinbase_burn = explicit_burn,
            .other_tx_burns = 0,
            .reserve = rtrans,
            .transparent_output_value = reward.total_subsidy + fsplit.miner - explicit_burn,
            .pq_output_value = 0,
            .shielded_output_value = 0,
            .total_output_value = @intCast(reward.total_subsidy + fsplit.miner),
            .total_input_value = reward.total_subsidy + fsplit.miner,
            .unclaimed_value = 0,
        };
        const net_transparent: i128 = @as(i128, reward.total_subsidy) -
            @as(i128, fsplit.nsm_removed) -
            @as(i128, explicit_burn);
        const step = try mr.apply_monetary_step(
            &p,
            h,
            pools,
            .{ net_transparent, 0, 0, 0, 0, 0, 0 },
            &rep,
        );
        try std.testing.expectEqual(
            @as(i64, @intCast(rtrans.total_removed)),
            step.nsm_delta,
        );
        pools = step.pools;
        reserve = step.reserve.?;
    }

    // Conservation over all 100 blocks: issued_pools + (reserve - seed) == scheduled_issuance(100).
    const total_issued: u128 = @intCast(pools[0]);
    const reserve_gain: u128 = reserve.balance - mr.default_initial_nsm_reserve;
    try std.testing.expectEqual(try mr.scheduled_issuance(&p, 100), total_issued + reserve_gain);
}
