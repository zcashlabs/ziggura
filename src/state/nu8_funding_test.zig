//! Known-answer, boundary, negative, fixture, and seeded property tests for `nu8_funding.zig`.
//!
//! Runtime fixture loading (`fixtures/nu7.zref` via `reference.zig`) occurs in tests only.
//! Provenance: Zcash Protocol Spec, ZIPs 218/219/233/234/235/236/248/273/280/1018 (MIT),
//! and `../zakura/crates/zakura-{chain,consensus}/src` (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const block = @import("../consensus/root.zig").block;
const reference = @import("../testing/root.zig").reference;
const rules = @import("../chain/root.zig").rules;
const funding = @import("../consensus/root.zig").funding;
const subsidy = funding.subsidy;
const pools = @import("pools.zig");
const v7 = @import("../chain/root.zig").v7;
const v7_bridge = @import("v7/bridge.zig");
const v7_ledger = @import("v7/ledger.zig");
const nu8 = @import("nu8_funding.zig");

const LegacySpec = struct {
    version: u32 = 5,
    branch: u32 = v7.nu8_branch_id,
    expiry: u32,
    coinbase_height: u32,
    output_value: u64,
    sapling_outputs: u32 = 0,
    orchard_actions: u32 = 0,
    ironwood_actions: u32 = 0,
    ironwood_flags: u8 = 0x02,
    ironwood_balance: i64 = 0,
};

fn build_legacy_coinbase(buf: []u8, spec: LegacySpec) !v7_bridge.LedgerTx {
    assert(spec.version >= 4 and spec.version <= 6);
    var w = c.Writer{ .bytes = buf };
    var hbuf: [6]u8 = undefined;
    const hpush = rules.height_script(spec.coinbase_height, &hbuf);

    try w.int(u32, 0x8000_0000 | spec.version);
    try w.int(u32, tx.groups[spec.version]);
    if (spec.version >= 5) try w.int(u32, spec.branch);
    if (spec.version >= 5) {
        try w.int(u32, 0); // lock_time
        try w.int(u32, spec.expiry);
    }
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(hpush.len + 1);
    try w.put(hpush);
    try w.int(u8, 0x00);
    try w.int(u32, 0xffff_ffff);

    try w.compact(1);
    try w.int(u64, spec.output_value);
    try w.compact(1);
    try w.int(u8, 0x51); // OP_TRUE

    if (spec.version == 4) {
        try w.int(u32, 0); // lock_time
        try w.int(u32, spec.expiry);
        try w.int(i64, 0); // sapling balance
        try w.put(&.{ 0, 0, 0 }); // spends, outputs, joinsplits
        return v7_bridge.LedgerTx.decode(w.written());
    }

    try write_legacy_shielded(&w, spec);
    assert(w.pos <= buf.len);
    return v7_bridge.LedgerTx.decode(w.written());
}

fn write_legacy_shielded(w: *c.Writer, spec: LegacySpec) !void {
    assert(spec.version == 5 or spec.version == 6);
    // Sapling bundle.
    try w.compact(0);
    try w.compact(spec.sapling_outputs);
    if (spec.sapling_outputs > 0) {
        const zero_out: [756]u8 = @splat(0);
        for (0..spec.sapling_outputs) |_| try w.put(&zero_out);
        try w.int(i64, 0); // valueBalanceSapling
        const zero_proof: [192]u8 = @splat(0);
        for (0..spec.sapling_outputs) |_| try w.put(&zero_proof);
        const zero_sig: [64]u8 = @splat(0);
        try w.put(&zero_sig);
    }
    // Orchard bundle.
    try write_dummy_actions(w, spec.orchard_actions, 0x02, 0);
    // Ironwood bundle (v6 only).
    if (spec.version == 6) {
        try write_dummy_actions(
            w,
            spec.ironwood_actions,
            spec.ironwood_flags,
            spec.ironwood_balance,
        );
    }
    assert(w.pos > 0);
}

fn write_dummy_actions(w: *c.Writer, count: u32, flags: u8, balance: i64) !void {
    assert(count <= 2);
    try w.compact(count);
    if (count == 0) return;
    const zero_act: [820]u8 = @splat(0);
    for (0..count) |_| try w.put(&zero_act);
    try w.int(u8, flags);
    try w.int(i64, balance);
    try w.put(&c.zero); // anchor
    const proof_len: u32 = v7.halo2_proof_base + v7.halo2_proof_per_action * count;
    try w.compact(proof_len);
    var rem: u32 = proof_len;
    const chunk: [256]u8 = @splat(0);
    while (rem > 0) {
        const take: usize = @min(rem, chunk.len);
        try w.put(chunk[0..take]);
        rem -= @intCast(take);
    }
    const zero_sig: [64]u8 = @splat(0);
    for (0..count) |_| try w.put(&zero_sig); // spendAuthSigs
    try w.put(&zero_sig); // bindingSig
    assert(w.pos >= proof_len);
}

const V7CoinbaseSpec = struct {
    height: u32,
    expiry: ?u32 = null,
    block_subsidy: u64,
    deferred_deposit: u64 = 0,
    fdldf_deposit: u64 = 0,
    fees: u64 = 0,
    legacy_out: u64 = 0,
    pq_out: u64 = 0,
    ironwood_out: u64 = 0,
    cb_burn: u64 = 0,
    cb_delta_override: ?i64 = null,
};

fn build_v7_coinbase(buf: []u8, spec: V7CoinbaseSpec) !v7_bridge.LedgerTx {
    const t_out: u64 = spec.legacy_out + spec.pq_out;
    const nsm_fee = v7.nsm_fee_contribution(spec.fees);
    const cb_delta: i64 = spec.cb_delta_override orelse @intCast(
        @as(i128, spec.block_subsidy) -
            @as(i128, spec.deferred_deposit) -
            @as(i128, spec.fdldf_deposit) -
            @as(i128, nsm_fee),
    );
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, spec.expiry orelse spec.height);

    try write_v7_deltas(&w, t_out, cb_delta, spec);
    try write_v7_bundles(&w, spec);
    assert(w.pos <= buf.len);
    assert(w.pos >= v7.header_len + 3);
    return v7_bridge.LedgerTx.decode(w.written());
}

fn write_v7_deltas(w: *c.Writer, t_out: u64, cb_delta: i64, spec: V7CoinbaseSpec) !void {
    const count: u32 = @as(u32, @intFromBool(t_out != 0)) +
        @as(u32, @intFromBool(cb_delta != 0)) +
        @as(u32, @intFromBool(spec.ironwood_out != 0)) +
        @as(u32, @intFromBool(spec.fees != 0)) +
        @as(u32, @intFromBool(spec.cb_burn != 0));
    try w.compact(count);
    if (t_out != 0) try put_delta(w, v7.bundle_transparent, -@as(i64, @intCast(t_out)));
    if (cb_delta != 0) try put_delta(w, v7.bundle_coinbase, cb_delta);
    if (spec.ironwood_out != 0) {
        try put_delta(w, v7.bundle_ironwood, -@as(i64, @intCast(spec.ironwood_out)));
    }
    if (spec.fees != 0) try put_delta(w, v7.bundle_fee, @intCast(spec.fees));
    if (spec.cb_burn != 0) try put_delta(w, v7.bundle_nsm, -@as(i64, @intCast(spec.cb_burn)));
    assert(count <= 5);
    assert(w.pos > 0);
}

fn put_delta(w: *c.Writer, bundle_type: u32, value: i64) !void {
    assert(value != 0);
    try w.compact(bundle_type);
    try w.compact(0);
    try w.int(i64, value);
    assert(w.pos >= 10);
}

fn write_v7_bundles(w: *c.Writer, spec: V7CoinbaseSpec) !void {
    const has_t = spec.legacy_out != 0 or spec.pq_out != 0;
    const has_iw = spec.ironwood_out != 0;
    const eff_count: u32 = 1 + @as(u32, @intFromBool(has_t)) + @as(u32, @intFromBool(has_iw));
    try w.compact(eff_count);

    if (has_t) {
        var t_buf: [96]u8 = undefined;
        var tw = c.Writer{ .bytes = &t_buf };
        try tw.compact(0); // legacy inputs
        if (spec.legacy_out != 0) {
            try tw.compact(1);
            try tw.int(u64, spec.legacy_out);
            try tw.compact(1);
            try tw.int(u8, 0x51);
        } else {
            try tw.compact(0);
        }
        try tw.compact(0); // pq inputs
        if (spec.pq_out != 0) {
            try tw.compact(1);
            try tw.int(u64, spec.pq_out);
            try tw.int(u8, v7.pq_format_0);
            try tw.int(u8, v7.pq_scheme_bonsai);
            const commit: [32]u8 = @splat(0xab);
            try tw.put(&commit);
        } else {
            try tw.compact(0);
        }
        try put_bundle(w, v7.bundle_transparent, tw.written());
    }

    var cb_buf: [64]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, spec.height);
    try cw.int(u64, spec.block_subsidy);
    const lb_count: u32 = @as(u32, @intFromBool(spec.deferred_deposit != 0)) +
        @as(u32, @intFromBool(spec.fdldf_deposit != 0));
    try cw.compact(lb_count);
    if (spec.deferred_deposit != 0) {
        try cw.compact(v7.lockbox_deferred);
        try cw.int(u64, spec.deferred_deposit);
    }
    if (spec.fdldf_deposit != 0) {
        try cw.compact(v7.lockbox_fdldf);
        try cw.int(u64, spec.fdldf_deposit);
    }
    try cw.compact(0);
    try cw.compact(0);
    try put_bundle(w, v7.bundle_coinbase, cw.written());

    if (has_iw) try write_v7_ironwood_effect(w);
    // Auth map.
    try w.compact(@as(u32, @intFromBool(has_iw)));
    if (has_iw) try write_v7_ironwood_auth(w);
    assert(eff_count >= 1 and eff_count <= 3);
    assert(w.pos > 0);
}

fn write_v7_ironwood_effect(w: *c.Writer) !void {
    var buf: [900]u8 = undefined;
    var iw = c.Writer{ .bytes = &buf };
    try iw.compact(1);
    const zero_act: [820]u8 = @splat(0);
    try iw.put(&zero_act);
    try iw.int(u8, 0x02); // outputs enabled, spends disabled
    try put_bundle(w, v7.bundle_ironwood, iw.written());
    assert(iw.pos == 822);
    assert(w.pos >= iw.pos);
}

fn write_v7_ironwood_auth(w: *c.Writer) !void {
    const proof_len: u32 = v7.halo2_proof_base + v7.halo2_proof_per_action;
    var buf: [5200]u8 = undefined;
    var aw = c.Writer{ .bytes = &buf };
    try aw.put(&c.zero); // anchor (32 bytes, in v7 auth bundle per ZIP 248)
    try aw.compact(proof_len);
    const zero_chunk: [256]u8 = @splat(0);
    var rem: u32 = proof_len;
    while (rem > 0) {
        const take: usize = @min(rem, zero_chunk.len);
        try aw.put(zero_chunk[0..take]);
        rem -= @intCast(take);
    }
    // 1 spendAuthSig + 1 bindingSig, each prefixed by Variant 0 sighashInfo [0x01, 0x00].
    const zero_sig: [64]u8 = @splat(0);
    for (0..2) |_| {
        try aw.put(&.{ 0x01, v7.sighash_variant_0 });
        try aw.put(&zero_sig);
    }
    try put_bundle(w, v7.bundle_ironwood, aw.written());
    assert(aw.pos > proof_len);
    assert(w.pos >= aw.pos);
}

fn put_bundle(w: *c.Writer, bundle_type: u32, payload: []const u8) !void {
    assert(payload.len > 0);
    try w.compact(bundle_type);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
}

test "public NU8 activation gating rejects Regtest and pre-NU8 heights, activates Mainnet 3685000" {
    try testing.expectEqual(@as(?u32, 3_685_000), nu8.nu8_activation(.mainnet));
    try testing.expectEqual(@as(?u32, 4_726_000), nu8.nu8_activation(.testnet));
    try testing.expectEqual(@as(?u32, null), nu8.nu8_activation(.regtest));

    try testing.expect(!nu8.is_active(.regtest, 4_726_000));
    try testing.expect(!nu8.is_active(.mainnet, 3_684_999));
    try testing.expect(nu8.is_active(.mainnet, 3_685_000));
    try testing.expect(nu8.is_active(.mainnet, 6_132_390));
    try testing.expect(!nu8.is_active(.testnet, 0));
    try testing.expect(!nu8.is_active(.testnet, 4_497_948));
    try testing.expect(!nu8.is_active(.testnet, 4_725_999));
    try testing.expect(nu8.is_active(.testnet, 4_726_000));
    try testing.expect(nu8.is_active(.testnet, 7_305_222));
    try testing.expect(!nu8.is_active(.testnet, subsidy.max_height + 1));

    // Mainnet NU8 activates inside Revision 2 streams: ZIP 1018 redirects Major Grants to FDLDF.
    const main_nu8 = try nu8.split(.mainnet, 3_685_000, null);
    try testing.expectEqual(@as(u64, 52_083_333), main_nu8.base.total_subsidy);
    try testing.expectEqual(@as(u64, 41_666_668), main_nu8.base.miner);
    try testing.expectEqual(@as(u64, 0), main_nu8.base.major_grants);
    try testing.expectEqual(@as(u64, 6_249_999), main_nu8.base.deferred_deposit);
    try testing.expectEqual(@as(u64, 4_166_666), main_nu8.fdldf_deposit);

    const main_post = try nu8.split(.mainnet, 6_132_390, null);
    try testing.expectEqual(@as(u64, 26_041_666), main_post.base.total_subsidy);
    try testing.expectEqual(@as(u64, 26_041_666), main_post.base.miner);
    try testing.expectEqual(@as(u64, 0), main_post.base.deferred_deposit);
    try testing.expectEqual(@as(u64, 0), main_post.fdldf_deposit);

    var raw: [256]u8 = undefined;
    const cb = try build_legacy_coinbase(&raw, .{
        .expiry = 4_726_000,
        .coinbase_height = 4_726_000,
        .output_value = 26_041_666,
    });
    const prior: pools.Balances = .{ 0, 0, 0, 0, 0, 0 };
    var delta = pools.Delta{};
    delta.amounts[0] = 26_041_666;

    try testing.expectError(
        error.UnsupportedNetwork,
        nu8.settle(.regtest, 4_726_000, &cb, 0, 0, null, prior, 0, &delta),
    );
    try testing.expectError(
        error.Nu8NotActive,
        nu8.settle(.mainnet, 3_684_999, &cb, 0, 0, null, prior, 0, &delta),
    );
    try testing.expectError(
        error.Nu8NotActive,
        nu8.settle(.testnet, 4_725_999, &cb, 0, 0, null, prior, 0, &delta),
    );
    try testing.expectError(
        error.HeightOutOfRange,
        nu8.settle(.testnet, 0, &cb, 0, 0, null, prior, 0, &delta),
    );
    try testing.expectError(
        error.HeightOutOfRange,
        nu8.settle(.testnet, subsidy.max_height + 1, &cb, 0, 0, null, prior, 0, &delta),
    );
    try testing.expectError(error.UnsupportedNetwork, nu8.split(.regtest, 4_726_000, null));
    try testing.expectError(error.Nu8NotActive, nu8.split(.mainnet, 3_684_999, null));
    try testing.expectError(error.Nu8NotActive, nu8.split(.testnet, 4_725_999, null));
}

test "public Testnet NU8 v5 and v6 coinbases with fees, Ironwood output, and other burns" {
    const height: u32 = 4_726_000;
    const expected_sub: u64 = 26_041_666;
    const reward = try nu8.split(.testnet, height, null);
    try testing.expectEqual(expected_sub, reward.base.total_subsidy);
    try testing.expectEqual(expected_sub, reward.base.miner);
    try testing.expectEqual(@as(u64, 0), reward.base.deferred_deposit);
    try testing.expectEqual(@as(u64, 0), reward.fdldf_deposit);

    // 1. v5 coinbase with ZIP 235 fee split (17 -> 10 NSM, 7 miner) and v7 non-coinbase burns.
    const fees: u64 = 17;
    const other_burns: u64 = 333;
    const prior: pools.Balances = .{ 50_000, 0, 0, 0, 1_000, 78_750 };
    var raw_v5: [256]u8 = undefined;
    const cb_v5 = try build_legacy_coinbase(&raw_v5, .{
        .version = 5,
        .expiry = height,
        .coinbase_height = height,
        .output_value = expected_sub + 7,
    });
    var delta_v5 = pools.Delta{};
    delta_v5.amounts[0] = @as(i128, expected_sub + 7) - @as(i128, fees) - @as(i128, other_burns);
    const r5 = try nu8.settle(
        .testnet,
        height,
        &cb_v5,
        fees,
        other_burns,
        .{ .balance = 55_768_414_957 },
        prior,
        42,
        &delta_v5,
    );
    try testing.expectEqual(
        @as(i64, 50_000 + expected_sub - 10 - other_burns),
        r5.balances[0],
    );
    try testing.expectEqual(@as(i64, 42), r5.fdldf);
    try testing.expectEqual(@as(u64, 55_768_414_957 + 10 + other_burns), r5.reserve.?.balance);

    // 2. v6 coinbase splitting reward between transparent and Ironwood shielded output.
    const t_part: u64 = 10_000_000;
    const iw_part: u64 = expected_sub + 7 - t_part;
    var raw_v6: [8192]u8 = undefined;
    const cb_v6 = try build_legacy_coinbase(&raw_v6, .{
        .version = 6,
        .expiry = height,
        .coinbase_height = height,
        .output_value = t_part,
        .ironwood_actions = 1,
        .ironwood_flags = 0x02,
        .ironwood_balance = -@as(i64, @intCast(iw_part)),
    });
    var delta_v6 = pools.Delta{};
    delta_v6.amounts[0] = @as(i128, t_part) - @as(i128, fees);
    delta_v6.amounts[4] = @as(i128, iw_part);
    const r6 = try nu8.settle(.testnet, height, &cb_v6, fees, 0, null, prior, 0, &delta_v6);
    try testing.expectEqual(@as(i64, 50_000 + t_part - fees), r6.balances[0]);
    try testing.expectEqual(@as(i64, 1_000 + iw_part), r6.balances[4]);
    try testing.expect(r6.reserve == null);
}

test "public Testnet NU8 v5/v6 coinbase negative fail-closed rules incl ZIP 219" {
    const height: u32 = 4_726_000;
    const sub: u64 = 26_041_666;
    const prior: pools.Balances = .{ 1_000_000, 0, 0, 0, 0, 0 };
    var raw: [10_240]u8 = undefined;

    const bad_cases = [_]struct { spec: LegacySpec, want: nu8.Error }{
        .{
            .spec = .{
                .version = 4,
                .expiry = height,
                .coinbase_height = height,
                .output_value = sub,
            },
            .want = error.UnsupportedVersion,
        },
        .{
            .spec = .{
                .branch = 0x77190ad9,
                .expiry = height,
                .coinbase_height = height,
                .output_value = sub,
            },
            .want = error.WrongBranch,
        },
        .{
            .spec = .{ .expiry = height + 1, .coinbase_height = height, .output_value = sub },
            .want = error.WrongExpiry,
        },
        .{
            .spec = .{ .expiry = height, .coinbase_height = height - 1, .output_value = sub },
            .want = error.InvalidCoinbaseHeight,
        },
        // ZIP 219 closes Sapling deposits at NU8.
        .{
            .spec = .{
                .expiry = height,
                .coinbase_height = height,
                .output_value = sub,
                .sapling_outputs = 1,
            },
            .want = error.CoinbaseHasDisallowedShieldedOutputs,
        },
        // Orchard outputs disabled from NU6.3 onward.
        .{
            .spec = .{
                .expiry = height,
                .coinbase_height = height,
                .output_value = sub,
                .orchard_actions = 1,
            },
            .want = error.CoinbaseHasDisallowedShieldedOutputs,
        },
        // Ironwood spend flag forbidden in coinbase.
        .{
            .spec = .{
                .version = 6,
                .expiry = height,
                .coinbase_height = height,
                .output_value = sub,
                .ironwood_actions = 1,
                .ironwood_flags = 0x03,
            },
            .want = error.CoinbaseHasShieldedSpends,
        },
        // ZIP 236 exact claim: +1 overclaim and -1 underclaim rejected.
        .{
            .spec = .{ .expiry = height, .coinbase_height = height, .output_value = sub + 1 },
            .want = error.CoinbaseOverclaims,
        },
        .{
            .spec = .{ .expiry = height, .coinbase_height = height, .output_value = sub - 1 },
            .want = error.CoinbaseUnderclaims,
        },
    };
    for (bad_cases) |tc| {
        const cb = try build_legacy_coinbase(&raw, tc.spec);
        var delta = pools.Delta{};
        delta.amounts[0] = @intCast(tc.spec.output_value);
        try testing.expectError(
            tc.want,
            nu8.settle(.testnet, height, &cb, 0, 0, null, prior, 0, &delta),
        );
        try testing.expectEqual(@as(i128, 0), delta.amounts[5]);
    }

    // Non-coinbase v5 tx (non-null prevout) fails closed (`NotCoinbase`).
    var nc_raw: [256]u8 = undefined;
    var w = c.Writer{ .bytes = &nc_raw };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    const non_null: c.Hash = @splat(0x11);
    try w.put(&non_null);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, sub);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0 });
    const non_cb = try v7_bridge.LedgerTx.decode(w.written());
    var nc_delta = pools.Delta{};
    nc_delta.amounts[0] = sub;
    try testing.expectError(
        error.NotCoinbase,
        nu8.settle(.testnet, height, &non_cb, 0, 0, null, prior, 0, &nc_delta),
    );
}

test "public Testnet NU8 v7 coinbases: legacy+PQ+Ironwood, 100% burn, negative delta" {
    const height: u32 = 4_726_000;
    const sub: u64 = 26_041_666;
    const prior: pools.Balances = .{ 200_000_000, 0, 0, 0, 5_000, 0 };

    // 1. Combined legacy + PQ + Ironwood + coinbase burn + other_burns + v7_ledger parity.
    const fees: u64 = 10_003; // nsm_fee = 6_001, miner_fee = 4_002
    const cb_burn: u64 = 1_234;
    const other_burns: u64 = 5_678;
    const avail: u64 = sub + 4_002;
    const legacy_out: u64 = 10_000_000;
    const pq_out: u64 = 5_000_000;
    const iw_out: u64 = avail - legacy_out - pq_out - cb_burn;
    var raw1: [8192]u8 = undefined;
    const cb1 = try build_v7_coinbase(&raw1, .{
        .height = height,
        .block_subsidy = sub,
        .fees = fees,
        .legacy_out = legacy_out,
        .pq_out = pq_out,
        .ironwood_out = iw_out,
        .cb_burn = cb_burn,
    });
    var d1 = pools.Delta{};
    d1.amounts[0] = @as(i128, legacy_out + pq_out) - @as(i128, fees) - @as(i128, other_burns);
    d1.amounts[4] = @as(i128, iw_out);
    const res1 = try nu8.settle(
        .testnet,
        height,
        &cb1,
        fees,
        other_burns,
        .{ .balance = 100_000 },
        prior,
        777,
        &d1,
    );
    try testing.expectEqual(
        @as(u64, 100_000 + 6_001 + cb_burn + other_burns),
        res1.reserve.?.balance,
    );
    try testing.expectEqual(@as(i64, 777), res1.fdldf);

    // Cross-check parity with `v7_ledger.validate_v7_coinbase` & `apply_block_balances`.
    const v7_rep = try v7_ledger.validate_v7_coinbase(.testnet, height, &cb1.v7, fees, null, 0);
    var d1_ref = pools.Delta{};
    d1_ref.amounts[0] = d1.amounts[0];
    d1_ref.amounts[4] = d1.amounts[4];
    const ref_bal = try v7_ledger.apply_block_balances(
        &d1_ref,
        prior,
        &v7_rep,
        cb_burn + other_burns,
    );
    try testing.expectEqual(ref_bal, res1.balances);

    // 2. 100% coinbase burn (zero transparent and shielded outputs).
    var raw2: [512]u8 = undefined;
    const cb2 = try build_v7_coinbase(&raw2, .{
        .height = height,
        .block_subsidy = sub,
        .fees = 0,
        .cb_burn = sub,
    });
    var d2 = pools.Delta{};
    const res2 = try nu8.settle(.testnet, height, &cb2, 0, 0, .{ .balance = 10 }, prior, 0, &d2);
    try testing.expectEqual(prior, res2.balances);
    try testing.expectEqual(@as(u64, 10 + sub), res2.reserve.?.balance);

    // 3. Large fees producing a NEGATIVE v7 coinbase value pool delta.
    const big_fees: u64 = 100_000_000; // nsm_fee = 60_000_000 > sub; cb_delta = -33_958_334
    const big_out: u64 = sub + 40_000_000;
    var raw3: [512]u8 = undefined;
    const cb3 = try build_v7_coinbase(&raw3, .{
        .height = height,
        .block_subsidy = sub,
        .fees = big_fees,
        .legacy_out = big_out,
    });
    try testing.expect(cb3.v7.view.deltas.coinbase < 0);
    var d3 = pools.Delta{};
    d3.amounts[0] = @as(i128, big_out) - @as(i128, big_fees);
    const res3 = try nu8.settle(
        .testnet,
        height,
        &cb3,
        big_fees,
        0,
        .{ .balance = 0 },
        prior,
        0,
        &d3,
    );
    try testing.expectEqual(@as(i64, 200_000_000 - 33_958_334), res3.balances[0]);
    try testing.expectEqual(@as(u64, 60_000_000), res3.reserve.?.balance);
}

test "public Testnet NU8 v7 coinbase negative fail-closed checks" {
    const height: u32 = 4_726_000;
    const sub: u64 = 26_041_666;
    const prior: pools.Balances = .{ 1_000_000, 0, 0, 0, 0, 0 };
    var raw: [512]u8 = undefined;

    // 1. Wrong blockHeight in coinbase bundle.
    const wrong_h = try build_v7_coinbase(&raw, .{
        .height = height + 1,
        .block_subsidy = sub,
        .legacy_out = sub,
    });
    var d = pools.Delta{};
    d.amounts[0] = sub;
    try testing.expectError(
        error.InvalidCoinbaseHeight,
        nu8.settle(.testnet, height, &wrong_h, 0, 0, null, prior, 0, &d),
    );

    // 2. Wrong blockSubsidy.
    const wrong_sub = try build_v7_coinbase(&raw, .{
        .height = height,
        .block_subsidy = sub + 1,
        .legacy_out = sub + 1,
    });
    try testing.expectError(
        error.CoinbaseSubsidyMismatch,
        nu8.settle(.testnet, height, &wrong_sub, 0, 0, null, prior, 0, &d),
    );

    // 3. Unexpected non-zero lockbox deposit after Testnet Revision 2 stream ended at 4_497_948.
    const bad_lb = try build_v7_coinbase(&raw, .{
        .height = height,
        .block_subsidy = sub,
        .fdldf_deposit = 1_000,
        .legacy_out = sub - 1_000,
    });
    try testing.expectError(
        error.CoinbaseLockboxMismatch,
        nu8.settle(.testnet, height, &bad_lb, 0, 0, null, prior, 0, &d),
    );

    // 4. Coinbase fee delta does not match block fees.
    const wrong_fees = try build_v7_coinbase(&raw, .{
        .height = height,
        .block_subsidy = sub,
        .fees = 100,
        .legacy_out = sub + 40,
    });
    try testing.expectError(
        error.CoinbaseFeesMismatch,
        nu8.settle(.testnet, height, &wrong_fees, 200, 0, null, prior, 0, &d),
    );

    // 5. Real embedded minimal v7 coinbase vector (`v7-vec-4.bin`, height=1) fails height check.
    const vec4 = try v7_bridge.LedgerTx.decode(@embedFile("../testdata/v7/v7-vec-4.bin"));
    try testing.expectError(
        error.InvalidCoinbaseHeight,
        nu8.settle(.testnet, height, &vec4, 0, 0, null, prior, 0, &d),
    );

    // 6. Real embedded non-coinbase v7 vector (`v7-vec-1.bin`) fails closed (`NotCoinbase`).
    const vec1 = try v7_bridge.LedgerTx.decode(@embedFile("../testdata/v7/v7-vec-1.bin"));
    try testing.expectError(
        error.NotCoinbase,
        nu8.settle(.testnet, height, &vec1, 0, 0, null, prior, 0, &d),
    );
}

test "Testnet ZIP 234 reissuance crossing at 7_305_222 and 4th halving at 9_537_948" {
    const cross_h: u32 = 7_305_222;
    const prior: pools.Balances = .{ 10_000_000, 0, 0, 0, 0, 0 };
    var raw: [512]u8 = undefined;

    // Height 7_305_221 (one block before crossing): parent_reserve = null is permitted.
    const pre_split = try nu8.split(.testnet, cross_h - 1, null);
    try testing.expectEqual(@as(u64, 26_041_666), pre_split.base.total_subsidy);
    try testing.expectEqual(@as(u64, 0), pre_split.base.reissuance_bonus);

    // Height 7_305_222 (exact crossing): parent_reserve = null fails closed.
    try testing.expectError(error.MissingReserveState, nu8.split(.testnet, cross_h, null));
    const seed = funding.ReserveState.seed(.testnet);
    try testing.expectEqual(@as(u64, 55_768_414_957), seed.balance);
    // ceil(55_768_414_957 * 1_375 / 10_000_000_000) = 7_669.
    const at_split = try nu8.split(.testnet, cross_h, seed);
    try testing.expectEqual(@as(u64, 7_669), at_split.base.reissuance_bonus);
    try testing.expectEqual(@as(u64, 26_049_335), at_split.base.total_subsidy);

    // Settle block 7_305_222 with fees=1_000 (nsm_fee=600, miner=400) and cb_burn=100, other=50.
    const out_val: u64 = 26_049_335 + 400 - 100;
    const cb = try build_v7_coinbase(&raw, .{
        .height = cross_h,
        .block_subsidy = 26_049_335,
        .fees = 1_000,
        .legacy_out = out_val,
        .cb_burn = 100,
    });
    var delta = pools.Delta{};
    delta.amounts[0] = @as(i128, out_val) - 1_000 - 50;
    const res = try nu8.settle(.testnet, cross_h, &cb, 1_000, 50, seed, prior, 0, &delta);
    const expected_next_reserve: u64 = 55_768_414_957 - 7_669 + 600 + 100 + 50;
    try testing.expectEqual(expected_next_reserve, res.reserve.?.balance);
    try testing.expectEqual(
        @as(i64, 10_000_000 + 26_049_335 - 600 - 100 - 50),
        res.balances[0],
    );

    // 4th halving at 9_537_948: scheduled = 13_020_833 + reissuance_bonus.
    const h4: u32 = 9_537_948;
    const split_h4 = try nu8.split(.testnet, h4, .{ .balance = 10_000_000_000 });
    try testing.expectEqual(@as(u64, 13_020_833), split_h4.base.scheduled_subsidy);
    try testing.expectEqual(@as(u64, 1_375), split_h4.base.reissuance_bonus);
    try testing.expectEqual(@as(u64, 13_022_208), split_h4.base.total_subsidy);
}

test "7-pool bounds, supply mismatch, overflow, and atomic no-mutation on error" {
    const height: u32 = 4_726_000;
    const sub: u64 = 26_041_666;
    const max_i64: i64 = c.max_money;
    const max_u64: u64 = subsidy.max_money;
    var raw: [256]u8 = undefined;
    const cb = try build_legacy_coinbase(&raw, .{
        .expiry = height,
        .coinbase_height = height,
        .output_value = sub,
    });

    // Negative fdldf pool fails closed.
    var d = pools.Delta{};
    d.amounts[0] = sub;
    try testing.expectError(
        error.BadPoolBalance,
        nu8.settle(.testnet, height, &cb, 0, 0, null, .{ 0, 0, 0, 0, 0, 0 }, -1, &d),
    );
    // Negative prior pool fails closed.
    try testing.expectError(
        error.BadPoolBalance,
        nu8.settle(.testnet, height, &cb, 0, 0, null, .{ -1, 0, 0, 0, 0, 0 }, 0, &d),
    );
    // 7-pool sum exceeding max_money (even though each individual pool <= max_money) fails closed.
    const near_max: pools.Balances = .{ max_i64 - @as(i64, @intCast(sub)), 0, 0, 0, 0, 0 };
    try testing.expectError(
        error.BadPoolBalance,
        nu8.settle(.testnet, height, &cb, 0, 0, null, near_max, 1, &d),
    );
    // Tampering delta by +1 fails SupplyMismatch.
    var d_bad = pools.Delta{};
    d_bad.amounts[0] = sub + 1;
    try testing.expectError(
        error.SupplyMismatch,
        nu8.settle(.testnet, height, &cb, 0, 0, null, .{ 0, 0, 0, 0, 0, 0 }, 0, &d_bad),
    );
    // Out-of-range fees, other_burns, and parent_reserve fail closed.
    try testing.expectError(
        error.InvalidAmount,
        nu8.settle(.testnet, height, &cb, max_u64 + 1, 0, null, .{ 0, 0, 0, 0, 0, 0 }, 0, &d),
    );
    try testing.expectError(
        error.InvalidAmount,
        nu8.settle(.testnet, height, &cb, 0, max_u64 + 1, null, .{ 0, 0, 0, 0, 0, 0 }, 0, &d),
    );
    try testing.expectError(
        error.InvalidAmount,
        nu8.settle(
            .testnet,
            height,
            &cb,
            0,
            0,
            .{ .balance = max_u64 + 1 },
            .{ 0, 0, 0, 0, 0, 0 },
            0,
            &d,
        ),
    );
    // Reserve overflow when adding burns fails closed.
    try testing.expectError(
        error.Overflow,
        nu8.advance_reserve(.testnet, height, 0, 1, .{ .balance = max_u64 }),
    );
}

test "real Mainnet NU7 fixture blocks (fixtures/nu7.zref) fail closed on public NU8 settle" {
    const file = std.fs.cwd().openFile("fixtures/nu7.zref", .{}) catch |err| switch (err) {
        error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer file.close();
    const raw = try file.readToEndAlloc(testing.allocator, 64 * 1024 * 1024);
    defer testing.allocator.free(raw);

    var it = try reference.Reader.init(raw);
    var checked: u32 = 0;
    while (it.next_height <= reference.last) {
        const rec = try it.next();
        if (rec.height != 3_543_404 and rec.height != 3_543_405) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        const cb_tx = try tx.Tx.read(&tr);
        const ltx = try v7_bridge.LedgerTx.from_legacy(cb_tx);
        try testing.expectEqual(rec.height, try funding.parse_coinbase_height(&cb_tx));

        var delta = pools.Delta{};
        delta.amounts[0] = cb_tx.output_value;
        try testing.expectError(
            error.Nu8NotActive,
            nu8.settle(.mainnet, rec.height, &ltx, 0, 0, null, .{ 0, 0, 0, 0, 0, 0 }, 0, &delta),
        );
        try testing.expectError(
            error.Nu8NotActive,
            nu8.settle(.testnet, rec.height, &ltx, 0, 0, null, .{ 0, 0, 0, 0, 0, 0 }, 0, &delta),
        );
        checked += 1;
        if (checked == 2) break;
    }
    try testing.expectEqual(@as(u32, 2), checked);
}

test "seeded property test: 7-pool conservation and reserve math across Testnet NU8" {
    var prng = std.Random.DefaultPrng.init(0x5a4b_0008_4726_0000);
    const rand = prng.random();
    var raw: [1024]u8 = undefined;

    for (0..256) |iter| {
        const height: u32 = switch (iter % 4) {
            0 => nu8.testnet_nu8_height + rand.uintLessThan(u32, 100_000),
            1 => 7_305_222 + rand.uintLessThan(u32, 100_000),
            2 => 9_537_948 + rand.uintLessThan(u32, 100_000),
            else => 7_305_221,
        };
        const reserve_bal = rand.uintLessThan(u64, 500_000_000_000);
        const parent_res: funding.ReserveState = .{ .balance = reserve_bal };
        const reward = try nu8.split(.testnet, height, parent_res);
        const fees = rand.uintLessThan(u64, 50_000_000);
        const fee_part = try subsidy.fee_split(.testnet, height, fees);
        const other_burns = rand.uintLessThan(u64, 5_000_000);
        const avail = reward.base.total_subsidy + fee_part.miner;
        const use_v7 = (iter & 1) == 1;
        const cb_burn: u64 = if (use_v7) rand.uintLessThan(u64, avail + 1) else 0;
        const out_total = avail - cb_burn;

        const ltx = if (use_v7) blk: {
            const pq_part = if (out_total > 0) rand.uintLessThan(u64, out_total + 1) else 0;
            break :blk try build_v7_coinbase(&raw, .{
                .height = height,
                .block_subsidy = reward.base.total_subsidy,
                .fees = fees,
                .legacy_out = out_total - pq_part,
                .pq_out = pq_part,
                .cb_burn = cb_burn,
            });
        } else try build_legacy_coinbase(&raw, .{
            .version = if ((iter & 2) != 0) 6 else 5,
            .expiry = height,
            .coinbase_height = height,
            .output_value = out_total,
        });

        const base_t: i64 = @intCast(fees + other_burns + rand.uintLessThan(u64, 1_000_000_000));
        const prior: pools.Balances = .{ base_t, 0, 100, 200, 300, 400 };
        const prior_fdldf: i64 = @intCast(rand.uintLessThan(u64, 10_000_000));
        var delta = pools.Delta{};
        delta.amounts[0] = @as(i128, out_total) - @as(i128, fees) - @as(i128, other_burns);

        const res = try nu8.settle(
            .testnet,
            height,
            &ltx,
            fees,
            other_burns,
            parent_res,
            prior,
            prior_fdldf,
            &delta,
        );
        const total_removed = fee_part.nsm_removed + cb_burn + other_burns;
        const expected_res = reserve_bal - reward.base.reissuance_bonus + total_removed;
        try testing.expectEqual(expected_res, res.reserve.?.balance);
        try testing.expectEqual(prior_fdldf, res.fdldf);

        var prior_sum: i128 = prior_fdldf;
        var next_sum: i128 = res.fdldf;
        for (prior, res.balances) |p, n| {
            prior_sum += p;
            next_sum += n;
        }
        try testing.expectEqual(
            @as(i128, reward.base.total_subsidy) - @as(i128, total_removed),
            next_sum - prior_sum,
        );

        // Single-zatoshi delta tamper fails closed without mutating `delta`.
        var bad_delta = delta;
        bad_delta.amounts[5] = 0;
        bad_delta.amounts[0] += 1;
        try testing.expectError(
            error.SupplyMismatch,
            nu8.settle(
                .testnet,
                height,
                &ltx,
                fees,
                other_burns,
                parent_res,
                prior,
                prior_fdldf,
                &bad_delta,
            ),
        );
        try testing.expectEqual(@as(i128, 0), bad_delta.amounts[5]);
    }
}
