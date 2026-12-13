//! Modern Regtest block candidate builder (NU6.3 & NU7 at height 1, NU8 at height 25).
//!
//! Uses `modern_regtest.Profile.phase7_default()` (exact match to
//! `../zakura-clean-room/phase7/tools/regtest.py` and Zakura `Parameters::new_regtest`):
//! - Heights 1..24 (NU7, branch `0x77190ad9`): v6 coinbase, height-1 0-zat P2SH lockbox
//!   disbursement output to `t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8`, ZIP 244 `ZcashBlockCommit`.
//! - Heights >= 25 (NU8, branch `0x42e13092`): ZIP 248 v7 coinbase (`mValuePoolDeltas`,
//!   `Transparent` + `Coinbase` bundles), ZIP 244 `ZcashBlockCommit`.
//! - Genesis `parent.reserve` may be `null` (seeded from `profile.seed_reserve()`) or pre-seeded.
//!
//! Provenance and licenses:
//! - Zcash ZIPs 218, 221, 229, 244, 248, 258, 259, 271, 280 (MIT License).
//! - Zakura `Parameters::new_regtest` / `v7_coinbase.rs` (MIT / Apache-2.0).
//!
//! Zero heap allocation, zero wall clock, zero floats; uses caller-owned `regtest.Workspace`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const rules = @import("rules.zig");
const digest = @import("digest.zig");
const merkle = @import("merkle.zig");
const difficulty = @import("difficulty.zig");
const funding = @import("funding.zig");
const ledger = @import("ledger.zig");
const v7 = @import("v7.zig");
const modern_regtest = @import("modern_regtest.zig");
const regtest = @import("regtest.zig");

const max_coinbase_bytes: u32 = 512;

/// Build a modern Regtest block candidate using `modern_regtest.Profile.phase7_default()`
/// (NU6.3 & NU7 from height 1 with v6 coinbase + lockbox output; NU8 from height 25 with
/// ZIP 248 v7 coinbase). Caller supplies `work` and `out`.
pub fn modern_candidate(
    parent: *const ledger.State,
    params: regtest.Params,
    work: *regtest.Workspace,
    out: []u8,
) regtest.Error![]const u8 {
    const profile = modern_regtest.Profile.phase7_default();
    assert(profile.nu6_3 == 1 and profile.nu7 == 1 and profile.nu8 == 25);
    assert(profile.initial_nsm_reserve == 1_000_000_000);
    return modern_candidate_with(&profile, parent, params, work, out);
}

/// Build a modern Regtest block candidate for an explicit `modern_regtest.Profile`.
pub fn modern_candidate_with(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
    params: regtest.Params,
    work: *regtest.Workspace,
    out: []u8,
) regtest.Error![]const u8 {
    try profile.validate();
    if (parent.chain.network != .regtest) return error.PrivateNetworkOnly;
    if (params.payout.len == 0 or params.payout.len > 64) return error.InvalidPayout;
    if (parent.chain.height >= funding.subsidy.max_height) {
        return error.HeightOutOfRange;
    }

    const height = parent.chain.height + 1;
    const active = try modern_regtest.epoch(profile, height);
    if (!active.at_least(.nu6_3)) return error.InvalidConfig;
    const parent_reserve = try resolve_parent_reserve(profile, parent);
    const reward = try modern_regtest.split(profile, height, parent_reserve);
    const spacing = try modern_regtest.target_spacing_s(profile, height);
    const next_time = try regtest.next_timestamp(parent, height, spacing, params.seconds);

    const cb = if (active.at_least(.nu8))
        try encode_v7_coinbase(profile, height, active.branch(), reward.total_subsidy, params, work)
    else
        try encode_v6_coinbase(profile, height, active.branch(), reward.miner, params, work);

    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    try tx_tree.push(cb.ids.txid);
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    try auth_tree.push(cb.ids.auth);

    const history_root = parent.tree.root() orelse c.zero;
    const auth_root = auth_tree.root();
    const commitment = c.digest("ZcashBlockCommit", .{ &history_root, &auth_root, &c.zero });

    var w: c.Writer = .{ .bytes = out };
    try regtest.write_header(
        &w,
        parent.chain.tip,
        tx_tree.root(),
        commitment,
        next_time,
        params.nonce,
    );
    try w.compact(1);
    try w.put(cb.bytes);
    if (w.pos > c.max_block) return error.BlockTooLarge;
    assert(w.pos == regtest.header_size + 1 + cb.bytes.len);
    assert(w.pos <= c.max_block);
    return w.written();
}

fn resolve_parent_reserve(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
) regtest.Error!?funding.ReserveState {
    assert(profile.nu7 >= 1);
    if (parent.reserve) |r| {
        assert(r.balance <= @as(u64, @intCast(c.max_money)));
        return r;
    }
    if (parent.chain.height == 0) {
        return try profile.seed_reserve();
    }
    return null;
}

const BuiltCoinbase = struct {
    bytes: []const u8,
    ids: digest.Ids,
};

fn encode_v6_coinbase(
    profile: *const modern_regtest.Profile,
    height: u32,
    branch: u32,
    miner_amount: u64,
    params: regtest.Params,
    work: *regtest.Workspace,
) regtest.Error!BuiltCoinbase {
    var hbuf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &hbuf);
    const has_disb = height == profile.nu6_1;
    const disb = if (has_disb) profile.disbursements() else &.{};

    var w: c.Writer = .{ .bytes = &work.coinbase_buf };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, branch);
    try w.int(u32, 0); // lock_time
    try w.int(u32, height); // expiry = height (NU5+ coinbase rule)
    // Single coinbase input.
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, params.tag);
    try w.int(u32, 0xffff_ffff);
    // Transparent outputs: miner payout + any NU6.1 lockbox disbursement outputs.
    try w.compact(1 + disb.len);
    try w.int(u64, miner_amount);
    try w.compact(params.payout.len);
    try w.put(params.payout);
    for (disb) |item| {
        const s = item.script.slice();
        try w.int(u64, item.amount);
        try w.compact(s.len);
        try w.put(s);
    }
    // Empty Sapling (spends=0, outputs=0), Orchard (0), Ironwood (0).
    try w.put(&.{ 0, 0, 0, 0 });
    assert(w.pos <= max_coinbase_bytes);

    const bytes = w.written();
    const decoded = try tx.Tx.decode(bytes);
    assert(decoded.version == 6);
    assert(decoded.is_coinbase());
    return .{ .bytes = bytes, .ids = digest.ids(&decoded) };
}

fn encode_v7_coinbase(
    profile: *const modern_regtest.Profile,
    height: u32,
    branch: u32,
    block_subsidy: u64,
    params: regtest.Params,
    work: *regtest.Workspace,
) regtest.Error!BuiltCoinbase {
    const has_disb = height == profile.nu6_1;
    const disb = if (has_disb) profile.disbursements() else &.{};
    for (disb) |item| {
        if (item.amount != 0) return error.UnsupportedLockboxDisbursementInV7;
    }

    var trans_buf: [256]u8 = undefined;
    const trans_bytes = try encode_v7_transparent(
        &trans_buf,
        block_subsidy,
        params.payout,
        disb,
    );
    var cb_buf: [128]u8 = undefined;
    const cb_bytes = try encode_v7_coinbase_bundle(&cb_buf, height, block_subsidy, params.tag);

    const has_value = block_subsidy > 0;
    const has_t_bundle = trans_bytes.len > 0;
    var w: c.Writer = .{ .bytes = &work.coinbase_buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, branch);
    try w.int(u32, height); // expiry = height
    try w.compact(if (has_value) 2 else 0);
    if (has_value) {
        try w.compact(v7.bundle_transparent);
        try w.compact(0);
        try w.int(i64, -@as(i64, @intCast(block_subsidy)));
        try w.compact(v7.bundle_coinbase);
        try w.compact(0);
        try w.int(i64, @as(i64, @intCast(block_subsidy)));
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
    assert(w.pos <= max_coinbase_bytes);

    const bytes = w.written();
    const view = try v7.decode(bytes);
    const ids = try v7.ids(&view);
    assert(view.is_coinbase());
    return .{ .bytes = bytes, .ids = .{ .txid = ids.txid, .auth = ids.auth } };
}

fn encode_v7_transparent(
    buf: []u8,
    miner_amount: u64,
    payout: []const u8,
    disb: []const modern_regtest.LockboxDisbursement,
) regtest.Error![]const u8 {
    assert(payout.len > 0 and payout.len <= 64);
    const out_count: usize = 1 + disb.len;
    var w: c.Writer = .{ .bytes = buf };
    try w.compact(0); // legacy inputs
    try w.compact(out_count);
    try w.int(u64, miner_amount);
    try w.compact(payout.len);
    try w.put(payout);
    for (disb) |item| {
        const s = item.script.slice();
        try w.int(u64, item.amount);
        try w.compact(s.len);
        try w.put(s);
    }
    try w.compact(0); // pq inputs
    try w.compact(0); // pq outputs
    assert(w.pos > 0);
    return w.written();
}

fn encode_v7_coinbase_bundle(
    buf: []u8,
    height: u32,
    block_subsidy: u64,
    tag: u64,
) regtest.Error![]const u8 {
    assert(height > 0);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, height);
    try w.int(u64, block_subsidy);
    try w.compact(0); // lockbox deposits (empty for Regtest default)
    try w.compact(8); // coinbase data (8-byte tag, <= 94 bytes)
    try w.int(u64, tag);
    try w.compact(0); // signals (no poll digest)
    assert(w.pos == 23);
    return w.written();
}
