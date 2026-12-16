//! Public Testnet and Mainnet block candidate assembly and payout address parsing.
//!
//! Builds deterministic, consensus-valid block templates (1487-byte public header with
//! placeholder 1344-byte Equihash solution) across Sprout..NU7 legacy coinbases (v1..v6,
//! mandatory funding streams and NU6.1 lockbox disbursements) and NU8 v7 coinbases
//! (ZIP 248 / ZIP 280 / ZIP 273 legacy or PQ miner payout + ZIP 1018 FDLDF lockbox).
//!
//! Zero heap allocation, zero wall clock, zero recursion; uses caller-owned `Workspace`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const digest = @import("../chain/root.zig").digest;
const merkle = @import("../chain/root.zig").merkle;
const v7 = @import("../chain/root.zig").v7;
const difficulty = @import("../consensus/root.zig").difficulty;
const funding = @import("../consensus/root.zig").funding;
const pow = @import("../consensus/root.zig").pow;
const sigops = @import("../consensus/root.zig").sigops;
const block_tx = @import("../consensus/root.zig").block_transaction;
const idx = @import("../state/root.zig").index;
const ledger = @import("../state/root.zig").ledger;
const nu8_funding = @import("../state/root.zig").nu8_funding;
const v7_bridge = @import("../state/root.zig").v7_bridge;
const policy = @import("../mempool/root.zig").policy;
const txpool = @import("../mempool/root.zig").pool;

pub const header_size: u32 = pow.header_prefix_bytes + 3 + pow.solution_bytes;
pub const max_coinbase_bytes: u32 = 1024;
const max_txs: u32 = (txpool.Limits{}).max_txs;
const max_header_time_offset: u32 = 5_400; // 90 min MTP window (ZIP 205 / Consensus §7.5)
const max_template_json_bytes: u64 = 2 * c.max_block + 56_000;
const tx_json_overhead_bytes: u64 = 256;

comptime {
    assert(header_size == 1487);
    assert(max_coinbase_bytes == 1024);
    assert(max_txs > 0);
    assert(max_template_json_bytes > 2 * c.max_block);
}

pub const Error = c.Error || difficulty.Error || funding.Error || nu8_funding.Error ||
    txpool.Error || policy.Error || rules.Error || v7_bridge.Error || sigops.Error ||
    block_tx.Error || error{
    PublicNetworkOnly,
    MiningAddressRequired,
    InvalidPayout,
    NoSpace,
    UnsupportedVersion,
};

/// Configured miner payout destination for public Testnet / Mainnet mining.
pub const Payout = union(enum) {
    legacy: funding.Script,
    pq: [32]u8,
};

/// Caller-owned scratch storage for public block assembly (keep off the stack).
pub const Workspace = struct {
    coinbase_buf: [max_coinbase_bytes]u8 = undefined,
    txids: [max_txs]c.Hash = undefined,
    selected: [max_txs]c.Hash = undefined,
    selected_len: u32 = 0,
};

const CoinbaseInfo = struct {
    bytes: []const u8,
    txid: c.Hash,
    auth_digest: c.Hash,
    sigop_cost: u32,
};

const BlockCtx = struct {
    network: rules.Network,
    fnet: funding.Network,
    height: u32,
    active: rules.Epoch,
    time: u32,
    bits: u32,
};

/// Parses a startup miner payout from either a Base58Check transparent address (`t1`/`t3`
/// Mainnet, `tm`/`t2` Testnet) or a ZIP 273 PQ lock commitment (64-hex or 68-hex `0001||hash`).
pub fn parse_payout(
    network: rules.Network,
    address: ?[]const u8,
    pq_lock_hex: ?[]const u8,
) Error!Payout {
    if (network == .regtest) return error.PublicNetworkOnly;
    if ((address == null) == (pq_lock_hex == null)) return error.InvalidPayout;
    if (address) |addr| {
        const fnet: funding.Network = @enumFromInt(@intFromEnum(network));
        const script = funding.decode_base58check_script(addr, fnet) catch
            return error.InvalidPayout;
        assert(script.len == 23 or script.len == 25);
        return .{ .legacy = script };
    }
    const hex = pq_lock_hex.?;
    if (hex.len == 64) {
        var commit: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&commit, hex) catch return error.InvalidPayout;
        assert(commit.len == 32);
        return .{ .pq = commit };
    }
    if (hex.len == 68) {
        var lock: [34]u8 = undefined;
        _ = std.fmt.hexToBytes(&lock, hex) catch return error.InvalidPayout;
        if (lock[0] != v7.pq_format_0 or lock[1] != v7.pq_scheme_bonsai) {
            return error.InvalidPayout;
        }
        assert(lock[0] == 0 and lock[1] == 1);
        return .{ .pq = lock[2..34].* };
    }
    return error.InvalidPayout;
}

fn prepare_context(parent: *const ledger.State, now: u32) Error!BlockCtx {
    if (parent.chain.network == .regtest) return error.PublicNetworkOnly;
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;
    const net = parent.chain.network;
    const fnet: funding.Network = @enumFromInt(@intFromEnum(net));
    const dnet: difficulty.Network = @enumFromInt(@intFromEnum(net));
    const height = parent.chain.height + 1;
    const active = rules.epoch(net, height);
    const history = parent.chain.samples[0..parent.chain.count];
    const mtp = try difficulty.median_time_past(height, history);
    const min_time = std.math.add(u32, mtp, 1) catch return error.HeightOutOfRange;
    var block_time = @max(now, min_time);
    const max_start = difficulty.max_time_start_height(dnet);
    if (height >= max_start) {
        const max_time = mtp +| max_header_time_offset;
        if (block_time > max_time) block_time = max_time;
    }
    const bits = try difficulty.expected_bits(dnet, height, block_time, history);
    assert(height > 0);
    assert(block_time >= min_time);
    return .{
        .network = net,
        .fnet = fnet,
        .height = height,
        .active = active,
        .time = block_time,
        .bits = bits,
    };
}

fn put_compact(w: *c.Writer, value: u64) Error!void {
    assert(w.pos <= w.bytes.len);
    w.compact(value) catch return error.NoSpace;
    assert(w.pos <= w.bytes.len);
}

fn encode_legacy_coinbase(
    ctx: BlockCtx,
    payout: Payout,
    fees: u64,
    parent_reserve: ?funding.ReserveState,
    tag: u64,
    work: *Workspace,
) Error!CoinbaseInfo {
    const miner_script = switch (payout) {
        .legacy => |s| s,
        .pq => return error.UnsupportedVersion,
    };
    const split = try funding.compute_split(ctx.fnet, ctx.height, parent_reserve);
    const req = try funding.required_payments(ctx.fnet, ctx.height, parent_reserve);
    const fee_part = try funding.subsidy.fee_split(ctx.fnet, ctx.height, fees);
    const miner_value = std.math.add(u64, split.miner, fee_part.miner) catch
        return error.Overflow;
    var out_count: u32 = @as(u32, @intFromBool(miner_value > 0));
    for (req.slice()) |pay| out_count += pay.count;
    if (out_count == 0) return error.InvalidAmount;

    var w = c.Writer{ .bytes = &work.coinbase_buf };
    const version: u32 = if (ctx.active.at_least(.nu6_3))
        6
    else if (ctx.active.at_least(.nu5))
        5
    else if (ctx.active.at_least(.sapling))
        4
    else if (ctx.active.at_least(.overwinter))
        3
    else
        1;
    try write_legacy_header(&w, version, ctx.active, ctx.height);
    try write_legacy_input(&w, ctx.height, tag);
    try put_compact(&w, out_count);
    if (miner_value > 0) try write_legacy_output(&w, miner_value, miner_script.slice());
    for (req.slice()) |pay| {
        for (0..pay.count) |_| try write_legacy_output(&w, pay.amount, pay.script.slice());
    }
    try write_legacy_trailer(&w, version, ctx.height);

    const bytes = work.coinbase_buf[0..w.pos];
    var r = try c.Reader.init(bytes);
    const parsed = try tx.Tx.read(&r);
    assert(r.left() == 0);
    const ids = digest.ids(&parsed);
    const cb_ops = try sigops.legacy(&parsed);
    return .{ .bytes = bytes, .txid = ids.txid, .auth_digest = ids.auth, .sigop_cost = cb_ops };
}

fn write_legacy_header(w: *c.Writer, version: u32, active: rules.Epoch, height: u32) Error!void {
    assert(version >= 1 and version <= 6);
    if (version >= 3) {
        w.int(u32, 0x8000_0000 | version) catch return error.NoSpace;
        w.int(u32, tx.groups[version]) catch return error.NoSpace;
    } else {
        w.int(u32, version) catch return error.NoSpace;
    }
    if (version >= 5) {
        w.int(u32, active.branch()) catch return error.NoSpace;
        w.int(u32, 0) catch return error.NoSpace;
        w.int(u32, height) catch return error.NoSpace;
    }
    assert(w.pos >= 4);
}

fn write_legacy_input(w: *c.Writer, height: u32, tag: u64) Error!void {
    var hbuf: [6]u8 = undefined;
    const hpush = rules.height_script(height, &hbuf);
    var tag_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &tag_bytes, tag, .little);
    const script_len = hpush.len + 1 + tag_bytes.len;
    assert(script_len >= 2 and script_len <= 100);
    try put_compact(w, 1);
    w.put(&c.zero) catch return error.NoSpace;
    w.int(u32, 0xffff_ffff) catch return error.NoSpace;
    try put_compact(w, script_len);
    w.put(hpush) catch return error.NoSpace;
    w.int(u8, @intCast(tag_bytes.len)) catch return error.NoSpace;
    w.put(&tag_bytes) catch return error.NoSpace;
    w.int(u32, 0xffff_ffff) catch return error.NoSpace;
}

fn write_legacy_output(w: *c.Writer, value: u64, script: []const u8) Error!void {
    assert(script.len > 0 and script.len <= 100);
    w.int(u64, value) catch return error.NoSpace;
    try put_compact(w, script.len);
    w.put(script) catch return error.NoSpace;
    assert(w.pos <= w.bytes.len);
}

fn write_legacy_trailer(w: *c.Writer, version: u32, height: u32) Error!void {
    assert(version >= 1 and version <= 6);
    if (version <= 4) {
        w.int(u32, 0) catch return error.NoSpace;
        if (version >= 3) w.int(u32, height) catch return error.NoSpace;
        if (version == 4) {
            w.int(i64, 0) catch return error.NoSpace;
            try put_compact(w, 0);
            try put_compact(w, 0);
            try put_compact(w, 0);
        }
    } else if (version == 5) {
        w.put(&.{ 0, 0, 0 }) catch return error.NoSpace;
    } else {
        w.put(&.{ 0, 0, 0, 0 }) catch return error.NoSpace;
    }
    assert(w.pos <= w.bytes.len);
}

fn encode_v7_transparent_payload(payout: Payout, miner_value: u64, dst: []u8) Error![]const u8 {
    assert(miner_value > 0);
    var w = c.Writer{ .bytes = dst };
    try put_compact(&w, 0); // legacy inputs
    switch (payout) {
        .legacy => |script| {
            try put_compact(&w, 1);
            w.int(u64, miner_value) catch return error.NoSpace;
            try put_compact(&w, script.len);
            w.put(script.slice()) catch return error.NoSpace;
            try put_compact(&w, 0); // pq inputs
            try put_compact(&w, 0); // pq outputs
        },
        .pq => |commit| {
            try put_compact(&w, 0); // legacy outputs
            try put_compact(&w, 0); // pq inputs
            try put_compact(&w, 1); // pq outputs
            w.int(u64, miner_value) catch return error.NoSpace;
            w.int(u8, v7.pq_format_0) catch return error.NoSpace;
            w.int(u8, v7.pq_scheme_bonsai) catch return error.NoSpace;
            w.put(&commit) catch return error.NoSpace;
        },
    }
    assert(w.pos > 0 and w.pos <= dst.len);
    return dst[0..w.pos];
}

fn encode_v7_coinbase_payload(
    height: u32,
    total_subsidy: u64,
    deferred_deposit: u64,
    fdldf_deposit: u64,
    tag: u64,
    dst: []u8,
) Error![]const u8 {
    var w = c.Writer{ .bytes = dst };
    w.int(u32, height) catch return error.NoSpace;
    w.int(u64, total_subsidy) catch return error.NoSpace;
    const lb_count: u32 = @as(u32, @intFromBool(deferred_deposit > 0)) +
        @as(u32, @intFromBool(fdldf_deposit > 0));
    try put_compact(&w, lb_count);
    if (deferred_deposit > 0) {
        try put_compact(&w, v7.lockbox_deferred);
        w.int(u64, deferred_deposit) catch return error.NoSpace;
    }
    if (fdldf_deposit > 0) {
        try put_compact(&w, v7.lockbox_fdldf);
        w.int(u64, fdldf_deposit) catch return error.NoSpace;
    }
    var tag_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &tag_bytes, tag, .little);
    try put_compact(&w, tag_bytes.len);
    w.put(&tag_bytes) catch return error.NoSpace;
    try put_compact(&w, 0); // signals
    assert(w.pos > 0 and w.pos <= dst.len);
    return dst[0..w.pos];
}

fn put_v7_delta(w: *c.Writer, bundle_id: u32, value: i64) Error!void {
    assert(value != 0);
    try put_compact(w, bundle_id);
    try put_compact(w, 0);
    w.int(i64, value) catch return error.NoSpace;
    assert(w.pos <= w.bytes.len);
}

fn put_v7_bundle(w: *c.Writer, bundle_id: u32, payload: []const u8) Error!void {
    assert(payload.len > 0);
    try put_compact(w, bundle_id);
    try put_compact(w, 0);
    try put_compact(w, payload.len);
    w.put(payload) catch return error.NoSpace;
    assert(w.pos <= w.bytes.len);
}

fn encode_v7_coinbase(
    ctx: BlockCtx,
    payout: Payout,
    fees: u64,
    parent_reserve: ?funding.ReserveState,
    tag: u64,
    work: *Workspace,
) Error!CoinbaseInfo {
    const reward = try nu8_funding.split(ctx.fnet, ctx.height, parent_reserve);
    const fee_part = try funding.subsidy.fee_split(ctx.fnet, ctx.height, fees);
    const miner_value = std.math.add(u64, reward.base.miner, fee_part.miner) catch
        return error.Overflow;
    const total_lockbox = reward.base.deferred_deposit + reward.fdldf_deposit;
    const cb_delta: i64 = @intCast(
        @as(i128, reward.base.total_subsidy) -
            @as(i128, total_lockbox) -
            @as(i128, fee_part.nsm_removed),
    );
    var t_buf: [128]u8 = undefined;
    var cb_buf: [128]u8 = undefined;
    const t_payload = if (miner_value > 0)
        try encode_v7_transparent_payload(payout, miner_value, &t_buf)
    else
        &[_]u8{};
    const cb_payload = try encode_v7_coinbase_payload(
        ctx.height,
        reward.base.total_subsidy,
        reward.base.deferred_deposit,
        reward.fdldf_deposit,
        tag,
        &cb_buf,
    );

    var w = c.Writer{ .bytes = &work.coinbase_buf };
    w.int(u32, v7.header_word) catch return error.NoSpace;
    w.int(u32, v7.version_group_id) catch return error.NoSpace;
    w.int(u32, v7.nu8_branch_id) catch return error.NoSpace;
    w.int(u32, ctx.height) catch return error.NoSpace;
    const dcount: u32 = @as(u32, @intFromBool(miner_value > 0)) +
        @as(u32, @intFromBool(cb_delta != 0)) +
        @as(u32, @intFromBool(fees > 0));
    try put_compact(&w, dcount);
    if (miner_value > 0) {
        try put_v7_delta(&w, v7.bundle_transparent, -@as(i64, @intCast(miner_value)));
    }
    if (cb_delta != 0) try put_v7_delta(&w, v7.bundle_coinbase, cb_delta);
    if (fees > 0) try put_v7_delta(&w, v7.bundle_fee, @intCast(fees));
    try put_compact(&w, @as(u32, @intFromBool(miner_value > 0)) + 1);
    if (miner_value > 0) try put_v7_bundle(&w, v7.bundle_transparent, t_payload);
    try put_v7_bundle(&w, v7.bundle_coinbase, cb_payload);
    try put_compact(&w, 0); // auth bundles

    const bytes = work.coinbase_buf[0..w.pos];
    const ltx = try v7_bridge.LedgerTx.decode(bytes);
    const ids = ltx.ids();
    const cb_ops = try block_tx.v7_legacy_sigops(&ltx.v7.view);
    assert(bytes.len == w.pos);
    return .{ .bytes = bytes, .txid = ids.txid, .auth_digest = ids.auth, .sigop_cost = cb_ops };
}

fn encode_coinbase(
    ctx: BlockCtx,
    payout: Payout,
    fees: u64,
    parent_reserve: ?funding.ReserveState,
    tag: u64,
    work: *Workspace,
) Error!CoinbaseInfo {
    assert(ctx.height > 0);
    if (ctx.active.at_least(.nu8)) {
        return encode_v7_coinbase(ctx, payout, fees, parent_reserve, tag, work);
    }
    return encode_legacy_coinbase(ctx, payout, fees, parent_reserve, tag, work);
}

fn select_mempool(
    ctx: BlockCtx,
    probe_cb_len: usize,
    probe_cb_sigops: u32,
    pending: *const txpool.Pool,
    confirmed: ?*const idx.Index,
    work: *Workspace,
    max_dst: usize,
) Error!u64 {
    assert(probe_cb_len > 0);
    work.selected_len = 0;
    const ordered = try pending.ordered_txids(&work.txids);
    const limit = @min(max_dst, c.max_block);
    var total_size: u64 = header_size + 5 + @max(probe_cb_len, max_coinbase_bytes);
    var total_json: u64 = 4096 + @max(probe_cb_len, max_coinbase_bytes) * 2;
    var total_sigops: u32 = probe_cb_sigops;
    var total_fees: u64 = 0;
    var unpaid_actions: u32 = 0;
    var shielded = rules.Budget{};
    const active_policy = policy.policy_for(ctx.network, ctx.height);

    for (ordered) |txid| {
        const entry = pending.get(txid) orelse continue;
        const json_cost = @as(u64, entry.raw.len) * 2 + tx_json_overhead_bytes;
        if (total_json + json_cost > max_template_json_bytes) continue;
        if (!parents_selected(pending, txid, work.selected[0..work.selected_len])) continue;
        const next_fees = std.math.add(u64, total_fees, entry.fee) catch continue;
        if (next_fees > funding.subsidy.max_money) continue;
        const rep = policy.assess_counts(
            .{ .tx_size = @intCast(entry.raw.len) },
            entry.fee,
            false,
            active_policy,
        ) catch continue;
        if (unpaid_actions + rep.unpaid_actions > active_policy.unpaid_action_limit) continue;
        var next_shielded = shielded;
        const tx_ops = tx_eligible(
            ctx,
            entry,
            pending,
            confirmed,
            &next_shielded,
            total_sigops,
            total_size,
            limit,
        ) orelse continue;
        shielded = next_shielded;
        unpaid_actions += rep.unpaid_actions;
        work.selected[work.selected_len] = txid;
        work.selected_len += 1;
        total_size += entry.raw.len;
        total_json += json_cost;
        total_sigops += tx_ops;
        total_fees = next_fees;
    }
    assert(work.selected_len <= max_txs);
    assert(total_json <= max_template_json_bytes);
    return total_fees;
}

fn parents_selected(
    pending: *const txpool.Pool,
    txid: c.Hash,
    selected: []const c.Hash,
) bool {
    var parent_buf: [64]c.Hash = undefined;
    const parents = pending.parents(txid, &parent_buf) catch return false;
    assert(parents.len <= parent_buf.len);
    for (parents) |parent_id| {
        var found = false;
        for (selected) |sel| {
            if (std.mem.eql(u8, &sel, &parent_id)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn lookup_output_script(
    prev_hash: c.Hash,
    prev_index: u32,
    pending: *const txpool.Pool,
    confirmed: ?*const idx.Index,
) ?[]const u8 {
    if (confirmed) |index| {
        const key = idx.outpoint(prev_hash, prev_index);
        if (index.lookup(key, false)) |coin| {
            assert(coin.amount >= 0);
            return coin.script;
        } else |_| {}
    }
    const parent = pending.get(prev_hash) orelse return null;
    const ltx = v7_bridge.LedgerTx.decode(parent.raw) catch return null;
    const outputs = switch (ltx) {
        .legacy => |*t| if (prev_index >= t.output_count) return null else t.outputs,
        .v7 => |*t| if (prev_index >= t.view.transparent.output_count)
            return null
        else
            t.view.transparent.outputs,
    };
    var reader = c.Reader.init(outputs) catch return null;
    for (0..prev_index + 1) |i| {
        const out = tx.Output.read(&reader) catch return null;
        if (i == prev_index) {
            assert(out.script.len <= c.max_block);
            return out.script;
        }
    }
    return null;
}

fn legacy_p2sh_sigops(
    t: *const tx.Tx,
    pending: *const txpool.Pool,
    confirmed: ?*const idx.Index,
) ?u32 {
    if (t.input_count == 0 or t.is_coinbase()) return 0;
    var total: u32 = 0;
    var reader = c.Reader.init(t.inputs) catch return null;
    for (0..t.input_count) |_| {
        const inp = tx.Input.read(&reader) catch return null;
        const lock = lookup_output_script(inp.prev.hash, inp.prev.index, pending, confirmed) orelse
            return null;
        const n = sigops.p2sh(inp.script, lock) catch return null;
        total = sigops.checked_add(total, n) catch return null;
    }
    assert(reader.left() == 0);
    assert(total <= sigops.max_block * 2);
    return total;
}

fn v7_p2sh_sigops(
    t: *const v7_bridge.V7Tx,
    pending: *const txpool.Pool,
    confirmed: ?*const idx.Index,
) ?u32 {
    if (t.view.transparent.input_count == 0) return 0;
    var total: u32 = 0;
    var iter = t.legacy_input_iter() catch return null;
    var seen: u32 = 0;
    while (iter.next() catch return null) |inp| : (seen += 1) {
        const lock = lookup_output_script(inp.prev.hash, inp.prev.index, pending, confirmed) orelse
            return null;
        const n = sigops.p2sh(inp.script_sig, lock) catch return null;
        total = sigops.checked_add(total, n) catch return null;
    }
    assert(seen == t.view.transparent.input_count);
    assert(total <= sigops.max_block * 2);
    return total;
}

fn tx_eligible(
    ctx: BlockCtx,
    entry: txpool.EntryView,
    pending: *const txpool.Pool,
    confirmed: ?*const idx.Index,
    budget: *rules.Budget,
    total_sigops: u32,
    total_size: u64,
    limit: usize,
) ?u32 {
    if (total_size + entry.raw.len > limit) return null;
    const ltx = v7_bridge.LedgerTx.decode(entry.raw) catch return null;
    var tx_ops: u32 = 0;
    switch (ltx) {
        .legacy => |*t| {
            if (!ctx.active.permits(t.version)) return null;
            if (ctx.active.at_least(.sapling) and !ctx.active.at_least(.heartwood) and
                t.sapling.output_count > 0)
            {
                return null;
            }
            const base_ops = sigops.legacy(t) catch return null;
            const p2sh_ops = legacy_p2sh_sigops(t, pending, confirmed) orelse return null;
            tx_ops = sigops.checked_add(base_ops, p2sh_ops) catch return null;
            if (total_sigops + tx_ops > sigops.max_block) return null;
            rules.transaction_rules(t, ctx.active, ctx.height, ctx.time, false) catch return null;
            var next_budget = budget.*;
            next_budget.charge(t, ctx.active) catch return null;
            budget.* = next_budget;
        },
        .v7 => |*t| {
            if (!ctx.active.permits(v7.tx_version)) return null;
            v7.check_nu8(&t.view) catch return null;
            v7.check_block_context(&t.view, ctx.height, ctx.time, false) catch return null;
            const leg_ops = block_tx.v7_legacy_sigops(&t.view) catch return null;
            const pq_ops = block_tx.v7_pq_sigops(&t.view) catch return null;
            const p2sh_ops = v7_p2sh_sigops(t, pending, confirmed) orelse return null;
            const base_ops = sigops.checked_add(leg_ops, pq_ops) catch return null;
            tx_ops = sigops.checked_add(base_ops, p2sh_ops) catch return null;
            if (total_sigops + tx_ops > sigops.max_block) return null;
            const s = t.view.sapling.spend_count + t.view.sapling.output_count;
            const o = t.view.orchard.count;
            const i = t.view.ironwood.count;
            if (budget.sapling + s > 300) return null;
            if (budget.sapling + s + budget.orchard + o + budget.ironwood + i >
                rules.nu7_action_limit)
            {
                return null;
            }
            budget.sapling += s;
            budget.orchard += o;
            budget.ironwood += i;
        },
    }
    assert(total_size + entry.raw.len <= limit);
    assert(total_sigops + tx_ops <= sigops.max_block);
    return tx_ops;
}

fn compute_commitment(
    parent: *const ledger.State,
    active: rules.Epoch,
    auth_root: c.Hash,
) c.Hash {
    assert(parent.chain.network != .regtest);
    if (active.at_least(.nu5)) {
        const hist_root = parent.tree.root() orelse c.zero;
        return c.digest("ZcashBlockCommit", .{ &hist_root, &auth_root, &c.zero });
    }
    if (active.at_least(.heartwood)) {
        return parent.tree.root() orelse c.zero;
    }
    if (active.at_least(.sapling)) {
        return parent.notes.roots[0];
    }
    return c.zero;
}

fn assemble_block(
    parent: *const ledger.State,
    ctx: BlockCtx,
    nonce: [32]u8,
    pending: ?*const txpool.Pool,
    cb: CoinbaseInfo,
    work: *Workspace,
    dst: []u8,
) Error![]const u8 {
    const count: u32 = 1 + work.selected_len;
    const selected: []const c.Hash = work.selected[0..work.selected_len];
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    tx_tree.push(cb.txid) catch return error.NoSpace;
    auth_tree.push(cb.auth_digest) catch return error.NoSpace;
    for (selected) |txid| {
        const entry = pending.?.get(txid) orelse return error.InvalidTransaction;
        tx_tree.push(entry.ids.txid) catch return error.NoSpace;
        auth_tree.push(entry.ids.auth) catch return error.NoSpace;
    }
    const merkle_root = tx_tree.root();
    const auth_root = if (ctx.active.at_least(.nu5)) auth_tree.root() else c.zero;
    const commitment = compute_commitment(parent, ctx.active, auth_root);

    var w = c.Writer{ .bytes = dst };
    w.int(u32, 4) catch return error.NoSpace;
    w.put(&parent.chain.tip) catch return error.NoSpace;
    w.put(&merkle_root) catch return error.NoSpace;
    w.put(&commitment) catch return error.NoSpace;
    w.int(u32, ctx.time) catch return error.NoSpace;
    w.int(u32, ctx.bits) catch return error.NoSpace;
    w.put(&nonce) catch return error.NoSpace;
    w.put(&.{ 0xfd, 0x40, 0x05 }) catch return error.NoSpace;
    if (w.bytes.len - w.pos < pow.solution_bytes) return error.NoSpace;
    @memset(w.bytes[w.pos..][0..pow.solution_bytes], 0);
    w.pos += pow.solution_bytes;
    assert(w.pos == header_size);

    try put_compact(&w, count);
    w.put(cb.bytes) catch return error.NoSpace;
    for (selected) |txid| {
        const entry = pending.?.get(txid) orelse return error.InvalidTransaction;
        w.put(entry.raw) catch return error.NoSpace;
    }
    assert(w.pos >= header_size + 1 + cb.bytes.len);
    assert(w.pos <= c.max_block);
    return dst[0..w.pos];
}

/// Builds a public Testnet or Mainnet block candidate (1487B header + coinbase + mempool txs).
pub fn candidate(
    parent: *const ledger.State,
    payout: Payout,
    now: u32,
    tag: u64,
    nonce: [32]u8,
    pending: ?*const txpool.Pool,
    confirmed: ?*const idx.Index,
    work: *Workspace,
    dst: []u8,
) Error![]const u8 {
    const ctx = try prepare_context(parent, now);
    const probe = try encode_coinbase(ctx, payout, 0, parent.reserve, tag, work);
    const cb_sigops: u32 = switch (payout) {
        .legacy => @max(probe.sigop_cost, 1),
        .pq => probe.sigop_cost,
    };
    const fees: u64 = if (pending) |pool|
        try select_mempool(ctx, probe.bytes.len, cb_sigops, pool, confirmed, work, dst.len)
    else blk: {
        work.selected_len = 0;
        break :blk 0;
    };
    const final_cb = if (fees > 0)
        try encode_coinbase(ctx, payout, fees, parent.reserve, tag, work)
    else
        probe;
    const raw = try assemble_block(parent, ctx, nonce, pending, final_cb, work, dst);
    assert(raw.len >= header_size + 1 + final_cb.bytes.len);
    assert(raw.len <= dst.len);
    return raw;
}

test "node/mining: parse_payout validates Testnet/Mainnet Base58 and ZIP 273 PQ locks" {
    const testing = std.testing;
    const t2 = try parse_payout(.testnet, "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", null);
    try testing.expect(t2 == .legacy and t2.legacy.len == 23);
    const t3 = try parse_payout(.mainnet, "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd", null);
    try testing.expect(t3 == .legacy and t3.legacy.len == 23);
    // Cross-network address rejected fail-closed.
    try testing.expectError(
        error.InvalidPayout,
        parse_payout(.testnet, "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd", null),
    );
    try testing.expectError(
        error.PublicNetworkOnly,
        parse_payout(.regtest, "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", null),
    );
    const pq64 = try parse_payout(.testnet, null, "ab" ** 32);
    try testing.expect(pq64 == .pq and pq64.pq[0] == 0xab);
    const pq68 = try parse_payout(.mainnet, null, "0001" ++ ("cd" ** 32));
    try testing.expect(pq68 == .pq and pq68.pq[0] == 0xcd);
    try testing.expectError(
        error.InvalidPayout,
        parse_payout(.testnet, null, "0002" ++ ("cd" ** 32)),
    );
    try testing.expectError(
        error.InvalidPayout,
        parse_payout(.testnet, "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", "ab" ** 32),
    );
}

test "node/mining: Testnet NU8 (legacy & PQ) and Mainnet NU8 ZIP 1018 FDLDF coinbases" {
    const testing = std.testing;
    const work = try testing.allocator.create(Workspace);
    defer testing.allocator.destroy(work);

    const t_payout = try parse_payout(.testnet, "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", null);
    const t_pq = try parse_payout(.testnet, null, "11" ** 32);
    const t_ctx: BlockCtx = .{
        .network = .testnet,
        .fnet = .testnet,
        .height = 4_726_000,
        .active = .nu8,
        .time = 1_800_000_000,
        .bits = difficulty.pow_limit_bits(.testnet),
    };
    const t_res = funding.ReserveState.seed(.testnet);
    for ([_]Payout{ t_payout, t_pq }) |pay| {
        const cb = try encode_coinbase(t_ctx, pay, 10_000, t_res, 42, work);
        const ltx = try v7_bridge.LedgerTx.decode(cb.bytes);
        const sp = try nu8_funding.validate_coinbase(
            .testnet,
            t_ctx.height,
            &ltx,
            10_000,
            0,
            t_res,
        );
        try testing.expectEqual(@as(u64, 26_041_666), sp.base.miner);
        try testing.expectEqual(@as(u64, 0), sp.fdldf_deposit);
    }

    // Mainnet NU8 (3,685,000): ZIP 1018 splits 8% Major Grants -> FDLDF lockbox.
    const m_pq = try parse_payout(.mainnet, null, "22" ** 32);
    const m_ctx: BlockCtx = .{
        .network = .mainnet,
        .fnet = .mainnet,
        .height = 3_685_000,
        .active = .nu8,
        .time = 1_800_000_000,
        .bits = difficulty.pow_limit_bits(.mainnet),
    };
    const m_res = funding.ReserveState.seed(.mainnet);
    const m_cb = try encode_coinbase(m_ctx, m_pq, 10_000, m_res, 99, work);
    const m_ltx = try v7_bridge.LedgerTx.decode(m_cb.bytes);
    const m_sp = try nu8_funding.validate_coinbase(
        .mainnet,
        m_ctx.height,
        &m_ltx,
        10_000,
        0,
        m_res,
    );
    try testing.expectEqual(@as(u64, 41_666_668), m_sp.base.miner);
    try testing.expectEqual(@as(u64, 6_249_999), m_sp.base.deferred_deposit);
    try testing.expectEqual(@as(u64, 4_166_666), m_sp.fdldf_deposit);
}

test "node/mining: end-to-end Testnet block 1 candidate -> Equihash(200,9) -> Trial accept" {
    const testing = std.testing;
    const host = @import("host.zig");
    const journal = @import("../storage/root.zig").journal;
    const equihash = @import("../consensus/root.zig").equihash_solver;

    const mem = try testing.allocator.create(host.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const work = try testing.allocator.create(Workspace);
    defer testing.allocator.destroy(work);
    const ws = try testing.allocator.create(equihash.Workspace);
    defer testing.allocator.destroy(ws);
    const raw_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(raw_buf);

    const vol = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(vol);
    const stab = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(stab);
    var disk = journal.FaultStore.init(vol, stab);
    var trial: host.Trial = undefined;
    const id: journal.JournalId = "testnet-mine-001".*;
    try trial.open(mem, &disk, .testnet, id, std.math.maxInt(u32));

    const payout = try parse_payout(.testnet, "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", null);
    const now: u32 = trial.head.chain.samples[0].time + 150;
    const raw = try candidate(
        &trial.head,
        payout,
        now,
        7,
        [_]u8{0} ** 32,
        null,
        &trial.index,
        work,
        raw_buf,
    );
    const bits = std.mem.readInt(u32, raw[104..108], .little);
    const target = try pow.decode_target(bits);
    const res = equihash.mine_header(ws, raw_buf[0..equihash.header_bytes], target, 128, null);
    try testing.expect(res.found);
    try testing.expectEqual(@as(u32, 0), trial.head.chain.height);
    _ = try trial.accept(raw, now);
    try testing.expectEqual(@as(u32, 1), trial.head.chain.height);
}
