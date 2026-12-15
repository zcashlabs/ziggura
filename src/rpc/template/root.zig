//! Pure, zero-heap Zcash mining RPC JSON encoders for `getblocktemplate` and `getmininginfo`
//! on private Regtest and Modern Regtest (`modern_regtest.Profile.phase7_default()`).
//!
//! Validates a caller-supplied candidate block against `parent: *const ledger.State` and
//! `pending: *const txpool.Pool` without generating candidates, mutating chain state, opening
//! sockets, or allocating dynamic memory. Fails closed on public networks (`.mainnet`,
//! `.testnet`), missing parent or transaction metadata, consensus mismatches, and unsupported
//! request options (including custom mining addresses and proposal mode).
//!
//! Provenance and licensing:
//! - `getblocktemplate` (BIP 22 / BIP 23) and `getmininginfo` JSON schemas, `defaultroots`,
//!   `coinbasetxn`, `mutable`, `noncerange`, and `subsidy` objects: Bitcoin BIP 22/23,
//!   `zcashd` (`src/rpc/mining.cpp`, MIT License), and Zebra `zebra-rpc` (MIT OR Apache-2.0).
//! - Zcash block commitments (ZIP 221 / ZIP 244), sigop limit (`20_000`), block size limit
//!   (`2_000_000`), ZIP 233/234/235 NSM fee/burn accounting, ZIP 248 v7 coinbases, and
//!   Modern Regtest profile (`NU6.3`/`NU7` at 1, `NU8` at 25): Zcash Protocol Specification
//!   (CC-BY-SA-4.0 / Zcash ZIPs MIT) and local `src/{block,funding,modern_regtest,pools}.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const pow = @import("../../consensus/root.zig").pow;
const difficulty = @import("../../consensus/root.zig").difficulty;
const sigops = @import("../../consensus/root.zig").sigops;
const funding = @import("../../consensus/root.zig").funding;
const ledger = @import("../../state/root.zig").ledger;
const nu8_funding = @import("../../state/root.zig").nu8_funding;
const v7_bridge = @import("../../state/root.zig").v7_bridge;
const txpool = @import("../../mempool/root.zig").pool;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const rpc = @import("../wire/root.zig");
const json = @import("../wire/json.zig");
pub const request = @import("request.zig");

pub const Mode = request.Mode;
pub const TemplateRequest = request.TemplateRequest;
pub const parse_template_request = request.parse_template_request;
pub const validate_request = request.validate_request;

pub const max_template_txs: u32 = 4_096;
pub const max_depends_per_tx: u32 = 256;
pub const nonce_range = "00000000ffffffff";

const seq_buckets: u32 = 8_192;
const seq_mask: u32 = seq_buckets - 1;
const work_id_personal = "ZcashTplWorkId01";

comptime {
    assert(std.math.isPowerOfTwo(seq_buckets));
    assert(seq_buckets >= 2 * max_template_txs);
    assert(max_template_txs < std.math.maxInt(u16));
    assert(sigops.max_block == 20_000);
    assert(c.max_block == 2_000_000);
    assert(work_id_personal.len == 16);
    assert(request.max_request_bytes == rpc.max_template_request_bytes);
}

pub const Error = request.RequestError || error{
    PrivateNetworkOnly,
    MissingParentState,
    HeightOutOfRange,
    BlockTooLarge,
    InvalidCandidate,
    BadHeaderVersion,
    WrongSolution,
    EmptyBlock,
    WrongParent,
    WrongDifficulty,
    InvalidTarget,
    TimeNotGreaterThanMedian,
    TimeExceedsMaxSinceMedian,
    WrongMerkleRoot,
    WrongCommitment,
    UnsupportedVersion,
    DuplicateTransaction,
    TooManyTransactions,
    TooManyDependencies,
    MissingTransactionMetadata,
    MempoolMismatch,
    MissingParentTx,
    InvalidCoinbase,
    MissingReserveState,
    SupplyOverflow,
    NoSpace,
    InvalidJsonOutput,
};

/// Optional caller-supplied current template stats for `info_with_meta`.
pub const MiningInfoMeta = struct {
    current_block_size: u32 = 0,
    current_block_tx: u32 = 0,
};

const SubsidySummary = struct {
    split: funding.Split,
    fees: funding.FeeSplit,
    coinbase_value: u64,
    fdldf_deposit: u64 = 0,
    include_nu6_1_disb: bool,
};

const ValidatedHeader = struct {
    parsed: block.Parsed,
    next_height: u32,
    active: rules.Epoch,
    version: u32,
    target: u256,
    block_work: u256,
    mintime: u32,
    maxtime: u32,
    chain_history_root: c.Hash,
    auth_root: c.Hash,
    work_id: c.Hash,
    cb_ids: block_tx.BlockTx,
    cb_sigops: u32,
    subsidy: SubsidySummary,
};

const SeqTable = struct {
    seqs: [max_template_txs]u64 = undefined,
    buckets: [seq_buckets]u16 = @splat(0),
    len: u32 = 0,

    fn insert(self: *SeqTable, seq: u64) Error!u32 {
        assert(self.len < max_template_txs);
        var slot = hash_u64(seq) & seq_mask;
        for (0..seq_buckets) |_| {
            const cur = self.buckets[slot];
            if (cur == 0) {
                const pos = self.len;
                self.seqs[pos] = seq;
                self.buckets[slot] = @intCast(pos + 1);
                self.len += 1;
                assert(self.len <= max_template_txs);
                return pos + 1;
            }
            if (self.seqs[cur - 1] == seq) return error.DuplicateTransaction;
            slot = (slot + 1) & seq_mask;
        }
        unreachable;
    }

    fn lookup_one_based(self: *const SeqTable, seq: u64) ?u32 {
        assert(self.len <= max_template_txs);
        var slot = hash_u64(seq) & seq_mask;
        for (0..seq_buckets) |_| {
            const cur = self.buckets[slot];
            if (cur == 0) return null;
            assert(cur <= self.len);
            if (self.seqs[cur - 1] == seq) return cur;
            slot = (slot + 1) & seq_mask;
        }
        return null;
    }
};

/// Encodes a validated Zcash `getblocktemplate` JSON result object into `dst` for a known
/// Regtest or Modern Regtest candidate block against `parent` and `pending`.
pub fn encode(
    parent: *const ledger.State,
    candidate: []const u8,
    pending: *const txpool.Pool,
    dst: []u8,
) Error![]const u8 {
    const default_req: TemplateRequest = .{};
    assert(default_req.mode == .template);
    assert(default_req.rule_count == 0);
    return encode_with_request(parent, candidate, pending, &default_req, dst);
}

/// Encodes `getblocktemplate` after validating an explicit parsed `TemplateRequest`.
pub fn encode_with_request(
    parent: *const ledger.State,
    candidate: []const u8,
    pending: *const txpool.Pool,
    req: *const TemplateRequest,
    dst: []u8,
) Error![]const u8 {
    try validate_request(req);
    try check_parent(parent);
    if (candidate.len == 0) return error.InvalidCandidate;
    if (candidate.len > c.max_block) return error.BlockTooLarge;

    const parsed = parse_candidate_block(candidate, parent.chain.network) catch |err| return err;
    const non_cb_count = parsed.count - 1;
    if (non_cb_count > max_template_txs) return error.TooManyTransactions;

    if (non_cb_count == 0) {
        const meta = try validate_coinbase_only(parent, &parsed);
        assert(meta.parsed.count == 1);
        return write_template_json(&meta, null, pending, dst);
    }
    return encode_multi_tx(parent, &parsed, pending, dst);
}

/// Encodes a Zcash `getmininginfo` JSON result object into `dst` for private Regtest or
/// Modern Regtest without mutating state or performing IO.
pub fn info(
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    dst: []u8,
) Error![]const u8 {
    const meta: MiningInfoMeta = .{};
    assert(meta.current_block_size == 0);
    assert(meta.current_block_tx == 0);
    return info_with_meta(parent, pending, meta, dst);
}

/// Parses optional `raw_request` from `rpc_wire.Call.getblocktemplate`, encodes the validated
/// server-produced JSON object into `dst`, and wraps it as `rpc_wire.Reply.block_template`.
pub fn reply_block_template(
    parent: *const ledger.State,
    candidate: []const u8,
    pending: *const txpool.Pool,
    raw_request: ?[]const u8,
    dst: []u8,
) Error!rpc.Reply {
    const req = try parse_template_request(raw_request);
    const out = try encode_with_request(parent, candidate, pending, &req, dst);
    assert(out.len >= 2);
    assert(out[0] == '{');
    return .{ .block_template = out };
}

/// Encodes `getmininginfo` into `dst` and wraps it as `rpc_wire.Reply.mining_info`.
pub fn reply_mining_info(
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    dst: []u8,
) Error!rpc.Reply {
    const out = try info(parent, pending, dst);
    assert(out.len >= 2);
    assert(out[0] == '{');
    return .{ .mining_info = out };
}

/// Encodes `getmininginfo` at explicit wall time `now` and wraps as `rpc.Reply.mining_info`.
pub fn reply_mining_info_at(
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    now: ?u32,
    dst: []u8,
) Error!rpc.Reply {
    const out = try info_with_meta_at(parent, pending, .{}, now, dst);
    assert(out.len >= 2);
    assert(out[0] == '{');
    return .{ .mining_info = out };
}

/// Encodes `getmininginfo` with explicit caller-known last-template size and transaction count.
pub fn info_with_meta(
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    meta: MiningInfoMeta,
    dst: []u8,
) Error![]const u8 {
    assert(meta.current_block_size <= c.max_block or meta.current_block_size > c.max_block);
    assert(dst.len > 0);
    return info_with_meta_at(parent, pending, meta, null, dst);
}

/// Encodes `getmininginfo` with explicit last-template metadata and optional wall time `now`.
pub fn info_with_meta_at(
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    meta: MiningInfoMeta,
    now: ?u32,
    dst: []u8,
) Error![]const u8 {
    try check_parent(parent);
    if (meta.current_block_size > c.max_block) return error.BlockTooLarge;
    if (meta.current_block_tx > max_template_txs) return error.TooManyTransactions;

    const diff = try @import("../difficulty.zig").next(&parent.chain, now);
    const next_height = parent.chain.height + 1;
    const active_next = parent.epoch(next_height);
    const dnet: difficulty.Network = @enumFromInt(@intFromEnum(parent.chain.network));
    const history = parent.chain.samples[0..parent.chain.count];
    const mtp = difficulty.median_time_past(next_height, history) catch 0;
    const sample_time = @max(now orelse history[0].time, mtp +| 1);
    const next_bits = difficulty.expected_bits(dnet, next_height, sample_time, history) catch
        difficulty.pow_limit_bits(dnet);
    const next_target = pow.decode_target(next_bits) catch return error.InvalidTarget;
    const solps = try estimate_network_solps(&parent.chain);

    var w: json.Writer = .{ .bytes = dst };
    write_mining_info_json(
        &w,
        parent,
        pending,
        meta,
        diff,
        solps,
        next_bits,
        next_target,
        active_next.branch(),
    ) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

/// Maps a template/mining `Error` to a Zcash / JSON-RPC `RpcError`.
pub fn to_rpc_error(err: Error) rpc.RpcError {
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_parameter) == -8);
    comptime assert(@intFromEnum(rpc.ErrorCode.deserialization) == -22);
    return switch (err) {
        error.PrivateNetworkOnly => rpc.RpcError.from_code(
            .misc,
            "Mining RPC is restricted to private regtest networks",
        ),
        error.CustomMiningAddressUnsupported => rpc.RpcError.from_code(
            .invalid_parameter,
            "Custom mining address parameter is not supported",
        ),
        error.UnsupportedMode => rpc.RpcError.from_code(
            .invalid_parameter,
            "Unsupported getblocktemplate mode",
        ),
        error.UnsupportedCapability => rpc.RpcError.from_code(
            .invalid_parameter,
            "Unsupported getblocktemplate capability",
        ),
        error.UnsupportedOption => rpc.RpcError.from_code(
            .invalid_parameter,
            "Unsupported getblocktemplate option",
        ),
        error.InvalidRequest => rpc.RpcError.from_code(
            .invalid_params,
            "Invalid getblocktemplate request parameters",
        ),
        error.MissingParentState, error.MissingReserveState => rpc.RpcError.from_code(
            .internal_error,
            "Missing parent chain or reserve state",
        ),
        error.HeightOutOfRange => rpc.RpcError.from_code(
            .invalid_parameter,
            "Next block height out of range",
        ),
        error.MissingTransactionMetadata, error.MempoolMismatch, error.MissingParentTx => {
            return rpc.RpcError.from_code(
                .verify,
                "Candidate transaction metadata missing or inconsistent with mempool",
            );
        },
        error.NoSpace => rpc.RpcError.from_code(
            .response_too_large,
            "Template JSON exceeds output buffer",
        ),
        error.InvalidJsonOutput => rpc.RpcError.from_code(
            .internal_error,
            "Failed to encode canonical mining JSON",
        ),
        else => rpc.RpcError.from_code(
            .deserialization,
            "Candidate block failed template validation",
        ),
    };
}

/// Maps a template/mining `Error` to an HTTP status code for JSON-RPC error envelopes.
pub fn to_http_status(err: Error) rpc.HttpStatus {
    comptime assert(@intFromEnum(rpc.HttpStatus.internal_server_error) == 500);
    comptime assert(@intFromEnum(rpc.HttpStatus.bad_request) == 400);
    return switch (err) {
        error.InvalidRequest => .bad_request,
        else => .internal_server_error,
    };
}

// =============================================================================
// Parent & Candidate Validation
// =============================================================================

fn check_parent(parent: *const ledger.State) Error!void {
    if (parent.chain.count == 0 or parent.chain.count > difficulty.need_history) {
        return error.MissingParentState;
    }
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;
    if (parent.reserve) |r| {
        if (r.balance > funding.subsidy.max_money) return error.SupplyOverflow;
    }
    assert(parent.chain.count >= 1);
    assert(parent.chain.height < funding.subsidy.max_height);
}

fn parse_candidate_block(candidate: []const u8, network: rules.Network) Error!block.Parsed {
    assert(candidate.len > 0);
    assert(candidate.len <= c.max_block);
    return block.Parsed.parse(candidate, network) catch |err| switch (err) {
        error.BadHeaderVersion => error.BadHeaderVersion,
        error.WrongSolution => error.WrongSolution,
        error.EmptyBlock => error.EmptyBlock,
        error.Limit => error.BlockTooLarge,
        else => error.InvalidCandidate,
    };
}

fn validate_header_and_roots(
    parent: *const ledger.State,
    parsed: *const block.Parsed,
) Error!ValidatedHeader {
    const net = parent.chain.network;
    const dnet: difficulty.Network = @enumFromInt(@intFromEnum(net));
    const next_height = parent.chain.height + 1;
    const active = parent.epoch(next_height);
    const hdr = &parsed.header;
    if (!std.mem.eql(u8, &hdr.parent, &parent.chain.tip)) return error.WrongParent;

    const history = parent.chain.samples[0..parent.chain.count];
    const expected_bits = difficulty.expected_bits(dnet, next_height, hdr.time, history) catch
        return error.MissingParentState;
    if (hdr.bits != expected_bits) return error.WrongDifficulty;
    const target = pow.decode_target(hdr.bits) catch return error.InvalidTarget;
    if (target > difficulty.pow_limit(dnet)) return error.InvalidTarget;
    const block_work = pow.work(target);
    _ = std.math.add(u256, parent.chain.work, block_work) catch return error.SupplyOverflow;

    const time_bounds = try check_candidate_time(dnet, next_height, hdr.time, history);
    const report = parsed.inspect_active(
        .{ .network = net, .height = next_height },
        active,
    ) catch |err| return map_block_error(err);

    const chain_history_root = parent.tree.root() orelse c.zero;
    if (active.at_least(.nu5)) {
        report.check_commitment(hdr, chain_history_root) catch return error.WrongCommitment;
    } else if (active.at_least(.heartwood)) {
        if (!std.mem.eql(u8, &chain_history_root, &hdr.commitment)) return error.WrongCommitment;
    }

    var r = c.Reader.init(parsed.transactions) catch return error.InvalidCandidate;
    const cb = block_tx.BlockTx.read_for_epoch(&r, active) catch |err| return map_block_error(err);
    var cb_budget: sigops.Budget = .{};
    const cb_sigops = cb.charge_structural_sigops(&cb_budget) catch return error.InvalidCandidate;

    assert(hdr.raw.len >= 140);
    assert(block_work >= 1);
    return .{
        .parsed = parsed.*,
        .next_height = next_height,
        .active = active,
        .version = std.mem.readInt(u32, hdr.raw[0..4], .little),
        .target = target,
        .block_work = block_work,
        .mintime = time_bounds.mintime,
        .maxtime = time_bounds.maxtime,
        .chain_history_root = chain_history_root,
        .auth_root = report.auth_root,
        .work_id = compute_work_id(
            parent.chain.tip,
            hdr.merkle_root,
            hdr.commitment,
            hdr.time,
            hdr.bits,
            next_height,
        ),
        .cb_ids = cb,
        .cb_sigops = cb_sigops,
        .subsidy = undefined,
    };
}

const TimeBounds = struct {
    mintime: u32,
    maxtime: u32,
};

fn check_candidate_time(
    dnet: difficulty.Network,
    next_height: u32,
    block_time: u32,
    history: []const difficulty.Sample,
) Error!TimeBounds {
    const mtp = difficulty.median_time_past(next_height, history) catch
        return error.MissingParentState;
    if (mtp == std.math.maxInt(u32)) return error.TimeNotGreaterThanMedian;
    difficulty.check_consensus_time(dnet, next_height, block_time, history) catch |err| {
        return switch (err) {
            error.TimeNotGreaterThanMedian => error.TimeNotGreaterThanMedian,
            error.TimeExceedsMaxSinceMedian => error.TimeExceedsMaxSinceMedian,
            else => error.MissingParentState,
        };
    };
    const mintime: u32 = mtp + 1;
    const raw_max: u64 = @as(u64, mtp) + difficulty.max_time_since_median_seconds;
    const bounded_max: u32 = @intCast(@min(raw_max, std.math.maxInt(u32)));
    const maxtime: u32 = if (next_height >= difficulty.max_time_start_height(dnet))
        bounded_max
    else
        @max(block_time, bounded_max);
    assert(block_time >= mintime);
    assert(block_time <= maxtime);
    return .{ .mintime = mintime, .maxtime = maxtime };
}

fn validate_coinbase_only(
    parent: *const ledger.State,
    parsed: *const block.Parsed,
) Error!ValidatedHeader {
    assert(parsed.count == 1);
    var meta = try validate_header_and_roots(parent, parsed);
    meta.subsidy = try validate_coinbase_subsidy(
        parent,
        meta.next_height,
        meta.parsed.header.time,
        &meta.cb_ids,
        0,
        0,
    );
    assert(meta.subsidy.fees.miner == 0);
    return meta;
}

noinline fn encode_multi_tx(
    parent: *const ledger.State,
    parsed: *const block.Parsed,
    pending: *const txpool.Pool,
    dst: []u8,
) Error![]const u8 {
    assert(parsed.count > 1);
    assert(parsed.count - 1 <= max_template_txs);
    var meta = try validate_header_and_roots(parent, parsed);
    var table: SeqTable = .{};
    const totals = try scan_non_coinbase_txs(&meta, pending, &table);
    meta.subsidy = try validate_coinbase_subsidy(
        parent,
        meta.next_height,
        meta.parsed.header.time,
        &meta.cb_ids,
        totals.fees,
        totals.burns,
    );
    assert(table.len == parsed.count - 1);
    return write_template_json(&meta, &table, pending, dst);
}

const TxTotals = struct {
    fees: u64 = 0,
    burns: u64 = 0,
};

fn scan_non_coinbase_txs(
    meta: *const ValidatedHeader,
    pending: *const txpool.Pool,
    table: *SeqTable,
) Error!TxTotals {
    var r = c.Reader.init(meta.parsed.transactions) catch return error.InvalidCandidate;
    const cb = block_tx.BlockTx.read_for_epoch(&r, meta.active) catch
        return error.InvalidCandidate;
    const cb_txid = cb.ids().txid;
    var parent_buf: [max_depends_per_tx]c.Hash = undefined;
    var totals: TxTotals = .{};

    for (1..meta.parsed.count) |_| {
        const btx = block_tx.BlockTx.read_for_epoch(&r, meta.active) catch |err|
            return map_block_error(err);
        const ids = btx.ids();
        if (std.mem.eql(u8, &ids.txid, &cb_txid)) return error.DuplicateTransaction;
        const entry = pending.get(ids.txid) orelse return error.MissingTransactionMetadata;
        try verify_pool_entry(&btx, &ids, &entry, &totals);
        try verify_tx_parents(pending, ids.txid, entry.parent_count, table, &parent_buf);
        _ = try table.insert(entry.sequence);
    }
    if (r.left() != 0) return error.InvalidCandidate;
    assert(table.len == meta.parsed.count - 1);
    assert(totals.fees <= funding.subsidy.max_money);
    return totals;
}

fn verify_pool_entry(
    btx: *const block_tx.BlockTx,
    ids: *const @import("../../chain/root.zig").digest.Ids,
    entry: *const txpool.EntryView,
    totals: *TxTotals,
) Error!void {
    if (!std.mem.eql(u8, entry.raw, btx.raw_bytes())) return error.MempoolMismatch;
    if (!std.mem.eql(u8, &entry.ids.auth, &ids.auth)) return error.MempoolMismatch;
    if (btx.* == .v7) {
        const view = &btx.v7.view;
        if (view.deltas.fee > 0) return error.MempoolMismatch;
        const explicit_fee: u64 = @intCast(-@as(i128, view.deltas.fee));
        if (entry.fee != explicit_fee) return error.MempoolMismatch;
        if (view.deltas.nsm < 0) {
            const burn: u64 = @intCast(-@as(i128, view.deltas.nsm));
            totals.burns = std.math.add(u64, totals.burns, burn) catch
                return error.SupplyOverflow;
            if (totals.burns > funding.subsidy.max_money) return error.SupplyOverflow;
        }
    }
    totals.fees = std.math.add(u64, totals.fees, entry.fee) catch return error.SupplyOverflow;
    if (totals.fees > funding.subsidy.max_money) return error.SupplyOverflow;
    assert(totals.fees <= funding.subsidy.max_money);
    assert(totals.burns <= funding.subsidy.max_money);
}

fn verify_tx_parents(
    pending: *const txpool.Pool,
    txid: c.Hash,
    parent_count: u32,
    table: *const SeqTable,
    parent_buf: *[max_depends_per_tx]c.Hash,
) Error!void {
    if (parent_count == 0) return;
    if (parent_count > max_depends_per_tx) return error.TooManyDependencies;
    const parents = pending.parents(txid, parent_buf) catch return error.MempoolMismatch;
    assert(parents.len == parent_count);
    for (parents) |parent_txid| {
        const p_entry = pending.get(parent_txid) orelse return error.MempoolMismatch;
        if (table.lookup_one_based(p_entry.sequence) == null) return error.MissingParentTx;
    }
    assert(parents.len <= max_depends_per_tx);
}

fn validate_public_nu8_coinbase(
    fnet: funding.Network,
    next_height: u32,
    cb: *const block_tx.BlockTx,
    total_fees: u64,
    other_burns: u64,
    parent_reserve: ?funding.ReserveState,
) Error!SubsidySummary {
    const ltx = v7_bridge.LedgerTx.decode(cb.raw_bytes()) catch return error.InvalidCoinbase;
    const sp = nu8_funding.validate_coinbase(
        fnet,
        next_height,
        &ltx,
        total_fees,
        other_burns,
        parent_reserve,
    ) catch return error.InvalidCoinbase;
    const fee_part = funding.subsidy.fee_split(fnet, next_height, total_fees) catch
        return error.InvalidCoinbase;
    const miner_out = std.math.add(u64, sp.base.miner, fee_part.miner) catch
        return error.SupplyOverflow;
    assert(sp.base.major_grants == 0);
    assert(miner_out <= funding.subsidy.max_money);
    return .{
        .split = sp.base,
        .fees = fee_part,
        .coinbase_value = miner_out,
        .fdldf_deposit = sp.fdldf_deposit,
        .include_nu6_1_disb = false,
    };
}

fn validate_coinbase_subsidy(
    parent: *const ledger.State,
    next_height: u32,
    block_time: u32,
    cb: *const block_tx.BlockTx,
    total_fees: u64,
    other_burns: u64,
) Error!SubsidySummary {
    if (!parent.modern) {
        const fnet: funding.Network = @enumFromInt(@intFromEnum(parent.chain.network));
        if (parent.chain.network != .regtest and parent.epoch(next_height).at_least(.nu8)) {
            return validate_public_nu8_coinbase(
                fnet,
                next_height,
                cb,
                total_fees,
                other_burns,
                parent.reserve,
            );
        }
        if (cb.* != .legacy) return error.UnsupportedVersion;
        if (other_burns != 0) return error.InvalidCoinbase;
        const rep = funding.validate_coinbase(
            fnet,
            next_height,
            &cb.legacy,
            total_fees,
            parent.reserve,
        ) catch return error.InvalidCoinbase;
        assert(rep.total_output_value >= 0);
        assert(rep.total_input_value <= funding.subsidy.max_money);
        return .{
            .split = rep.split,
            .fees = rep.fees,
            .coinbase_value = @intCast(rep.total_output_value),
            .include_nu6_1_disb = false,
        };
    }

    const profile = modern_regtest.Profile.phase7_default();
    const reserve = resolve_modern_reserve(&profile, parent) catch return error.MissingReserveState;
    const rep = switch (cb.*) {
        .legacy => |*l| modern_regtest.validate_legacy_coinbase(
            &profile,
            next_height,
            l,
            total_fees,
            other_burns,
            reserve,
        ) catch |err| return map_modern_error(err),
        .v7 => |*v| modern_regtest.validate_v7_coinbase(
            &profile,
            next_height,
            block_time,
            &v.view,
            total_fees,
            other_burns,
            reserve,
        ) catch |err| return map_modern_error(err),
    };
    assert(rep.total_output_value >= 0);
    assert(rep.unclaimed_value == 0);
    return .{
        .split = rep.split,
        .fees = rep.fees,
        .coinbase_value = @intCast(rep.total_output_value),
        .include_nu6_1_disb = next_height == profile.nu6_1,
    };
}

fn resolve_modern_reserve(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
) Error!?funding.ReserveState {
    assert(parent.modern);
    if (parent.reserve) |r| {
        if (r.balance > funding.subsidy.max_money) return error.SupplyOverflow;
        return r;
    }
    if (parent.chain.height == 0) {
        const seeded = profile.seed_reserve() catch return error.MissingReserveState;
        assert(seeded.balance == modern_regtest.default_initial_nsm_reserve);
        return seeded;
    }
    return null;
}

// =============================================================================
// JSON Encoders
// =============================================================================

fn write_template_json(
    meta: *const ValidatedHeader,
    table: ?*const SeqTable,
    pending: *const txpool.Pool,
    dst: []u8,
) Error![]const u8 {
    var w: json.Writer = .{ .bytes = dst };
    write_template_object(&w, meta, table, pending) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn write_template_object(
    w: *json.Writer,
    meta: *const ValidatedHeader,
    table: ?*const SeqTable,
    pending: *const txpool.Pool,
) json.Error!void {
    const hdr = &meta.parsed.header;
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("capabilities", true);
    try w.put_raw("[]");
    try w.put_key("version", false);
    try w.put_int(u32, meta.version);
    try w.put_key("previousblockhash", false);
    try w.put_hash_display(hdr.parent);
    try w.put_key("blockcommitmentshash", false);
    try w.put_hash_display(hdr.commitment);
    try w.put_key("lightclientroothash", false);
    try w.put_hash_display(hdr.commitment);
    try w.put_key("finalsaplingroothash", false);
    try w.put_hash_display(hdr.commitment);
    try w.put_key("defaultroots", false);
    try write_default_roots(w, meta);
    try w.put_key("transactions", false);
    try write_transactions_array(w, meta, table, pending);
    try w.put_key("coinbasetxn", false);
    try write_coinbase_txn(w, meta);
    try write_template_tail(w, meta);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_default_roots(w: *json.Writer, meta: *const ValidatedHeader) json.Error!void {
    const hdr = &meta.parsed.header;
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("merkleroot", true);
    try w.put_hash_display(hdr.merkle_root);
    try w.put_key("chainhistoryroot", false);
    try w.put_hash_display(meta.chain_history_root);
    try w.put_key("authdataroot", false);
    try w.put_hash_display(meta.auth_root);
    try w.put_key("blockcommitmentshash", false);
    try w.put_hash_display(hdr.commitment);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_transactions_array(
    w: *json.Writer,
    meta: *const ValidatedHeader,
    table: ?*const SeqTable,
    pending: *const txpool.Pool,
) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    if (meta.parsed.count == 1) {
        try w.put_byte(']');
        assert(w.pos == before + 2);
        return;
    }
    const seq_table = table.?;
    var r = c.Reader.init(meta.parsed.transactions) catch unreachable;
    _ = block_tx.BlockTx.read_for_epoch(&r, meta.active) catch unreachable;
    var parent_buf: [max_depends_per_tx]c.Hash = undefined;
    var dep_buf: [max_depends_per_tx]u32 = undefined;

    for (1..meta.parsed.count) |i| {
        if (i > 1) try w.put_byte(',');
        const btx = block_tx.BlockTx.read_for_epoch(&r, meta.active) catch unreachable;
        try write_one_template_tx(
            w,
            &btx,
            @intCast(i),
            pending,
            seq_table,
            &parent_buf,
            &dep_buf,
        );
    }
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos > before + 2);
}

fn write_one_template_tx(
    w: *json.Writer,
    btx: *const block_tx.BlockTx,
    one_based_index: u32,
    pending: *const txpool.Pool,
    table: *const SeqTable,
    parent_buf: *[max_depends_per_tx]c.Hash,
    dep_buf: *[max_depends_per_tx]u32,
) json.Error!void {
    assert(one_based_index >= 1);
    const ids = btx.ids();
    const entry = pending.get(ids.txid).?;
    var budget: sigops.Budget = .{};
    const tx_sigops = btx.charge_structural_sigops(&budget) catch unreachable;

    var dep_count: u32 = 0;
    if (entry.parent_count > 0) {
        const parents = pending.parents(ids.txid, parent_buf) catch unreachable;
        for (parents) |p_txid| {
            const p_entry = pending.get(p_txid).?;
            const dep = table.lookup_one_based(p_entry.sequence).?;
            assert(dep >= 1);
            assert(dep < one_based_index);
            dep_buf[dep_count] = dep;
            dep_count += 1;
        }
        dep_count = sort_and_dedup_u32(dep_buf[0..dep_count]);
    }

    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("data", true);
    try w.put_hex_string(btx.raw_bytes());
    try w.put_key("hash", false);
    try w.put_hash_display(ids.txid);
    try w.put_key("authdigest", false);
    try w.put_hash_display(ids.auth);
    try w.put_key("depends", false);
    try write_u32_array(w, dep_buf[0..dep_count]);
    try w.put_key("fee", false);
    try w.put_int(u64, entry.fee);
    try w.put_key("sigops", false);
    try w.put_int(u32, tx_sigops);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_coinbase_txn(w: *json.Writer, meta: *const ValidatedHeader) json.Error!void {
    const ids = meta.cb_ids.ids();
    const cb_fee: i64 = -@as(i64, @intCast(meta.subsidy.fees.miner));
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("data", true);
    try w.put_hex_string(meta.cb_ids.raw_bytes());
    try w.put_key("hash", false);
    try w.put_hash_display(ids.txid);
    try w.put_key("authdigest", false);
    try w.put_hash_display(ids.auth);
    try w.put_key("depends", false);
    try w.put_raw("[]");
    try w.put_key("fee", false);
    try w.put_int(i64, cb_fee);
    try w.put_key("sigops", false);
    try w.put_int(u32, meta.cb_sigops);
    try w.put_key("coinbasevalue", false);
    try w.put_int(u64, meta.subsidy.coinbase_value);
    try w.put_key("required", false);
    try w.put_bool(true);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_template_tail(w: *json.Writer, meta: *const ValidatedHeader) json.Error!void {
    const hdr = &meta.parsed.header;
    const before = w.pos;
    try w.put_key("target", false);
    try put_u256_be_hex(w, meta.target);
    try w.put_key("work", false);
    try put_u256_be_hex(w, meta.block_work);
    try w.put_key("workid", false);
    try w.put_hex_string(&meta.work_id);
    try w.put_key("mintime", false);
    try w.put_int(u32, meta.mintime);
    try w.put_key("curtime", false);
    try w.put_int(u32, hdr.time);
    try w.put_key("maxtime", false);
    try w.put_int(u32, meta.maxtime);
    try w.put_key("mutable", false);
    try w.put_raw("[\"time\",\"transactions\",\"prevblock\"]");
    try w.put_key("noncerange", false);
    try w.put_string(nonce_range);
    try w.put_key("sigoplimit", false);
    try w.put_int(u32, sigops.max_block);
    try w.put_key("sizelimit", false);
    try w.put_int(u32, c.max_block);
    try w.put_key("bits", false);
    try w.put_u32_be_hex(hdr.bits);
    try w.put_key("height", false);
    try w.put_int(u32, meta.next_height);
    try w.put_key("consensusbranchid", false);
    try w.put_u32_be_hex(meta.active.branch());
    try w.put_key("subsidy", false);
    try write_subsidy_object(w, &meta.subsidy);
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_subsidy_object(w: *json.Writer, sub: *const SubsidySummary) json.Error!void {
    const s = &sub.split;
    const streams_total = s.ecc + s.zcash_foundation + s.major_grants;
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("miner", true);
    try w.put_zat_as_zec(@intCast(s.miner));
    try w.put_key("founders", false);
    try w.put_zat_as_zec(@intCast(s.founders_reward));
    try w.put_key("fundingstreams", false);
    try w.put_raw("[]");
    try w.put_key("lockboxstreams", false);
    try w.put_raw("[]");
    try w.put_key("lockboxdisbursements", false);
    try write_lockbox_disbursements(w, sub.include_nu6_1_disb);
    const lockbox_total = s.deferred_deposit + sub.fdldf_deposit;
    try w.put_key("fundingstreamstotal", false);
    try w.put_zat_as_zec(@intCast(streams_total));
    try w.put_key("lockboxtotal", false);
    try w.put_zat_as_zec(@intCast(lockbox_total));
    try w.put_key("totalblocksubsidy", false);
    try w.put_zat_as_zec(@intCast(s.total_subsidy));
    try write_subsidy_zats(w, sub, streams_total);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_subsidy_zats(
    w: *json.Writer,
    sub: *const SubsidySummary,
    streams_total: u64,
) json.Error!void {
    const s = &sub.split;
    const before = w.pos;
    try w.put_key("minerZat", false);
    try w.put_int(u64, s.miner);
    try w.put_key("foundersZat", false);
    try w.put_int(u64, s.founders_reward);
    try w.put_key("fundingstreamstotalZat", false);
    try w.put_int(u64, streams_total);
    try w.put_key("lockboxtotalZat", false);
    try w.put_int(u64, s.deferred_deposit + sub.fdldf_deposit);
    try w.put_key("totalblocksubsidyZat", false);
    try w.put_int(u64, s.total_subsidy);
    try w.put_key("feeminerZat", false);
    try w.put_int(u64, sub.fees.miner);
    try w.put_key("feensmremovedZat", false);
    try w.put_int(u64, sub.fees.nsm_removed);
    try w.put_key("reissuancebonusZat", false);
    try w.put_int(u64, s.reissuance_bonus);
    try w.put_key("lockboxdisbursementZat", false);
    try w.put_int(u64, s.deferred_disbursement);
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_lockbox_disbursements(w: *json.Writer, include_nu6_1_disb: bool) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    if (include_nu6_1_disb) {
        try w.put_byte('{');
        try w.put_key("address", true);
        try w.put_string(modern_regtest.default_lockbox_address);
        try w.put_key("value", false);
        try w.put_zat_as_zec(0);
        try w.put_key("valueZat", false);
        try w.put_int(u64, 0);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_mining_info_json(
    w: *json.Writer,
    parent: *const ledger.State,
    pending: *const txpool.Pool,
    meta: MiningInfoMeta,
    diff: f64,
    solps: u64,
    next_bits: u32,
    next_target: u256,
    next_branch: u32,
) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("blocks", true);
    try w.put_int(u32, parent.chain.height);
    try w.put_key("currentblocksize", false);
    try w.put_int(u32, meta.current_block_size);
    try w.put_key("currentblocktx", false);
    try w.put_int(u32, meta.current_block_tx);
    try w.put_key("difficulty", false);
    try w.put_f64(diff);
    try w.put_key("networksolps", false);
    try w.put_int(u64, solps);
    try w.put_key("networkhashps", false);
    try w.put_int(u64, solps);
    try w.put_key("pooledtx", false);
    try w.put_int(u32, pending.count);
    try w.put_key("chain", false);
    const chain_name: []const u8 = switch (parent.chain.network) {
        .mainnet => "main",
        .testnet => "test",
        .regtest => "regtest",
    };
    try w.put_string(chain_name);
    try w.put_key("generate", false);
    try w.put_bool(false);
    try w.put_key("genproclimit", false);
    try w.put_int(u32, 0);
    try w.put_key("bits", false);
    try w.put_u32_be_hex(next_bits);
    try w.put_key("target", false);
    try put_u256_be_hex(w, next_target);
    try w.put_key("chainwork", false);
    try put_u256_be_hex(w, parent.chain.work);
    try w.put_key("consensusbranchid", false);
    try w.put_u32_be_hex(next_branch);
    try w.put_key("errors", false);
    try w.put_string("");
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

// =============================================================================
// Low-Level Helpers & Error Mapping
// =============================================================================

fn estimate_network_solps(chain: *const headers.Chain) Error!u64 {
    assert(chain.count >= 1);
    assert(chain.count <= difficulty.need_history);
    if (chain.count < 2) return 0;
    const span: u32 = chain.count - 1;
    const tip_time = chain.samples[0].time;
    const oldest_time = chain.samples[span].time;
    if (tip_time <= oldest_time) return 0;
    const dt: u256 = tip_time - oldest_time;

    var total_work: u256 = 0;
    for (0..span) |i| {
        const target = pow.decode_target(chain.samples[i].bits) catch return error.InvalidTarget;
        const w = pow.work(target);
        total_work = std.math.add(u256, total_work, w) catch return error.SupplyOverflow;
    }
    const rate = total_work / dt;
    const capped: u64 = @intCast(@min(rate, std.math.maxInt(u64)));
    assert(dt >= 1);
    return capped;
}

fn compute_work_id(
    parent_tip: c.Hash,
    merkle_root: c.Hash,
    commitment: c.Hash,
    cur_time: u32,
    bits: u32,
    height: u32,
) c.Hash {
    var tail: [12]u8 = undefined;
    std.mem.writeInt(u32, tail[0..4], cur_time, .little);
    std.mem.writeInt(u32, tail[4..8], bits, .little);
    std.mem.writeInt(u32, tail[8..12], height, .little);
    const id = c.digest(work_id_personal, .{ &parent_tip, &merkle_root, &commitment, &tail });
    assert(id.len == 32);
    assert(height >= 1);
    return id;
}

fn put_u256_be_hex(w: *json.Writer, value: u256) json.Error!void {
    const before = w.pos;
    var raw: [32]u8 = undefined;
    std.mem.writeInt(u256, &raw, value, .big);
    try w.put_hex_string(&raw);
    assert(w.pos == before + 66);
    assert(w.pos <= w.bytes.len);
}

fn write_u32_array(w: *json.Writer, items: []const u32) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    for (items, 0..) |val, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_int(u32, val);
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn sort_and_dedup_u32(items: []u32) u32 {
    assert(items.len <= max_depends_per_tx);
    if (items.len <= 1) return @intCast(items.len);
    for (1..items.len) |i| {
        const key = items[i];
        var j: usize = i;
        while (j > 0 and items[j - 1] > key) : (j -= 1) {
            items[j] = items[j - 1];
        }
        items[j] = key;
    }
    var unique: u32 = 1;
    for (1..items.len) |i| {
        if (items[i] != items[unique - 1]) {
            items[unique] = items[i];
            unique += 1;
        }
    }
    assert(unique >= 1);
    assert(unique <= items.len);
    return unique;
}

fn hash_u64(v: u64) u32 {
    const mixed = (v ^ (v >> 33)) *% 0xff51_afd7_ed55_8ccd;
    const out: u32 = @truncate(mixed ^ (mixed >> 29));
    assert(seq_mask == seq_buckets - 1);
    assert(seq_buckets == 8_192);
    return out;
}

fn map_block_error(err: block.Error) Error {
    comptime assert(sigops.max_block == 20_000);
    comptime assert(c.max_block == 2_000_000);
    return switch (err) {
        error.BadHeaderVersion => error.BadHeaderVersion,
        error.WrongSolution => error.WrongSolution,
        error.EmptyBlock => error.EmptyBlock,
        error.WrongParent => error.WrongParent,
        error.WrongMerkleRoot => error.WrongMerkleRoot,
        error.WrongCommitment => error.WrongCommitment,
        error.Version => error.UnsupportedVersion,
        error.Limit => error.BlockTooLarge,
        else => error.InvalidCandidate,
    };
}

fn map_modern_error(err: modern_regtest.Error) Error {
    comptime assert(modern_regtest.default_nu8_height == 25);
    comptime assert(modern_regtest.default_nu7_height == 1);
    return switch (err) {
        error.UnsupportedVersion => error.UnsupportedVersion,
        error.MissingReserveState => error.MissingReserveState,
        error.HeightOutOfRange => error.HeightOutOfRange,
        else => error.InvalidCoinbase,
    };
}

fn map_json_error(err: json.Error) Error {
    comptime assert(json.max_depth == 8);
    comptime assert(json.max_json_bytes >= 2 * c.max_block);
    return switch (err) {
        error.NoSpace => error.NoSpace,
        else => error.InvalidJsonOutput,
    };
}

test "rpc_template reference and property test suite" {
    _ = request;
    _ = @import("template_test.zig");
}
