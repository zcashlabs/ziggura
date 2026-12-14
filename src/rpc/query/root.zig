//! Read-only Zcash JSON-RPC query adapter over a live `node.Production`, `node.Trial`, or
//! `modern_regtest.Profile.phase7_default()` (`head.modern == true`) host view.
//!
//! Pure single-owner view into live `host.catalog`, `host.head`, `host.index`, and a
//! synchronized `tx_lookup.QueryIndex`. No OS calls, no dynamic allocator, no recursion. All
//! returned slices and pointers inside `rpc_wire.Reply` borrow directly from `work` and
//! `host.catalog` until the next `query()` call or chain mutation.
//!
//! Supported read-only methods:
//! - `getblockcount`, `getbestblockhash`, `getblockhash`
//! - `getblockheader`, `getblock` (verbosity 0, 1, and 2 across v1..v6 and NU8 v7 blocks)
//! - `getblockchaininfo`, `getinfo`, `z_gettreestate`
//! - `getrawtransaction` (v1..v7 and genesis via `tx_lookup.QueryIndex`)
//!
//! Server/mempool/mining methods (`getpeerinfo`, `getrawmempool`, `submitblock`, `generate`,
//! `sendrawtransaction`) return `error.UnsupportedMethod` so the server layer handles them.
//!
//! Sync-status honesty:
//! - Because this pure query layer has no wall clock and no peer state, `getblockchaininfo`
//!   reports `verification_progress = 1.0` only on `.regtest` (a self-contained private chain)
//!   and reports `0.0` with `estimated_height = blocks` on `.mainnet`/`.testnet` so callers
//!   are never misled into assuming a partially synced public chain is at the live network tip.
//!
//! Provenance and licensing:
//! - Zcash RPC reply semantics, negative-height indexing (`-1` = tip), difficulty formula, and
//!   legacy RPC error codes (`-1`, `-5`, `-8`, `-20`, `-22`, `-32601`, `-32603`):
//!   Bitcoin Core / `zcashd` (`src/rpc/blockchain.cpp`, `src/rpc/misc.cpp`, MIT License) and
//!   Zebra / Zakura RPC specifications (MIT OR Apache-2.0).
//! - Network upgrade schedules and branch IDs: Zcash ZIPs 200..280 (MIT License),
//!   comptime-verified against local `src/chain/rules.zig` and `src/state/modern_regtest.zig`.
//! - Relay fee and P2P protocol version constants: local `src/mempool/policy.zig` and
//!   `src/p2p/legacy/peer.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const rpc_diff = @import("../difficulty.zig");
const difficulty = @import("../../consensus/root.zig").difficulty;
const catalog = @import("../../storage/root.zig").catalog;
const idx = @import("../../state/root.zig").index;
const pools = @import("../../state/root.zig").pools;
const ReserveState = @import("../../consensus/root.zig").funding.ReserveState;
const peer = @import("../../p2p/root.zig").peer;
const sapling = @import("../../consensus/root.zig").sapling_tree;
const sprout = @import("../../consensus/root.zig").sprout;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const tx_lookup = @import("../../storage/root.zig").tx_query;
const rpc = @import("../wire/root.zig");
pub const trees = @import("trees.zig");
pub const v7_profile = @import("v7.zig");
pub const v7_encode = @import("v7_encode.zig");

pub const max_value_pools: u32 = 7;
pub const max_upgrades: u32 = 12;

/// Software version matching `src/cli/root.zig` (`0.1.0`) in Zcash numeric client-version format.
pub const client_version: u64 = 10_000;
pub const client_build = "v0.1.0-dev";
pub const client_subversion = "/zakura-zig:0.1.0/";
pub const protocol_version: u32 = peer.local_version;

const UpgradeSpec = struct {
    branch_id: u32,
    name: []const u8,
    activation_height: u32,
};

fn upgrade_spec(epoch: rules.Epoch, name: []const u8, activation_height: u32) UpgradeSpec {
    return .{
        .branch_id = epoch.branch(),
        .name = name,
        .activation_height = activation_height,
    };
}

const mainnet_upgrades = [_]UpgradeSpec{
    upgrade_spec(.overwinter, "Overwinter", 347_500),
    upgrade_spec(.sapling, "Sapling", 419_200),
    upgrade_spec(.blossom, "Blossom", 653_600),
    upgrade_spec(.heartwood, "Heartwood", 903_000),
    upgrade_spec(.canopy, "Canopy", 1_046_400),
    upgrade_spec(.nu5, "NU5", 1_687_104),
    upgrade_spec(.nu6, "NU6", 2_726_400),
    upgrade_spec(.nu6_1, "NU6.1", 3_146_400),
    upgrade_spec(.nu6_2, "NU6.2", 3_364_600),
    upgrade_spec(.nu6_3, "NU6.3", 3_428_143),
    upgrade_spec(.nu7, "NU7", 3_543_405),
};

const testnet_upgrades = [_]UpgradeSpec{
    upgrade_spec(.overwinter, "Overwinter", 207_500),
    upgrade_spec(.sapling, "Sapling", 280_000),
    upgrade_spec(.blossom, "Blossom", 584_000),
    upgrade_spec(.heartwood, "Heartwood", 903_800),
    upgrade_spec(.canopy, "Canopy", 1_028_500),
    upgrade_spec(.nu5, "NU5", 1_842_420),
    upgrade_spec(.nu6, "NU6", 2_976_000),
    upgrade_spec(.nu6_1, "NU6.1", 3_536_500),
    upgrade_spec(.nu6_2, "NU6.2", 4_052_000),
    upgrade_spec(.nu6_3, "NU6.3", 4_134_000),
    upgrade_spec(.nu7, "NU7", 4_465_026),
    upgrade_spec(.nu8, "NU8", 4_726_000),
};

const regtest_upgrades = [_]UpgradeSpec{
    upgrade_spec(.overwinter, "Overwinter", 1),
    upgrade_spec(.sapling, "Sapling", 1),
    upgrade_spec(.blossom, "Blossom", 1),
    upgrade_spec(.heartwood, "Heartwood", 1),
    upgrade_spec(.canopy, "Canopy", 1),
};

comptime {
    assert(mainnet_upgrades.len <= max_upgrades);
    assert(testnet_upgrades.len <= max_upgrades);
    assert(regtest_upgrades.len <= max_upgrades);
    for (mainnet_upgrades) |u| {
        assert(rules.epoch(.mainnet, u.activation_height).branch() == u.branch_id);
        assert(rules.epoch(.mainnet, u.activation_height - 1).branch() != u.branch_id);
    }
    for (testnet_upgrades) |u| {
        assert(rules.epoch(.testnet, u.activation_height).branch() == u.branch_id);
        assert(rules.epoch(.testnet, u.activation_height - 1).branch() != u.branch_id);
    }
    assert(rules.epoch(.regtest, 0) == .sprout);
    assert(rules.epoch(.regtest, 1) == .canopy);
}

pub const Error = error{
    UnsupportedMethod,
    NodeStopped,
    InvalidProfile,
    IndexOutOfSync,
    HeightOutOfRange,
    BlockNotFound,
    TransactionNotFound,
    BlockHashRequired,
    UnsupportedVerbosity,
    UnsupportedTransactionVersion,
    HistoricalStateUnavailable,
    InvalidDifficulty,
    CorruptBlock,
    CorruptTransaction,
    SupplyOverflow,
};

/// Fixed caller-owned scratch backing pointers and slices returned in `rpc_wire.Reply`.
/// Reused across sequential `query()` calls; replies borrow from `Workspace` until the next call.
pub const Workspace = struct {
    parsed_block: block.Parsed = undefined,
    decoded_tx: tx.Tx = undefined,
    decoded_block_tx: block_tx.BlockTx = undefined,
    value_pools: [max_value_pools]rpc.ValuePool = undefined,
    upgrades: [max_upgrades]rpc.UpgradeInfo = undefined,
    sprout_state: [sprout.tree.legacy_max_bytes]u8 = @splat(0),
    sapling_state: [sapling.legacy_max_bytes]u8 = @splat(0),
    orchard_state: [trees.orchard_legacy_max_bytes]u8 = @splat(0),
    ironwood_state: [trees.orchard_legacy_max_bytes]u8 = @splat(0),

    pub fn init(self: *Workspace) void {
        self.parsed_block = undefined;
        self.decoded_tx = undefined;
        self.decoded_block_tx = undefined;
        self.value_pools = undefined;
        self.upgrades = undefined;
        @memset(&self.sprout_state, 0);
        @memset(&self.sapling_state, 0);
        @memset(&self.orchard_state, 0);
        @memset(&self.ironwood_state, 0);
        assert(self.value_pools.len == max_value_pools);
        assert(self.upgrades.len == max_upgrades);
    }
};

const HostView = struct {
    network: rules.Network,
    modern: bool,
    catalog: *const catalog.Catalog,
    chain: *const headers.Chain,
    notes: *const pools.Trees,
    sprout_tree: *const sprout.Tree,
    balances: pools.Balances,
    fdldf: i64,
    reserve: ?ReserveState,
    index: *const idx.Index,
    size_on_disk: u64,

    fn tree_snapshot(self: *const HostView) trees.TreeSnapshot {
        assert(self.catalog.height == self.chain.height);
        assert(!self.modern or self.network == .regtest);
        return .{
            .chain_height = self.chain.height,
            .notes = self.notes,
            .sprout_tree = self.sprout_tree,
            .modern = self.modern,
        };
    }
};

/// Maps a query `Error` to a Zcash / JSON-RPC 2.0 `RpcError` suitable for `rpc_wire.encode_error`.
pub fn to_rpc_error(err: Error) rpc.RpcError {
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_parameter) == -8);
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_address_or_key) == -5);
    return switch (err) {
        error.UnsupportedMethod => rpc.RpcError.from_code(
            .method_not_found,
            "Method not supported by read-only query",
        ),
        error.NodeStopped => rpc.RpcError.from_code(
            .internal_error,
            "Node is stopped and requires recovery",
        ),
        error.InvalidProfile => rpc.RpcError.from_code(
            .internal_error,
            "Invalid network profile configuration",
        ),
        error.IndexOutOfSync => rpc.RpcError.from_code(
            .database,
            "Transaction index is not synchronized with chain tip",
        ),
        error.HeightOutOfRange => rpc.RpcError.from_code(
            .invalid_parameter,
            "Block height out of range",
        ),
        error.BlockNotFound => rpc.RpcError.from_code(
            .invalid_address_or_key,
            "Block not found",
        ),
        error.BlockHashRequired => rpc.RpcError.from_code(
            .invalid_parameter,
            "Supply the block hash to check transactions outside the local index",
        ),
        error.TransactionNotFound => rpc.RpcError.from_code(
            .invalid_address_or_key,
            "No such mempool or blockchain transaction",
        ),
        error.UnsupportedVerbosity => rpc.RpcError.from_code(
            .invalid_parameter,
            "Unsupported block verbosity level",
        ),
        error.UnsupportedTransactionVersion => rpc.RpcError.from_code(
            .deserialization,
            "Unsupported transaction version",
        ),
        error.HistoricalStateUnavailable => rpc.RpcError.from_code(
            .misc,
            "Historical tree state unavailable at requested height",
        ),
        error.InvalidDifficulty => rpc.RpcError.from_code(
            .internal_error,
            "Invalid block target bits",
        ),
        error.CorruptBlock => rpc.RpcError.from_code(
            .database,
            "Failed to decode block from catalog",
        ),
        error.CorruptTransaction => rpc.RpcError.from_code(
            .deserialization,
            "Failed to decode transaction from catalog",
        ),
        error.SupplyOverflow => rpc.RpcError.from_code(
            .internal_error,
            "Chain value pool sum exceeds maximum supply",
        ),
    };
}

/// Maps a query `Error` to its corresponding HTTP status code for JSON-RPC error responses.
pub fn to_http_status(err: Error) rpc.HttpStatus {
    comptime assert(@intFromEnum(rpc.HttpStatus.not_found) == 404);
    comptime assert(@intFromEnum(rpc.HttpStatus.internal_server_error) == 500);
    return switch (err) {
        error.UnsupportedMethod => .not_found,
        else => .internal_server_error,
    };
}

/// Computes Zcash floating-point difficulty relative to the network `PoWLimit` compact target
/// (minimum difficulty `1.0` at `PoWLimit`). Fails closed on invalid compact target encodings.
pub fn bits_to_difficulty(network: rules.Network, bits: u32) Error!f64 {
    const diff = rpc_diff.from_bits(network, bits) catch return error.InvalidDifficulty;
    assert(std.math.isFinite(diff));
    assert(diff > 0);
    return diff;
}

/// Executes a read-only Zcash RPC `call` against a live node pointer (`*node.Production`,
/// `*const node.Production`, `*node.Trial`, or `*const node.Trial`) and synchronized `lookup`.
pub fn query(
    work: *Workspace,
    host: anytype,
    lookup: *const tx_lookup.QueryIndex,
    call: *const rpc.Call,
) Error!rpc.Reply {
    const view = try extract_view(host);
    return dispatch(work, &view, lookup, call, null);
}

/// Supply the daemon clock explicitly for Testnet's long block intervals.
pub fn query_at(
    work: *Workspace,
    host: anytype,
    lookup: *const tx_lookup.QueryIndex,
    call: *const rpc.Call,
    now: u32,
) Error!rpc.Reply {
    const view = try extract_view(host);
    assert(view.chain.count > 0);
    assert(view.chain.height == view.catalog.height);
    return dispatch(work, &view, lookup, call, now);
}

fn extract_view(host: anytype) Error!HostView {
    const T = @TypeOf(host);
    const info = @typeInfo(T);
    comptime {
        assert(info == .pointer);
        assert(info.pointer.size == .one);
    }
    const Child = info.pointer.child;
    comptime {
        assert(@hasField(Child, "network"));
        assert(@hasField(Child, "catalog"));
        assert(@hasField(Child, "head"));
        assert(@hasField(Child, "index"));
        assert(@hasField(Child, "stopped"));
    }
    if (host.stopped) return error.NodeStopped;
    if (@hasField(Child, "log")) {
        if (host.log.is_poisoned()) return error.NodeStopped;
    }
    if (host.index.state == .preparing) return error.NodeStopped;
    const modern = v7_profile.is_modern_head(&host.head);
    if (modern and host.network != .regtest) return error.InvalidProfile;
    const size_on_disk: u64 = if (@hasField(Child, "log"))
        host.log.committed_tail()
    else
        host.catalog.used;
    const view: HostView = .{
        .network = host.network,
        .modern = modern,
        .catalog = &host.catalog,
        .chain = &host.head.chain,
        .notes = &host.head.notes,
        .sprout_tree = &host.head.sprout_tree,
        .balances = host.head.balances,
        .fdldf = host.head.fdldf,
        .reserve = host.head.reserve,
        .index = &host.index,
        .size_on_disk = size_on_disk,
    };
    assert(view.network == view.catalog.network);
    assert(view.network == view.chain.network);
    assert(view.catalog.height == view.chain.height);
    assert(std.mem.eql(u8, &view.catalog.tip(), &view.chain.tip));
    assert(std.mem.eql(u8, &view.catalog.tip(), &view.index.stamp.tip));
    return view;
}

fn dispatch(
    work: *Workspace,
    view: *const HostView,
    lookup: *const tx_lookup.QueryIndex,
    call: *const rpc.Call,
    now: ?u32,
) Error!rpc.Reply {
    assert(view.catalog.height == view.chain.height);
    assert(view.chain.count >= 1);
    return switch (call.*) {
        .getblockcount => .{ .block_count = view.catalog.height },
        .getbestblockhash => .{ .best_block_hash = view.catalog.tip() },
        .getblockhash => |p| handle_getblockhash(view, p),
        .getblockheader => |p| handle_getblockheader(view, p),
        .getblock => |p| handle_getblock(work, view, p),
        .getblockchaininfo => handle_getblockchaininfo(work, view, now),
        .getinfo => handle_getinfo(view, now),
        .z_gettreestate => |p| handle_z_gettreestate(work, view, p),
        .getrawtransaction => |p| handle_getrawtransaction(work, view, lookup, p),
        .getpeerinfo,
        .getmininginfo,
        .getblocktemplate,
        .getrawmempool,
        .submitblock,
        .generate,
        .sendrawtransaction,
        => error.UnsupportedMethod,
    };
}

fn resolve_height(tip_height: u32, raw_height: i32) Error!u32 {
    const tip: i64 = @intCast(tip_height);
    const h: i64 = if (raw_height >= 0)
        @as(i64, raw_height)
    else
        tip + 1 + @as(i64, raw_height);
    if (h < 0 or h > tip) return error.HeightOutOfRange;
    const resolved: u32 = @intCast(h);
    assert(resolved <= tip_height);
    assert(raw_height >= 0 or resolved <= tip_height);
    return resolved;
}

fn resolve_block_ref(cat: *const catalog.Catalog, target: rpc.BlockRef) Error!u32 {
    const height = switch (target) {
        .hash => |h| cat.height_of(h) orelse return error.BlockNotFound,
        .height => |raw| try resolve_height(cat.height, raw),
    };
    assert(height <= cat.height);
    assert(cat.height < cat.entries.len);
    return height;
}

fn parse_catalog_header(cat: *const catalog.Catalog, height: u32) Error!block.Header {
    assert(height <= cat.height);
    const raw_hdr = cat.header(height) catch return error.CorruptBlock;
    var r = c.Reader.init(raw_hdr) catch return error.CorruptBlock;
    const hdr = block.Header.read(&r, cat.network) catch return error.CorruptBlock;
    if (r.left() != 0) return error.CorruptBlock;
    if (!std.mem.eql(u8, &hdr.hash, &cat.entries[height].hash)) return error.CorruptBlock;
    assert(hdr.raw.len == raw_hdr.len);
    return hdr;
}

fn handle_getblockhash(view: *const HostView, p: rpc.GetBlockHashParams) Error!rpc.Reply {
    const height = try resolve_height(view.catalog.height, p.index);
    const hash = view.catalog.entries[height].hash;
    assert(height <= view.catalog.height);
    assert(view.catalog.height_of(hash).? == height);
    return .{ .block_hash = hash };
}

fn handle_getblockheader(view: *const HostView, p: rpc.GetBlockHeaderParams) Error!rpc.Reply {
    const height = view.catalog.height_of(p.hash) orelse return error.BlockNotFound;
    if (!p.verbose) {
        const raw_hdr = view.catalog.header(height) catch return error.CorruptBlock;
        assert(raw_hdr.len == 177 or raw_hdr.len == 1487);
        return .{ .block_header = .{ .raw = raw_hdr } };
    }
    const hdr = try parse_catalog_header(view.catalog, height);
    const diff = try bits_to_difficulty(view.network, hdr.bits);
    const snap = view.tree_snapshot();
    const sapling_root = trees.header_sapling_root_snapshot(
        view.catalog,
        &snap,
        &hdr,
        height,
    ) catch |err| return map_tree_error(err);
    const confirmations: i64 = @as(i64, view.catalog.height - height) + 1;
    const next_hash: ?c.Hash = if (height < view.catalog.height)
        view.catalog.entries[height + 1].hash
    else
        null;
    assert(confirmations >= 1);
    return .{
        .block_header = .{
            .verbose = rpc.BlockHeaderInfo.from_header(
                &hdr,
                confirmations,
                height,
                diff,
                sapling_root,
                next_hash,
            ),
        },
    };
}

fn handle_getblock(
    work: *Workspace,
    view: *const HostView,
    p: rpc.GetBlockParams,
) Error!rpc.Reply {
    if (p.verbosity > 2) return error.UnsupportedVerbosity;
    const height = try resolve_block_ref(view.catalog, p.target);
    const raw = view.catalog.at(height) catch return error.CorruptBlock;
    if (p.verbosity == 0) {
        assert(raw.len <= c.max_block);
        return .{ .block = .{ .raw = raw } };
    }
    work.parsed_block = block.Parsed.parse(raw, view.network) catch return error.CorruptBlock;
    if (!std.mem.eql(u8, &work.parsed_block.header.hash, &view.catalog.entries[height].hash)) {
        return error.CorruptBlock;
    }
    const active = v7_profile.active_epoch(view.network, view.modern, height);
    try check_block_txs(&work.parsed_block, active);
    const diff = try bits_to_difficulty(view.network, work.parsed_block.header.bits);
    const snap = view.tree_snapshot();
    const meta = trees.block_tree_meta_snapshot(
        view.catalog,
        &snap,
        &work.parsed_block.header,
        height,
    ) catch |err| return map_tree_error(err);
    const confirmations: i64 = @as(i64, view.catalog.height - height) + 1;
    const next_hash: ?c.Hash = if (height < view.catalog.height)
        view.catalog.entries[height + 1].hash
    else
        null;
    assert(confirmations >= 1);
    return .{
        .block = .{
            .parsed_verbose = .{
                .parsed = &work.parsed_block,
                .raw_size = @intCast(raw.len),
                .confirmations = confirmations,
                .height = height,
                .difficulty = diff,
                .final_sapling_root = meta.final_sapling_root,
                .final_orchard_root = meta.final_orchard_root,
                .trees = meta.trees,
                .next_block_hash = next_hash,
                .verbose_txs = p.verbosity == 2,
            },
        },
    };
}

fn check_block_txs(parsed: *const block.Parsed, active: rules.Epoch) Error!void {
    assert(parsed.count >= 1);
    var r = c.Reader.init(parsed.transactions) catch return error.CorruptBlock;
    for (0..parsed.count) |_| {
        _ = block_tx.BlockTx.read_for_epoch(&r, active) catch |err| {
            return if (err == error.Version)
                error.UnsupportedTransactionVersion
            else
                error.CorruptTransaction;
        };
    }
    if (r.left() != 0) return error.CorruptBlock;
    assert(r.left() == 0);
}

fn handle_getblockchaininfo(
    work: *Workspace,
    view: *const HostView,
    now: ?u32,
) Error!rpc.Reply {
    const tip_height = view.catalog.height;
    const active = v7_profile.active_epoch(view.network, view.modern, tip_height);
    const next_epoch = try v7_profile.next_epoch(view.network, view.modern, tip_height);
    const diff = rpc_diff.next(view.chain, now) catch return error.InvalidDifficulty;
    const supply = try populate_value_pools(work, &view.balances, view.fdldf);
    const reserve = try nsm_balance(view.reserve, next_epoch);
    const upgrades = populate_upgrades(work, view.network, view.modern, tip_height);
    const work_u64: u64 = @intCast(@min(view.chain.work, std.math.maxInt(u64)));
    // Only regtest is self-contained without an external wall clock or peer view.
    const progress: f64 = if (view.network == .regtest) 1.0 else 0.0;
    assert(upgrades.len <= max_upgrades);
    assert(supply.pools.len == max_value_pools);
    return .{
        .blockchain_info = .{
            .chain = chain_name(view.network),
            .blocks = tip_height,
            .headers = tip_height,
            .best_block_hash = view.catalog.tip(),
            .difficulty = diff,
            .verification_progress = progress,
            .chain_work = work_u64,
            .pruned = false,
            .prune_height = null,
            .size_on_disk = view.size_on_disk,
            .commitments = view.sprout_tree.size(),
            .estimated_height = tip_height,
            .chain_supply = .{
                .id = "",
                .chain_value_zat = supply.total,
                .monitored = supply.total != 0,
            },
            .value_pools = supply.pools,
            .nsm = reserve,
            .upgrades = upgrades,
            .consensus = .{
                .chain_tip = active.branch(),
                .next_block = next_epoch.branch(),
            },
        },
    };
}

const PoolSummary = struct {
    total: i64,
    pools: []const rpc.ValuePool,
};

// Stock RPC keeps all seven positions at every height. The ledger stores
// Ironwood before Lockbox, and the second lockbox separately from both.
fn populate_value_pools(
    work: *Workspace,
    balances: *const pools.Balances,
    fdldf: i64,
) Error!PoolSummary {
    const names = [max_value_pools][]const u8{
        "transparent", "sprout", "sapling", "orchard", "lockbox", "ironwood", "fdldf",
    };
    const amounts = balances[0..4].* ++ [3]i64{ balances[5], balances[4], fdldf };
    var total: i64 = 0;
    for (names, amounts, &work.value_pools) |name, amount, *entry| {
        if (amount < 0 or amount > c.max_money - total) return error.SupplyOverflow;
        total += amount;
        entry.* = .{ .id = name, .chain_value_zat = amount, .monitored = amount != 0 };
        assert(total >= amount);
    }
    assert(total <= c.max_money);
    return .{ .total = total, .pools = &work.value_pools };
}

// The reserve starts at the parent of NU7. It is an accounting counter and
// must never contribute to the sum of the spendable and locked pools.
fn nsm_balance(reserve: ?ReserveState, next: rules.Epoch) Error!rpc.ValuePool {
    const monitored = next.at_least(.nu7);
    if (monitored != (reserve != null)) return error.InvalidProfile;
    const value = if (reserve) |state| state.balance else 0;
    if (value > c.max_money) return error.SupplyOverflow;
    assert(monitored or value == 0);
    assert(value <= std.math.maxInt(i64));
    return .{ .id = "nsm", .chain_value_zat = @intCast(value), .monitored = monitored };
}

fn populate_upgrades(
    work: *Workspace,
    network: rules.Network,
    modern: bool,
    tip_height: u32,
) []const rpc.UpgradeInfo {
    if (modern) {
        assert(network == .regtest);
        return v7_profile.populate_modern_upgrades(&work.upgrades, tip_height);
    }
    const specs: []const UpgradeSpec = switch (network) {
        .mainnet => &mainnet_upgrades,
        .testnet => &testnet_upgrades,
        .regtest => &regtest_upgrades,
    };
    assert(specs.len <= work.upgrades.len);
    for (specs, 0..) |spec, i| {
        const status: rpc.UpgradeStatus = if (tip_height >= spec.activation_height)
            .active
        else
            .pending;
        work.upgrades[i] = .{
            .branch_id = spec.branch_id,
            .name = spec.name,
            .activation_height = spec.activation_height,
            .status = status,
        };
    }
    assert(specs.len >= 5);
    return work.upgrades[0..specs.len];
}

fn chain_name(network: rules.Network) []const u8 {
    comptime assert(std.meta.fields(rules.Network).len == 3);
    const name: []const u8 = switch (network) {
        .mainnet => "main",
        .testnet => "test",
        .regtest => "regtest",
    };
    assert(name.len >= 4);
    return name;
}

fn handle_getinfo(view: *const HostView, now: ?u32) Error!rpc.Reply {
    const tip_height = view.catalog.height;
    const diff = rpc_diff.next(view.chain, now) catch return error.InvalidDifficulty;
    const next_height = tip_height +| 1;
    const relay_fee = v7_profile.relay_fee_per_kb(view.network, view.modern, next_height);
    assert(relay_fee <= @as(u64, @intCast(c.max_money)));
    assert(protocol_version >= 170_002);
    return .{
        .node_info = .{
            .version = client_version,
            .build = client_build,
            .subversion = client_subversion,
            .protocol_version = protocol_version,
            .blocks = tip_height,
            .connections = 0,
            .proxy = null,
            .difficulty = diff,
            .testnet = view.network != .mainnet,
            .pay_tx_fee_zat = 0,
            .relay_fee_zat = @intCast(relay_fee),
            .errors = "",
            .errors_timestamp = 0,
        },
    };
}

fn handle_z_gettreestate(
    work: *Workspace,
    view: *const HostView,
    p: rpc.GetTreeStateParams,
) Error!rpc.Reply {
    const height = try resolve_block_ref(view.catalog, p.target);
    const hdr = try parse_catalog_header(view.catalog, height);
    const bufs: trees.StateBuffers = .{
        .sprout = &work.sprout_state,
        .sapling = &work.sapling_state,
        .orchard = &work.orchard_state,
        .ironwood = &work.ironwood_state,
    };
    const snap = view.tree_snapshot();
    const state = trees.build_tree_state_snapshot(
        view.catalog,
        &snap,
        &hdr,
        height,
        &bufs,
    ) catch |err| return map_tree_error(err);
    assert(state.height == height);
    assert(std.mem.eql(u8, &state.hash, &hdr.hash));
    return .{ .tree_state = state };
}

fn handle_getrawtransaction(
    work: *Workspace,
    view: *const HostView,
    lookup: *const tx_lookup.QueryIndex,
    p: rpc.GetRawTransactionParams,
) Error!rpc.Reply {
    const found = lookup.lookup_with_block(
        view.catalog,
        p.txid,
        p.block_hash,
    ) catch |err| switch (err) {
        error.CatalogMismatch, error.IndexOutOfSync => return error.IndexOutOfSync,
        error.TransactionNotFound => return error.TransactionNotFound,
        error.BlockNotFound => return error.BlockNotFound,
        error.CannotExcludeHistory => return error.BlockHashRequired,
        else => return error.CorruptBlock,
    };

    assert(found.location.height <= view.catalog.height);
    assert(found.bytes.len == found.location.len);
    if (!p.verbose) {
        return .{ .raw_transaction = .{ .raw = found.bytes } };
    }
    const active = v7_profile.active_epoch(view.network, view.modern, found.location.height);
    var r = c.Reader.init(found.bytes) catch return error.CorruptTransaction;
    const decoded = block_tx.BlockTx.read_for_epoch(&r, active) catch |err| {
        return if (err == error.Version)
            error.UnsupportedTransactionVersion
        else
            error.CorruptTransaction;
    };
    if (r.left() != 0) return error.CorruptTransaction;
    const hdr = try parse_catalog_header(view.catalog, found.location.height);
    const confirmations: i64 = @as(i64, view.catalog.height - found.location.height) + 1;
    assert(confirmations >= 1);
    return switch (decoded) {
        .legacy => |l| blk: {
            work.decoded_tx = l;
            break :blk .{
                .raw_transaction = .{
                    .verbose = .{
                        .decoded = &work.decoded_tx,
                        .block_hash = hdr.hash,
                        .confirmations = confirmations,
                        .time = hdr.time,
                        .block_time = hdr.time,
                    },
                },
            };
        },
        .v7 => |v| blk: {
            work.decoded_block_tx = .{ .v7 = v };
            break :blk .{
                .raw_transaction = .{
                    .verbose_block_tx = .{
                        .decoded = &work.decoded_block_tx,
                        .block_hash = hdr.hash,
                        .confirmations = confirmations,
                        .time = hdr.time,
                        .block_time = hdr.time,
                    },
                },
            };
        },
    };
}

fn map_tree_error(err: trees.Error) Error {
    comptime assert(@intFromEnum(rules.Epoch.nu7) > @intFromEnum(rules.Epoch.nu6_3));
    return switch (err) {
        error.HistoricalStateUnavailable => error.HistoricalStateUnavailable,
        error.CorruptTransaction, error.NonCanonicalCommitment => error.CorruptTransaction,
        else => error.CorruptBlock,
    };
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;
const digest = @import("../../chain/root.zig").digest;

const never: u64 = std.math.maxInt(u32);
const test_journal_id: journal.JournalId = @splat(0x42);

const TestTxMem = tx_lookup.Memory(.{
    .window = .{ .per_bank = .{ .blocks = 256, .entries = 2048, .slots = 4096 } },
    .archive_filter_bytes = 1024,
});

fn expect_reply_encodes_valid_json(reply: rpc.Reply, out: []u8) ![]const u8 {
    const encoded = try rpc.encode_reply(out, .v2, .{ .integer = 1 }, reply);
    var sc = try rpc.json.Scanner.init(encoded);
    _ = try sc.scan_value_bounded(rpc.json.max_scan_items);
    try sc.expect_eof();
    return encoded;
}

test "query compiles cleanly for both node.Production and node.Trial pointers" {
    const ProdFn = *const fn (
        *Workspace,
        *const node.Production,
        *const tx_lookup.QueryIndex,
        *const rpc.Call,
    ) Error!rpc.Reply;
    const TrialFn = *const fn (
        *Workspace,
        *node.Trial,
        *const tx_lookup.QueryIndex,
        *const rpc.Call,
    ) Error!rpc.Reply;
    const p: ProdFn = &struct {
        fn call(
            w: *Workspace,
            h: *const node.Production,
            l: *const tx_lookup.QueryIndex,
            req: *const rpc.Call,
        ) Error!rpc.Reply {
            return query(w, h, l, req);
        }
    }.call;
    const t: TrialFn = &struct {
        fn call(
            w: *Workspace,
            h: *node.Trial,
            l: *const tx_lookup.QueryIndex,
            req: *const rpc.Call,
        ) Error!rpc.Reply {
            return query(w, h, l, req);
        }
    }.call;
    try testing.expect(@intFromPtr(p) != 0);
    try testing.expect(@intFromPtr(t) != 0);
}

test "read-only RPC suite on live Regtest node.Trial with known and mined blocks" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var vol: [65536]u8 = undefined;
    var stb: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stb);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, never);

    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-2.bin"), never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-3.bin"), never);
    var cand_buf: [512]u8 = undefined;
    const mined = try regtest.candidate(&host.head, .{ .nonce = 7, .tag = 99 }, &cand_buf);
    _ = try host.accept(mined, never);
    try testing.expectEqual(@as(u32, 4), host.catalog.height);

    var lookup = tx_mem.init(0x1234);
    try lookup.rebuild_from_catalog(&host.catalog);

    var work: Workspace = undefined;
    work.init();
    var json_buf: [65536]u8 = undefined;

    // 1. getblockcount & getbestblockhash
    const r_cnt = try query(&work, &host, &lookup, &.{ .getblockcount = {} });
    try testing.expectEqual(@as(u32, 4), r_cnt.block_count);
    _ = try expect_reply_encodes_valid_json(r_cnt, &json_buf);

    const r_best = try query(&work, &host, &lookup, &.{ .getbestblockhash = {} });
    try testing.expectEqualSlices(u8, &host.catalog.tip(), &r_best.best_block_hash);
    _ = try expect_reply_encodes_valid_json(r_best, &json_buf);

    // 2. getblockhash (genesis, positive, negative -1 = tip, -5 = genesis)
    const gen_hash = (try query(&work, &host, &lookup, &.{
        .getblockhash = .{ .index = 0 },
    })).block_hash;
    try testing.expectEqualStrings(
        "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327",
        &c.display(gen_hash),
    );
    const tip_neg = (try query(&work, &host, &lookup, &.{
        .getblockhash = .{ .index = -1 },
    })).block_hash;
    try testing.expectEqualSlices(u8, &host.catalog.tip(), &tip_neg);
    const gen_neg = (try query(&work, &host, &lookup, &.{
        .getblockhash = .{ .index = -5 },
    })).block_hash;
    try testing.expectEqualSlices(u8, &gen_hash, &gen_neg);

    // 3. getblockheader (raw & verbose for genesis and tip)
    const hdr_raw = try query(&work, &host, &lookup, &.{
        .getblockheader = .{ .hash = gen_hash, .verbose = false },
    });
    try testing.expectEqual(@as(usize, 177), hdr_raw.block_header.raw.len);
    _ = try expect_reply_encodes_valid_json(hdr_raw, &json_buf);

    const hdr_gen = (try query(&work, &host, &lookup, &.{
        .getblockheader = .{ .hash = gen_hash, .verbose = true },
    })).block_header.verbose;
    try testing.expectEqual(@as(i64, 5), hdr_gen.confirmations);
    try testing.expectEqual(@as(u32, 0), hdr_gen.height);
    try testing.expectEqual(@as(f64, 1.0), hdr_gen.difficulty);
    try testing.expectEqualSlices(u8, &c.zero, &hdr_gen.final_sapling_root);
    try testing.expect(hdr_gen.previous_block_hash == null);
    try testing.expectEqualSlices(u8, &host.catalog.entries[1].hash, &hdr_gen.next_block_hash.?);
    const hdr_gen_rep: rpc.Reply = .{ .block_header = .{ .verbose = hdr_gen } };
    _ = try expect_reply_encodes_valid_json(hdr_gen_rep, &json_buf);

    const hdr_tip = (try query(&work, &host, &lookup, &.{
        .getblockheader = .{ .hash = host.catalog.tip(), .verbose = true },
    })).block_header.verbose;
    try testing.expectEqual(@as(i64, 1), hdr_tip.confirmations);
    try testing.expectEqualSlices(u8, &host.head.notes.roots[0], &hdr_tip.final_sapling_root);
    try testing.expect(hdr_tip.next_block_hash == null);

    // 4. getblock (verbosity 0, 1, and 2 by height, negative height, and hash)
    const blk0 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .height = 4 }, .verbosity = 0 },
    });
    try testing.expectEqualSlices(u8, mined, blk0.block.raw);
    _ = try expect_reply_encodes_valid_json(blk0, &json_buf);

    const blk1 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .height = -1 }, .verbosity = 1 },
    });
    const pb = blk1.block.parsed_verbose;
    try testing.expectEqual(@as(u32, 4), pb.height);
    try testing.expectEqual(@as(i64, 1), pb.confirmations);
    try testing.expectEqual(@as(u32, @intCast(mined.len)), pb.raw_size);
    try testing.expectEqualSlices(u8, &host.head.notes.roots[0], &pb.final_sapling_root.?);
    try testing.expect(pb.final_orchard_root == null);
    try testing.expect(!pb.verbose_txs);
    _ = try expect_reply_encodes_valid_json(blk1, &json_buf);

    const blk2 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .hash = host.catalog.tip() }, .verbosity = 2 },
    });
    try testing.expect(blk2.block.parsed_verbose.verbose_txs);
    const blk2_json = try expect_reply_encodes_valid_json(blk2, &json_buf);
    try testing.expect(std.mem.indexOf(u8, blk2_json, "\"coinbase\":") != null);
    try testing.expect(std.mem.indexOf(u8, blk2_json, "\"vout\":[") != null);

    // 5. getblockchaininfo
    const info_rep = try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} });
    const bi = info_rep.blockchain_info;
    try testing.expectEqualStrings("regtest", bi.chain);
    try testing.expectEqual(@as(u32, 4), bi.blocks);
    try testing.expectEqual(@as(u32, 4), bi.headers);
    try testing.expectEqual(@as(f64, 1.0), bi.difficulty);
    try testing.expectEqual(@as(f64, 1.0), bi.verification_progress);
    try testing.expectEqual(host.log.committed_tail(), bi.size_on_disk);
    try testing.expectEqual(@as(u32, 4), bi.estimated_height);
    try testing.expectEqual(@as(usize, 7), bi.value_pools.len);
    try testing.expect(!bi.nsm.?.monitored);
    try testing.expectEqual(@as(i64, 0), bi.nsm.?.chain_value_zat);
    for (bi.value_pools[1..]) |pool| try testing.expect(!pool.monitored);
    try testing.expectEqual(host.head.balances[0], bi.value_pools[0].chain_value_zat);
    try testing.expectEqual(host.head.balances[0], bi.chain_supply.?.chain_value_zat);
    try testing.expectEqual(rules.Epoch.canopy.branch(), bi.consensus.chain_tip);
    try testing.expectEqual(rules.Epoch.canopy.branch(), bi.consensus.next_block);
    _ = try expect_reply_encodes_valid_json(info_rep, &json_buf);

    // 6. getinfo
    const node_rep = try query(&work, &host, &lookup, &.{ .getinfo = {} });
    try testing.expectEqual(client_version, node_rep.node_info.version);
    try testing.expectEqual(protocol_version, node_rep.node_info.protocol_version);
    try testing.expectEqual(@as(u32, 4), node_rep.node_info.blocks);
    try testing.expect(node_rep.node_info.testnet);
    try testing.expectEqual(@as(i64, 100), node_rep.node_info.relay_fee_zat);
    _ = try expect_reply_encodes_valid_json(node_rep, &json_buf);

    // 7. z_gettreestate (genesis pre-Sapling vs tip Canopy)
    const ts0 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = 0 } },
    });
    try testing.expectEqual(@as(u32, 0), ts0.tree_state.height);
    const ts0_sprout_state = ts0.tree_state.sprout.?.final_state.?;
    try testing.expectEqualSlices(u8, &trees.empty_legacy_tree, ts0_sprout_state);
    try testing.expect(ts0.tree_state.sapling.final_root == null);
    try testing.expect(ts0.tree_state.orchard.final_root == null);
    try testing.expect(ts0.tree_state.ironwood == null);
    _ = try expect_reply_encodes_valid_json(ts0, &json_buf);

    const ts4 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = -1 } },
    });
    try testing.expectEqual(@as(u32, 4), ts4.tree_state.height);
    const ts4_sap_root = ts4.tree_state.sapling.final_root.?;
    const ts4_sap_state = ts4.tree_state.sapling.final_state.?;
    try testing.expectEqualSlices(u8, &host.head.notes.roots[0], &ts4_sap_root);
    try testing.expectEqualSlices(u8, &trees.empty_legacy_tree, ts4_sap_state);
    _ = try expect_reply_encodes_valid_json(ts4, &json_buf);

    // 8. getrawtransaction (genesis coinbase AND tip coinbase, raw + verbose + block_hash filter)
    const gen_loc = lookup.block_entry(0, 0).?;
    const rtx_gen_raw = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = gen_loc.txid, .verbose = false },
    });
    try testing.expectEqual(@as(usize, gen_loc.len), rtx_gen_raw.raw_transaction.raw.len);
    _ = try expect_reply_encodes_valid_json(rtx_gen_raw, &json_buf);

    const rtx_gen_v = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = gen_loc.txid, .verbose = true, .block_hash = gen_hash },
    });
    try testing.expectEqual(@as(u32, 1), rtx_gen_v.raw_transaction.verbose.decoded.version);
    try testing.expectEqual(@as(i64, 5), rtx_gen_v.raw_transaction.verbose.confirmations.?);
    try testing.expectEqualSlices(u8, &gen_hash, &rtx_gen_v.raw_transaction.verbose.block_hash.?);
    _ = try expect_reply_encodes_valid_json(rtx_gen_v, &json_buf);

    const tip_loc = lookup.block_entry(4, 0).?;
    const rtx_tip_v = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = tip_loc.txid, .verbose = true },
    });
    try testing.expectEqual(@as(i64, 1), rtx_tip_v.raw_transaction.verbose.confirmations.?);
    try testing.expectEqualSlices(
        u8,
        &host.catalog.tip(),
        &rtx_tip_v.raw_transaction.verbose.block_hash.?,
    );
    _ = try expect_reply_encodes_valid_json(rtx_tip_v, &json_buf);

    // Wrong block_hash for valid genesis txid must return TransactionNotFound.
    try testing.expectError(
        error.TransactionNotFound,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{
                .txid = gen_loc.txid,
                .verbose = false,
                .block_hash = host.catalog.tip(),
            },
        }),
    );
}

test "Mainnet node.Trial verifies PoW chain, genesis tx, and honest non-synced progress" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var vol: [65536]u8 = undefined;
    var stb: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stb);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .mainnet, test_journal_id, never);

    inline for (1..7) |h| {
        const path = std.fmt.comptimePrint("../../testdata/mainnet/main-{d}.bin", .{h});
        _ = try host.accept(@embedFile(path), never);
    }
    var lookup = tx_mem.init(0x5555);
    try lookup.rebuild_from_catalog(&host.catalog);

    var work: Workspace = undefined;
    work.init();
    var json_buf: [65536]u8 = undefined;

    const info_rep = try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} });
    const bi = info_rep.blockchain_info;
    try testing.expectEqualStrings("main", bi.chain);
    try testing.expectEqual(@as(u32, 6), bi.blocks);
    try testing.expectEqual(@as(f64, 0.0), bi.verification_progress);
    try testing.expectEqual(@as(u32, 6), bi.estimated_height);
    try testing.expectEqual(@as(u32, 0), bi.consensus.chain_tip);
    try testing.expectEqual(@as(u32, 0), bi.consensus.next_block);
    try testing.expectEqual(@as(usize, 11), bi.upgrades.len);
    for (bi.upgrades) |u| try testing.expectEqual(rpc.UpgradeStatus.pending, u.status);
    _ = try expect_reply_encodes_valid_json(info_rep, &json_buf);

    const gi = (try query(&work, &host, &lookup, &.{ .getinfo = {} })).node_info;
    try testing.expect(!gi.testnet);
    try testing.expectEqual(@as(u32, 6), gi.blocks);

    // Mainnet genesis block hash and genesis coinbase transaction lookup.
    const gen_hash = (try query(&work, &host, &lookup, &.{
        .getblockhash = .{ .index = 0 },
    })).block_hash;
    try testing.expectEqualStrings(
        "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
        &c.display(gen_hash),
    );
    const gen_tx = lookup.block_entry(0, 0).?;
    const rtx = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = gen_tx.txid, .verbose = true },
    });
    try testing.expectEqual(@as(i64, 7), rtx.raw_transaction.verbose.confirmations.?);
    _ = try expect_reply_encodes_valid_json(rtx, &json_buf);
}

test "negative errors, stale index, rollback, stopped node, and RpcError mapping" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var vol: [65536]u8 = undefined;
    var stb: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stb);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-2.bin"), never);

    var lookup = tx_mem.init(7);
    var work: Workspace = undefined;
    work.init();

    // Unsynchronized (empty) lookup fails closed on getrawtransaction, but allows getblockcount.
    try testing.expectEqual(
        @as(u32, 2),
        (try query(&work, &host, &lookup, &.{ .getblockcount = {} })).block_count,
    );
    try testing.expectError(
        error.IndexOutOfSync,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = c.zero, .verbose = false },
        }),
    );

    try lookup.rebuild_from_catalog(&host.catalog);
    const tx2 = lookup.block_entry(2, 0).?.txid;

    // Rollback makes previously synced lookup stale -> IndexOutOfSync; unwind restores sync.
    try host.rollback(1, never);
    try testing.expectError(
        error.IndexOutOfSync,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = tx2, .verbose = false },
        }),
    );
    try lookup.unwind_to(1);
    try testing.expectError(
        error.TransactionNotFound,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = tx2, .verbose = false },
        }),
    );

    // Unsupported methods return error.UnsupportedMethod.
    const unsupported = [_]rpc.Call{
        .{ .getpeerinfo = {} },
        .{ .getrawmempool = .{} },
        .{ .submitblock = .{ .raw_hex = "00" } },
        .{ .generate = .{ .num_blocks = 1 } },
        .{ .sendrawtransaction = .{ .raw_hex = "00" } },
    };
    for (unsupported) |call| {
        try testing.expectError(error.UnsupportedMethod, query(&work, &host, &lookup, &call));
    }

    // Height bounds, unknown hashes, and unsupported verbosity 2.
    try testing.expectError(
        error.HeightOutOfRange,
        query(&work, &host, &lookup, &.{ .getblockhash = .{ .index = 2 } }),
    );
    try testing.expectError(
        error.HeightOutOfRange,
        query(&work, &host, &lookup, &.{ .getblockhash = .{ .index = -3 } }),
    );
    try testing.expectError(
        error.HeightOutOfRange,
        query(&work, &host, &lookup, &.{ .getblockhash = .{ .index = std.math.minInt(i32) } }),
    );
    try testing.expectError(
        error.BlockNotFound,
        query(&work, &host, &lookup, &.{
            .getblockheader = .{ .hash = @splat(0xab), .verbose = true },
        }),
    );
    try testing.expectError(
        error.BlockNotFound,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{
                .txid = c.zero,
                .verbose = false,
                .block_hash = @splat(0xab),
            },
        }),
    );
    try testing.expectError(
        error.BlockNotFound,
        query(&work, &host, &lookup, &.{
            .z_gettreestate = .{ .target = .{ .hash = @splat(0xab) } },
        }),
    );
    try testing.expectError(
        error.UnsupportedVerbosity,
        query(&work, &host, &lookup, &.{
            .getblock = .{ .target = .{ .height = 0 }, .verbosity = 3 },
        }),
    );
    try testing.expectError(error.InvalidDifficulty, bits_to_difficulty(.mainnet, 0));
    try testing.expectError(error.InvalidDifficulty, bits_to_difficulty(.mainnet, 0x1f80_0001));
    const bad_balances = [6]i64{ c.max_money, 1, 0, 0, 0, 0 };
    try testing.expectError(
        error.SupplyOverflow,
        populate_value_pools(&work, &bad_balances, 0),
    );

    // Poisoned / stopped node fails closed with NodeStopped.
    disk.fail_sync_countdown = 0;
    try testing.expectError(
        error.IoError,
        host.accept(@embedFile("../../testdata/regtest/regtest-2.bin"), never),
    );
    try testing.expect(host.stopped);
    try testing.expectError(
        error.NodeStopped,
        query(&work, &host, &lookup, &.{ .getblockcount = {} }),
    );

    // Every Error variant maps cleanly to RpcError & HttpStatus and encodes valid JSON.
    var err_buf: [512]u8 = undefined;
    inline for (@typeInfo(Error).error_set.?) |f| {
        const err_val: Error = @field(Error, f.name);
        const re = to_rpc_error(err_val);
        const st = to_http_status(err_val);
        if (err_val == error.UnsupportedMethod) {
            try testing.expectEqual(rpc.HttpStatus.not_found, st);
        } else {
            try testing.expectEqual(rpc.HttpStatus.internal_server_error, st);
        }
        const raw = try rpc.encode_error(&err_buf, .v2, .{ .integer = 9 }, re);
        var sc = try rpc.json.Scanner.init(raw);
        _ = try sc.scan_value();
        try sc.expect_eof();
    }
}

test "real NU6.3/NU7 Mainnet blocks and v4/v5/v6 transactions from fixtures/nu7.zref" {
    const reference = @import("../../testing/root.zig").reference;
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var work: Workspace = undefined;
    work.init();
    var json_buf: [256 * 1024]u8 = undefined;
    var checked_versions: [7]u32 = @splat(0);

    // Check upgrade status transition across NU6.3 -> NU7 activation (3_543_404 -> 3_543_405).
    const pre_nu7 = populate_upgrades(&work, .mainnet, false, reference.activation - 1);
    try testing.expectEqual(rpc.UpgradeStatus.active, pre_nu7[9].status);
    try testing.expectEqual(rpc.UpgradeStatus.pending, pre_nu7[10].status);
    const at_nu7 = populate_upgrades(&work, .mainnet, false, reference.activation);
    try testing.expectEqual(rpc.UpgradeStatus.active, at_nu7[10].status);

    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const diff = try bits_to_difficulty(.mainnet, parsed.header.bits);
        try testing.expect(diff > 1_000_000.0);

        // Verify exact difficulty and block reply encoding on NU7 activation and final tip.
        if (rec.height == reference.activation or rec.height == reference.last) {
            work.parsed_block = parsed;
            const rep: rpc.Reply = .{
                .block = .{
                    .parsed_verbose = .{
                        .parsed = &work.parsed_block,
                        .raw_size = @intCast(rec.bytes.len),
                        .confirmations = @as(i64, reference.last - rec.height) + 1,
                        .height = rec.height,
                        .difficulty = diff,
                        .final_sapling_root = rec.roots[0],
                        .final_orchard_root = rec.roots[1],
                        .trees = .{},
                        .next_block_hash = null,
                    },
                },
            };
            _ = try expect_reply_encodes_valid_json(rep, &json_buf);
        }

        // Decode and encode real v4, v5, and v6 transactions through Workspace + rpc_wire.
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&tr);
            if (t.version <= 6 and checked_versions[t.version] < 3) {
                work.decoded_tx = t;
                const rep: rpc.Reply = .{
                    .raw_transaction = .{
                        .verbose = .{
                            .decoded = &work.decoded_tx,
                            .block_hash = rec.hash,
                            .confirmations = @as(i64, reference.last - rec.height) + 1,
                            .time = parsed.header.time,
                            .block_time = parsed.header.time,
                        },
                    },
                };
                const encoded = try expect_reply_encodes_valid_json(rep, &json_buf);
                const id_hex = c.display(digest.ids(&t).txid);
                try testing.expect(std.mem.indexOf(u8, encoded, &id_hex) != null);
                checked_versions[t.version] += 1;
            }
        }
    }
    try testing.expect(checked_versions[4] >= 1);
    try testing.expect(checked_versions[5] >= 1);
    try testing.expect(checked_versions[6] >= 1);
}

test "branch switch reorg updates live RPC queries and rejects stale tx_lookup" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var vol: [65536]u8 = undefined;
    var stb: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stb);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-2.bin"), never);

    var lookup = tx_mem.init(0x99);
    try lookup.rebuild_from_catalog(&host.catalog);
    const old_tip = host.catalog.tip();
    const old_tx = lookup.block_entry(2, 0).?.txid;

    // Build a heavier competing branch from height 1 (2 blocks -> height 3).
    const lease = try host.open_fork(1, never);
    var blk_buf: [512]u8 = undefined;
    for ([_]u64{ 501, 502 }) |tag| {
        const fork = try host.candidate(lease);
        const bytes = try regtest.candidate(&fork.head, .{ .nonce = 3, .tag = tag }, &blk_buf);
        try host.extend_fork(lease, bytes, never);
    }
    try testing.expectEqual(@as(u32, 1), try host.select_fork(lease));
    try testing.expectEqual(@as(u32, 3), host.catalog.height);

    var work: Workspace = undefined;
    work.init();

    // Old lookup still points at height 2 on discarded branch -> fail closed.
    try testing.expectError(
        error.IndexOutOfSync,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = old_tx, .verbose = false },
        }),
    );

    // Rebuilding lookup restores service for new branch; old branch block/tx are absent.
    try lookup.rebuild_from_catalog(&host.catalog);
    const new_tip_rep = try query(&work, &host, &lookup, &.{ .getbestblockhash = {} });
    const new_tip = new_tip_rep.best_block_hash;
    try testing.expect(!std.mem.eql(u8, &old_tip, &new_tip));
    try testing.expectError(
        error.BlockNotFound,
        query(&work, &host, &lookup, &.{
            .getblockheader = .{ .hash = old_tip, .verbose = true },
        }),
    );
    try testing.expectError(
        error.TransactionNotFound,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = old_tx, .verbose = false },
        }),
    );

    const new_tx = lookup.block_entry(3, 0).?.txid;
    const found = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = new_tx, .verbose = true },
    });
    try testing.expectEqual(@as(i64, 1), found.raw_transaction.verbose.confirmations.?);
    try testing.expectEqualSlices(u8, &new_tip, &found.raw_transaction.verbose.block_hash.?);
}

test "end-to-end HTTP + JSON-RPC decode -> query -> encode pipeline on node.Trial" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var vol: [65536]u8 = undefined;
    var stb: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stb);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, never);
    _ = try host.accept(@embedFile("../../testdata/regtest/regtest-1.bin"), never);

    var lookup = tx_mem.init(0x77);
    try lookup.rebuild_from_catalog(&host.catalog);
    var work: Workspace = undefined;
    work.init();
    var scratch: rpc.Scratch = .{};
    var req_buf: [1024]u8 = undefined;
    var resp_buf: [16384]u8 = undefined;

    // 1. Supported read-only call over full HTTP/1.1 framing.
    const http_req = try rpc.encode_http_request(
        &req_buf,
        "127.0.0.1:8232",
        .v2,
        .{ .string = "req-1" },
        .{ .getblockchaininfo = {} },
    );
    const decoded = rpc.decode_http_frame(http_req, rpc.max_http_body_bytes, &scratch).request;
    const reply = try query(&work, &host, &lookup, &decoded.rpc.call);
    const http_resp = try rpc.encode_http_reply(
        &resp_buf,
        decoded.rpc.version,
        decoded.rpc.id,
        reply,
        decoded.http.keep_alive,
    );
    try testing.expect(std.mem.startsWith(u8, http_resp, "HTTP/1.1 200 OK\r\n"));
    const body_off = std.mem.indexOf(u8, http_resp, "\r\n\r\n").? + 4;
    try testing.expect(std.mem.indexOf(u8, http_resp[body_off..], "\"id\":\"req-1\"") != null);
    try testing.expect(std.mem.indexOf(u8, http_resp[body_off..], "\"chain\":\"regtest\"") != null);

    // 2. Unsupported method over HTTP/1.1 maps cleanly to 404 + JSON-RPC -32601 error.
    const peer_req = try rpc.encode_http_request(
        &req_buf,
        "127.0.0.1:8232",
        .v2,
        .{ .integer = 42 },
        .{ .getpeerinfo = {} },
    );
    const peer_dec = rpc.decode_http_frame(peer_req, rpc.max_http_body_bytes, &scratch).request;
    const err_val = query(&work, &host, &lookup, &peer_dec.rpc.call);
    try testing.expectError(error.UnsupportedMethod, err_val);
    const http_err = try rpc.encode_http_error(
        &resp_buf,
        to_http_status(error.UnsupportedMethod),
        peer_dec.rpc.version,
        peer_dec.rpc.id,
        to_rpc_error(error.UnsupportedMethod),
        peer_dec.http.keep_alive,
    );
    try testing.expect(std.mem.startsWith(u8, http_err, "HTTP/1.1 404 Not Found\r\n"));
    const err_off = std.mem.indexOf(u8, http_err, "\r\n\r\n").? + 4;
    try testing.expect(std.mem.indexOf(u8, http_err[err_off..], "-32601") != null);
    try testing.expect(std.mem.indexOf(u8, http_err[err_off..], "\"id\":42") != null);
}

const v7 = @import("../../chain/root.zig").v7;
const merkle = @import("../../chain/root.zig").merkle;

const MockModernHead = struct {
    chain: headers.Chain,
    notes: pools.Trees,
    sprout_tree: sprout.Tree,
    balances: pools.Balances = @splat(0),
    fdldf: i64 = 0,
    reserve: ?ReserveState = .{ .balance = 41 },
    modern: bool = true,
};

const MockModernHost = struct {
    network: rules.Network = .regtest,
    catalog: catalog.Catalog,
    head: MockModernHead,
    index: idx.Index,
    stopped: bool = false,
};

const MockIdxMem = idx.Memory(.{
    .cells = 64,
    .changes = 16,
    .scripts = 512,
    .added_scripts = 256,
});

fn test_init_modern_host(
    entries: []catalog.Entry,
    bodies: []u8,
    imem: *MockIdxMem,
) !MockModernHost {
    const cat = try catalog.Catalog.init(.regtest, entries, bodies);
    const chain = try headers.Chain.init(.regtest);
    const index = imem.init(cat.tip());
    assert(cat.height == 0);
    assert(std.mem.eql(u8, &cat.tip(), &chain.tip));
    return .{
        .network = .regtest,
        .catalog = cat,
        .head = .{
            .chain = chain,
            .notes = pools.Trees.init(),
            .sprout_tree = sprout.Tree.init(),
            .balances = .{ 1_000, 0, 0, 0, 500, 100 },
            .fdldf = 50,
            .modern = true,
        },
        .index = index,
        .stopped = false,
    };
}

fn test_append_modern_block(host: *MockModernHost, raw: []const u8) !void {
    const parsed = try block.Parsed.parse(raw, .regtest);
    host.catalog.publish(&parsed, raw);
    const work = try headers.check_pow(.regtest, &parsed.header);
    try host.head.chain.extend_recording(&parsed.header, work);
    host.index.stamp.tip = parsed.header.hash;
    var r = try c.Reader.init(parsed.transactions);
    for (0..parsed.count) |_| {
        const btx = try block_tx.BlockTx.read(&r);
        const st = btx.standard_tx();
        const stride: u32 = if (st.version >= 5) 756 else 948;
        for (0..st.sapling.output_count) |n| {
            try host.head.notes.s.append(st.sapling.outputs[n * stride ..][32..64].*);
        }
        for (0..st.orchard.count) |n| {
            try host.head.notes.o.append(st.orchard.items[n * 820 ..][96..128].*);
        }
        for (0..st.ironwood.count) |n| {
            try host.head.notes.i.append(st.ironwood.items[n * 820 ..][96..128].*);
        }
    }
    assert(r.left() == 0);
    host.head.notes.roots[0] = host.head.notes.s.root();
    host.head.notes.roots[1] = host.head.notes.o.root();
    host.head.notes.roots[2] = host.head.notes.i.root();
    assert(host.catalog.height == host.head.chain.height);
}

fn test_build_nu8_regtest_block(
    out: []u8,
    parent: c.Hash,
    time: u32,
    tx_slices: []const []const u8,
) ![]const u8 {
    assert(tx_slices.len >= 1);
    var effects: merkle.Tree = .{ .kind = .transactions };
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    for (tx_slices) |raw| {
        var r = try c.Reader.init(raw);
        const btx = try block_tx.BlockTx.read(&r);
        assert(r.left() == 0);
        const ids = btx.ids();
        try effects.push(ids.txid);
        try auth_tree.push(ids.auth);
    }
    const mroot = effects.root();
    const aroot = auth_tree.root();
    const commit = c.digest("ZcashBlockCommit", .{ &c.zero, &aroot, &c.zero });

    var w: c.Writer = .{ .bytes = out };
    try w.int(i32, 4);
    try w.put(&parent);
    try w.put(&mroot);
    try w.put(&commit);
    try w.int(u32, time);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    try w.put(&c.zero);
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(tx_slices.len);
    for (tx_slices) |raw| try w.put(raw);
    return w.written();
}

fn test_build_pq_v7_tx(out: []u8) ![]const u8 {
    var eff_buf: [256]u8 = undefined;
    var ew: c.Writer = .{ .bytes = &eff_buf };
    try ew.compact(0); // legacy inputs
    try ew.compact(1); // 1 legacy output (value=60_000, OP_TRUE)
    try ew.int(u64, 60_000);
    try ew.compact(1);
    try ew.int(u8, 0x51);
    try ew.compact(1); // 1 PQ input
    try ew.put(&@as(c.Hash, @splat(0x33)));
    try ew.int(u32, 2);
    try ew.int(u32, 0xffff_fffe);
    try ew.compact(1); // 1 PQ output (value=30_000, format=0, scheme=1)
    try ew.int(u64, 30_000);
    try ew.int(u8, v7.pq_format_0);
    try ew.int(u8, v7.pq_scheme_bonsai);
    try ew.put(&@as(c.Hash, @splat(0x77)));
    try ew.int(u32, 0); // lock_time

    var auth_buf: [64]u8 = undefined;
    var aw: c.Writer = .{ .bytes = &auth_buf };
    try aw.compact(1); // sighash_info len = 1
    try aw.int(u8, v7.sighash_variant_0);
    try aw.compact(2); // pq input_script = [OP_1, OP_1]
    try aw.put(&.{ 0x51, 0x51 });

    var w: c.Writer = .{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0); // expiry
    try w.compact(3); // deltas: transparent=+10_000, fee=-6_000, nsm=-4_000
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, 10_000);
    try w.compact(v7.bundle_fee);
    try w.compact(0);
    try w.int(i64, -6_000);
    try w.compact(v7.bundle_nsm);
    try w.compact(0);
    try w.int(i64, -4_000);
    try w.compact(1); // effects: transparent
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(ew.written().len);
    try w.put(ew.written());
    try w.compact(1); // auths: transparent
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(aw.written().len);
    try w.put(aw.written());
    assert(w.pos > v7.header_len);
    assert(w.pos <= out.len);
    return w.written();
}

test "modern regtest shielded Ironwood blocks report NU7 epochs, trees, and verbosity 0/1/2" {
    var entries: [8]catalog.Entry = undefined;
    const bodies = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(bodies);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var imem: MockIdxMem = undefined;

    var host = try test_init_modern_host(&entries, bodies, &imem);
    try test_append_modern_block(&host, @embedFile("../../testdata/regtest/modern-shielded-1.bin"));
    try test_append_modern_block(&host, @embedFile("../../testdata/regtest/modern-shielded-2.bin"));
    try testing.expect(host.head.notes.i.size() > 0);

    var lookup = tx_mem.init(0x2026);
    try lookup.rebuild_from_catalog(&host.catalog);
    var work: Workspace = undefined;
    work.init();
    const json_buf = try testing.allocator.alloc(u8, 128 * 1024);
    defer testing.allocator.free(json_buf);

    // getblockchaininfo: modern regtest at height 2 -> NU7 active, NU8 pending at 25.
    const bi_rep = try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} });
    const bi = bi_rep.blockchain_info;
    try testing.expectEqualStrings("regtest", bi.chain);
    try testing.expectEqual(@as(usize, 12), bi.upgrades.len);
    try testing.expectEqual(rpc.UpgradeStatus.active, bi.upgrades[10].status);
    try testing.expectEqual(rpc.UpgradeStatus.pending, bi.upgrades[11].status);
    try testing.expectEqual(rules.Epoch.nu7.branch(), bi.consensus.chain_tip);
    try testing.expectEqual(rules.Epoch.nu7.branch(), bi.consensus.next_block);
    try testing.expectEqual(@as(usize, 7), bi.value_pools.len);
    try testing.expectEqualStrings("ironwood", bi.value_pools[5].id);
    _ = try expect_reply_encodes_valid_json(bi_rep, json_buf);

    // z_gettreestate at tip (height 2) and historical height 1: non-empty Ironwood frontiers.
    const ts2 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = 2 } },
    });
    try testing.expect(ts2.tree_state.ironwood != null);
    try testing.expect(ts2.tree_state.ironwood.?.final_state.?.len > 3);
    try testing.expectEqualSlices(
        u8,
        &host.head.notes.roots[2],
        &ts2.tree_state.ironwood.?.final_root.?,
    );
    _ = try expect_reply_encodes_valid_json(ts2, json_buf);

    const ts1 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = 1 } },
    });
    try testing.expect(ts1.tree_state.ironwood != null);
    try testing.expect(ts1.tree_state.ironwood.?.final_state.?.len > 3);
    try testing.expect(!std.mem.eql(
        u8,
        &ts1.tree_state.ironwood.?.final_root.?,
        &ts2.tree_state.ironwood.?.final_root.?,
    ));
    _ = try expect_reply_encodes_valid_json(ts1, json_buf);

    // getblock verbosity 0, 1, 2 & getrawtransaction verbose on v6 Ironwood shielded coinbase.
    for ([_]u8{ 0, 1, 2 }) |v| {
        const rep = try query(&work, &host, &lookup, &.{
            .getblock = .{ .target = .{ .height = 1 }, .verbosity = v },
        });
        const out = try expect_reply_encodes_valid_json(rep, json_buf);
        if (v == 2) try testing.expect(std.mem.indexOf(u8, out, "\"ironwood\":{") != null);
    }
    const cb1_txid = lookup.block_entry(1, 0).?.txid;
    const rtx_v = try query(&work, &host, &lookup, &.{
        .getrawtransaction = .{ .txid = cb1_txid, .verbose = true },
    });
    const rtx_json = try expect_reply_encodes_valid_json(rtx_v, json_buf);
    try testing.expect(std.mem.indexOf(u8, rtx_json, "\"version\":6") != null);
    try testing.expect(std.mem.indexOf(u8, rtx_json, "\"ironwood\":{") != null);

    // Negative: modern = true on non-regtest fails closed with InvalidProfile.
    host.network = .mainnet;
    try testing.expectError(
        error.InvalidProfile,
        query(&work, &host, &lookup, &.{ .getblockcount = {} }),
    );
}

test "modern regtest NU8 v7 blocks decode coinbase, legacy, PQ, and shielded TXs in all RPCs" {
    var entries: [32]catalog.Entry = undefined;
    const bodies = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(bodies);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var imem: MockIdxMem = undefined;

    var host = try test_init_modern_host(&entries, bodies, &imem);
    try test_append_modern_block(&host, @embedFile("../../testdata/regtest/modern-1.bin"));
    try test_append_modern_block(&host, @embedFile("../../testdata/regtest/modern-2.bin"));

    // Fill heights 3..24 with valid regtest v6 blocks to reach the NU7 -> NU8 edge at height 24.
    var tmp_blk: [65536]u8 = undefined;
    const cb1_parsed = try block.Parsed.parse(@embedFile(
        "../../testdata/regtest/modern-1.bin",
    ), .regtest);
    for (3..25) |h| {
        const b = try test_build_nu8_regtest_block(
            &tmp_blk,
            host.catalog.tip(),
            1_296_700_000 + @as(u32, @intCast(h)) * 25,
            &.{cb1_parsed.transactions},
        );
        try test_append_modern_block(&host, b);
    }

    var work: Workspace = undefined;
    work.init();
    var lookup = tx_mem.init(0x7007);
    try lookup.rebuild_from_catalog(&host.catalog);
    const json_buf = try testing.allocator.alloc(u8, 512 * 1024);
    defer testing.allocator.free(json_buf);

    // Height 24 edge: chaintip = NU7, nextblock = NU8, NU8 pending.
    const bi24 = (try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} })).blockchain_info;
    try testing.expectEqual(rules.Epoch.nu7.branch(), bi24.consensus.chain_tip);
    try testing.expectEqual(rules.Epoch.nu8.branch(), bi24.consensus.next_block);
    try testing.expectEqual(rpc.UpgradeStatus.pending, bi24.upgrades[11].status);

    // Height 25 (NU8): multi-tx v7 block with coinbase, Sapling+Orchard+Ironwood, legacy, and PQ.
    var pq_tx_buf: [512]u8 = undefined;
    const pq_tx = try test_build_pq_v7_tx(&pq_tx_buf);
    const v7_cb = @embedFile("../../testdata/v7/v7-vec-4.bin");
    const v7_shielded = @embedFile("../../testdata/v7/v7-vec-0.bin");
    const v7_legacy = @embedFile("../../testdata/v7/v7-vec-5.bin");
    const b25 = try test_build_nu8_regtest_block(
        &tmp_blk,
        host.catalog.tip(),
        1_296_721_002,
        &.{ v7_cb, v7_shielded, v7_legacy, pq_tx },
    );
    try test_append_modern_block(&host, b25);
    try lookup.append_from_catalog(&host.catalog, 25);

    // Height 25 getblockchaininfo: NU8 active, 7 value pools incl. ironwood and fdldf.
    const bi25_rep = try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} });
    const bi25 = bi25_rep.blockchain_info;
    try testing.expectEqual(rules.Epoch.nu8.branch(), bi25.consensus.chain_tip);
    try testing.expectEqual(rules.Epoch.nu8.branch(), bi25.consensus.next_block);
    try testing.expectEqual(rpc.UpgradeStatus.active, bi25.upgrades[11].status);
    try testing.expectEqual(@as(usize, 7), bi25.value_pools.len);
    try testing.expectEqualStrings("fdldf", bi25.value_pools[6].id);
    try testing.expectEqual(@as(i64, 50), bi25.value_pools[6].chain_value_zat);
    try testing.expectEqual(@as(i64, 1_650), bi25.chain_supply.?.chain_value_zat);
    try testing.expectEqual(@as(i64, 41), bi25.nsm.?.chain_value_zat);
    try testing.expect(bi25.nsm.?.monitored);
    _ = try expect_reply_encodes_valid_json(bi25_rep, json_buf);

    // Height 25 getblock verbosity 0, 1, 2 (streams all 4 v7 txs cleanly!).
    const g0 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .height = 25 }, .verbosity = 0 },
    });
    try testing.expectEqualSlices(u8, b25, g0.block.raw);
    const g1 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .height = 25 }, .verbosity = 1 },
    });
    const g1_json = try expect_reply_encodes_valid_json(g1, json_buf);
    try testing.expect(std.mem.indexOf(u8, g1_json, "\"nTx\":4") != null);
    const g2 = try query(&work, &host, &lookup, &.{
        .getblock = .{ .target = .{ .height = 25 }, .verbosity = 2 },
    });
    const g2_json = try expect_reply_encodes_valid_json(g2, json_buf);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"coinbase\":{") != null);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"kind\":\"pq\"") != null);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"pqCommitment\":") != null);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"vShieldedSpend\":[") != null);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"orchard\":{") != null);
    try testing.expect(std.mem.indexOf(u8, g2_json, "\"ironwood\":{") != null);

    // getrawtransaction (default & verbose) for all 4 v7 transactions in block 25.
    for (0..4) |ti| {
        const loc = lookup.block_entry(25, @intCast(ti)).?;
        const raw_rep = try query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = loc.txid, .verbose = false },
        });
        try testing.expectEqual(@as(usize, loc.len), raw_rep.raw_transaction.raw.len);
        const verb_rep = try query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = loc.txid, .verbose = true },
        });
        try testing.expect(verb_rep.raw_transaction == .verbose_block_tx);
        const verb_json = try expect_reply_encodes_valid_json(verb_rep, json_buf);
        try testing.expect(std.mem.indexOf(u8, verb_json, "\"version\":7") != null);
        if (ti == 3) {
            try testing.expect(std.mem.indexOf(u8, verb_json, "\"feeZat\":-6000") != null);
            try testing.expect(std.mem.indexOf(u8, verb_json, "\"nsmDeltaZat\":-4000") != null);
            try testing.expect(std.mem.indexOf(u8, verb_json, "\"pqScheme\":1") != null);
        }
    }

    // z_gettreestate at height 25 (non-empty Sapling, Orchard, Ironwood) & historical height 24.
    const ts25 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = 25 } },
    });
    try testing.expect(ts25.tree_state.sapling.final_state.?.len > 3);
    try testing.expect(ts25.tree_state.orchard.final_state.?.len > 3);
    try testing.expect(ts25.tree_state.ironwood.?.final_state.?.len > 3);
    _ = try expect_reply_encodes_valid_json(ts25, json_buf);

    const ts24 = try query(&work, &host, &lookup, &.{
        .z_gettreestate = .{ .target = .{ .height = 24 } },
    });
    const ts24_sap = ts24.tree_state.sapling.final_state.?;
    const ts24_orc = ts24.tree_state.orchard.final_state.?;
    try testing.expectEqualSlices(u8, &trees.empty_legacy_tree, ts24_sap);
    try testing.expectEqualSlices(u8, &trees.empty_legacy_tree, ts24_orc);
    _ = try expect_reply_encodes_valid_json(ts24, json_buf);

    // Negative: v7 tx or block queried when modern = false (Canopy regtest) fails closed.
    host.head.modern = false;
    const pq_txid = lookup.block_entry(25, 3).?.txid;
    try testing.expectError(
        error.UnsupportedTransactionVersion,
        query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = pq_txid, .verbose = true },
        }),
    );
    for ([_]u8{ 1, 2 }) |v| {
        try testing.expectError(
            error.UnsupportedTransactionVersion,
            query(&work, &host, &lookup, &.{
                .getblock = .{ .target = .{ .height = 25 }, .verbosity = v },
            }),
        );
    }
}

test "contiguous 26-block modern regtest chain from .lab/modern/1..26.bin (when present)" {
    const first_file = std.fs.cwd().openFile(".lab/modern/1.bin", .{}) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    first_file.close();

    var entries: [32]catalog.Entry = undefined;
    const bodies = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(bodies);
    const tx_mem = try testing.allocator.create(TestTxMem);
    defer testing.allocator.destroy(tx_mem);
    var imem: MockIdxMem = undefined;

    var host = try test_init_modern_host(&entries, bodies, &imem);
    const hashes_txt = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        ".lab/modern/hashes",
        8192,
    );
    defer testing.allocator.free(hashes_txt);
    var line_iter = std.mem.tokenizeAny(u8, hashes_txt, "\r\n");

    var path_buf: [64]u8 = undefined;
    for (1..27) |h| {
        const path = try std.fmt.bufPrint(&path_buf, ".lab/modern/{d}.bin", .{h});
        const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, path, c.max_block);
        defer testing.allocator.free(bytes);
        try test_append_modern_block(&host, bytes);
        const want_hex = line_iter.next().?;
        try testing.expectEqualStrings(want_hex, &c.display(host.catalog.tip()));
    }

    var lookup = tx_mem.init(0x2626);
    try lookup.rebuild_from_catalog(&host.catalog);
    var work: Workspace = undefined;
    work.init();
    const json_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(json_buf);

    try testing.expectEqual(
        @as(u32, 26),
        (try query(&work, &host, &lookup, &.{ .getblockcount = {} })).block_count,
    );
    const bi = (try query(&work, &host, &lookup, &.{ .getblockchaininfo = {} })).blockchain_info;
    try testing.expectEqual(rules.Epoch.nu8.branch(), bi.consensus.chain_tip);
    try testing.expectEqual(rules.Epoch.nu8.branch(), bi.consensus.next_block);
    try testing.expectEqual(rpc.UpgradeStatus.active, bi.upgrades[11].status);

    // Verify heights 1 (v6 NU7), 24 (v6 NU7), 25 (v7 NU8), and 26 (v7 NU8) across all read RPCs.
    for ([_]u32{ 1, 24, 25, 26 }) |h| {
        const bh = (try query(&work, &host, &lookup, &.{
            .getblockhash = .{ .index = @intCast(h) },
        })).block_hash;
        const hdr = try query(&work, &host, &lookup, &.{
            .getblockheader = .{ .hash = bh, .verbose = true },
        });
        try testing.expectEqual(h, hdr.block_header.verbose.height);
        _ = try expect_reply_encodes_valid_json(hdr, json_buf);

        for ([_]u8{ 0, 1, 2 }) |v| {
            const b_rep = try query(&work, &host, &lookup, &.{
                .getblock = .{ .target = .{ .height = @intCast(h) }, .verbosity = v },
            });
            const b_json = try expect_reply_encodes_valid_json(b_rep, json_buf);
            if (v == 2 and h >= 25) {
                try testing.expect(std.mem.indexOf(u8, b_json, "\"version\":7") != null);
                try testing.expect(std.mem.indexOf(u8, b_json, "\"coinbase\":{") != null);
            }
        }
        const txid = lookup.block_entry(h, 0).?.txid;
        const tx_rep = try query(&work, &host, &lookup, &.{
            .getrawtransaction = .{ .txid = txid, .verbose = true },
        });
        _ = try expect_reply_encodes_valid_json(tx_rep, json_buf);

        const ts = try query(&work, &host, &lookup, &.{
            .z_gettreestate = .{ .target = .{ .height = @intCast(h) } },
        });
        try testing.expect(ts.tree_state.ironwood != null);
        _ = try expect_reply_encodes_valid_json(ts, json_buf);
    }
}

test "RPC separates the reserve from all seven value pools at zero and the supply cap" {
    var work: Workspace = undefined;
    work.init();
    const amounts = pools.Balances{ 1, 2, 0, 4, 5, 6 };
    const reported = try populate_value_pools(&work, &amounts, 7);
    try testing.expectEqual(@as(i64, 25), reported.total);
    const order = [7]i64{ 1, 2, 0, 4, 6, 5, 7 };
    for (reported.pools, order) |pool, amount| {
        try testing.expectEqual(amount, pool.chain_value_zat);
        try testing.expectEqual(amount != 0, pool.monitored);
    }
    const empty = pools.Balances{ 0, 0, 0, 0, 0, 0 };
    const full = try populate_value_pools(&work, &empty, c.max_money);
    try testing.expectEqual(c.max_money, full.total);
    try testing.expectError(error.SupplyOverflow, populate_value_pools(&work, &empty, -1));
    try testing.expectError(
        error.SupplyOverflow,
        populate_value_pools(&work, &amounts, c.max_money),
    );
    const zero = ReserveState{ .balance = 0 };
    try testing.expect(!(try nsm_balance(null, .nu6_3)).monitored);
    try testing.expect((try nsm_balance(zero, .nu7)).monitored);
    try testing.expect((try nsm_balance(zero, .nu8)).monitored);
    try testing.expectError(error.InvalidProfile, nsm_balance(null, .nu7));
    try testing.expectError(error.InvalidProfile, nsm_balance(zero, .nu6_3));
    const large = ReserveState{ .balance = std.math.maxInt(u64) };
    try testing.expectError(error.SupplyOverflow, nsm_balance(large, .nu8));
}
