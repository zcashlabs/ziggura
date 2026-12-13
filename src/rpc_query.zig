//! Read-only Zcash JSON-RPC query adapter over a live `node.Production` or `node.Trial`.
//!
//! Pure single-owner view into live `host.catalog`, `host.head`, `host.index`, and a
//! synchronized `tx_lookup.Index`. No OS calls, no dynamic allocator, no recursion. All
//! returned slices and pointers inside `rpc_wire.Reply` borrow directly from `work` and
//! `host.catalog` until the next `query()` call or chain mutation.
//!
//! Supported read-only methods:
//! - `getblockcount`, `getbestblockhash`, `getblockhash`
//! - `getblockheader`, `getblock` (verbosity 0 and 1; verbosity 2 fails closed)
//! - `getblockchaininfo`, `getinfo`, `z_gettreestate`
//! - `getrawtransaction` (confirmed transactions including genesis via `tx_lookup.Index`)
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
//! - Network upgrade schedules and branch IDs: Zcash ZIPs 200..259 (MIT License),
//!   comptime-verified against local `src/rules.zig`.
//! - Relay fee and P2P protocol version constants: local `src/policy.zig` and `src/peer.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const rules = @import("rules.zig");
const block = @import("block.zig");
const pow = @import("pow.zig");
const difficulty = @import("difficulty.zig");
const catalog = @import("catalog.zig");
const idx = @import("index.zig");
const ledger = @import("ledger.zig");
const peer = @import("peer.zig");
const policy = @import("policy.zig");
const sapling = @import("sapling_tree.zig");
const sprout = @import("sprout.zig");
const tx_lookup = @import("tx_lookup.zig");
const rpc = @import("rpc_wire.zig");
pub const trees = @import("rpc_query_trees.zig");

pub const max_value_pools: u32 = 6;
pub const max_upgrades: u32 = 12;

/// Software version matching `src/main.zig` (`0.1.0`) in Zcash numeric client-version format.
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
    IndexOutOfSync,
    HeightOutOfRange,
    BlockNotFound,
    TransactionNotFound,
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
    value_pools: [max_value_pools]rpc.ValuePool = undefined,
    upgrades: [max_upgrades]rpc.UpgradeInfo = undefined,
    sprout_state: [sprout.tree.legacy_max_bytes]u8 = @splat(0),
    sapling_state: [sapling.legacy_max_bytes]u8 = @splat(0),
    orchard_state: [trees.orchard_legacy_max_bytes]u8 = @splat(0),
    ironwood_state: [trees.orchard_legacy_max_bytes]u8 = @splat(0),

    pub fn init(self: *Workspace) void {
        self.parsed_block = undefined;
        self.decoded_tx = undefined;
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
    catalog: *const catalog.Catalog,
    head: *const ledger.State,
    index: *const idx.Index,
    size_on_disk: u64,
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
    _ = pow.decode_target(bits) catch return error.InvalidDifficulty;
    const net: difficulty.Network = @enumFromInt(@intFromEnum(network));
    const limit_bits = difficulty.pow_limit_bits(net);
    const limit_shift: i32 = @intCast((limit_bits >> 24) & 0xff);
    const limit_mant: u32 = limit_bits & 0x007f_ffff;
    assert(limit_shift >= 3);
    assert(limit_mant > 0);

    const raw_shift: u8 = @intCast((bits >> 24) & 0xff);
    const raw_mant: u32 = bits & 0x007f_ffff;
    const eff_shift: i32 = if (raw_shift <= 3) 3 else @intCast(raw_shift);
    const eff_mant: u32 = if (raw_shift <= 3)
        raw_mant >> @intCast(8 * (3 - raw_shift))
    else
        raw_mant;
    assert(eff_mant > 0);

    var diff: f64 = @as(f64, @floatFromInt(limit_mant)) / @as(f64, @floatFromInt(eff_mant));
    var shift = eff_shift;
    for (0..35) |_| {
        if (shift == limit_shift) break;
        if (shift < limit_shift) {
            diff *= 256.0;
            shift += 1;
        } else {
            diff /= 256.0;
            shift -= 1;
        }
    }
    assert(shift == limit_shift);
    assert(std.math.isFinite(diff));
    assert(diff > 0.0);
    return diff;
}

/// Executes a read-only Zcash RPC `call` against a live node pointer (`*node.Production`,
/// `*const node.Production`, `*node.Trial`, or `*const node.Trial`) and synchronized `lookup`.
pub fn query(
    work: *Workspace,
    host: anytype,
    lookup: *const tx_lookup.Index,
    call: *const rpc.Call,
) Error!rpc.Reply {
    const view = try extract_view(host);
    return dispatch(work, &view, lookup, call);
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
    const size_on_disk: u64 = if (@hasField(Child, "log"))
        host.log.committed_tail()
    else
        host.catalog.used;
    const view: HostView = .{
        .network = host.network,
        .catalog = &host.catalog,
        .head = &host.head,
        .index = &host.index,
        .size_on_disk = size_on_disk,
    };
    assert(view.network == view.catalog.network);
    assert(view.network == view.head.chain.network);
    assert(view.catalog.height == view.head.chain.height);
    assert(std.mem.eql(u8, &view.catalog.tip(), &view.head.chain.tip));
    assert(std.mem.eql(u8, &view.catalog.tip(), &view.index.stamp.tip));
    return view;
}

fn dispatch(
    work: *Workspace,
    view: *const HostView,
    lookup: *const tx_lookup.Index,
    call: *const rpc.Call,
) Error!rpc.Reply {
    assert(view.catalog.height == view.head.chain.height);
    assert(view.head.chain.count >= 1);
    return switch (call.*) {
        .getblockcount => .{ .block_count = view.catalog.height },
        .getbestblockhash => .{ .best_block_hash = view.catalog.tip() },
        .getblockhash => |p| handle_getblockhash(view, p),
        .getblockheader => |p| handle_getblockheader(view, p),
        .getblock => |p| handle_getblock(work, view, p),
        .getblockchaininfo => handle_getblockchaininfo(work, view),
        .getinfo => handle_getinfo(view),
        .z_gettreestate => |p| handle_z_gettreestate(work, view, p),
        .getrawtransaction => |p| handle_getrawtransaction(work, view, lookup, p),
        .getpeerinfo,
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
    const sapling_root = trees.header_sapling_root(
        view.catalog,
        view.head,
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
    if (p.verbosity > 1) return error.UnsupportedVerbosity;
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
    const diff = try bits_to_difficulty(view.network, work.parsed_block.header.bits);
    const meta = trees.block_tree_meta(
        view.catalog,
        view.head,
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
            },
        },
    };
}

fn handle_getblockchaininfo(work: *Workspace, view: *const HostView) Error!rpc.Reply {
    const tip_height = view.catalog.height;
    const active = rules.epoch(view.network, tip_height);
    const next_height = std.math.add(u32, tip_height, 1) catch return error.HeightOutOfRange;
    const next_epoch = rules.epoch(view.network, next_height);
    const diff = try bits_to_difficulty(view.network, view.head.chain.samples[0].bits);
    const supply = try populate_value_pools(work, &view.head.balances, active);
    const upgrades = populate_upgrades(work, view.network, tip_height);
    const work_u64: u64 = @intCast(@min(view.head.chain.work, std.math.maxInt(u64)));
    // Only regtest is self-contained without an external wall clock or peer view.
    const progress: f64 = if (view.network == .regtest) 1.0 else 0.0;
    assert(upgrades.len <= max_upgrades);
    assert(supply.pools.len >= 5);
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
            .commitments = view.head.sprout_tree.size(),
            .estimated_height = tip_height,
            .chain_supply = .{
                .id = "",
                .chain_value_zat = supply.total,
                .monitored = true,
            },
            .value_pools = supply.pools,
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

fn populate_value_pools(
    work: *Workspace,
    balances: *const [6]i64,
    active: rules.Epoch,
) Error!PoolSummary {
    var total: i128 = 0;
    for (balances.*) |val| {
        if (val < 0 or val > c.max_money) return error.SupplyOverflow;
        total += val;
    }
    if (total < 0 or total > c.max_money) return error.SupplyOverflow;

    work.value_pools[0] = .{
        .id = "transparent",
        .chain_value_zat = balances[0],
        .monitored = true,
    };
    work.value_pools[1] = .{ .id = "sprout", .chain_value_zat = balances[1], .monitored = true };
    work.value_pools[2] = .{ .id = "sapling", .chain_value_zat = balances[2], .monitored = true };
    work.value_pools[3] = .{ .id = "orchard", .chain_value_zat = balances[3], .monitored = true };
    work.value_pools[4] = .{ .id = "lockbox", .chain_value_zat = balances[5], .monitored = true };
    var count: u32 = 5;
    if (active.at_least(.nu6_3) or balances[4] > 0) {
        work.value_pools[5] = .{
            .id = "ironwood",
            .chain_value_zat = balances[4],
            .monitored = true,
        };
        count = 6;
    }
    assert(count == 5 or count == 6);
    assert(total <= c.max_money);
    return .{ .total = @intCast(total), .pools = work.value_pools[0..count] };
}

fn populate_upgrades(
    work: *Workspace,
    network: rules.Network,
    tip_height: u32,
) []const rpc.UpgradeInfo {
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

fn handle_getinfo(view: *const HostView) Error!rpc.Reply {
    const tip_height = view.catalog.height;
    const diff = try bits_to_difficulty(view.network, view.head.chain.samples[0].bits);
    const next_height = tip_height +| 1;
    const pol = policy.policy_for(view.network, next_height);
    assert(pol.min_relay_fee_per_kb <= @as(u64, @intCast(c.max_money)));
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
            .relay_fee_zat = @intCast(pol.min_relay_fee_per_kb),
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
    const state = trees.build_tree_state(view.catalog, view.head, &hdr, height, &bufs) catch |err|
        return map_tree_error(err);
    assert(state.height == height);
    assert(std.mem.eql(u8, &state.hash, &hdr.hash));
    return .{ .tree_state = state };
}

fn handle_getrawtransaction(
    work: *Workspace,
    view: *const HostView,
    lookup: *const tx_lookup.Index,
    p: rpc.GetRawTransactionParams,
) Error!rpc.Reply {
    const found = if (p.block_hash) |bh|
        try lookup_tx_in_block(view.catalog, lookup, p.txid, bh)
    else
        try lookup_tx_any(view.catalog, lookup, p.txid);

    assert(found.location.height <= view.catalog.height);
    assert(found.bytes.len == found.location.len);
    if (!p.verbose) {
        return .{ .raw_transaction = .{ .raw = found.bytes } };
    }
    const decoded = tx.Tx.decode(found.bytes) catch return error.CorruptTransaction;
    if (decoded.version < 1 or decoded.version > 6) return error.UnsupportedTransactionVersion;
    work.decoded_tx = decoded;
    const hdr = try parse_catalog_header(view.catalog, found.location.height);
    const confirmations: i64 = @as(i64, view.catalog.height - found.location.height) + 1;
    assert(confirmations >= 1);
    return .{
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
}

fn lookup_tx_any(
    cat: *const catalog.Catalog,
    lookup: *const tx_lookup.Index,
    txid: c.Hash,
) Error!tx_lookup.RawTx {
    if (lookup.block_count == 0 or lookup.base_height != 0) return error.IndexOutOfSync;
    const tip_h = lookup.tip_height() orelse return error.IndexOutOfSync;
    const tip_hash = lookup.tip_hash() orelse return error.IndexOutOfSync;
    if (tip_h != cat.height) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &tip_hash, &cat.tip())) return error.IndexOutOfSync;

    const raw_opt = lookup.lookup_raw(cat, txid) catch |err| {
        return if (err == error.CatalogMismatch) error.IndexOutOfSync else error.CorruptBlock;
    };
    const raw = raw_opt orelse return error.TransactionNotFound;
    assert(raw.location.height <= cat.height);
    assert(std.mem.eql(u8, &raw.location.txid, &txid));
    return raw;
}

fn lookup_tx_in_block(
    cat: *const catalog.Catalog,
    lookup: *const tx_lookup.Index,
    txid: c.Hash,
    block_hash: c.Hash,
) Error!tx_lookup.RawTx {
    const height = cat.height_of(block_hash) orelse return error.BlockNotFound;
    const tx_count = lookup.block_tx_count(height) orelse return error.IndexOutOfSync;
    const slot = height - lookup.base_height;
    if (!std.mem.eql(u8, &lookup.blocks[slot].block_hash, &block_hash)) {
        return error.IndexOutOfSync;
    }
    const fast = lookup.lookup_raw(cat, txid) catch |err| {
        return if (err == error.CatalogMismatch) error.IndexOutOfSync else error.CorruptBlock;
    };
    if (fast) |hit| {
        if (hit.location.height == height) {
            assert(std.mem.eql(u8, &hit.location.txid, &txid));
            return hit;
        }
    }
    const raw_block = cat.at(height) catch return error.CorruptBlock;
    var i: u32 = 0;
    while (i < tx_count) : (i += 1) {
        const loc = lookup.block_entry(height, i) orelse return error.IndexOutOfSync;
        if (std.mem.eql(u8, &loc.txid, &txid)) {
            if (loc.len == 0 or
                loc.offset > raw_block.len or
                loc.len > raw_block.len - loc.offset)
            {
                return error.CorruptBlock;
            }
            const bytes = raw_block[loc.offset..][0..loc.len];
            assert(bytes.len == loc.len);
            return .{ .location = loc, .bytes = bytes };
        }
    }
    return error.TransactionNotFound;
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
const node = @import("node.zig");
const journal = @import("journal.zig");
const regtest = @import("regtest.zig");
const digest = @import("digest.zig");

const never: u64 = std.math.maxInt(u32);
const test_journal_id: journal.JournalId = @splat(0x42);

const TestTxMem = tx_lookup.Memory(.{
    .blocks = 512,
    .entries = 4096,
    .slots = 8192,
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
        *const tx_lookup.Index,
        *const rpc.Call,
    ) Error!rpc.Reply;
    const TrialFn = *const fn (
        *Workspace,
        *node.Trial,
        *const tx_lookup.Index,
        *const rpc.Call,
    ) Error!rpc.Reply;
    const p: ProdFn = &struct {
        fn call(
            w: *Workspace,
            h: *const node.Production,
            l: *const tx_lookup.Index,
            req: *const rpc.Call,
        ) Error!rpc.Reply {
            return query(w, h, l, req);
        }
    }.call;
    const t: TrialFn = &struct {
        fn call(
            w: *Workspace,
            h: *node.Trial,
            l: *const tx_lookup.Index,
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

    _ = try host.accept(@embedFile("testdata/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("testdata/regtest-2.bin"), never);
    _ = try host.accept(@embedFile("testdata/regtest-3.bin"), never);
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

    // 4. getblock (verbosity 0 and 1 by height, negative height, and hash)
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
    _ = try expect_reply_encodes_valid_json(blk1, &json_buf);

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
    try testing.expectEqual(@as(usize, 5), bi.value_pools.len);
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
        const path = std.fmt.comptimePrint("testdata/main-{d}.bin", .{h});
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
    _ = try host.accept(@embedFile("testdata/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("testdata/regtest-2.bin"), never);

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
            .getblock = .{ .target = .{ .height = 0 }, .verbosity = 2 },
        }),
    );
    try testing.expectError(error.InvalidDifficulty, bits_to_difficulty(.mainnet, 0));
    try testing.expectError(error.InvalidDifficulty, bits_to_difficulty(.mainnet, 0x1f80_0001));
    const bad_balances = [6]i64{ c.max_money, 1, 0, 0, 0, 0 };
    try testing.expectError(
        error.SupplyOverflow,
        populate_value_pools(&work, &bad_balances, .canopy),
    );

    // Poisoned / stopped node fails closed with NodeStopped.
    disk.fail_sync_countdown = 0;
    try testing.expectError(
        error.IoError,
        host.accept(@embedFile("testdata/regtest-2.bin"), never),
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
    const reference = @import("reference.zig");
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
    const pre_nu7 = populate_upgrades(&work, .mainnet, reference.activation - 1);
    try testing.expectEqual(rpc.UpgradeStatus.active, pre_nu7[9].status);
    try testing.expectEqual(rpc.UpgradeStatus.pending, pre_nu7[10].status);
    const at_nu7 = populate_upgrades(&work, .mainnet, reference.activation);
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
    _ = try host.accept(@embedFile("testdata/regtest-1.bin"), never);
    _ = try host.accept(@embedFile("testdata/regtest-2.bin"), never);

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
    _ = try host.accept(@embedFile("testdata/regtest-1.bin"), never);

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
