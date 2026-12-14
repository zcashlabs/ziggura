//! An accepted parent owns the three completed note trees. Changes here apply to a
//! private copy. Newly computed roots become eligible only at the next block.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const idx = @import("index/root.zig");
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const funding = @import("../consensus/root.zig").funding;
const history = @import("../consensus/root.zig").history;
const sapling = @import("../consensus/root.zig").sapling_tree;
const orchard = @import("../consensus/root.zig").orchard_tree;
const subtrees = @import("subtree_index.zig");

pub const Error = block.Error || idx.Error || sapling.Error || orchard.Error ||
    history.Error || error{ UnknownAnchor, BadPoolBalance, SupplyMismatch };
pub const Roots = [3]c.Hash;
pub const Balances = [6]i64;

/// ZIP 234 initializes the reserve once, from the final balances before NU7.
/// The network's measured value is a check on the history we actually accepted.
pub fn finish_reserve(
    network: funding.Network,
    height: u32,
    balances: Balances,
    advanced: ?funding.ReserveState,
) (Error || funding.Error)!?funding.ReserveState {
    const activation = funding.subsidy.params(network).nu7 orelse return advanced;
    assert(activation > 0);
    assert(network != .regtest);
    if (height >= activation) return advanced orelse error.MissingReserveState;
    if (advanced != null) return error.SupplyMismatch;
    if (height != activation - 1) return null;

    var circulating: u128 = 0;
    for (balances) |amount| {
        if (amount < 0 or amount > c.max_money) return error.BadPoolBalance;
        circulating += @intCast(amount);
    }
    const issued = try funding.subsidy.scheduled_issuance(network, height);
    const seed = funding.ReserveState.seed(network);
    if (circulating + seed.balance != issued) return error.SupplyMismatch;
    return seed;
}

pub const Delta = struct {
    // Use a signed wide accumulator across an entire block. A valid transaction
    // may move the same value again and again through local transparent outputs.
    amounts: [6]i128 = @splat(0),

    pub fn account(self: *Delta, t: *const tx.Tx, input: i64) void {
        assert(input >= 0);
        assert(input <= c.max_money);
        self.amounts[0] += t.output_value - input;
        self.amounts[2] -= t.sapling.balance;
        self.amounts[3] -= t.orchard.balance;
        self.amounts[4] -= t.ironwood.balance;
    }

    /// Accumulates a transaction's Sprout chain value pool delta (`vpub_old - vpub_new`).
    /// Positive shields into Sprout; negative withdraws from Sprout (ZIP 209 / Zebra RFC 0012).
    pub fn account_sprout(self: *Delta, pool_delta: i64) void {
        assert(pool_delta >= -c.max_money);
        assert(pool_delta <= c.max_money);
        self.amounts[1] += pool_delta;
    }

    pub fn apply(
        self: *Delta,
        parent: Balances,
        coinbase: *const funding.CoinbaseReport,
    ) Error!Balances {
        self.amounts[5] = coinbase.split.deferred_delta;
        var next: Balances = undefined;
        var sum: i128 = 0;
        var total: i128 = 0;
        for (parent, self.amounts, &next) |value, delta, *result| {
            const amount = value + delta;
            if (amount < 0 or amount > c.max_money) return error.BadPoolBalance;
            result.* = @intCast(amount);
            total += amount;
            sum += delta;
        }
        // Check the supply identity independently of individual fee computations.
        const new = @as(i128, coinbase.split.total_subsidy) - coinbase.unclaimed_value;
        if (sum != new - coinbase.fees.nsm_removed) return error.SupplyMismatch;
        if (total > c.max_money) return error.BadPoolBalance;
        assert(total >= 0);
        assert(self.amounts[5] == coinbase.split.deferred_delta);
        return next;
    }
};

pub const Trees = struct {
    s: sapling.Tree,
    o: orchard.Tree,
    i: orchard.Tree,
    roots: Roots,
    dirty: [3]bool = @splat(false),
    // Per-block receipt. Historical rows belong to the owning node.
    completed: subtrees.Delta = subtrees.none,

    pub fn sizes(self: *const Trees) [3]u64 {
        const sizes_now = [3]u64{ self.s.size(), self.o.size(), self.i.size() };
        assert(sizes_now[0] <= sapling.max_leaves);
        assert(sizes_now[1] <= orchard.max_leaves and sizes_now[2] <= orchard.max_leaves);
        return sizes_now;
    }

    pub fn init() Trees {
        const s = sapling.Tree.init();
        const o = orchard.Tree.init();
        const empty = o.root();
        assert(s.size() == 0);
        assert(o.size() == 0);
        return .{ .s = s, .o = o, .i = o, .roots = .{ s.root(), empty, empty } };
    }

    pub fn from_legacy(encoded: [3][]const u8) Error!Trees {
        const s = try sapling.Tree.from_legacy(encoded[0]);
        const o = try orchard.Tree.from_legacy(encoded[1]);
        const i = try orchard.Tree.from_legacy(encoded[2]);
        assert(s.size() <= 1 << 32);
        assert(o.size() <= 1 << 32 and i.size() <= 1 << 32);
        return .{ .s = s, .o = o, .i = i, .roots = .{ s.root(), o.root(), i.root() } };
    }

    fn require(index: *const idx.Index, pool: idx.Pool, root: c.Hash) Error!void {
        const key = idx.anchor(pool, root);
        assert(key[0] >= 4);
        assert(index.state == .preparing);
        if (!try index.contains(key)) return error.UnknownAnchor;
    }

    pub fn add(self: *Trees, index: *idx.Index, height: u32, t: *const tx.Tx) Error!void {
        const bundle = &t.sapling;
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        assert(bundle.spends.len == stride * bundle.spend_count);
        if (modern and bundle.spend_count > 0) {
            try require(index, .sapling, bundle.anchor[0..32].*);
        }
        for (0..bundle.spend_count) |n| {
            const spend = bundle.spends[n * stride ..];
            if (!modern) try require(index, .sapling, spend[32..64].*);
            const nf = if (modern) spend[32..64] else spend[64..96];
            try index.mark(idx.nullifier(.sapling, nf.*), height);
        }
        const output_size: u32 = if (modern) 756 else 948;
        assert(bundle.outputs.len == output_size * bundle.output_count);
        for (0..bundle.output_count) |n| {
            const out = bundle.outputs[n * output_size ..];
            if (try self.s.append_tracking(out[32..64].*)) |root| {
                subtrees.complete(&self.completed, .sapling, self.s.size(), root);
            }
            self.dirty[0] = true;
        }
        try self.actions(index, height, .orchard, &t.orchard);
        try self.actions(index, height, .ironwood, &t.ironwood);
    }

    /// Checks anchors and marks nullifiers without hashing note commitments.
    /// Caller must supply a verified precomputed block tree state before finish().
    pub fn check_and_mark(index: *idx.Index, height: u32, t: *const tx.Tx) Error!void {
        const bundle = &t.sapling;
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        assert(bundle.spends.len == stride * bundle.spend_count);
        if (modern and bundle.spend_count > 0) {
            try require(index, .sapling, bundle.anchor[0..32].*);
        }
        for (0..bundle.spend_count) |n| {
            const spend = bundle.spends[n * stride ..];
            if (!modern) try require(index, .sapling, spend[32..64].*);
            const nf = if (modern) spend[32..64] else spend[64..96];
            try index.mark(idx.nullifier(.sapling, nf.*), height);
        }
        try check_actions(index, height, .orchard, &t.orchard);
        try check_actions(index, height, .ironwood, &t.ironwood);
    }

    fn check_actions(
        index: *idx.Index,
        height: u32,
        pool: idx.Pool,
        bundle: *const tx.Actions,
    ) Error!void {
        if (bundle.count == 0) return;
        assert(pool != .sapling);
        assert(bundle.items.len == bundle.count * 820);
        try require(index, pool, bundle.anchor[0..32].*);
        for (0..bundle.count) |n| {
            const action = bundle.items[n * 820 ..];
            try index.mark(idx.nullifier(pool, action[32..64].*), height);
        }
    }

    fn actions(
        self: *Trees,
        index: *idx.Index,
        height: u32,
        pool: idx.Pool,
        bundle: *const tx.Actions,
    ) Error!void {
        if (bundle.count == 0) return;
        assert(pool != .sapling);
        assert(bundle.items.len == bundle.count * 820);
        try require(index, pool, bundle.anchor[0..32].*);
        const tree = if (pool == .orchard) &self.o else &self.i;
        for (0..bundle.count) |n| {
            const action = bundle.items[n * 820 ..];
            try index.mark(idx.nullifier(pool, action[32..64].*), height);
            if (try tree.append_tracking(action[96..128].*)) |root| {
                subtrees.complete(&self.completed, pool, tree.size(), root);
            }
        }
        self.dirty[@intFromEnum(pool)] = true;
    }

    pub fn finish(self: *Trees, index: *idx.Index, height: u32) Error!void {
        assert(index.state == .preparing);
        if (self.dirty[0]) self.roots[0] = self.s.root();
        if (self.dirty[1]) self.roots[1] = self.o.root();
        if (self.dirty[2]) self.roots[2] = self.i.root();
        self.dirty = @splat(false);
        for (self.roots, 0..) |root, pool| {
            try index.mark(idx.anchor(@enumFromInt(pool), root), height);
        }
        assert(!self.dirty[0] and !self.dirty[1] and !self.dirty[2]);
    }
};

pub fn append_history(
    tree: *history.Tree,
    active: rules.Epoch,
    height: u32,
    header: *const block.Header,
    report: *const block.Report,
    roots: Roots,
) Error!void {
    assert(height != 0);
    assert(active.at_least(.heartwood));
    const version: history.Version = if (active.at_least(.nu6_3))
        .v3
    else if (active.at_least(.nu5)) .v2 else .v1;
    if (tree.branch_id != active.branch()) tree.reset(version, active.branch());
    try tree.append(&.{
        .block_hash = header.hash,
        .timestamp = header.time,
        .target_bits = header.bits,
        .height = height,
        .sapling = .{ .root = roots[0], .tx_count = report.sapling_tx },
        .orchard = if (version == .v1) null else .{
            .root = roots[1],
            .tx_count = report.orchard_tx,
        },
        .ironwood = if (version != .v3) null else .{
            .root = roots[2],
            .tx_count = report.ironwood_tx,
        },
    });
    assert(tree.latest_height().? == height);
}

pub fn commit(
    tree: *history.Tree,
    active: rules.Epoch,
    height: u32,
    header: *const block.Header,
    report: *const block.Report,
    roots: Roots,
) Error!void {
    assert(height > 0);
    assert(report.inputs != 0 or report.v7_tx != 0);
    if (!active.at_least(.sapling)) return;
    if (!active.at_least(.heartwood)) {
        if (!std.mem.eql(u8, &header.commitment, &roots[0])) return error.WrongCommitment;
        return;
    }
    // The activation block commits to the previous branch before resetting its MMR.
    const expected = tree.root() orelse c.zero;
    if (active.at_least(.nu5)) {
        try report.check_commitment(header, expected);
    } else if (!std.mem.eql(u8, &expected, &header.commitment)) {
        return error.WrongCommitment;
    }
    try append_history(tree, active, height, header, report, roots);
}

test "Regtest headers commit to independent empty note roots and Canopy history" {
    const trees = Trees.init();
    var tree = history.Tree.init(.v1, history.BranchId.heartwood);
    inline for (1..7) |height| {
        const path = std.fmt.comptimePrint("../testdata/regtest/regtest-{d}.bin", .{height});
        const parsed = try block.Parsed.parse(@embedFile(path), .regtest);
        const report = try parsed.inspect(.{ .height = height, .network = .regtest });
        try commit(&tree, .canopy, height, &parsed.header, &report, trees.roots);
        try std.testing.expectEqual(height, tree.leaf_count);
    }
}

test "an unpublished mark cannot serve as a parent anchor" {
    const Memory = idx.Memory(.{ .cells = 16, .changes = 4, .scripts = 32, .added_scripts = 16 });
    var mem: Memory = undefined;
    var index = mem.init(c.zero);
    var trees = Trees.init();
    try index.begin(index.stamp);
    try trees.finish(&index, 0);
    const root = trees.roots[0];
    try std.testing.expectError(error.UnknownAnchor, Trees.require(&index, .sapling, root));
    index.publish(c.sha256d("test"));
    try index.begin(index.stamp);
    try Trees.require(&index, .sapling, root);
    try std.testing.expectError(error.UnknownAnchor, Trees.require(&index, .orchard, root));
    index.discard();
}

test "Sprout pool delta enforces ZIP 209 turnstile bounds and supply identity" {
    const empty_cb: funding.CoinbaseReport = .{
        .split = .{
            .scheduled_subsidy = 1000,
            .reissuance_bonus = 0,
            .total_subsidy = 1000,
            .miner = 1000,
            .founders_reward = 0,
            .ecc = 0,
            .zcash_foundation = 0,
            .major_grants = 0,
            .deferred_deposit = 0,
            .deferred_disbursement = 0,
            .deferred_delta = 0,
        },
        .fees = .{ .miner = 50, .nsm_removed = 0 },
        .reserve = .{ .removed = 0, .reissued = 0, .next = null },
        .transparent_output_value = 1050,
        .shielded_output_value = 0,
        .total_output_value = 1050,
        .total_input_value = 1050,
        .unclaimed_value = 0,
    };
    const cb_tx = tx.Tx{ .output_value = 1050 };
    const shield_tx = tx.Tx{ .output_value = 250 }; // input=1000, vpub_old=700, fee=50
    var d1 = Delta{};
    d1.account(&cb_tx, 0);
    d1.account(&shield_tx, 1000);
    d1.account_sprout(700);
    const parent: Balances = .{ 1000, 0, 0, 0, 0, 0 };
    const after_shield = try d1.apply(parent, &empty_cb);
    try std.testing.expectEqual(@as(i64, 1300), after_shield[0]);
    try std.testing.expectEqual(@as(i64, 700), after_shield[1]);

    // Withdraw 400 from Sprout -> transparent 350 + fee 50.
    const unshield_tx = tx.Tx{ .output_value = 350 };
    var d2 = Delta{};
    d2.account(&cb_tx, 0);
    d2.account(&unshield_tx, 0);
    d2.account_sprout(-400);
    const after_unshield = try d2.apply(after_shield, &empty_cb);
    try std.testing.expectEqual(@as(i64, 2700), after_unshield[0]);
    try std.testing.expectEqual(@as(i64, 300), after_unshield[1]);

    // ZIP 209 turnstile violation: withdrawing 301 when Sprout pool holds 300 fails closed.
    const overdraw_tx = tx.Tx{ .output_value = 251 };
    var d3 = Delta{};
    d3.account(&cb_tx, 0);
    d3.account(&overdraw_tx, 0);
    d3.account_sprout(-301);
    try std.testing.expectError(error.BadPoolBalance, d3.apply(after_unshield, &empty_cb));
}

test "one block can complete three independent subtrees before its final output" {
    const vectors = @import("../testing/root.zig").subtree_vectors;
    const testing = std.testing;
    const Memory = idx.Memory(.{ .cells = 64, .changes = 24, .scripts = 32, .added_scripts = 16 });
    var mem: Memory = undefined;
    var index = mem.init(c.zero);
    var raw: [2][vectors.legacy_max_bytes]u8 = undefined;
    var parents: [31]c.Hash = undefined;
    for (0..15) |i| parents[i] = sapling.empty_root(@intCast(i + 1));
    const s = vectors.encode_legacy_frontier(sapling.empty_root(0), null, 32767, &parents, &raw[0]);
    for (0..15) |i| parents[i] = orchard.empty_roots[i + 1].to_bytes();
    const leaf = orchard.empty_roots[0].to_bytes();
    const o = vectors.encode_legacy_frontier(leaf, null, 32767, &parents, &raw[1]);
    var trees = try Trees.from_legacy(.{ s, o, o });
    try testing.expectEqual([_]u64{65535} ** 3, trees.sizes());
    try index.begin(index.stamp);
    try trees.finish(&index, 0);
    index.publish(c.sha256d("parent"));

    var outputs = [_]u8{0} ** (2 * 756);
    var actions = [_]u8{0} ** (2 * 820);
    for (0..2) |i| {
        outputs[i * 756 + 32] = 1;
        actions[i * 820 + 32] = @intCast(i + 1);
        @memcpy(actions[i * 820 + 96 ..][0..32], &leaf);
    }
    const a = tx.Actions{ .items = &actions, .count = 2, .anchor = &trees.roots[1] };
    const t = tx.Tx{
        .version = 6,
        .sapling = .{ .outputs = &outputs, .output_count = 2 },
        .orchard = a,
        .ironwood = a,
    };
    try index.begin(index.stamp);
    try trees.add(&index, 1, &t);
    try trees.finish(&index, 1);
    try testing.expectEqual([_]u64{65537} ** 3, trees.sizes());
    var result: subtrees.Store(8) = undefined;
    result.reset();
    result.publish(1, &trees.completed);
    try result.check(trees.sizes(), 1);
    for (trees.sizes(), 0..) |size, p| {
        const rows = try result.range(@enumFromInt(p), size, 1, 0, null);
        const expected = if (p == 0)
            vectors.sapling_empty_subtree_root
        else
            vectors.orchard_empty_subtree_root;
        try testing.expectEqual(@as(usize, 1), rows.len);
        try testing.expectEqual(expected, rows[0].root);
        try testing.expectEqual(@as(u32, 1), rows[0].end_height);
    }
}
