//! An accepted parent owns the three completed note trees. Changes here apply to a
//! private copy. Newly computed roots become eligible only at the next block.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const idx = @import("index.zig");
const rules = @import("rules.zig");
const block = @import("block.zig");
const funding = @import("funding.zig");
const history = @import("history.zig");
const sapling = @import("sapling_tree.zig");
const orchard = @import("orchard_tree.zig");

pub const Error = block.Error || idx.Error || sapling.Error || orchard.Error ||
    history.Error || error{ UnknownAnchor, BadPoolBalance, SupplyMismatch };
pub const Roots = [3]c.Hash;
pub const Balances = [6]i64;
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
            try self.s.append(out[32..64].*);
            self.dirty[0] = true;
        }
        try self.actions(index, height, .orchard, &t.orchard);
        try self.actions(index, height, .ironwood, &t.ironwood);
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
            try tree.append(action[96..128].*);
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
    assert(report.inputs != 0);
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
        const path = std.fmt.comptimePrint("testdata/regtest-{d}.bin", .{height});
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
