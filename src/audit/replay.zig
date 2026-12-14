//! Differential execution from a pinned, partial parent. This code has no access to
//! a network peer, a node journal, or node state. It cannot grant a checkpoint.
//! The recording supplies only the coins needed, six older anchors, tree frontiers
//! and balances. Absence of nullifiers before the recording is an assumption.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const funding = @import("../consensus/root.zig").funding;
const idx = @import("../state/root.zig").index;
const ledger = @import("../state/root.zig").ledger;
const pools = @import("../state/root.zig").pools;
const reference = @import("reference.zig");
const tx = @import("../chain/root.zig").transaction;
const challenge = @import("challenge.zig");
const txpool = @import("../mempool/root.zig").pool;
const admission = @import("../mempool/root.zig").admission;
const Error = reference.Error || challenge.Error || admission.Error || error{
    MempoolMismatch,
    NoteMismatch,
    InvalidAnchor,
    ReserveMismatch,
    WrongTransactionCount,
    WrongFeeTotal,
};

const Store = idx.Memory(.{
    .cells = 32768,
    .changes = 8192,
    .scripts = 4 * 1024 * 1024,
    .added_scripts = c.max_block,
});

pub const Stats = struct {
    blocks: u32 = 0,
    transactions: u32 = 0,
    inputs: u32 = 0,
    fees: u64 = 0,
    proofs: u32 = 0,
    bundles: u32 = 0,
    nullifiers: u32 = 0,
    signatures: u32 = 0,
    rejected: u32 = 0,
    admitted: u32 = 0,
    policy_rejected: u32 = 0,
    tip: c.Hash = c.zero,

    fn account(self: *Stats, parsed: *const block.Parsed, stage: ledger.Stats) Error!void {
        self.blocks += 1;
        self.transactions += parsed.count;
        self.inputs += stage.spent;
        self.fees += stage.fees;
        self.tip = parsed.header.hash;
        var r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&r);
            const s = t.sapling.spend_count + t.sapling.output_count;
            self.proofs += s;
            self.signatures += t.sapling.spend_count + @as(u32, @intFromBool(s != 0));
            self.nullifiers += t.sapling.spend_count;
            for ([_]u32{ t.orchard.count, t.ironwood.count }) |count| {
                if (count == 0) continue;
                self.bundles += 1;
                self.signatures += count + 1;
                self.nullifiers += count;
            }
        }
        assert(r.left() == 0);
        assert(self.transactions >= self.blocks);
    }
};

pub const Memory = struct {
    work: ledger.Workspace,
    probe: challenge.Probe,
    incoming: admission.Workspace,
    storage: txpool.Memory(.{}),
    pool: txpool.Pool,
    backing: Store,
    index: idx.Index,
    parent: ledger.State,
    height: u32,
    stats: Stats,

    fn begin(self: *Memory, reader: *const reference.Reader) Error!void {
        self.height = reference.first;
        self.stats = .{};
        self.pool = self.storage.init();
        self.work.init();
        self.index = self.backing.init(c.zero);
        try self.index.begin(self.index.stamp);
        var coins = try c.Reader.init(reader.coins);
        for (0..286) |_| {
            const coin = try reference.Coin.read(&coins);
            if (coin.height == 0 or coin.height > reference.activation) return error.WrongOrigin;
            try self.index.insert(idx.outpoint(coin.id, coin.index), .{
                .amount = coin.amount,
                .height = coin.height,
                .coinbase = coin.coinbase,
                .script = coin.script,
            });
        }
        var anchors = try c.Reader.init(reader.anchors);
        for (0..6) |_| {
            const pool = try anchors.int(u8);
            const height = try anchors.int(u32);
            const root = try anchors.fixed(32);
            if (pool > 2 or height > reference.activation) return error.InvalidAnchor;
            try self.index.mark(idx.anchor(@enumFromInt(pool), root.*), height);
        }
        assert(coins.left() == 0);
        assert(anchors.left() == 0);
    }

    fn seed(self: *Memory, reader: *reference.Reader) Error!void {
        var prefix = reference.Check{};
        var nsm: ?funding.ReserveState = null;
        var item: reference.Record = undefined;
        for (reference.first..reference.activation + 1) |height| {
            self.height = @intCast(height);
            item = try reader.next();
            try prefix.add(&item);
            for (item.roots, 0..) |root, pool| {
                try self.index.mark(idx.anchor(@enumFromInt(pool), root), self.height);
            }
            const parsed = try block.Parsed.parse(item.bytes, .mainnet);
            try seed_nullifiers(&self.index, &parsed, item.height);
            if (height < reference.activation) {
                nsm = try pools.finish_reserve(.mainnet, item.height, item.balances, nsm);
            } else {
                // Fees in the pinned activation block are a fixture, like the supplied coins.
                var r = try c.Reader.init(parsed.transactions);
                const cb = try tx.Tx.read(&r);
                const payout = try funding.validate_coinbase(
                    .mainnet,
                    item.height,
                    &cb,
                    300_000,
                    nsm,
                );
                nsm = payout.reserve.next;
                if (nsm == null or nsm.?.balance != try reserve(&item)) {
                    return error.ReserveMismatch;
                }
            }
        }
        const trees = try pools.Trees.from_legacy(reader.trees);
        if (!std.meta.eql(trees.roots, item.roots)) return error.NoteMismatch;
        self.parent = .{
            .chain = prefix.chain.?,
            .tree = prefix.tree,
            .notes = trees,
            .balances = item.balances,
            .reserve = nsm,
        };
        self.index.publish(item.hash);
        self.probe.init(&self.index, &self.parent, &self.work);
        assert(self.parent.chain.height == reference.activation);
        assert(std.mem.eql(u8, &self.parent.chain.tip, &self.index.stamp.tip));
    }

    // Deliver non-coinbases in block order as independent transactions first.
    // The following whole-block validation cannot see any staged pool outputs.
    fn stage(self: *Memory, parsed: *const block.Parsed) Error!u64 {
        assert(self.pool.count == 0);
        const stamp = self.index.stamp;
        var fees: u64 = 0;
        var r = try c.Reader.init(parsed.transactions);
        _ = try tx.Tx.read(&r);
        for (1..parsed.count) |_| {
            const t = try tx.Tx.read(&r);
            const receipt = self.incoming.submit(
                &self.pool,
                &self.index,
                &self.parent,
                &self.work,
                t.raw,
                parsed.header.time,
            ) catch |err| switch (err) {
                error.InsufficientRelayFee => {
                    self.stats.policy_rejected += 1;
                    continue;
                },
                else => return err,
            };
            fees += receipt.pricing.paid_fee;
            self.stats.admitted += 1;
            assert(self.index.stamp.same(stamp));
        }
        assert(r.left() == 0);
        return fees;
    }

    fn advance(self: *Memory, record: *const reference.Record) Error!void {
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);
        const root = self.parent.tree.root() orelse return error.WrongHistory;
        if (!std.mem.eql(u8, &root, &record.history)) return error.WrongHistory;
        if (!std.mem.eql(u8, &parsed.header.hash, &record.hash)) return error.WrongId;
        try self.probe.scan(record.bytes, &parsed);
        const fees = try self.stage(&parsed);
        try self.work.prepare(&self.index, &self.parent, &parsed, parsed.header.time);
        errdefer self.index.discard();
        const work = &self.work;
        const child = &work.next;
        if (!std.meta.eql(child.balances, record.balances)) return error.WrongBalance;
        if (!std.meta.eql(child.notes.roots, record.roots)) return error.NoteMismatch;
        if (child.reserve == null) return error.ReserveMismatch;
        if (child.reserve.?.balance != try reserve(record)) return error.ReserveMismatch;
        const count = self.pool.count;
        if (count + 1 == parsed.count and fees != work.stats.fees) return error.WrongFeeTotal;
        const evicted = try self.pool.confirm_block(record.height, &parsed);
        if (self.pool.count != 0 or evicted.confirmed != count) return error.MempoolMismatch;
        try self.stats.account(&parsed, work.stats);
        assert(self.height == child.chain.height);
        self.index.publish(child.chain.tip);
        self.parent = child.*;
        assert(std.mem.eql(u8, &self.parent.chain.tip, &record.hash));
    }
};

fn seed_nullifiers(index: *idx.Index, parsed: *const block.Parsed, height: u32) Error!void {
    assert(height >= reference.first and height <= reference.activation);
    var reader = try c.Reader.init(parsed.transactions);
    for (0..parsed.count) |_| {
        const t = try tx.Tx.read(&reader);
        const stride: u32 = if (t.version >= 5) 96 else 384;
        const start: u32 = if (t.version >= 5) 32 else 64;
        for (0..t.sapling.spend_count) |i| {
            const nf = t.sapling.spends[i * stride + start ..][0..32].*;
            try index.mark(idx.nullifier(.sapling, nf), height);
        }
        for ([_]*const tx.Actions{ &t.orchard, &t.ironwood }, 1..) |bundle, pool| {
            for (0..bundle.count) |i| {
                const nf = bundle.items[i * 820 ..][32..64].*;
                try index.mark(idx.nullifier(@enumFromInt(pool), nf), height);
            }
        }
    }
    assert(reader.left() == 0);
}

fn reserve(item: *const reference.Record) Error!u64 {
    const issued = try funding.subsidy.scheduled_issuance(.mainnet, item.height);
    var sum: u128 = 0;
    for (item.balances) |balance| {
        if (balance < 0 or balance > c.max_money) return error.WrongBalance;
        sum += @intCast(balance);
    }
    if (sum > issued or issued - sum > c.max_money) return error.ReserveMismatch;
    assert(issued >= sum);
    assert(item.height >= reference.activation);
    return @intCast(issued - sum);
}

pub fn run(bytes: []const u8, memory: *Memory) Error!Stats {
    const stats = try run_with_workers(bytes, memory, null);
    assert(stats.blocks == reference.last - reference.activation);
    assert(stats.transactions >= stats.blocks);
    return stats;
}

pub fn run_with_workers(
    bytes: []const u8,
    memory: *Memory,
    workers: ?*ledger.Workers,
) Error!Stats {
    memory.height = reference.first;
    var reader = try reference.Reader.init(bytes);
    try memory.begin(&reader);
    memory.work.workers = workers;
    try memory.seed(&reader);
    for (reference.activation + 1..reference.last + 1) |height| {
        memory.height = @intCast(height);
        const item = try reader.next();
        try memory.advance(&item);
    }
    memory.stats.rejected = try memory.probe.finish();
    const stats = memory.stats;
    if (stats.transactions != 687 or stats.inputs != 536) return error.WrongTransactionCount;
    if (stats.fees != 9_796_945) return error.WrongFeeTotal;
    if (stats.admitted + stats.policy_rejected != 401) return error.MempoolMismatch;
    assert(reader.data.len == 0);
    assert(stats.blocks == reference.last - reference.activation);
    return stats;
}
