//! Authorize an ordered block against a single parent stamp. No shared state is
//! modified until the caller has durably saved the block. The index overlay holds
//! writes and undo data. The fixed-size chain state is copied for speculation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const rules = @import("rules.zig");
const digest = @import("digest.zig");
const block = @import("block.zig");
const headers = @import("headers.zig");
const history = @import("history.zig");
const idx = @import("index.zig");
const sigops = @import("sigops.zig");
const funding = @import("funding.zig");
const auth = @import("authorization.zig");
const pools = @import("pools.zig");

pub const Error = idx.Error || pools.Error || auth.Error || funding.Error ||
    sigops.Error || headers.Error || error{
    ImmatureCoinbase,
    CoinbaseMustShield,
    WrongOrigin,
    InsufficientValue,
    DuplicateTransaction,
    TooManyTransactions,
};

pub const State = struct {
    chain: headers.Chain,
    tree: history.Tree,
    notes: pools.Trees,
    balances: pools.Balances,
    reserve: ?funding.ReserveState,

    pub fn init(network: rules.Network, index: *idx.Index) Error!State {
        const chain = try headers.Chain.init(network);
        var notes = pools.Trees.init();
        if (!std.mem.eql(u8, &chain.tip, &index.stamp.tip)) return error.StaleParent;
        assert(index.live == 0);
        // Genesis pays no spendable outputs. All empty roots are final anchors.
        try index.begin(index.stamp);
        errdefer index.discard();
        try notes.finish(index, 0);
        index.publish(chain.tip);
        assert(index.live == 3);
        return .{
            .chain = chain,
            .tree = history.Tree.init(.v1, history.BranchId.heartwood),
            .notes = notes,
            .balances = @splat(0),
            .reserve = null,
        };
    }
};

pub const Stats = struct {
    fees: u64 = 0,
    sigops: sigops.Budget = .{},
    spent: u32 = 0,
    created: u32 = 0,
    transactions: u32 = 0,
};

pub const Workspace = struct {
    verification: auth.Workspace,
    // At least version, count, input, count, output, locktime (60 bytes).
    // Transactions without transparent inputs or outputs need larger bundles.
    ids: [c.max_block / 60]c.Hash,
    next: State,
    stats: Stats,

    pub fn prepare(
        self: *Workspace,
        index: *idx.Index,
        parent: *const State,
        parsed: *const block.Parsed,
        now: u64,
    ) Error!void {
        const stamp = index.stamp;
        if (!std.mem.eql(u8, &stamp.tip, &parent.chain.tip)) return error.StaleParent;
        assert(index.state != .preparing);
        self.next = parent.*;
        self.stats = .{};
        try self.next.chain.advance(&parsed.header, now);
        const chain = &self.next.chain;
        const context = block.Context{ .network = chain.network, .height = chain.height };
        const report = try parsed.inspect(context);
        const active = rules.epoch(context.network, context.height);
        try index.begin(stamp);
        errdefer index.discard();
        try self.transactions(index, parsed, active);
        try self.next.notes.finish(index, chain.height);
        try pools.commit(
            &self.next.tree,
            active,
            chain.height,
            &parsed.header,
            &report,
            self.next.notes.roots,
        );
        assert(self.stats.spent + 1 == report.inputs);
        assert(self.stats.created == report.outputs);
        assert(self.stats.transactions == parsed.count);
        assert(index.stamp.same(stamp));
    }

    fn transactions(
        self: *Workspace,
        index: *idx.Index,
        parsed: *const block.Parsed,
        active: rules.Epoch,
    ) Error!void {
        if (parsed.count > self.ids.len) return error.TooManyTransactions;
        const chain = &self.next.chain;
        var reader = try c.Reader.init(parsed.transactions);
        var delta = pools.Delta{};
        const coinbase = try tx.Tx.read(&reader);
        assert(coinbase.is_coinbase());
        try self.apply_transaction(index, &coinbase, active, &delta);
        for (1..parsed.count) |_| {
            const transaction = try tx.Tx.read(&reader);
            assert(!transaction.is_coinbase());
            try self.apply_transaction(index, &transaction, active, &delta);
        }
        try unique(self.ids[0..parsed.count]);
        const payout = try funding.validate_coinbase(
            switch (chain.network) {
                .mainnet => .mainnet,
                .testnet => .testnet,
                .regtest => .regtest,
            },
            chain.height,
            &coinbase,
            self.stats.fees,
            self.next.reserve,
        );
        self.next.balances = try delta.apply(self.next.balances, &payout);
        self.next.reserve = payout.reserve.next;
        assert(reader.left() == 0);
        assert(self.stats.transactions == parsed.count);
    }

    fn apply_transaction(
        self: *Workspace,
        index: *idx.Index,
        t: *const tx.Tx,
        active: rules.Epoch,
        delta: *pools.Delta,
    ) Error!void {
        const height = self.next.chain.height;
        assert(height > 0);
        assert(self.stats.transactions < self.ids.len);
        _ = try self.stats.sigops.charge_legacy(t);
        const input = if (t.is_coinbase()) 0 else try self.resolve(index, t, height);
        if (!t.is_coinbase()) {
            self.stats.fees += try fee(input, t);
            if (self.stats.fees > c.max_money) return error.Money;
        }
        try self.next.notes.add(index, height, t);
        try auth.verify(&self.verification, t, active);
        delta.account(t, input);
        const id = digest.ids(t).txid;
        self.ids[self.stats.transactions] = id;
        self.stats.transactions += 1;
        var outputs = try c.Reader.init(t.outputs);
        for (0..t.output_count) |n| {
            const output = try tx.Output.read(&outputs);
            try index.insert(idx.outpoint(id, @intCast(n)), .{
                .amount = output.value,
                .script = output.script,
                .coinbase = t.is_coinbase(),
                .height = height,
            });
            self.stats.created += 1;
        }
        assert(outputs.left() == 0);
    }

    fn resolve(
        self: *Workspace,
        index: *idx.Index,
        t: *const tx.Tx,
        height: u32,
    ) Error!i64 {
        assert(!t.is_coinbase());
        assert(t.input_count <= self.verification.coins.len);
        var value: i64 = 0;
        var inputs = try c.Reader.init(t.inputs);
        for (self.verification.coins[0..t.input_count]) |*coin| {
            const input = try tx.Input.read(&inputs);
            const key = idx.outpoint(input.prev.hash, input.prev.index);
            const spent = try index.spend(key);
            try maturity(spent, height, t.output_count);
            _ = try self.stats.sigops.charge_p2sh(input.script, spent.script);
            coin.* = .{ .value = spent.amount, .script = spent.script };
            self.stats.spent += 1;
            value += spent.amount;
            if (value > c.max_money) return error.Money;
        }
        assert(value >= 0);
        assert(inputs.left() == 0);
        return value;
    }
};

fn maturity(coin: idx.Coin, height: u32, outputs: u32) Error!void {
    if (coin.height == 0 or coin.height > height) return error.WrongOrigin;
    assert(height >= coin.height);
    assert(height > 0);
    if (!coin.coinbase) return;
    if (height - coin.height < 100) return error.ImmatureCoinbase;
    if (outputs != 0) return error.CoinbaseMustShield;
}

pub fn fee(input: i64, t: *const tx.Tx) Error!u64 {
    assert(input >= 0 and input <= c.max_money);
    assert(t.output_value >= 0 and t.output_value <= c.max_money);
    if (t.joinsplits.len != 0) return error.UnsupportedJoinSplit;
    var have = input;
    var need = t.output_value;
    for ([_]i64{ t.sapling.balance, t.orchard.balance, t.ironwood.balance }) |balance| {
        if (balance >= 0) have += balance else need -= balance;
        if (have > c.max_money or need > c.max_money) return error.Money;
    }
    if (have < need) return error.InsufficientValue;
    assert(have - need <= c.max_money);
    return @intCast(have - need);
}

fn less(_: void, a: c.Hash, b: c.Hash) bool {
    return std.mem.lessThan(u8, &a, &b);
}

fn unique(ids: []c.Hash) Error!void {
    assert(ids.len > 0);
    assert(ids.len <= c.max_block / 60);
    std.sort.heap(c.Hash, ids, {}, less);
    for (ids[1..], ids[0 .. ids.len - 1]) |current, prior| {
        if (std.mem.eql(u8, &current, &prior)) return error.DuplicateTransaction;
    }
}

test "published state follows known blocks on two networks" {
    const Memory = idx.Memory(.{
        .cells = 128,
        .changes = 16,
        .scripts = 2048,
        .added_scripts = 256,
    });
    const work = try std.testing.allocator.create(Workspace);
    defer std.testing.allocator.destroy(work);
    work.verification.init();
    inline for (.{ rules.Network.mainnet, rules.Network.regtest }) |network| {
        const chain = try headers.Chain.init(network);
        var storage: Memory = undefined;
        var index = storage.init(chain.tip);
        var parent = try State.init(network, &index);
        const prefix = if (network == .mainnet) "main" else "regtest";
        inline for (1..7) |height| {
            const path = std.fmt.comptimePrint("testdata/{s}-{d}.bin", .{ prefix, height });
            const parsed = try block.Parsed.parse(@embedFile(path), network);
            const stamp = index.stamp;
            try work.prepare(&index, &parent, &parsed, parsed.header.time);
            try std.testing.expect(index.stamp.same(stamp));
            index.publish(work.next.chain.tip);
            parent = work.next;
            try std.testing.expectEqual(height, parent.chain.height);
            try std.testing.expect(parent.balances[0] > 0);
            try std.testing.expectEqual(0, work.stats.fees);
            try std.testing.expectEqual(1, work.stats.transactions);
            try std.testing.expectError(error.WrongParent, work.prepare(
                &index,
                &parent,
                &parsed,
                parsed.header.time,
            ));
        }
    }
}

test "fee arithmetic, maturity and duplicate ids include boundary values" {
    const coin = idx.Coin{ .height = 1, .amount = 42, .coinbase = true, .script = "" };
    try std.testing.expectError(error.ImmatureCoinbase, maturity(coin, 100, 0));
    try std.testing.expectError(error.CoinbaseMustShield, maturity(coin, 101, 1));
    try maturity(coin, 101, 0);
    var t = tx.Tx{ .output_value = 40, .sapling = .{ .balance = -2 } };
    try std.testing.expectEqual(0, try fee(42, &t));
    try std.testing.expectError(error.InsufficientValue, fee(41, &t));
    t.ironwood.balance = c.max_money;
    try std.testing.expectError(error.Money, fee(42, &t));
    var ids = [_]c.Hash{ c.zero, c.sha256d("b"), c.zero };
    try std.testing.expectError(error.DuplicateTransaction, unique(&ids));
}
