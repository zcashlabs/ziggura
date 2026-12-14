//! Transaction admission is a read of one committed parent. Install requested
//! unconfirmed outputs into a disposable overlay, execute the same checks as a
//! block, discard the overlay, then publish only to the dependency pool.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const ledger = @import("../state/root.zig").ledger;
const index = @import("../state/root.zig").index;
const rules = @import("../chain/root.zig").rules;
const sprout = @import("../state/root.zig").sprout_ledger;
const pools = @import("../state/root.zig").pools;
const policy = @import("policy.zig");
const txpool = @import("pool.zig");
const block = @import("../consensus/root.zig").block;
const headers = @import("../consensus/root.zig").headers;
pub const Error = ledger.Error || policy.Error || txpool.Error || error{
    NextHeightOverflow,
    InsufficientRelayFee,
    ConcurrentMutation,
};
pub const Receipt = struct {
    ids: txpool.Ids,
    pricing: policy.Report,
};

const Request = tx.OutPoint;
pub const Workspace = struct {
    needed: [c.max_block / 41]Request,

    pub fn submit(
        self: *Workspace,
        pending: *txpool.Pool,
        confirmed: *index.Index,
        parent: *const ledger.State,
        scratch: *ledger.Workspace,
        raw: []const u8,
        seconds: u32,
    ) Error!Receipt {
        if (raw.len == 0) return error.EmptyTx;
        if (raw.len > c.max_block) return error.TxTooLarge;
        if (!std.mem.eql(u8, &confirmed.stamp.tip, &parent.chain.tip)) return error.StaleParent;
        if (confirmed.state == .preparing) return error.ConcurrentMutation;
        if (parent.chain.height == std.math.maxInt(u32)) return error.NextHeightOverflow;
        const height = parent.chain.height + 1;
        const active = parent.epoch(height);
        const t = try tx.Tx.decode(raw);
        try rules.transaction_rules(&t, active, height, seconds, false);
        var budget = rules.Budget{};
        try budget.charge(&t, active);
        const ids = try pending.precheck_insert(&t, height);
        const before = confirmed.stamp;
        const price = try self.validate(pending, confirmed, parent, scratch, &t, active);
        if (!price.mempool_admissible) return error.InsufficientRelayFee;
        assert(confirmed.stamp.same(before));
        assert(confirmed.state == .idle);
        const added = try pending.insert(&t, .{
            .added_height = parent.chain.height,
            .added_time = seconds,
            .fee = price.paid_fee,
        }, height);
        assert(std.meta.eql(ids, added));
        return .{ .ids = added, .pricing = price };
    }

    fn validate(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *index.Index,
        parent: *const ledger.State,
        scratch: *ledger.Workspace,
        t: *const tx.Tx,
        active: rules.Epoch,
    ) Error!policy.Report {
        const height = parent.chain.height + 1;
        assert(t.input_count <= self.needed.len);
        const count = try self.parents(pending, t);
        try confirmed.begin(confirmed.stamp);
        defer confirmed.discard();
        try self.install(pending, confirmed, count, height);
        scratch.next = parent.*;
        scratch.next.notes.completed = @import("../state/root.zig").subtree_index.none;
        scratch.next.chain.height = height;
        scratch.stats = .{};
        var delta = pools.Delta{};
        var session = sprout.Session.init(parent.sprout_tree);
        try scratch.apply_transaction(confirmed, &session, t, active, &delta);
        assert(scratch.stats.transactions == 1);
        assert(scratch.stats.spent == t.input_count);
        assert(scratch.stats.created == t.output_count);
        // Shielded spends only use confirmed roots. For transparent parents
        // actual available outputs, including dependencies, bound the value.
        for (1..delta.amounts.len) |i| {
            const amount = parent.balances[i] + delta.amounts[i];
            if (amount < 0 or amount > c.max_money) return error.BadPoolBalance;
        }
        return policy.assess_for(t, scratch.stats.fees, parent.chain.network, height);
    }

    fn parents(self: *Workspace, pending: *const txpool.Pool, t: *const tx.Tx) Error!u32 {
        var reader = try c.Reader.init(t.inputs);
        var count: u32 = 0;
        for (0..t.input_count) |_| {
            const point = (try tx.Input.read(&reader)).prev;
            const key = index.outpoint(point.hash, point.index);
            if (pending.conflict_owner(key) != null) return error.InputConflict;
            const found = pending.get(point.hash) orelse continue;
            if (point.index >= found.output_count) return error.InvalidParentOutput;
            self.needed[count] = point;
            count += 1;
        }
        assert(reader.left() == 0);
        assert(count <= t.input_count);
        std.sort.heap(Request, self.needed[0..count], {}, less);
        return count;
    }

    // Sort once and scan each pool parent at most once, even if a transaction
    // consumes its outputs in reverse order. Copy only the referenced scripts.
    fn install(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *index.Index,
        count: u32,
        height: u32,
    ) Error!void {
        const needed = self.needed[0..count];
        var n: u32 = 0;
        while (n < count) {
            const hash = needed[n].hash;
            const parent = pending.get(hash) orelse return error.MissingCoin;
            const t = try tx.Tx.decode(parent.raw);
            var reader = try c.Reader.init(t.outputs);
            var next: u32 = 0;
            while (n < count and std.mem.eql(u8, &hash, &needed[n].hash)) : (n += 1) {
                const expected = needed[n].index;
                assert(expected < t.output_count);
                if (expected < next) return error.DuplicateConflict;
                while (next < expected) : (next += 1) _ = try tx.Output.read(&reader);
                const o = try tx.Output.read(&reader);
                next += 1;
                try confirmed.insert(index.outpoint(hash, expected), .{
                    .height = height,
                    .coinbase = false,
                    .amount = o.value,
                    .script = o.script,
                });
            }
        }
        assert(n == count);
        assert(confirmed.state == .preparing);
    }
};

fn less(_: void, a: Request, b: Request) bool {
    comptime assert(@sizeOf(c.Hash) == 32);
    comptime assert(@sizeOf(Request) == 36);
    return switch (std.mem.order(u8, &a.hash, &b.hash)) {
        .lt => true,
        .eq => a.index < b.index,
        .gt => false,
    };
}

// The coordinator owns all mempool mutation. A stale pool is never visible to
// a query. An epoch change or a reorg invalidates the prior authorization view.
pub const Pending = struct {
    pool: txpool.Pool,
    stamp: index.Stamp,
    next_epoch: rules.Epoch,

    pub fn init(pool: txpool.Pool, state: *const ledger.State, stamp: index.Stamp) Pending {
        assert(pool.count == 0);
        assert(std.mem.eql(u8, &state.chain.tip, &stamp.tip));
        return .{
            .pool = pool,
            .stamp = stamp,
            .next_epoch = state.epoch(state.chain.height +| 1),
        };
    }

    pub fn update(
        self: *Pending,
        state: *const ledger.State,
        stamp: index.Stamp,
        parsed: *const block.Parsed,
    ) void {
        assert(std.mem.eql(u8, &state.chain.tip, &stamp.tip));
        assert(std.mem.eql(u8, &parsed.header.hash, &stamp.tip));
        const active = state.epoch(state.chain.height +| 1);
        if (self.next_epoch != active or
            !std.mem.eql(u8, &parsed.header.parent, &self.stamp.tip))
        {
            self.pool.clear();
        } else {
            _ = self.pool.confirm_block(state.chain.height, parsed) catch {
                self.pool.clear();
                self.stamp = stamp;
                self.next_epoch = active;
                return;
            };
        }
        self.stamp = stamp;
        self.next_epoch = active;
    }
};

const testing = std.testing;
const Check = struct {
    workspace: Workspace,
    pending: txpool.Memory(.{}),
    backing: index.Memory(.{
        .cells = 1024,
        .changes = 512,
        .scripts = 4096,
        .added_scripts = 2048,
    }),
    work: ledger.Workspace,
    coins: index.Index,
    parent: ledger.State,
    pool: txpool.Pool,

    fn open(self: *Check) !void {
        self.work.init();
        self.pool = self.pending.init();
        self.coins = self.backing.init((try headers.Chain.init(.regtest)).tip);
        self.parent = try ledger.State.init(.regtest, &self.coins);
        self.parent.chain.height = 3;
        self.parent.balances[0] = 100_000_000;
        try self.coins.begin(self.coins.stamp);
        for (0..4) |n| try self.coins.insert(index.outpoint(@splat(1), @intCast(n)), .{
            .amount = 25_000_000,
            .height = 1,
            .coinbase = n == 3,
            .script = if (n == 2) &.{0x00} else &.{0x51},
        });
        self.coins.publish(self.parent.chain.tip);
        assert(self.coins.live == 7);
        assert(self.pool.count == 0);
    }

    fn send(self: *Check, bytes: []const u8) Error!Receipt {
        const stamp = self.coins.stamp;
        defer assert(self.coins.live == 7);
        defer assert(self.coins.stamp.same(stamp));
        return self.workspace.submit(
            &self.pool,
            &self.coins,
            &self.parent,
            &self.work,
            bytes,
            1_700_000_000,
        );
    }
};

fn spend(prev: c.Hash, n: u32, amount: u64, expiry: u32, out: *[256]u8) ![]const u8 {
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x80000004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev);
    try w.int(u32, n);
    try w.compact(0);
    try w.int(u32, 0xffffffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos > 60);
    assert(w.pos <= out.len);
    return w.written();
}

test "admission checks value, maturity, script, policy and conflicts before publication" {
    const v = try testing.allocator.create(Check);
    defer testing.allocator.destroy(v);
    try v.open();
    var out: [256]u8 = undefined;
    const source: c.Hash = @splat(1);
    const safe = 24_900_000;
    try testing.expectError(
        error.InsufficientValue,
        v.send(try spend(source, 0, 25_000_001, 4, &out)),
    );
    try testing.expectError(
        error.InsufficientRelayFee,
        v.send(try spend(source, 0, 25_000_000, 4, &out)),
    );
    try testing.expectError(error.EvalFalse, v.send(try spend(source, 2, safe, 4, &out)));
    try testing.expectError(error.ImmatureCoinbase, v.send(try spend(source, 3, safe, 4, &out)));
    try testing.expectError(error.MissingCoin, v.send(try spend(source, 4, safe, 4, &out)));
    try testing.expectError(error.Expiry, v.send(try spend(source, 0, safe, 3, &out)));
    try testing.expectEqual(0, v.pool.count);
    const parent = try v.send(try spend(source, 0, safe, 4, &out));
    try testing.expectEqual(100_000, parent.pricing.paid_fee);
    try testing.expectError(error.AlreadyPresent, v.send(try spend(source, 0, safe, 4, &out)));
    try testing.expectError(error.InputConflict, v.send(try spend(source, 0, safe - 1, 4, &out)));
    try testing.expectEqual(1, v.pool.count);
    const child = try v.send(try spend(parent.ids.txid, 0, safe - 20_000, 80, &out));
    try testing.expectEqual(1, v.pool.get(child.ids.txid).?.parent_count);
    try testing.expectEqual(2, v.pool.expire(5).removed);
    try testing.expectEqual(0, v.pool.count);
    v.pool.check_invariants();
}

test "admission property, a chain of unconfirmed spends leaves confirmed state intact" {
    const v = try testing.allocator.create(Check);
    defer testing.allocator.destroy(v);
    try v.open();
    var rng = std.Random.DefaultPrng.init(0x899ac);
    var out: [256]u8 = undefined;
    var prev: c.Hash = @splat(1);
    var amount: u64 = 25_000_000;
    var ids: [256]c.Hash = undefined;
    for (&ids, 0..) |*id, n| {
        const cost = rng.random().intRangeAtMost(u64, 10_000, 40_000);
        amount -= cost;
        const added = try v.send(try spend(prev, 0, amount, 8, &out));
        id.* = added.ids.txid;
        try testing.expectEqual(cost, added.pricing.paid_fee);
        try testing.expectEqual(n + 1, v.pool.count);
        try testing.expectError(
            error.InputConflict,
            v.send(try spend(prev, 0, amount - 1, 8, &out)),
        );
        prev = id.*;
    }
    const cut = rng.random().uintLessThan(usize, ids.len);
    try testing.expectEqual(ids.len - cut, (try v.pool.remove(ids[cut])).removed);
    try testing.expectEqual(cut, v.pool.count);
    v.pool.check_invariants();
    try testing.expectEqual(
        25_000_000,
        (try v.coins.lookup(index.outpoint(@splat(1), 0), false)).amount,
    );
}
