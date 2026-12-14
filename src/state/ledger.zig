//! Authorize an ordered block against a single parent stamp. No shared state is
//! modified until the caller has durably saved the block. The index overlay holds
//! writes and undo data. The fixed-size chain state is copied for speculation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const digest = @import("../chain/root.zig").digest;
const block = @import("../consensus/root.zig").block;
const checkpoints = @import("../consensus/root.zig").checkpoints;
const headers = @import("../consensus/root.zig").headers;
const history = @import("../consensus/root.zig").history;
const idx = @import("index/root.zig");
const sigops = @import("../consensus/root.zig").sigops;
const funding = @import("../consensus/root.zig").funding;
const nu8_funding = @import("nu8_funding.zig");
const auth = @import("../consensus/root.zig").authorization;
const pools = @import("pools.zig");
const sprout = @import("../consensus/root.zig").sprout;
const sprout_ledger = @import("sprout_ledger.zig");

const modern_rules = @import("modern_regtest.zig");
const typed = @import("v7/ledger.zig");
pub const Workers = @import("verification/batch.zig").Pool;
const pipeline = @import("verification/pipeline.zig");
const preflight = @import("verification/preflight.zig");
pub const ArchiveReplay = @import("verification/history.zig").Replay(
    Workspace,
    State,
    Error,
    Workspace.prepare_draft,
);
const bridge = @import("v7/bridge.zig");

pub const Error = idx.Error || pools.Error || auth.Error || sprout_ledger.Error ||
    funding.Error || nu8_funding.Error || sigops.Error || headers.Error || modern_rules.Error ||
    typed.Error || checkpoints.Error || error{
    WrongProfile,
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
    sprout_tree: sprout.Tree = sprout.Tree.init(),
    modern: bool = false,
    fdldf: i64 = 0,

    /// A recovered head must have a valid profile and a usable sample window.
    pub fn check_context(head: *const State) error{ InvalidProfile, MissingChainState }!void {
        if (head.modern and head.chain.network != .regtest) return error.InvalidProfile;
        if (head.chain.count == 0 or head.chain.count > head.chain.samples.len) {
            return error.MissingChainState;
        }
        assert(!head.modern or head.chain.network == .regtest);
        assert(head.chain.count >= 1);
    }

    pub fn init(network: rules.Network, index: *idx.Index) Error!State {
        const state = try init_profile(network, index, false);
        assert(state.chain.network == network);
        assert(!state.modern);
        return state;
    }

    pub fn epoch(self: *const State, height: u32) rules.Epoch {
        if (!self.modern) return rules.epoch(self.chain.network, height);
        assert(self.chain.network == .regtest);
        const profile = modern_rules.Profile.phase7_default();
        assert(profile.nu7 == 1 and profile.nu8 > 1);
        if (height == 0) return .sprout;
        return if (height >= profile.nu8) .nu8 else .nu7;
    }

    pub fn init_profile(
        network: rules.Network,
        index: *idx.Index,
        modern: bool,
    ) Error!State {
        if (modern and network != .regtest) return error.WrongProfile;
        const profile = modern_rules.Profile.phase7_default();
        const reserve = if (modern) try profile.seed_reserve() else null;
        const chain = try headers.Chain.init(network);
        var notes = pools.Trees.init();
        if (!std.mem.eql(u8, &chain.tip, &index.stamp.tip)) return error.StaleParent;
        assert(index.live == 0);
        // Genesis pays no spendable outputs. All empty roots are final anchors.
        // The empty Sprout tree is always recognized by value (no genesis index entry).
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
            .reserve = reserve,
            .modern = modern,
            .sprout_tree = sprout.Tree.init(),
        };
    }
};

pub const Stats = struct {
    fees: u64 = 0,
    burns: u64 = 0,
    legacy_coinbase: bool = false,
    sigops: sigops.Budget = .{},
    spent: u32 = 0,
    created: u32 = 0,
    transactions: u32 = 0,
};

pub const Workspace = struct {
    verification: auth.Workspace,
    workers: ?*Workers,
    // At least version, count, input, count, output, locktime (60 bytes).
    // Transactions without transparent inputs or outputs need larger bundles.
    ids: [c.max_block / 60]c.Hash,
    next: State,
    stats: Stats,
    // Bound lazily in-place on the first JoinSplit in a block; never copied by value.
    sprout_mem: sprout_ledger.WorkspaceMemory,
    typed_mem: typed.Workspace,

    /// Initialize both authorization paths before any block or mempool transaction.
    pub fn init(self: *Workspace) void {
        self.workers = null;
        const standard = &self.verification;
        const typed_work = &self.typed_mem;
        standard.init();
        typed_work.init();
        const a = &standard.proofs;
        const b = &typed_work.shielded.proofs;
        assert(a.loaded == null);
        assert(b.loaded == null);
    }

    pub fn prepare(
        self: *Workspace,
        index: *idx.Index,
        parent: *const State,
        parsed: *const block.Parsed,
        now: u64,
    ) Error!void {
        assert(index.state != .preparing);
        try self.prepare_draft(index, parent, parsed, now, null, null, null, false);
        assert(index.state == .preparing);
    }

    /// Checkpoint fast sync entry point. Caller must only pass `skip_auth = true`
    /// when `parsed.header.hash` is proven by a pinned checkpoint window.
    pub fn prepare_authenticated(
        self: *Workspace,
        index: *idx.Index,
        parent: *const State,
        parsed: *const block.Parsed,
        now: u64,
        skip_auth: bool,
    ) Error!void {
        assert(index.state != .preparing);
        try self.prepare_draft(index, parent, parsed, now, null, null, null, skip_auth);
        assert(index.state == .preparing);
    }

    // A block may borrow bytes across calls only during an offline group
    // with an exclusive draft or in an isolated historical replay.
    fn prepare_draft(
        self: *Workspace,
        index: *idx.Index,
        parent: *const State,
        parsed: *const block.Parsed,
        now: u64,
        queue: ?*pipeline.Pool,
        inspected: ?*const preflight.Inspected,
        precomputed_notes: ?*const pools.Trees,
        skip_auth: bool,
    ) Error!void {
        assert((queue == null) == (inspected == null));
        assert(precomputed_notes == null or inspected != null);
        assert(queue == null or self.workers == null);
        const stamp = index.stamp;
        if (!std.mem.eql(u8, &stamp.tip, &parent.chain.tip)) return error.StaleParent;
        assert(index.state != .preparing);
        self.next = parent.*;
        self.next.notes.completed = @import("subtree_index.zig").none;
        self.stats = .{};
        const chain = &self.next.chain;
        const report = if (inspected) |job| blk: {
            assert(&job.parsed == parsed);
            assert(!parent.modern and chain.network == .mainnet);
            break :blk try job.advance(chain, now);
        } else blk: {
            try chain.advance(&parsed.header, now);
            const context = block.Context{ .network = chain.network, .height = chain.height };
            break :blk try parsed.inspect_active(context, parent.epoch(chain.height));
        };
        const active = parent.epoch(chain.height);
        try index.begin(stamp);
        errdefer index.discard();
        var sprout_session = sprout_ledger.Session.init(self.next.sprout_tree);
        const single = if (self.workers) |workers| blk: {
            if (workers.grouping or skip_auth) {
                if (workers.grouping) assert(workers.owns(parsed.transactions));
                break :blk null;
            }
            workers.begin();
            break :blk workers;
        } else null;
        const result = self.transactions(
            index,
            &sprout_session,
            parsed,
            active,
            queue,
            precomputed_notes != null,
            skip_auth,
        );
        if (single) |workers| try workers.finish();
        try result;
        try sprout_session.finish(index, chain.height, &self.next.sprout_tree);
        if (precomputed_notes) |notes| self.next.notes = notes.*;
        try self.next.notes.finish(index, chain.height);
        const h = chain.height;
        const r = self.next.notes.roots;
        try pools.commit(&self.next.tree, active, h, &parsed.header, &report, r);
        const coinbase_input: u32 = @intFromBool(self.stats.legacy_coinbase);
        assert(self.stats.spent + coinbase_input == report.inputs);
        assert(self.stats.created == report.outputs);
        assert(self.stats.transactions == parsed.count);
        assert(index.stamp.same(stamp));
    }

    fn transactions(
        self: *Workspace,
        index: *idx.Index,
        sprout_session: *sprout_ledger.Session,
        parsed: *const block.Parsed,
        active: rules.Epoch,
        queue: ?*pipeline.Pool,
        skip_trees: bool,
        skip_auth: bool,
    ) Error!void {
        if (parsed.count > self.ids.len) return error.TooManyTransactions;
        var reader = try c.Reader.init(parsed.transactions);
        var delta = pools.Delta{};
        const coinbase = try bridge.LedgerTx.read(&reader);
        assert(coinbase.is_coinbase());
        self.stats.legacy_coinbase = coinbase == .legacy;
        const context = Format{
            .active = active,
            .time = parsed.header.time,
            .session = sprout_session,
            .queue = queue,
            .skip_trees = skip_trees,
            .skip_auth = skip_auth,
        };
        try self.dispatch(index, &coinbase, context, &delta);
        for (1..parsed.count) |_| {
            const transaction = try bridge.LedgerTx.read(&reader);
            assert(!transaction.is_coinbase());
            try self.dispatch(index, &transaction, context, &delta);
        }
        try unique(self.ids[0..parsed.count]);
        if (self.next.modern) {
            try self.settle_modern(&coinbase, &delta, context.time);
        } else {
            try self.settle(&coinbase, &delta, active);
        }
        assert(reader.left() == 0);
        assert(self.stats.transactions == parsed.count);
    }

    const Format = struct {
        active: rules.Epoch,
        time: u32,
        session: *sprout_ledger.Session,
        queue: ?*pipeline.Pool,
        skip_trees: bool,
        skip_auth: bool,
    };

    fn dispatch(
        self: *Workspace,
        index: *idx.Index,
        transaction: *const bridge.LedgerTx,
        context: Format,
        delta: *pools.Delta,
    ) Error!void {
        const first = self.stats.transactions == 0;
        assert(first == transaction.is_coinbase());
        assert(index.state == .preparing);
        if (self.workers) |pool| {
            if (pool.active) {
                if (pool.first_error) |err| return err;
            }
        }
        if (transaction.* == .legacy) return self.apply_legacy(
            index,
            context.session,
            &transaction.legacy,
            context.active,
            delta,
            self.workers,
            context.queue,
            context.skip_trees,
            context.skip_auth,
        );
        if (!context.active.at_least(.nu8)) return error.Version;
        const work = &self.typed_mem;
        const result = try typed.apply_in_block(
            index,
            &self.next.notes,
            delta,
            &self.stats.sigops,
            .{
                .active = context.active,
                .network = self.next.chain.network,
                .height = self.next.chain.height,
                .block_time = context.time,
                .first = first,
                .pq_storage = .index_namespace_9,
                .skip_auth = context.skip_auth,
            },
            &transaction.v7,
            work,
            self.workers,
        );
        if (!first) self.stats.burns += result.nsm_removed;
        self.stats.fees += result.fees;
        if (self.stats.fees > c.max_money or self.stats.burns > c.max_money) return error.Money;
        self.ids[self.stats.transactions] = result.txid;
        self.stats.transactions += 1;
        self.stats.spent += result.spent;
        self.stats.created += result.created;
    }

    fn settle(
        self: *Workspace,
        coinbase: *const bridge.LedgerTx,
        delta: *pools.Delta,
        active: rules.Epoch,
    ) Error!void {
        assert(!self.next.modern);
        assert(coinbase.is_coinbase());
        const chain = &self.next.chain;
        const network: funding.Network = switch (chain.network) {
            .mainnet => .mainnet,
            .testnet => .testnet,
            .regtest => .regtest,
        };
        if (active.at_least(.nu8)) {
            const next = try nu8_funding.settle(
                network,
                chain.height,
                coinbase,
                self.stats.fees,
                self.stats.burns,
                self.next.reserve,
                self.next.balances,
                self.next.fdldf,
                delta,
            );
            self.next.balances = next.balances;
            self.next.fdldf = next.fdldf;
            self.next.reserve = next.reserve orelse return error.MissingReserveState;
            return;
        }
        if (coinbase.* != .legacy or self.stats.burns != 0) return error.Version;
        const payout = try funding.validate_coinbase(
            network,
            chain.height,
            &coinbase.legacy,
            self.stats.fees,
            self.next.reserve,
        );
        self.next.balances = try delta.apply(self.next.balances, &payout);
        self.next.reserve = try pools.finish_reserve(
            network,
            chain.height,
            self.next.balances,
            payout.reserve.next,
        );
    }

    fn settle_modern(
        self: *Workspace,
        coinbase: *const bridge.LedgerTx,
        delta: *const pools.Delta,
        time: u32,
    ) Error!void {
        const profile = modern_rules.Profile.phase7_default();
        const height = self.next.chain.height;
        assert(self.next.modern);
        assert(self.next.chain.network == .regtest);
        const payout = switch (coinbase.*) {
            .legacy => |*cb| try modern_rules.validate_legacy_coinbase(
                &profile,
                height,
                cb,
                self.stats.fees,
                self.stats.burns,
                self.next.reserve,
            ),
            .v7 => |*cb| try modern_rules.validate_v7_coinbase(
                &profile,
                height,
                time,
                &cb.view,
                self.stats.fees,
                self.stats.burns,
                self.next.reserve,
            ),
        };
        const step = try modern_rules.apply_monetary_step(
            &profile,
            height,
            self.next.balances ++ [1]i64{self.next.fdldf},
            delta.amounts ++ [1]i128{0},
            &payout,
        );
        self.next.balances = step.pools[0..6].*;
        self.next.fdldf = step.pools[6];
        self.next.reserve = step.reserve;
    }

    pub fn apply_transaction(
        self: *Workspace,
        index: *idx.Index,
        sprout_session: *sprout_ledger.Session,
        t: *const tx.Tx,
        active: rules.Epoch,
        delta: *pools.Delta,
    ) Error!void {
        // Mempool admission is synchronous even when the node has block workers.
        assert(index.state == .preparing);
        assert(self.workers == null or !self.workers.?.active);
        try self.apply_legacy(index, sprout_session, t, active, delta, null, null, false, false);
    }

    fn apply_legacy(
        self: *Workspace,
        index: *idx.Index,
        sprout_session: *sprout_ledger.Session,
        t: *const tx.Tx,
        active: rules.Epoch,
        delta: *pools.Delta,
        workers: ?*Workers,
        queue: ?*pipeline.Pool,
        skip_trees: bool,
        skip_auth: bool,
    ) Error!void {
        const height = self.next.chain.height;
        assert(height > 0);
        assert(self.stats.transactions < self.ids.len);
        _ = try self.stats.sigops.charge_legacy(t);
        const input = if (t.is_coinbase()) 0 else try self.resolve(index, t, height);
        const sprout_summary = try sprout_session.apply_tx_checked(
            index,
            &self.sprout_mem,
            t,
            active,
            height,
            !skip_auth,
        );
        if (!t.is_coinbase()) {
            self.stats.fees += try fee_with_totals(input, t, .{
                .vpub_old_total = sprout_summary.vpub_old_total,
                .vpub_new_total = sprout_summary.vpub_new_total,
            });
            if (self.stats.fees > c.max_money) return error.Money;
        }
        if (skip_trees) {
            try pools.Trees.check_and_mark(index, height, t);
        } else {
            try self.next.notes.add(index, height, t);
        }
        if (!skip_auth) {
            if (queue != null and !t.is_coinbase()) {
                try queue.?.submit(t, active, &self.verification, .{
                    .height = height,
                    .position = self.stats.transactions,
                });
            } else if (workers != null and !t.is_coinbase()) {
                workers.?.submit(t, active, &self.verification);
            } else {
                try auth.verify(&self.verification, t, active);
            }
        }
        delta.account(t, input);
        if (sprout_summary.count > 0) delta.account_sprout(sprout_summary.pool_delta);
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
            try rules.check_origin(
                self.next.chain.network,
                height,
                spent.height,
                spent.coinbase,
                t.output_count != 0,
            );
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

pub fn fee(input: i64, t: *const tx.Tx) Error!u64 {
    assert(input >= 0 and input <= c.max_money);
    assert(t.output_value >= 0 and t.output_value <= c.max_money);
    const totals = try sprout_ledger.vpub_totals(t);
    return fee_with_totals(input, t, totals);
}

fn fee_with_totals(input: i64, t: *const tx.Tx, totals: sprout_ledger.VpubTotals) Error!u64 {
    assert(input >= 0 and input <= c.max_money);
    assert(t.output_value >= 0 and t.output_value <= c.max_money);
    assert(totals.vpub_old_total >= 0 and totals.vpub_old_total <= c.max_money);
    assert(totals.vpub_new_total >= 0 and totals.vpub_new_total <= c.max_money);
    var have = input + totals.vpub_new_total;
    var need = t.output_value + totals.vpub_old_total;
    if (have > c.max_money or need > c.max_money) return error.Money;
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
    work.init();
    inline for (.{ rules.Network.mainnet, rules.Network.regtest }) |network| {
        const chain = try headers.Chain.init(network);
        var storage: Memory = undefined;
        var index = storage.init(chain.tip);
        var parent = try State.init(network, &index);
        const prefix = if (network == .mainnet) "mainnet/main" else "regtest/regtest";
        inline for (1..7) |height| {
            const path = std.fmt.comptimePrint("../testdata/{s}-{d}.bin", .{ prefix, height });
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
    const expect_error = std.testing.expectError;
    inline for (.{ rules.Network.mainnet, rules.Network.testnet, rules.Network.regtest }) |net| {
        try expect_error(error.ImmatureCoinbase, rules.check_origin(net, 100, 1, true, true));
        try expect_error(error.WrongOrigin, rules.check_origin(net, 101, 0, true, false));
        try expect_error(error.WrongOrigin, rules.check_origin(net, 101, 102, false, false));
        try rules.check_origin(net, 101, 1, true, false);
        try rules.check_origin(net, 101, 101, false, true);
        if (net == .regtest) {
            try rules.check_origin(net, 101, 1, true, true);
        } else {
            try expect_error(error.CoinbaseMustShield, rules.check_origin(net, 101, 1, true, true));
        }
    }
    var t = tx.Tx{ .output_value = 40, .sapling = .{ .balance = -2 } };
    try std.testing.expectEqual(0, try fee(42, &t));
    try std.testing.expectError(error.InsufficientValue, fee(41, &t));
    t.ironwood.balance = c.max_money;
    try std.testing.expectError(error.Money, fee(42, &t));
    var ids = [_]c.Hash{ c.zero, c.sha256d("b"), c.zero };
    try std.testing.expectError(error.DuplicateTransaction, unique(&ids));
}

const sprout_vectors = @import("../testing/root.zig").sprout_vectors;

const TestJsSpec = struct {
    utxo_txid: c.Hash,
    vpub_old: u64 = 0,
    vpub_new: u64 = 0,
    anchor: c.Hash,
    nf0: c.Hash,
    nf1: c.Hash,
    fee_amt: u64 = 100,
    input_amt: u64 = 1000,
};

fn build_regtest_v4_js_tx(out: []u8, spec: TestJsSpec) ![]const u8 {
    assert(out.len >= 2200);
    assert(spec.input_amt + spec.vpub_new >= spec.vpub_old + spec.fee_amt);
    const out_val = spec.input_amt + spec.vpub_new - spec.vpub_old - spec.fee_amt;
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x77));
    const pk = kp.public_key.toBytes();

    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&spec.utxo_txid);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u8, 0x51); // OP_TRUE
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_val);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0); // lock_time
    try w.int(u32, 0); // expiry
    try w.int(i64, 0); // sapling balance
    try w.compact(0); // sapling spends
    try w.compact(0); // sapling outputs
    try w.compact(1); // joinsplits
    var js: [sprout.joinsplit_v4_len]u8 = @splat(0);
    std.mem.writeInt(u64, js[0..8], spec.vpub_old, .little);
    std.mem.writeInt(u64, js[8..16], spec.vpub_new, .little);
    @memcpy(js[16..48], &spec.anchor);
    @memcpy(js[48..80], &spec.nf0);
    @memcpy(js[80..112], &spec.nf1);
    js[112] = 0x33;
    js[144] = 0x44;
    try w.put(&js);
    try w.put(&pk);
    const sig_pos = w.pos;
    const zero_sig: [64]u8 = @splat(0);
    try w.put(&zero_sig);

    const unsigned = try tx.Tx.decode(w.written());
    const sh = try sprout.joinsplit_sighash(&unsigned, rules.Epoch.canopy.branch());
    const sig = try kp.sign(&sh, null);
    @memcpy(out[sig_pos..][0..64], &sig.toBytes());
    return w.written();
}

fn build_regtest_block_with_tx(
    parent: *const State,
    extra_tx: []const u8,
    tx_fee: u64,
    out: []u8,
) ![]const u8 {
    assert(parent.chain.network == .regtest);
    assert(out.len >= 256 + extra_tx.len);
    const height = parent.chain.height + 1;
    var height_buf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &height_buf);
    const subsidy = try funding.scheduled_subsidy(.regtest, height);

    var cb_buf: [192]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, 0x8000_0004);
    try cw.int(u32, tx.groups[4]);
    try cw.compact(1);
    try cw.put(&c.zero);
    try cw.int(u32, 0xffff_ffff);
    try cw.compact(prefix.len + 1);
    try cw.put(prefix);
    try cw.int(u8, 0x00);
    try cw.int(u32, 0xffff_ffff);
    try cw.compact(1);
    try cw.int(u64, subsidy + tx_fee);
    try cw.compact(1);
    try cw.int(u8, 0x51);
    try cw.int(u32, 0);
    try cw.int(u32, height);
    try cw.int(i64, 0);
    try cw.put(&.{ 0, 0, 0 });
    const cb_bytes = cw.written();

    var pair: [64]u8 = undefined;
    @memcpy(pair[0..32], &c.sha256d(cb_bytes));
    @memcpy(pair[32..64], &c.sha256d(extra_tx));
    const merkle_root = c.sha256d(&pair);

    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent.chain.tip);
    try w.put(&merkle_root);
    try w.put(&(parent.tree.root() orelse c.zero));
    try w.int(u32, parent.chain.samples[0].time + 1);
    try w.int(u32, 0x200f_0f0f);
    try w.put(&@as([32]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(2);
    try w.put(cb_bytes);
    try w.put(extra_tx);
    return w.written();
}

test "fee arithmetic with Sprout JoinSplits enforces GetValueIn and GetValueOut bounds" {
    const t_real = try tx.Tx.decode(&sprout_vectors.testnet_block_280003_tx_bytes);
    try std.testing.expectEqual(@as(u64, 10_000), try fee(10_000_000_000, &t_real));
    try std.testing.expectEqual(@as(u64, 0), try fee(9_999_990_000, &t_real));
    try std.testing.expectError(error.InsufficientValue, fee(9_999_989_999, &t_real));

    // Two JoinSplits with vpub_old=max_money and vpub_new=max_money have net value_balance=0,
    // yet GetValueIn = input + vpub_new_total MUST fail Money when input > 0!
    var raw_js: [sprout.joinsplit_v4_len * 2]u8 = @splat(0);
    const max_u64: u64 = @intCast(c.max_money);
    std.mem.writeInt(u64, raw_js[0..8], max_u64, .little);
    std.mem.writeInt(u64, raw_js[sprout.joinsplit_v4_len + 8 ..][0..8], max_u64, .little);
    const key: [32]u8 = @splat(1);
    const sig: [64]u8 = @splat(2);
    const t_pair = tx.Tx{
        .version = 4,
        .joinsplits = &raw_js,
        .join_key = &key,
        .join_signature = &sig,
    };
    try std.testing.expectEqual(@as(u64, 0), try fee(0, &t_pair));
    try std.testing.expectError(error.Money, fee(1, &t_pair));

    // Both vpub_old and vpub_new non-zero fails closed.
    std.mem.writeInt(u64, raw_js[8..16], 1, .little);
    try std.testing.expectError(error.BothVPubsNonZero, fee(0, &t_pair));
}

test "ledger prepare rolls back UTXOs and Sprout tag-7 writes on bad proof and ZIP 211" {
    const Memory = idx.Memory(.{
        .cells = 128,
        .changes = 32,
        .scripts = 8192,
        .added_scripts = 2048,
    });
    const work = try std.testing.allocator.create(Workspace);
    defer std.testing.allocator.destroy(work);
    work.init();

    const chain = try headers.Chain.init(.regtest);
    var storage: Memory = undefined;
    var index = storage.init(chain.tip);
    var parent = try State.init(.regtest, &index);
    const b1 = try block.Parsed.parse(@embedFile("../testdata/regtest/regtest-1.bin"), .regtest);
    try work.prepare(&index, &parent, &b1, b1.header.time);
    index.publish(work.next.chain.tip);
    parent = work.next;

    // Seed a spendable non-coinbase UTXO (OP_TRUE) and Sprout pool balance on top of block 1.
    const utxo_id: c.Hash = @splat(0x55);
    const utxo_key = idx.outpoint(utxo_id, 0);
    try index.begin(index.stamp);
    try index.insert(utxo_key, .{
        .amount = 1000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 1000;
    parent.balances[1] = 5000;

    const saved_stamp = index.stamp;
    const saved_live = index.live;
    const saved_used = index.used;
    const empty_anchor = sprout.tree.empty_roots[sprout.merkle_depth];
    const cases = [_]struct { spec: TestJsSpec, want: Error }{
        // 1. Valid spend + valid empty anchor + valid Ed25519 + invalid Groth16 proof.
        .{
            .spec = .{
                .utxo_txid = utxo_id,
                .vpub_new = 500,
                .anchor = empty_anchor,
                .nf0 = @splat(0xc1),
                .nf1 = @splat(0xc2),
            },
            .want = error.InvalidProofEncoding,
        },
        // 2. ZIP 211 violation in Canopy (vpub_old > 0).
        .{
            .spec = .{
                .utxo_txid = utxo_id,
                .vpub_old = 100,
                .anchor = empty_anchor,
                .nf0 = @splat(0xc3),
                .nf1 = @splat(0xc4),
            },
            .want = error.SproutPoolAddDisabled,
        },
        // 3. Unknown Sprout anchor.
        .{
            .spec = .{
                .utxo_txid = utxo_id,
                .vpub_new = 500,
                .anchor = @splat(0x99),
                .nf0 = @splat(0xc5),
                .nf1 = @splat(0xc6),
            },
            .want = error.UnknownAnchor,
        },
        // 4. Intra-JoinSplit duplicate nullifier.
        .{
            .spec = .{
                .utxo_txid = utxo_id,
                .vpub_new = 500,
                .anchor = empty_anchor,
                .nf0 = @splat(0xc7),
                .nf1 = @splat(0xc7),
            },
            .want = error.DuplicateNullifier,
        },
    };
    var tx_buf: [4096]u8 = undefined;
    var blk_buf: [8192]u8 = undefined;
    for (cases) |tc| {
        const js_tx = try build_regtest_v4_js_tx(&tx_buf, tc.spec);
        const blk_bytes = try build_regtest_block_with_tx(
            &parent,
            js_tx,
            tc.spec.fee_amt,
            &blk_buf,
        );
        const parsed = try block.Parsed.parse(blk_bytes, .regtest);
        try std.testing.expectError(
            tc.want,
            work.prepare(&index, &parent, &parsed, parsed.header.time),
        );
        try std.testing.expect(index.state == .idle);
        try std.testing.expect(index.stamp.same(saved_stamp));
        try std.testing.expectEqual(saved_live, index.live);
        try std.testing.expectEqual(saved_used, index.used);
        try std.testing.expect(try index.contains(utxo_key));
        try std.testing.expect(!try index.contains(idx.sprout_nullifier(tc.spec.nf0)));
    }

    // After all 4 rollbacks, normal regtest block 2 prepares and publishes cleanly.
    const b2 = try block.Parsed.parse(@embedFile("../testdata/regtest/regtest-2.bin"), .regtest);
    try work.prepare(&index, &parent, &b2, b2.header.time);
    index.publish(work.next.chain.tip);
    try std.testing.expectEqual(@as(u32, 2), work.next.chain.height);
    try std.testing.expectEqual(@as(i64, 5000), work.next.balances[1]);
}

test "ledger apply_transaction verifies real Mainnet V2 BCTV14 tx, persists tag 7/8, and undoes" {
    const Memory = idx.Memory(.{
        .cells = 128,
        .changes = 32,
        .scripts = 8192,
        .added_scripts = 2048,
    });
    const work = try std.testing.allocator.create(Workspace);
    defer std.testing.allocator.destroy(work);
    work.init();

    const chain = try headers.Chain.init(.mainnet);
    var storage: Memory = undefined;
    var index = storage.init(chain.tip);
    var parent = try State.init(.mainnet, &index);
    const t_v2 = try tx.Tx.decode(@embedFile("../testdata/crypto/bctv14-main-396-tx1.bin"));
    var in_reader = try c.Reader.init(t_v2.inputs);
    const tx_in = try tx.Input.read(&in_reader);
    const coin_key = idx.outpoint(tx_in.prev.hash, tx_in.prev.index);

    // Seed the spent transparent prevout (OP_TRUE stand-in for missing pre-396 pubkey).
    try index.begin(index.stamp);
    try index.insert(coin_key, .{
        .amount = 14_260_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] = 14_260_000;

    work.next = parent;
    work.next.chain.height = 396;
    work.stats = .{};
    var delta = pools.Delta{};
    try index.begin(index.stamp);
    var session = sprout_ledger.Session.init(work.next.sprout_tree);
    try work.apply_transaction(&index, &session, &t_v2, .sprout, &delta);
    try session.finish(&index, 396, &work.next.sprout_tree);
    index.publish(@splat(0x39));

    // Exact Mainnet block 396 final Sprout root persisted at tag 8, fee=10000, pool=+14250000.
    var expected_root: c.Hash = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_root,
        "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
    );
    std.mem.reverse(u8, &expected_root);
    try std.testing.expectEqual(@as(u64, 10_000), work.stats.fees);
    try std.testing.expectEqual(@as(i128, 14_250_000), delta.amounts[1]);
    try std.testing.expectEqualSlices(u8, &expected_root, &work.next.sprout_tree.root());
    const stored = (try index.lookup_sprout_anchor(expected_root, false)).?;
    const decoded = try sprout.Tree.from_legacy(stored);
    try std.testing.expectEqualSlices(u8, &expected_root, &decoded.root());

    // Undo restores UTXO and removes both tag-7 nullifiers and the tag-8 Sprout frontier.
    try index.undo_last(index.stamp);
    try std.testing.expect(try index.contains(coin_key));
    try std.testing.expect((try index.lookup_sprout_anchor(expected_root, false)) == null);
}
