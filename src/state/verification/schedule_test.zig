//! Property-based differential integration tests comparing serial vs bounded worker
//! pools (2, 3, 4, 8 workers) end-to-end across `verify_batch.Pool`, `node.Trial`, and
//! `service.Trial` for NU8 v7 (legacy + PQ), Canopy v4, and real Mainnet transactions
//! loaded at runtime from `fixtures/nu7.zref`.
//!
//! Provenance & licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Zcash v4/v5/v6/v7 script, auth, and block commitments: Zcash Protocol Spec
//!   (CC-BY-SA-4.0 / MIT) & local `src/state/verification/batch.zig`,
//!   `src/sim/fixtures/v7.zig`.
//! - Real Mainnet transactions loaded in tests only from `fixtures/nu7.zref`.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const merkle = @import("../../chain/root.zig").merkle;
const auth = @import("../../consensus/root.zig").authorization;
const rules = @import("../../chain/root.zig").rules;
const ledger = @import("../ledger.zig");
const batch = @import("batch.zig");
const bridge = @import("../v7/bridge.zig");
const node = @import("../../node/root.zig").host;
const service = @import("../../node/root.zig").service;
const journal = @import("../../storage/root.zig").journal;
const idx = @import("../index/root.zig");
const regtest = @import("../../node/root.zig").regtest;
const state_digest = @import("../../node/root.zig").digest;
const invariants = @import("../../node/root.zig").invariants;
const reference = @import("../../testing/root.zig").reference;
const fix = @import("../../testing/root.zig").v7_admission_fixture;
const Random = @import("../../common/root.zig").seed.Random;

const now: u32 = 1_900_000_000;
const fee: u64 = 100_000;
const secret = "schedule differential";
const worker_counts = [_]u32{ 2, 3, 4, 8 };
const max_steps: u32 = 10;
const max_block_buf: u32 = 24 * 1024;
const disk_bytes: u32 = 256 * 1024;

// Four distinct lock-script traps yielding disjoint script error tags for FIFO verification.
const trap_scripts = [_][]const u8{ &.{0x6a}, &.{0x75}, &.{0x00}, &.{ 0x51, 0x52, 0x88 } };
const trap_errors = [_]service.Error{
    error.OpReturn, error.InvalidStackOperation, error.EvalFalse, error.VerifyFailed,
};

const PoolSet = struct {
    pools: [worker_counts.len]batch.Pool,
    inited: usize = 0,

    fn init(self: *PoolSet, allocator: std.mem.Allocator) !void {
        self.inited = 0;
        errdefer self.deinit();
        for (worker_counts, 0..) |w, i| {
            try self.pools[i].init(allocator, w);
            self.inited = i + 1;
        }
        assert(self.inited == worker_counts.len);
        assert(self.pools[self.inited - 1].count == 8);
    }

    fn deinit(self: *PoolSet) void {
        assert(self.inited <= worker_counts.len);
        while (self.inited > 0) {
            self.inited -= 1;
            self.pools[self.inited].deinit();
        }
        assert(self.inited == 0);
    }
};

const Harness = struct {
    memory: node.Trial.Memory,
    data: service.Memory,
    base_disk: [2][disk_bytes]u8,
    base_size: u64,
    disk_bytes: [2][disk_bytes]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    owner: service.Trial,
    slots: [node.small.index.cells]u32,
    modern: bool,

    fn bootstrap(self: *Harness, modern: bool) !void {
        self.modern = modern;
        self.disk = journal.FaultStore.init(&self.disk_bytes[0], &self.disk_bytes[1]);
        try self.open_current(1, null, false);
        _ = try self.owner.generate(105, now);
        @memcpy(&self.base_disk[0], &self.disk_bytes[0]);
        @memcpy(&self.base_disk[1], &self.disk_bytes[1]);
        assert(self.disk.durable_size == self.disk.staged_size);
        self.base_size = self.disk.durable_size;
        assert(self.host.catalog.height == 105);
    }

    fn reset(self: *Harness, tag: u8, workers: ?*batch.Pool) !void {
        assert(tag > 0);
        self.disk = journal.FaultStore.init(&self.disk_bytes[0], &self.disk_bytes[1]);
        @memcpy(&self.disk_bytes[0], &self.base_disk[0]);
        @memcpy(&self.disk_bytes[1], &self.base_disk[1]);
        self.disk.staged_size = self.base_size;
        self.disk.durable_size = self.base_size;
        try self.open_current(tag, workers, false);
        assert(self.host.catalog.height == 105);
    }

    fn open_current(self: *Harness, tag: u8, workers: ?*batch.Pool, drop: bool) !void {
        assert(tag > 0);
        if (drop) self.disk.crash_drop_unflushed();
        const h = &self.host;
        const m = self.modern;
        const id: journal.JournalId = @splat(tag);
        try h.open_with_workers(&self.memory, &self.disk, .regtest, id, now, m, null, workers);
        try self.owner.init(h, &self.data, tag);
        assert(h.head.modern == self.modern);
    }

    fn fingerprint(self: *Harness) !c.Hash {
        const rep = try invariants.check(&self.host);
        assert(rep.height == self.host.catalog.height);
        assert(std.mem.eql(u8, &rep.tip, &self.host.head.chain.tip));
        return state_digest.compute(&self.host, &self.slots);
    }
};

const StepOutcome = struct {
    err: ?service.Error,
    digest: c.Hash,
    height: u32,
    tip: c.Hash,
    gen: u64,
    balances: [6]i64,
    pool_count: u32,
};

const Scenario = struct {
    len: u32 = 0,
    want_err: [max_steps]?service.Error = @splat(null),
    lens: [max_steps]u32 = @splat(0),
    raws: [max_steps][max_block_buf]u8 = undefined,
    serial: [max_steps]StepOutcome = undefined,
    reopen_digest: c.Hash = c.zero,

    fn push(self: *Scenario, raw: []const u8, err: ?service.Error) void {
        assert(self.len < max_steps);
        assert(raw.len > 0 and raw.len <= max_block_buf);
        @memcpy(self.raws[self.len][0..raw.len], raw);
        self.lens[self.len] = @intCast(raw.len);
        self.want_err[self.len] = err;
        self.len += 1;
    }
};

fn splice_block(
    base_raw: []const u8,
    parent: *const ledger.State,
    extra_txs: []const []const u8,
    nonce: u64,
    out: []u8,
) ![]const u8 {
    assert(extra_txs.len >= 1 and extra_txs.len <= 12);
    const parsed = try block.Parsed.parse(base_raw, .regtest);
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    var r = try c.Reader.init(parsed.transactions);
    for (0..parsed.count) |_| {
        const ids = (try bridge.LedgerTx.read(&r)).ids();
        try tx_tree.push(ids.txid);
        try auth_tree.push(ids.auth);
    }
    for (extra_txs) |raw_tx| {
        const ids = (try bridge.LedgerTx.decode(raw_tx)).ids();
        try tx_tree.push(ids.txid);
        try auth_tree.push(ids.auth);
    }
    const hist = parent.tree.root() orelse c.zero;
    const ar = auth_tree.root();
    const cm = if (parent.modern) c.digest("ZcashBlockCommit", .{ &hist, &ar, &c.zero }) else hist;
    var w = c.Writer{ .bytes = out };
    const tm = parsed.header.time;
    try regtest.write_header(&w, parent.chain.tip, tx_tree.root(), cm, tm, nonce);
    try w.compact(parsed.count + extra_txs.len);
    try w.put(parsed.transactions);
    for (extra_txs) |raw_tx| try w.put(raw_tx);
    assert(tx_tree.count == parsed.count + extra_txs.len);
    return w.written();
}

const ErrorMatrix = struct {
    prefix: []const []const u8,
    late_bad: []const u8,
    late_err: service.Error,
    dspend: []const u8,
    trap_a: []const u8,
    err_a: service.Error,
    trap_b: []const u8,
    err_b: service.Error,
};

fn push_error_matrix(h: *Harness, sc: *Scenario, m: ErrorMatrix, nonce_base: u64) !void {
    const k = m.prefix.len;
    assert(k >= 1 and k <= 6);
    const base = try h.owner.candidate();
    var buf: [max_block_buf]u8 = undefined;
    var seq: [8][]const u8 = undefined;
    for (0..k) |i| seq[i] = m.prefix[i];
    const cases = [_]struct { a: []const u8, b: ?[]const u8, err: service.Error }{
        .{ .a = m.late_bad, .b = null, .err = m.late_err },
        .{ .a = m.dspend, .b = null, .err = error.MissingCoin },
        .{ .a = m.trap_a, .b = m.trap_b, .err = m.err_a },
        .{ .a = m.trap_b, .b = m.trap_a, .err = m.err_b },
        .{ .a = m.trap_a, .b = m.dspend, .err = m.err_a },
        .{ .a = m.dspend, .b = m.trap_a, .err = error.MissingCoin },
    };
    const hd = &h.host.head;
    for (cases, 0..) |tc, ci| {
        seq[k] = tc.a;
        var n: usize = k + 1;
        if (tc.b) |tb| {
            seq[n] = tb;
            n += 1;
        }
        sc.push(try splice_block(base, hd, seq[0..n], nonce_base + ci, &buf), tc.err);
    }
    assert(sc.len >= 7);
}

const OutSpec = struct { value: u64, script: []const u8 };

fn build_v4_tx(out: []u8, prev: c.Hash, vout: u32, outs: []const OutSpec) ![]const u8 {
    assert(outs.len >= 1 and outs.len <= 12);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev);
    try w.int(u32, vout);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(outs.len);
    for (outs) |o| {
        try w.int(u64, o.value);
        try w.compact(o.script.len);
        try w.put(o.script);
    }
    try w.put(&@as([19]u8, @splat(0)));
    assert(w.pos <= out.len);
    return w.written();
}

fn v4_one(out: []u8, prev: c.Hash, vout: u32, val: u64) ![]const u8 {
    assert(val > 0 and out.len >= 128);
    const r = try build_v4_tx(out, prev, vout, &.{.{ .value = val, .script = &.{0x51} }});
    assert(r.len <= out.len);
    return r;
}

fn build_v7_spend(out: []u8, prev: c.Hash, vout: u32, val: u64, paid_fee: u64) ![]const u8 {
    assert(val > 0 and paid_fee > 0);
    const raw = try fix.build_v7_tx(out, .{
        .leg_in = &.{.{ .hash = prev, .index = vout }},
        .leg_out = &.{.{ .value = val, .script = &.{0x51} }},
        .delta_t = @intCast(paid_fee),
        .delta_fee = -@as(i64, @intCast(paid_fee)),
    });
    assert(raw.len <= out.len);
    return raw;
}

fn eval_schedule(h: *Harness, sc: *Scenario, workers: ?*batch.Pool, record: bool) !void {
    assert(sc.len >= 1 and sc.len <= max_steps);
    try h.reset(1, workers);
    for (0..sc.len) |i| {
        const iu: u32 = @intCast(i);
        const raw = sc.raws[iu][0..sc.lens[iu]];
        const got: ?service.Error = if (h.owner.accept(raw, now)) |_| null else |e| e;
        try testing.expectEqual(sc.want_err[iu], got);
        if (workers) |pool| {
            try testing.expect(!pool.active);
            try testing.expectEqual(pool.submitted, pool.joined);
        }
        const out = StepOutcome{
            .err = got,
            .digest = try h.fingerprint(),
            .height = h.host.catalog.height,
            .tip = h.host.catalog.tip(),
            .gen = h.host.log.generation(),
            .balances = h.host.head.balances,
            .pool_count = h.owner.pending.pool.count,
        };
        if (record) sc.serial[iu] = out else try testing.expectEqualDeep(sc.serial[iu], out);
        if (got == null) try testing.expect(h.owner.lookup.block_entry(out.height, 0) != null);
    }
    try h.open_current(2, workers, true);
    const re_dig = try h.fingerprint();
    if (record) sc.reopen_digest = re_dig else try testing.expectEqual(sc.reopen_digest, re_dig);
    assert(h.host.catalog.height == sc.serial[sc.len - 1].height);
}

const V7Setup = struct { root_id: c.Hash, child_id: c.Hash };

fn setup_v7_root_block(h: *Harness, sc: *Scenario) !V7Setup {
    const cb1 = h.owner.lookup.block_entry(1, 0).?.txid;
    const coin1: u64 = @intCast((try h.host.index.lookup(idx.outpoint(cb1, 0), false)).amount);
    const lock = fix.p2pkh_script(2121);
    const pq_comm = try fix.hashlock_pq_commitment(secret);
    var leg_outs: [13]fix.LegacyOutSpec = undefined;
    leg_outs[0] = .{ .value = fee, .script = &lock };
    for (0..8) |k| leg_outs[1 + k] = .{ .value = 4 * fee, .script = &.{0x51} };
    for (0..4) |k| leg_outs[9 + k] = .{ .value = 2 * fee, .script = trap_scripts[k] };
    const pq_val: u64 = coin1 - fee - (fee + 8 * 4 * fee + 4 * 2 * fee);

    var tbuf: [3][2048]u8 = undefined;
    const root_raw = try fix.build_v7_tx(&tbuf[0], .{
        .leg_in = &.{.{ .hash = cb1, .index = 0 }},
        .leg_out = &leg_outs,
        .pq_out = &.{.{ .value = pq_val, .commitment = pq_comm }},
        .delta_t = fee,
        .delta_fee = -@as(i64, @intCast(fee)),
    });
    const root_id = (try h.owner.submit(root_raw, now)).ids.txid;
    const pq_body = fix.hashlock_pq_body(secret);
    var ubuf: [128]u8 = undefined;
    const child_raw = try fix.sign_v7_mixed_legacy_and_pq(&tbuf[1], .{
        .leg_prev_hash = root_id,
        .leg_prev_index = 0,
        .leg_spent_value = fee,
        .leg_sk_u64 = 2121,
        .pq_prev_hash = root_id,
        .pq_prev_index = 13,
        .pq_spent_value = pq_val,
        .pq_commitment = pq_comm,
        .pq_script_sig = try fix.hashlock_pq_input_script(&ubuf, secret, &pq_body),
        .leg_out = &.{.{ .value = pq_val - 2 * fee, .script = &.{0x51} }},
        .pq_out = &.{.{ .value = 2 * fee, .commitment = pq_comm }},
        .fee = fee,
    });
    const child_id = (try h.owner.submit(child_raw, now)).ids.txid;
    const g_raw = try build_v7_spend(&tbuf[2], child_id, 0, pq_val - 3 * fee, fee);
    _ = try h.owner.submit(g_raw, now);
    const b0 = try h.owner.candidate();
    sc.push(b0, null);
    try h.owner.accept(b0, now);
    assert(h.host.catalog.height == 106);
    assert(sc.len == 1);
    return .{ .root_id = root_id, .child_id = child_id };
}

fn build_v7_pq(out: []u8, prev: c.Hash, preimage: []const u8) ![]const u8 {
    assert(preimage.len > 0);
    const body = fix.hashlock_pq_body(secret);
    var ubuf: [128]u8 = undefined;
    const raw = try fix.build_v7_pq_hashlock(out, .{
        .prev_hash = prev,
        .prev_index = 1,
        .pq_script_sig = try fix.hashlock_pq_input_script(&ubuf, preimage, &body),
        .leg_out = &.{.{ .value = fee, .script = &.{0x51} }},
        .fee = fee,
    });
    assert(raw.len <= out.len);
    return raw;
}

fn build_v7_scenario(h: *Harness, sc: *Scenario, seed: u64) !void {
    var rng = Random{ .state = seed };
    try h.reset(1, null);
    sc.len = 0;
    const ids = try setup_v7_root_block(h, sc);
    const k_len: u32 = 1 + rng.below(6);
    var pbuf: [6][1024]u8 = undefined;
    var px: [6][]const u8 = undefined;
    for (0..k_len) |k| {
        px[k] = try build_v7_spend(&pbuf[k], ids.root_id, @intCast(1 + k), 3 * fee, fee);
    }
    var bbuf: [4][1024]u8 = undefined;
    const t_a = rng.below(4);
    const t_b = (t_a + 1 + rng.below(3)) % 4;
    try push_error_matrix(h, sc, .{
        .prefix = px[0..k_len],
        .late_bad = try build_v7_pq(&bbuf[0], ids.child_id, "wrong preimage"),
        .late_err = error.EvalFalse,
        .dspend = try build_v7_spend(&bbuf[1], ids.root_id, 1, 2 * fee, 2 * fee),
        .trap_a = try build_v7_spend(&bbuf[2], ids.root_id, 9 + t_a, fee, fee),
        .err_a = trap_errors[t_a],
        .trap_b = try build_v7_spend(&bbuf[3], ids.root_id, 9 + t_b, fee, fee),
        .err_b = trap_errors[t_b],
    }, 10);
    for (0..k_len) |k| _ = try h.owner.submit(px[k], now);
    _ = try h.owner.submit(try build_v7_pq(&bbuf[0], ids.child_id, secret), now);
    sc.push(try h.owner.candidate(), null);
    assert(sc.len == 8);
    assert(k_len >= 1);
}

fn build_v4_scenario(h: *Harness, sc: *Scenario, seed: u64) !void {
    var rng = Random{ .state = seed };
    try h.reset(1, null);
    sc.len = 0;

    const cb1 = h.owner.lookup.block_entry(1, 0).?.txid;
    const coin1: u64 = @intCast((try h.host.index.lookup(idx.outpoint(cb1, 0), false)).amount);
    var outs: [11]OutSpec = undefined;
    for (0..7) |k| outs[k] = .{ .value = 4 * fee, .script = &.{0x51} };
    for (0..4) |k| outs[7 + k] = .{ .value = 2 * fee, .script = trap_scripts[k] };
    outs[0].value = coin1 - fee - 6 * 4 * fee - 4 * 2 * fee;

    var tbuf: [8][512]u8 = undefined;
    const root_id = (try h.owner.submit(try build_v4_tx(&tbuf[0], cb1, 0, &outs), now)).ids.txid;
    const c_raw = try v4_one(&tbuf[1], root_id, 0, outs[0].value - fee);
    const child_id = (try h.owner.submit(c_raw, now)).ids.txid;
    _ = try h.owner.submit(try v4_one(&tbuf[2], child_id, 0, outs[0].value - 2 * fee), now);
    const b0 = try h.owner.candidate();
    sc.push(b0, null);
    try h.owner.accept(b0, now);

    const k_len: u32 = 1 + rng.below(5);
    var px: [5][]const u8 = undefined;
    for (0..k_len) |k| px[k] = try v4_one(&tbuf[3 + k], root_id, @intCast(1 + k), 3 * fee);
    var btx: [3][512]u8 = undefined;
    const t_a = rng.below(4);
    const t_b = (t_a + 1 + rng.below(3)) % 4;
    const trap_a = try v4_one(&btx[0], root_id, 7 + t_a, fee);
    try push_error_matrix(h, sc, .{
        .prefix = px[0..k_len],
        .late_bad = trap_a,
        .late_err = trap_errors[t_a],
        .dspend = try v4_one(&btx[2], root_id, 1, 2 * fee),
        .trap_a = trap_a,
        .err_a = trap_errors[t_a],
        .trap_b = try v4_one(&btx[1], root_id, 7 + t_b, fee),
        .err_b = trap_errors[t_b],
    }, 30);

    for (0..k_len) |k| _ = try h.owner.submit(px[k], now);
    sc.push(try h.owner.candidate(), null);
    assert(sc.len == 8);
    assert(k_len >= 1);
}

const RealSample = struct {
    txs: [3]tx.Tx = undefined,
    epochs: [3]rules.Epoch = undefined,
    coins: [3][8]auth.Coin = undefined,
    len: u32 = 0,
};

fn find_seed_coin(coins: []const reference.Coin, prev: tx.OutPoint) ?auth.Coin {
    assert(coins.len == 286);
    for (coins) |sc| {
        if (sc.index == prev.index and std.mem.eql(u8, &sc.id, &prev.hash)) {
            assert(sc.amount >= 0);
            return .{ .value = sc.amount, .script = sc.script };
        }
    }
    return null;
}

fn load_nu7_sample(data: []const u8) !RealSample {
    var reader = try reference.Reader.init(data);
    var seed_coins: [286]reference.Coin = undefined;
    var cr = try c.Reader.init(reader.coins);
    for (&seed_coins) |*sc| sc.* = try reference.Coin.read(&cr);
    assert(cr.left() == 0);

    var out = RealSample{};
    for (0..reference.count) |_| {
        if (out.len == 3) break;
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            if (out.len == 3) break;
            const t = try tx.Tx.read(&tr);
            if (ti == 0 or t.input_count == 0 or t.input_count > 8) continue;
            if (t.sapling.spend_count + t.sapling.output_count + t.orchard.count +
                t.ironwood.count + @as(u32, @intCast(t.joinsplits.len)) != 0) continue;
            var ir = try c.Reader.init(t.inputs);
            var ok = true;
            for (0..t.input_count) |k| {
                const prev = (try tx.Input.read(&ir)).prev;
                out.coins[out.len][k] = find_seed_coin(&seed_coins, prev) orelse {
                    ok = false;
                    break;
                };
            }
            if (ok) {
                out.txs[out.len] = t;
                out.epochs[out.len] = rules.epoch(.mainnet, rec.height);
                out.len += 1;
            }
        }
    }
    assert(out.len >= 2);
    return out;
}

test "verify_schedule: serial vs 2,3,4,8 workers across v7 NU8, v4 Canopy, and nu7.zref" {
    var ps = PoolSet{ .pools = undefined };
    try ps.init(testing.allocator);
    defer ps.deinit();

    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    const sc = try testing.allocator.create(Scenario);
    defer testing.allocator.destroy(sc);

    try h.bootstrap(true);
    for ([_]u64{ 0x1001, 0x2002, 0x3003 }) |seed| {
        try build_v7_scenario(h, sc, seed);
        try eval_schedule(h, sc, null, true);
        for (&ps.pools) |*pool| try eval_schedule(h, sc, pool, false);
    }
    try h.bootstrap(false);
    for ([_]u64{ 0x4004, 0x5005 }) |seed| {
        try build_v4_scenario(h, sc, seed);
        try eval_schedule(h, sc, null, true);
        for (&ps.pools) |*pool| try eval_schedule(h, sc, pool, false);
    }
    const zref = try std.fs.cwd().readFileAlloc(testing.allocator, "fixtures/nu7.zref", 64 << 20);
    defer testing.allocator.free(zref);
    const sample = try load_nu7_sample(zref);
    const scratch = try testing.allocator.create(auth.Workspace);
    defer testing.allocator.destroy(scratch);
    scratch.init();
    var rng = Random{ .state = 0x7777 };
    for (&ps.pools) |*pool| {
        for (0..6) |trial| {
            const count: u32 = 3 + rng.below(7);
            var serial_err: ?batch.Error = null;
            pool.begin();
            for (0..count) |j| {
                const p: u32 = @intCast(j % sample.len);
                const t = &sample.txs[p];
                @memcpy(scratch.coins[0..t.input_count], sample.coins[p][0..t.input_count]);
                if (trial % 2 == 1 and j + 2 >= count) {
                    scratch.coins[0].script = trap_scripts[(trial + j) % trap_scripts.len];
                }
                auth.verify(scratch, t, sample.epochs[p]) catch |e| if (serial_err == null) {
                    serial_err = e;
                };
                pool.submit(t, sample.epochs[p], scratch);
            }
            if (serial_err) |e| try testing.expectError(e, pool.finish()) else try pool.finish();
        }
    }
}

const GroupSource = struct {
    sc: *const Scenario,
    last: u32,
    read: u32 = 0,
    fail: bool = false,

    pub fn next(
        self: *GroupSource,
        parent: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(parent.chain.height == 105 + self.read);
        assert(self.read <= 2);
        // Model a source that reuses its entire buffer, including on failure.
        @memset(scratch, 0xab);
        if (self.read == 2) {
            if (self.fail) return error.InjectedSourceFailure;
            return null;
        }
        const i = if (self.read == 0) 0 else self.last;
        const dst = scratch[0..self.sc.lens[i]];
        @memcpy(dst, self.sc.raws[i][0..dst.len]);
        self.read += 1;
        return dst;
    }
};

fn check_group_recovery(h: *Harness, sc: *Scenario, pool: *batch.Pool) !void {
    assert(sc.len == 8);
    assert(sc.want_err[1] != null);
    try h.reset(7, pool);
    const host = &h.host;
    const before = try h.fingerprint();
    const writes = h.disk.write_calls;
    const gen = host.log.generation();
    const good = sc.len - 1;
    for ([_]u32{ 1, good, 1 }) |last| {
        var src = GroupSource{ .sc = sc, .last = last, .fail = true };
        const want = if (last == good) error.InjectedSourceFailure else sc.want_err[last].?;
        try testing.expectError(want, host.append_offline(&src, 3, now));
        try testing.expectEqual(2, src.read);
        try testing.expectEqual(before, try h.fingerprint());
        try testing.expectEqual(writes, h.disk.write_calls);
        try testing.expectEqual(gen, host.log.generation());
        try testing.expect(!pool.active and !pool.grouping);
        try testing.expectEqual(pool.queue.sent, pool.queue.joined);
    }
    var src = GroupSource{ .sc = sc, .last = good };
    try testing.expectEqual(2, try host.append_offline(&src, 3, now));
    try testing.expectEqual(sc.reopen_digest, try h.fingerprint());
    try testing.expectEqual(gen + 1, host.log.generation());
    const jobs = pool.submitted;
    try testing.expect(jobs >= 3);
    try h.open_current(8, pool, true);
    try testing.expectEqual(sc.reopen_digest, try h.fingerprint());
    try testing.expectEqual(jobs, pool.joined);
    try testing.expect(!pool.active and !pool.grouping);

    // Directly store the same prefix followed by an invalid authorization.
    // The records have correct hashes and checksums, so recovery must recheck.
    try h.reset(9, pool);
    var tip = host.head.chain.tip;
    for (0..2) |i| {
        const raw = sc.raws[i][0..sc.lens[i]];
        const parsed = try block.Parsed.parse(raw, .regtest);
        _ = try host.log.append(@intCast(106 + i), parsed.header.hash, tip, raw);
        tip = parsed.header.hash;
    }
    try testing.expectError(sc.want_err[1].?, h.open_current(10, pool, true));
    try testing.expect(host.stopped);
    try testing.expect(!pool.active and !pool.grouping);
    try testing.expectEqual(pool.queue.sent, pool.queue.joined);
    try testing.expectEqual(0, pool.used);
}

test "verify_schedule: grouped import and recovery drain v4 and v7 before publication" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    const sc = try testing.allocator.create(Scenario);
    defer testing.allocator.destroy(sc);
    var pool: batch.Pool = undefined;
    try pool.init(testing.allocator, 4);
    defer pool.deinit();
    try h.bootstrap(false);
    try build_v4_scenario(h, sc, 0x4004);
    try eval_schedule(h, sc, null, true);
    try check_group_recovery(h, sc, &pool);
    try h.bootstrap(true);
    try build_v7_scenario(h, sc, 0x1001);
    try eval_schedule(h, sc, null, true);
    try check_group_recovery(h, sc, &pool);
}
