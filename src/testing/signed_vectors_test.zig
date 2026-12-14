const std = @import("std");
const testing = std.testing;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const sighash = @import("../consensus/root.zig").sighash;
const auth = @import("../consensus/root.zig").authorization;
const secp = @import("../crypto/root.zig").secp256k1;
const journal = @import("../storage/root.zig").journal;
const node = @import("../node/root.zig").host;
const service = @import("../node/root.zig").service;
const regtest = @import("../node/root.zig").regtest;
const branch = @import("../node/root.zig").branch;
const reference = @import("../audit/root.zig").reference;
const sv = @import("signed_vectors.zig");

const never: u32 = std.math.maxInt(u32);
const store_cap: usize = 256 * 1024;
const known_id: journal.JournalId = @splat(0x42);
const conv_fee: i64 = 10_000;
const rev2_conv_fee: i64 = 2_000;
const min_relay_fee: i64 = 100;

const TestKeys = struct {
    a: sv.Key,
    b: sv.Key,
    m1: sv.Key,
    m2: sv.Key,
    m3: sv.Key,
    dst: sv.Key,
    p2pkh_a: [sv.p2pkh_lock_len]u8,
    p2pkh_b: [sv.p2pkh_lock_len]u8,
    p2pkh_dst: [sv.p2pkh_lock_len]u8,
    redeem_buf: [sv.max_redeem_len]u8,
    redeem_len: usize,
    p2sh_2of3: [sv.p2sh_lock_len]u8,

    fn init() !TestKeys {
        var k: TestKeys = undefined;
        k.a = try sv.Key.derive("regtest-p2pkh-a");
        k.b = try sv.Key.derive("regtest-p2pkh-b");
        k.m1 = try sv.Key.derive("regtest-multisig-1");
        k.m2 = try sv.Key.derive("regtest-multisig-2");
        k.m3 = try sv.Key.derive("regtest-multisig-3");
        k.dst = try sv.Key.derive("regtest-dest");
        k.p2pkh_a = sv.p2pkh_lock(k.a.pubkey_hash);
        k.p2pkh_b = sv.p2pkh_lock(k.b.pubkey_hash);
        k.p2pkh_dst = sv.p2pkh_lock(k.dst.pubkey_hash);
        const rbytes = try sv.multisig_redeem(2, &.{ k.m1, k.m2, k.m3 }, &k.redeem_buf);
        k.redeem_len = rbytes.len;
        k.p2sh_2of3 = sv.p2sh_lock(rbytes);
        return k;
    }

    fn redeem(self: *const TestKeys) []const u8 {
        return self.redeem_buf[0..self.redeem_len];
    }

    fn ms(self: *const TestKeys, pair: []const *const sv.Key) sv.Signer {
        return .{ .p2sh_multisig = .{ .keys = pair, .redeem = self.redeem() } };
    }
};

const TestChain = struct {
    node_mem: *node.Trial.Memory,
    svc_mem: *service.Memory,
    vol: []u8,
    stable: []u8,
    disk: journal.FaultStore,
    host: node.Trial,
    svc: service.Trial,
    modern: bool,

    fn create(alloc: std.mem.Allocator, modern: bool) !*TestChain {
        const self = try alloc.create(TestChain);
        errdefer alloc.destroy(self);
        self.node_mem = try alloc.create(node.Trial.Memory);
        errdefer alloc.destroy(self.node_mem);
        self.svc_mem = try alloc.create(service.Memory);
        errdefer alloc.destroy(self.svc_mem);
        self.vol = try alloc.alloc(u8, store_cap);
        errdefer alloc.free(self.vol);
        self.stable = try alloc.alloc(u8, store_cap);
        errdefer alloc.free(self.stable);
        self.modern = modern;
        self.disk = journal.FaultStore.init(self.vol, self.stable);
        try self.host.open_profile(self.node_mem, &self.disk, .regtest, known_id, never, modern);
        try self.svc.init(&self.host, self.svc_mem, 0x1234_5678);
        return self;
    }

    fn destroy(self: *TestChain, alloc: std.mem.Allocator) void {
        alloc.free(self.stable);
        alloc.free(self.vol);
        alloc.destroy(self.svc_mem);
        alloc.destroy(self.node_mem);
        alloc.destroy(self);
    }

    fn mine_payout(self: *TestChain, tag: u64, payout: []const u8, now: u32) !sv.FoundOutput {
        const p: regtest.Params = .{ .tag = tag, .nonce = tag ^ 0x5a5a_1234, .payout = payout };
        const mem = self.svc_mem;
        const raw = if (self.modern)
            try regtest.modern_candidate(&self.host.head, p, &mem.assembly, &mem.raw)
        else
            try regtest.candidate(&self.host.head, p, &mem.raw);
        try self.svc.accept(raw, now);
        return sv.find_coinbase_output(raw, .regtest, payout);
    }

    fn extend_fork_empty(self: *TestChain, lease: branch.Lease, tag: u64) !void {
        const fork = try self.host.candidate(lease);
        const p: regtest.Params = .{ .tag = tag, .nonce = tag ^ 0xa5a5_9999 };
        var buf: [1024]u8 = undefined;
        const raw = if (self.modern)
            try regtest.modern_candidate(&fork.head, p, &self.svc_mem.assembly, &buf)
        else
            try regtest.candidate(&fork.head, p, &buf);
        try self.host.extend_fork(lease, raw, never);
    }

    fn reorg_and_replay(self: *TestChain, base: u32, fork_blocks: u32, now: u32) !u32 {
        const lease = try self.host.open_fork(base, never);
        for (0..fork_blocks) |i| try self.extend_fork_empty(lease, 0x9000 + @as(u64, i));
        const removed = try self.svc.select_fork(lease);
        try self.svc.refresh();
        for (0..64) |_| {
            if (!self.svc.memory.replay.active()) break;
            try self.svc.requeue_pending(now);
        }
        try testing.expect(!self.svc.memory.replay.active());
        return removed;
    }
};

fn hex32(hex: *const [64]u8) c.Hash {
    var out: c.Hash = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn flip_input0_sig_byte(raw: []u8) !void {
    const decoded = try tx.Tx.decode(raw);
    const in_off = @intFromPtr(decoded.inputs.ptr) - @intFromPtr(raw.ptr);
    var r = try c.Reader.init(decoded.inputs);
    const inp = try tx.Input.read(&r);
    const off = in_off + (@intFromPtr(inp.script.ptr) - @intFromPtr(decoded.inputs.ptr));
    raw[off + if (inp.script[0] == 0x00) @as(usize, 10) else 8] ^= 0x01;
}

fn bump_output0_value(raw: []u8, delta: i64) !void {
    const decoded = try tx.Tx.decode(raw);
    const off = @intFromPtr(decoded.outputs.ptr) - @intFromPtr(raw.ptr);
    const val = std.mem.readInt(i64, raw[off..][0..8], .little);
    std.mem.writeInt(i64, raw[off..][0..8], val + delta, .little);
}

fn verify_confirmed_and_reorg(
    chain: *TestChain,
    ids: [3]c.Hash,
    duplicate_raw: []const u8,
) !void {
    const svc = &chain.svc;
    const pending = &svc.pending;
    const host = &chain.host;
    const replay = &svc.memory.replay;
    _ = try svc.generate(1, never);
    try testing.expectEqual(0, pending.pool.count);
    for (ids) |id| try testing.expectEqual(102, svc.lookup.lookup(id).?.height);
    try testing.expectError(error.AlreadyConfirmed, svc.submit(duplicate_raw, never));

    try testing.expectEqual(1, try chain.reorg_and_replay(101, 2, never));
    try testing.expectEqual(103, host.catalog.height);
    try testing.expectEqual(3, replay.report.admitted);
    try testing.expectEqual(3, pending.pool.count);
    for (ids) |id| try testing.expect(svc.lookup.lookup(id) == null);

    _ = try svc.generate(1, never);
    try testing.expectEqual(0, pending.pool.count);
    for (ids) |id| try testing.expectEqual(104, svc.lookup.lookup(id).?.height);

    // Direct durable journal rollback + service refresh clears block 104 confirmation.
    try host.rollback(103, never);
    try svc.refresh();
    try testing.expectEqual(103, host.catalog.height);
    for (ids) |id| try testing.expect(svc.lookup.lookup(id) == null);
}

fn verify_published_vectors(auth_work: *auth.Workspace) !void {
    // Official ZIP 243 vector 3: real signed Sapling v4 P2PKH transaction (MIT).
    const zip243_v3 = [_]u8{
        0x04, 0x00, 0x00, 0x80, 0x85, 0x20, 0x2f, 0x89, 0x01, 0xa8, 0xc6, 0x85, 0x47, 0x82,
        0x65, 0xf4, 0xc1, 0x4d, 0xad, 0xa6, 0x51, 0x96, 0x9c, 0x45, 0xa6, 0x5e, 0x1a, 0xeb,
        0x8c, 0xd6, 0x79, 0x1f, 0x2f, 0x5b, 0xb6, 0xa1, 0xd9, 0x95, 0x21, 0x04, 0xd9, 0x01,
        0x00, 0x00, 0x00, 0x6b, 0x48, 0x30, 0x45, 0x02, 0x21, 0x00, 0xa6, 0x1e, 0x5d, 0x55,
        0x75, 0x68, 0xc2, 0xdd, 0xc1, 0xd9, 0xb0, 0x3a, 0x71, 0x73, 0xc6, 0xce, 0x7c, 0x99,
        0x6c, 0x4d, 0xae, 0xca, 0xb0, 0x07, 0xac, 0x8f, 0x34, 0xbe, 0xe0, 0x1e, 0x6b, 0x97,
        0x02, 0x20, 0x4d, 0x38, 0xfd, 0xc0, 0xbc, 0xf2, 0x72, 0x8a, 0x69, 0xfd, 0xe7, 0x84,
        0x62, 0xa1, 0x0f, 0xb4, 0x5a, 0x9b, 0xaa, 0x27, 0x87, 0x3e, 0x6a, 0x5f, 0xc4, 0x5f,
        0xb5, 0xc7, 0x67, 0x64, 0x20, 0x2a, 0x01, 0x21, 0x03, 0x65, 0xff, 0xea, 0x3e, 0xfa,
        0x39, 0x08, 0x91, 0x8a, 0x8b, 0x86, 0x27, 0x72, 0x4a, 0xf8, 0x52, 0xfc, 0x9b, 0x86,
        0xd7, 0x37, 0x5b, 0x10, 0x3a, 0xb0, 0x54, 0x3c, 0xf4, 0x18, 0xbc, 0xaa, 0x7f, 0xfe,
        0xff, 0xff, 0xff, 0x02, 0x00, 0x5a, 0x62, 0x02, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76,
        0xa9, 0x14, 0x81, 0x32, 0x71, 0x2c, 0x3f, 0xf1, 0x9f, 0x3a, 0x15, 0x12, 0x34, 0x61,
        0x67, 0x77, 0x42, 0x0a, 0x6d, 0x7e, 0xf2, 0x26, 0x88, 0xac, 0x8b, 0x95, 0x98, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x19, 0x76, 0xa9, 0x14, 0x54, 0x53, 0xe4, 0x69, 0x8f, 0x02,
        0xa3, 0x8a, 0xbd, 0xaa, 0x52, 0x1c, 0xd1, 0xff, 0x2d, 0xee, 0x6f, 0xac, 0x18, 0x71,
        0x88, 0xac, 0x29, 0xb0, 0x04, 0x00, 0x48, 0xb0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    const lock = [_]u8{
        0x76, 0xa9, 0x14, 0x50, 0x71, 0x73, 0x52, 0x7b, 0x4c, 0x33, 0x18, 0xa2, 0xae,
        0xcd, 0x79, 0x3b, 0xf1, 0xcf, 0xed, 0x70, 0x59, 0x50, 0xcf, 0x88, 0xac,
    };
    const t3 = try tx.Tx.decode(&zip243_v3);
    const coins3 = [_]sighash.Coin{.{ .value = 50_000_000, .script = &lock }};
    const h3 = try sighash.compute(&t3, rules.Epoch.sapling.branch(), &coins3, .{
        .index = 0,
        .script_code = &lock,
        .hash_type = sighash.all,
    });
    try testing.expectEqual(
        hex32("f3148f80dfab5e573d5edfe7a850f5fd39234f80b5429d3a57edcc11e34c585b"),
        h3,
    );
    auth_work.coins[0] = coins3[0];
    try auth.verify(auth_work, &t3, .sapling);
    try testing.expectError(error.EvalFalse, auth.verify(auth_work, &t3, .canopy));
    auth_work.coins[0].value = 49_999_999;
    try testing.expectError(error.EvalFalse, auth.verify(auth_work, &t3, .sapling));
    var bad_v3 = zip243_v3;
    try flip_input0_sig_byte(&bad_v3);
    auth_work.coins[0] = coins3[0];
    const t3_bad = try tx.Tx.decode(&bad_v3);
    try testing.expectError(error.EvalFalse, auth.verify(auth_work, &t3_bad, .sapling));

    // Official ZIP 244 vector 0 (v5) + synthetic Key low-S BIP 66 DER round-trip.
    const t244 = try tx.Tx.decode(@embedFile("../testdata/sighash/sighash-zip244-no-out.bin"));
    const c244 = [_]sighash.Coin{.{
        .value = 1_800_841_178_198_868,
        .script = &.{ 0x65, 0x00, 0x51 },
    }};
    const h244 = try sighash.compute(&t244, t244.branch, &c244, .{
        .index = 0,
        .script_code = &.{},
        .hash_type = sighash.all,
    });
    try testing.expectEqual(
        hex32("2d4ebf4d424238ad0bc2469970347eaf767ff906958e35107fd22c1dc536e459"),
        h244,
    );
    const k = try sv.Key.derive("zip244-smoke");
    var sig_buf: [sv.max_sig_len]u8 = undefined;
    const sig = try k.sign_der(h244, sighash.all, &sig_buf);
    try testing.expect(secp.verify_digest(h244, sig[0 .. sig.len - 1], &k.pubkey));
}

fn find_seed_coin(coins: []const reference.Coin, prev: tx.OutPoint) ?reference.Coin {
    for (coins) |coin| {
        if (coin.index == prev.index and std.mem.eql(u8, &coin.id, &prev.hash)) return coin;
    }
    return null;
}

fn verify_nu7_reference_spends(alloc: std.mem.Allocator, auth_work: *auth.Workspace) !void {
    const data = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(data);
    var reader = try reference.Reader.init(data);
    var seed_coins: [286]reference.Coin = undefined;
    var cr = try c.Reader.init(reader.coins);
    for (&seed_coins) |*slot| slot.* = try reference.Coin.read(&cr);
    try testing.expectEqual(0, cr.left());

    var verified_txs: u32 = 0;
    var verified_inputs: u32 = 0;
    var negative_checked = false;
    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const active = rules.epoch(.mainnet, rec.height);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            const t = try tx.Tx.read(&tr);
            const shielded = t.joinsplits.len > 0 or t.sapling.spend_count > 0 or
                t.sapling.output_count > 0 or t.orchard.count > 0 or t.ironwood.count > 0;
            if (ti == 0 or t.input_count == 0 or shielded) continue;
            var ir = try c.Reader.init(t.inputs);
            var matched: u32 = 0;
            for (0..t.input_count) |ii| {
                const inp = try tx.Input.read(&ir);
                const found = find_seed_coin(&seed_coins, inp.prev) orelse break;
                auth_work.coins[ii] = .{ .value = found.amount, .script = found.script };
                matched += 1;
            }
            if (matched != t.input_count) continue;
            try auth.verify(auth_work, &t, active);
            verified_txs += 1;
            verified_inputs += t.input_count;
            if (!negative_checked) {
                auth_work.coins[0].value ^= 1;
                try testing.expectError(error.EvalFalse, auth.verify(auth_work, &t, active));
                negative_checked = true;
            }
        }
    }
    try testing.expect(verified_txs >= 5 and verified_inputs >= 5 and negative_checked);
}

test "signed_vectors: reproducible public label and low-S signature in either byte order" {
    // Independent Python HMAC-SHA256 and affine double-and-add using the public label below.
    // The digest is ZIP 244 vector 0. The expected bytes include SIGHASH_ALL.
    const msg = hex32("2d4ebf4d424238ad0bc2469970347eaf767ff906958e35107fd22c1dc536e459");
    const public_hex = "021fa90e9a42ef3c0a1f1b884c0f4dcce54c76c0fd12c514758b8ce77470c617ca";
    const signature_hex = "30440220018b85f6ab8f602803cb4817155b4e12e16d4eaff46822e1cc5be01a" ++
        "805794f00220665fa4b0e25df733c19e247b2f099fb30d5225d7abc37691f3f3f58708d6558f01";
    var expected_key: [33]u8 = undefined;
    var expected_sig: [71]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_key, public_hex);
    _ = try std.fmt.hexToBytes(&expected_sig, signature_hex);

    const k = try sv.Key.derive("zip244-smoke");
    try testing.expectEqual(expected_key, k.pubkey);
    var buf: [sv.max_sig_len]u8 = undefined;
    const sig = try k.sign_der(msg, sighash.all, &buf);
    try testing.expectEqualSlices(u8, &expected_sig, sig);
}

test "signed_vectors: published ZIP 243/244 vectors and Mainnet nu7.zref authorization" {
    const auth_work = try testing.allocator.create(auth.Workspace);
    defer testing.allocator.destroy(auth_work);
    auth_work.init();
    try verify_published_vectors(auth_work);
    try verify_nu7_reference_spends(testing.allocator, auth_work);
}

const ProfileRun = struct {
    modern: bool,
    parent_ver: u32,
    child_ver: u32,
    p2sh_ver: u32,
    active_branch: u32,
    wrong_branch: u32,
    parent_fee: i64,
    parent_pay: i64,
};

fn check_p2sh_negatives(
    chain: *TestChain,
    keys: *const TestKeys,
    cb2: sv.FoundOutput,
    cfg: ProfileRun,
) !void {
    var buf: [1024]u8 = undefined;
    const bad_val = try sv.build_signed_tx(&.{
        .version = cfg.p2sh_ver,
        .branch = cfg.active_branch,
        .inputs = &.{.{
            .prev = cb2.prev,
            .coin = cb2.coin,
            .signer = keys.ms(&.{ &keys.m1, &keys.m2 }),
            .signing_coin_value = cb2.coin.value - 1,
        }},
        .outputs = &.{.{ .value = cb2.coin.value - conv_fee, .script = &keys.p2pkh_dst }},
    }, &buf);
    try testing.expectError(error.EvalFalse, chain.svc.submit(bad_val, never));

    for ([_][2]*const sv.Key{ .{ &keys.m1, &keys.m1 }, .{ &keys.m3, &keys.m1 } }) |pair| {
        const bad_ms = try sv.build_signed_tx(&.{
            .version = cfg.p2sh_ver,
            .branch = cfg.active_branch,
            .inputs = &.{.{ .prev = cb2.prev, .coin = cb2.coin, .signer = keys.ms(&pair) }},
            .outputs = &.{.{ .value = cb2.coin.value - conv_fee, .script = &keys.p2pkh_dst }},
        }, &buf);
        try testing.expectError(error.EvalFalse, chain.svc.submit(bad_ms, never));
    }
}

fn check_p2pkh_negatives(
    chain: *TestChain,
    keys: *const TestKeys,
    cb1: sv.FoundOutput,
    cfg: ProfileRun,
) !void {
    var buf: [1024]u8 = undefined;
    const base = sv.TxSpec{
        .version = cfg.parent_ver,
        .branch = cfg.active_branch,
        .inputs = &.{.{ .prev = cb1.prev, .coin = cb1.coin, .signer = .{ .p2pkh = &keys.a } }},
        .outputs = &.{.{ .value = cb1.coin.value - conv_fee, .script = &keys.p2pkh_dst }},
    };
    const s1 = try sv.build_signed_tx(&base, &buf);
    try flip_input0_sig_byte(buf[0..s1.len]);
    try testing.expectError(error.EvalFalse, chain.svc.submit(s1, never));

    var wrong_key = base;
    wrong_key.inputs = &.{.{ .prev = cb1.prev, .coin = cb1.coin, .signer = .{ .p2pkh = &keys.b } }};
    try testing.expectError(
        error.VerifyFailed,
        chain.svc.submit(try sv.build_signed_tx(&wrong_key, &buf), never),
    );
    var wrong_dom = base;
    wrong_dom.signing_branch = cfg.wrong_branch;
    try testing.expectError(
        error.EvalFalse,
        chain.svc.submit(try sv.build_signed_tx(&wrong_dom, &buf), never),
    );
    const s4 = try sv.build_signed_tx(&base, &buf);
    try bump_output0_value(buf[0..s4.len], 1);
    try testing.expectError(error.EvalFalse, chain.svc.submit(s4, never));

    if (cfg.modern) {
        var bad_ver = base;
        bad_ver.version = 4;
        try testing.expectError(
            error.Version,
            chain.svc.submit(try sv.build_signed_tx(&bad_ver, &buf), never),
        );
        var bad_hdr = base;
        bad_hdr.branch = cfg.wrong_branch;
        try testing.expectError(
            error.Branch,
            chain.svc.submit(try sv.build_signed_tx(&bad_hdr, &buf), never),
        );
    }
    var low_fee = base;
    low_fee.outputs = &.{.{
        .value = cb1.coin.value - (min_relay_fee - 1),
        .script = &keys.p2pkh_dst,
    }};
    try testing.expectError(
        error.InsufficientRelayFee,
        chain.svc.submit(try sv.build_signed_tx(&low_fee, &buf), never),
    );
    try testing.expectEqual(0, chain.svc.pending.pool.count);
}

fn run_regtest_lifecycle(cfg: ProfileRun) !void {
    const chain = try TestChain.create(testing.allocator, cfg.modern);
    defer chain.destroy(testing.allocator);
    const keys = try TestKeys.init();

    const cb1 = try chain.mine_payout(1, &keys.p2pkh_a, never);
    const cb2 = try chain.mine_payout(2, &keys.p2sh_2of3, never);
    _ = try chain.svc.generate(98, never); // height 100 -> next_height 101

    var raw_p2sh: [1024]u8 = undefined;
    const ms_cb2 = keys.ms(&.{ &keys.m2, &keys.m3 });
    const p2sh_tx = try sv.build_signed_tx(&.{
        .version = cfg.p2sh_ver,
        .branch = cfg.active_branch,
        .inputs = &.{.{ .prev = cb2.prev, .coin = cb2.coin, .signer = ms_cb2 }},
        .outputs = &.{.{ .value = cb2.coin.value - min_relay_fee, .script = &keys.p2pkh_dst }},
    }, &raw_p2sh);
    try testing.expectError(error.ImmatureCoinbase, chain.svc.submit(p2sh_tx, never));

    _ = try chain.svc.generate(1, never); // height 101 -> next_height 102 (both mature)
    if (cfg.modern) try testing.expectEqual(rules.Epoch.nu8, chain.host.head.epoch(102));
    try check_p2pkh_negatives(chain, &keys, cb1, cfg);
    try check_p2sh_negatives(chain, &keys, cb2, cfg);

    var raw_parent: [1024]u8 = undefined;
    const p_b: i64 = cb1.coin.value - cfg.parent_pay - cfg.parent_fee;
    const parent_tx = try sv.build_signed_tx(&.{
        .version = cfg.parent_ver,
        .branch = cfg.active_branch,
        .inputs = &.{.{ .prev = cb1.prev, .coin = cb1.coin, .signer = .{ .p2pkh = &keys.a } }},
        .outputs = &.{
            .{ .value = cfg.parent_pay, .script = &keys.p2pkh_b },
            .{ .value = p_b, .script = &keys.p2sh_2of3 },
        },
    }, &raw_parent);
    const r_parent = try chain.svc.submit(parent_tx, never);
    try testing.expect(r_parent.pricing.meets_relay_fee and r_parent.pricing.mempool_admissible);

    // 2-input chained child spending BOTH parent's P2PKH and 2-of-3 P2SH outputs.
    const out_pkh = try sv.find_tx_output(parent_tx, &keys.p2pkh_b);
    const out_sh = try sv.find_tx_output(parent_tx, &keys.p2sh_2of3);
    const ms_child = keys.ms(&.{ &keys.m1, &keys.m3 });
    var raw_child: [1024]u8 = undefined;
    const child_tx = try sv.build_signed_tx(&.{
        .version = cfg.child_ver,
        .branch = cfg.active_branch,
        .inputs = &.{
            .{ .prev = out_pkh.prev, .coin = out_pkh.coin, .signer = .{ .p2pkh = &keys.b } },
            .{ .prev = out_sh.prev, .coin = out_sh.coin, .signer = ms_child },
        },
        .outputs = &.{.{ .value = cfg.parent_pay + p_b - conv_fee, .script = &keys.p2pkh_dst }},
    }, &raw_child);
    const r_child = try chain.svc.submit(child_tx, never);
    try testing.expectEqual(1, chain.svc.pending.pool.get(r_child.ids.txid).?.parent_count);

    const r_p2sh = try chain.svc.submit(p2sh_tx, never);
    try testing.expect(r_p2sh.pricing.meets_relay_fee and !r_p2sh.pricing.pays_conventional_fee);
    try testing.expectEqual(3, chain.svc.drain_announcements().len);

    try verify_confirmed_and_reorg(
        chain,
        .{ r_parent.ids.txid, r_child.ids.txid, r_p2sh.ids.txid },
        parent_tx,
    );
}

test "signed_vectors: legacy Regtest ZIP 243 v4 P2PKH, P2SH, child, negatives, min fee, reorg" {
    try run_regtest_lifecycle(.{
        .modern = false,
        .parent_ver = 4,
        .child_ver = 4,
        .p2sh_ver = 4,
        .active_branch = rules.Epoch.canopy.branch(),
        .wrong_branch = rules.Epoch.sapling.branch(),
        .parent_fee = conv_fee,
        .parent_pay = 100_000_000,
    });
}

test "signed_vectors: modern Regtest ZIP 244 v5/v6 P2PKH, P2SH, child, negatives, min fee, reorg" {
    try run_regtest_lifecycle(.{
        .modern = true,
        .parent_ver = 5,
        .child_ver = 6,
        .p2sh_ver = 6,
        .active_branch = rules.Epoch.nu8.branch(),
        .wrong_branch = rules.Epoch.nu7.branch(),
        .parent_fee = rev2_conv_fee,
        .parent_pay = 10_000_000,
    });
}

const ManyInputs = struct {
    const n = 2 * auth.spends.per_job + 1;
    const borders = [_]u32{ 0, 255, 256, 511, 512 };

    raw: [n * 48]u8,
    unlocks: [borders.len][sv.max_script_sig_len]u8,
    lens: [borders.len]u32 = @splat(0),

    fn encode(self: *ManyInputs, version: u32, active: rules.Epoch) !tx.Tx {
        var w = c.Writer{ .bytes = &self.raw };
        try w.int(u32, 0x8000_0000 | version);
        try w.int(u32, tx.groups[version]);
        if (version > 4) {
            try w.int(u32, active.branch());
            try w.int(u32, 0);
            try w.int(u32, 0);
        }
        try w.compact(n);
        var at: u32 = 0;
        for (0..n) |i| {
            try w.put(&([_]u8{0x42} ** 32));
            try w.int(u32, @intCast(i));
            if (at < borders.len and i == borders[at]) {
                try w.compact(self.lens[at]);
                try w.put(self.unlocks[at][0..self.lens[at]]);
                at += 1;
            } else try w.compact(0);
            try w.int(u32, @intCast(1_000 + i));
        }
        try w.compact(1);
        try w.int(i64, 10_000);
        try w.put(&.{ 1, 0x51 });
        if (version == 4) try w.put(&([_]u8{0} ** 16));
        try w.put(&.{ 0, 0, 0 });
        if (version == 6) try w.int(u8, 0);
        std.debug.assert(at == borders.len);
        std.debug.assert(w.written().len <= self.raw.len);
        return tx.Tx.decode(w.written());
    }

    fn sign(
        self: *ManyInputs,
        keys: *const TestKeys,
        coins: []auth.Coin,
        version: u32,
        active: rules.Epoch,
    ) !tx.Tx {
        self.lens = @splat(0);
        const t = try self.encode(version, active);
        for (coins, 0..) |*coin, i| {
            coin.* = .{ .value = @intCast(1000 + i), .script = &.{0x51} };
        }
        for (borders) |i| coins[i].script = &keys.p2pkh_a;
        const prepared = try sighash.Prepared.init(&t, active.branch(), coins);
        for (borders, 0..) |i, j| {
            const hash = try prepared.compute(&t, coins, .{
                .index = i,
                .script_code = coins[i].script,
                .hash_type = 1,
            });
            var buf: [sv.max_sig_len]u8 = undefined;
            const sig = try keys.a.sign_der(hash, 1, &buf);
            const bytes = try sv.p2pkh_unlock(sig, keys.a.pubkey, &self.unlocks[j]);
            self.lens[j] = @intCast(bytes.len);
        }
        std.debug.assert(t.input_count == n);
        std.debug.assert(coins.len == n);
        return self.encode(version, active);
    }
};

test "signed_vectors: shared transparent input ranges bind every boundary in v4 through v6" {
    const pool_type = @import("../state/root.zig").verify_batch.Pool;
    const a = testing.allocator;
    var pool: pool_type = undefined;
    try pool.init(a, 4);
    defer pool.deinit();
    const work = try a.create(auth.Workspace);
    defer a.destroy(work);
    work.init();
    const keys = try TestKeys.init();
    var many: ManyInputs = undefined;
    const coins = work.coins[0..ManyInputs.n];
    for ([_]u32{ 4, 5, 6 }, [_]rules.Epoch{ .canopy, .nu5, .nu7 }) |version, active| {
        const t = try many.sign(&keys, coins, version, active);
        try auth.verify(work, &t, active);
        pool.begin();
        pool.submit(&t, active, work);
        coins[256].value += 1;
        try pool.finish();
        coins[256].value -= 1;
        try testing.expectEqual(3, pool.submitted);
        try testing.expectEqual(pool.submitted, pool.joined);
        for (ManyInputs.borders) |i| {
            coins[i].value += 1;
            try testing.expectError(error.EvalFalse, auth.verify(work, &t, active));
            pool.begin();
            pool.submit(&t, active, work);
            try testing.expectError(error.EvalFalse, pool.finish());
            try testing.expectEqual(3, pool.joined);
            coins[i].value -= 1;
        }
    }
}
