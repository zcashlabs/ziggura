//! Deterministic unit, integration, and real-fixture tests for `src/rpc/coins.zig`.
//!
//! Covers:
//! - Standard script classification (`pubkeyhash`, `scripthash`, `pubkey`, `multisig`,
//!   `nulldata`, `nonstandard`), `asm` disassembly, and Zcash Base58Check address roundtrips
//!   across `.mainnet` (`t1`/`t3`), `.testnet` (`tm`/`t2`), and `.regtest` (`tm`/`t2`).
//! - Legacy Regtest `service.Trial`: immature/mature coinbases, mempool positive outputs,
//!   pending mempool spends hiding confirmed & unconfirmed coins, `include_mempool` toggle,
//!   confirmations, and on-chain spends.
//! - Modern NU7/NU8 Regtest (`modern = true`): exact tx version (`v6` vs `v7`) independent of
//!   tip epoch, NU8 `v7` legacy outputs vs namespace-9 PQ outputs (excluded as `null`), signed
//!   v7 parent-child spends, and single-block `scan_block_for_tx` fallback with `indexed = false`.
//! - Fail-closed negative cases (`NoSpace`, `NodeStopped`, `IndexOutOfSync`, `CorruptIndex`,
//!   missing txid, out-of-range `n`, `to_rpc_error` mapping).
//! - Real Mainnet NU7 transactions loaded at runtime from `fixtures/nu7.zref`.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const funding = @import("../consensus/root.zig").funding;
const idx = @import("../state/root.zig").index;
const journal = @import("../storage/root.zig").journal;
const node = @import("../node/root.zig").host;
const service = @import("../node/root.zig").service;
const block_tx = @import("../consensus/root.zig").block_transaction;
const fix = @import("../testing/root.zig").v7_admission_fixture;
const reference = @import("../testing/root.zig").reference;
const rpc = @import("wire/root.zig");
const coins = @import("coins.zig");

const test_time: u32 = 1_800_000_000;

const TrialBox = struct {
    host_mem: node.Trial.Memory,
    svc_mem: service.Memory,
    staged: [256 * 1024]u8,
    durable: [256 * 1024]u8,
    store: journal.FaultStore,
    host: node.Trial,
    svc: service.Trial,

    fn create(id_byte: u8, modern: bool) !*TrialBox {
        assert(id_byte != 0);
        const box = try testing.allocator.create(TrialBox);
        errdefer testing.allocator.destroy(box);
        box.store = journal.FaultStore.init(&box.staged, &box.durable);
        const h = &box.host;
        const s = &box.svc;
        try h.open_profile(&box.host_mem, &box.store, .regtest, @splat(id_byte), test_time, modern);
        try s.init(h, &box.svc_mem, 0x9000 + @as(u64, id_byte));
        assert(!h.stopped and h.catalog.height == 0);
        return box;
    }

    fn destroy(self: *TrialBox) void {
        assert(self.staged.len == 256 * 1024);
        assert(self.durable.len == 256 * 1024);
        testing.allocator.destroy(self);
    }
};

const ParsedJson = struct {
    parsed: std.json.Parsed(std.json.Value),

    fn deinit(self: *ParsedJson) void {
        self.parsed.deinit();
    }

    fn obj(self: *const ParsedJson) std.json.ObjectMap {
        assert(self.parsed.value == .object);
        assert(self.parsed.value.object.count() > 0);
        return self.parsed.value.object;
    }
};

fn parse_valid_object(raw: []const u8) !ParsedJson {
    try rpc.validate_server_json_object(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, raw, .{});
    assert(parsed.value == .object);
    assert(raw.len >= 2);
    return .{ .parsed = parsed };
}

fn first_tx_in_block(box: *const TrialBox, height: u32) !block_tx.BlockTx {
    const raw_blk = try box.host.catalog.at(height);
    const parsed = try block.Parsed.parse(raw_blk, box.host.network);
    var r = try c.Reader.init(parsed.transactions);
    const first = try block_tx.BlockTx.read(&r);
    assert(parsed.count >= 1);
    assert(first.standard_tx().version >= 1);
    return first;
}

const V4OutSpec = struct {
    value: u64,
    script: []const u8,
};

fn build_v4_op_true_spend(
    out_buf: []u8,
    prev_hash: c.Hash,
    prev_index: u32,
    outputs: []const V4OutSpec,
) ![]const u8 {
    assert(outputs.len >= 1 and out_buf.len >= 512);
    var w: c.Writer = .{ .bytes = out_buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_index);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(outputs.len);
    for (outputs) |o| {
        try w.int(u64, o.value);
        try w.compact(o.script.len);
        try w.put(o.script);
    }
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos > 50 and w.pos <= out_buf.len);
    return w.written();
}

fn build_multisig_2of2(out: *[71]u8) []const u8 {
    out[0] = 0x52; // OP_2
    out[1] = 33;
    out[2] = 0x02;
    @memset(out[3..35], 0x11);
    out[35] = 33;
    out[36] = 0x03;
    @memset(out[37..69], 0x22);
    out[69] = 0x52; // OP_2
    out[70] = 0xae; // OP_CHECKMULTISIG
    assert(out[0] == 0x52 and out[70] == 0xae);
    return out[0..];
}

test "rpc_coins: Base58Check roundtrips, known Zcash addresses, and to_rpc_error coverage" {
    // 1) Known Zcash consensus funding stream addresses roundtrip byte-for-byte.
    const known_main_p2sh = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd";
    const main_s = try funding.decode_base58check_script(known_main_p2sh, .mainnet);
    var addr_buf: [40]u8 = undefined;
    const re_main_p2sh = coins.encode_transparent_address(
        .mainnet,
        .scripthash,
        main_s.hash160(),
        &addr_buf,
    );
    try testing.expectEqualStrings(known_main_p2sh, re_main_p2sh);

    const known_test_p2sh = "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi";
    const test_s = try funding.decode_base58check_script(known_test_p2sh, .testnet);
    const re_test_p2sh = coins.encode_transparent_address(
        .testnet,
        .scripthash,
        test_s.hash160(),
        &addr_buf,
    );
    try testing.expectEqualStrings(known_test_p2sh, re_test_p2sh);

    // 2) Deterministic P2PKH & P2SH roundtrips across mainnet, testnet, and regtest.
    const hash_a: [20]u8 = .{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20, 0x30, 0x40,
    };
    const t1 = coins.encode_transparent_address(.mainnet, .pubkeyhash, hash_a, &addr_buf);
    try testing.expect(std.mem.startsWith(u8, t1, "t1"));
    const d_t1 = try funding.decode_base58check_script(t1, .mainnet);
    try testing.expectEqual(funding.ScriptKind.p2pkh, d_t1.kind);
    try testing.expectEqualSlices(u8, &hash_a, &d_t1.hash160());

    const tm = coins.encode_transparent_address(.regtest, .pubkeyhash, hash_a, &addr_buf);
    try testing.expect(std.mem.startsWith(u8, tm, "tm"));
    const d_tm = try funding.decode_base58check_script(tm, .regtest);
    try testing.expectEqual(funding.ScriptKind.p2pkh, d_tm.kind);
    try testing.expectEqualSlices(u8, &hash_a, &d_tm.hash160());

    const t2 = coins.encode_transparent_address(.regtest, .scripthash, hash_a, &addr_buf);
    try testing.expect(std.mem.startsWith(u8, t2, "t2"));
    const d_t2 = try funding.decode_base58check_script(t2, .regtest);
    try testing.expectEqual(funding.ScriptKind.p2sh, d_t2.kind);
    try testing.expectEqualSlices(u8, &hash_a, &d_t2.hash160());

    // 3) Every Error maps to a negative JSON-RPC error code with a non-empty message.
    const errs = [_]coins.Error{
        error.NodeStopped,
        error.IndexOutOfSync,
        error.CorruptIndex,
        error.CorruptBlock,
        error.CorruptTransaction,
        error.NoSpace,
        error.InvalidJsonOutput,
    };
    for (errs) |e| {
        const re = coins.to_rpc_error(e);
        try testing.expect(re.code < 0);
        try testing.expect(re.message.len > 0);
    }
}

test "rpc_coins: legacy Regtest coinbase, mempool positive, pending spend, script types, confirm" {
    const box = try TrialBox.create(0x11, false);
    defer box.destroy();
    const svc = &box.svc;
    const host = &box.host;

    // Generate 101 blocks: height-1 coinbase is mature (101 confs), height-101 is immature (1).
    _ = try svc.generate(101, test_time + 100);
    const cb1 = try first_tx_in_block(box, 1);
    const cb1_txid = cb1.ids().txid;
    const cb1_out = blk: {
        var r = try c.Reader.init(cb1.standard_tx().outputs);
        break :blk try tx.Output.read(&r);
    };
    const cb101 = try first_tx_in_block(box, 101);
    const cb101_txid = cb101.ids().txid;
    const tip101_hex = c.display(host.catalog.tip());

    var out_buf: [4096]u8 = undefined;

    // 1) Immature coinbase at tip (height 101) IS returned with coinbase=true, confirmations=1.
    const imm_raw = (try coins.encode(svc, cb101_txid, 0, true, &out_buf)).?;
    var imm_json = try parse_valid_object(imm_raw);
    defer imm_json.deinit();
    const imm = imm_json.obj();
    try testing.expectEqualStrings(&tip101_hex, imm.get("bestblock").?.string);
    try testing.expectEqual(@as(i64, 1), imm.get("confirmations").?.integer);
    try testing.expectEqual(@as(i64, cb101.standard_tx().version), imm.get("version").?.integer);
    try testing.expect(imm.get("coinbase").?.bool);
    const imm_spk = imm.get("scriptPubKey").?.object;
    try testing.expectEqualStrings("1", imm_spk.get("asm").?.string);
    try testing.expectEqualStrings("51", imm_spk.get("hex").?.string);
    try testing.expectEqualStrings("nonstandard", imm_spk.get("type").?.string);
    try testing.expect(imm_spk.get("reqSigs") == null);
    try testing.expect(imm_spk.get("addresses") == null);

    // 2) Mature coinbase at height 1 has confirmations=101.
    const mat_raw = (try coins.encode(svc, cb1_txid, 0, true, &out_buf)).?;
    var mat_json = try parse_valid_object(mat_raw);
    defer mat_json.deinit();
    try testing.expectEqual(@as(i64, 101), mat_json.obj().get("confirmations").?.integer);
    try testing.expect(mat_json.obj().get("coinbase").?.bool);

    // 3) Submit real v4 tx spending cb1:0 into OP_TRUE, P2PKH, P2SH, P2PK, 2-of-2 MS, OP_RETURN.
    const spk_p2pkh = fix.p2pkh_script(0x1234);
    const spk_p2sh = funding.Script.from_p2sh(@splat(0xab)).bytes[0..funding.p2sh_script_len];
    var spk_p2pk: [35]u8 = undefined;
    spk_p2pk[0] = 33;
    spk_p2pk[1] = 0x02;
    @memset(spk_p2pk[2..34], 0x55);
    spk_p2pk[34] = 0xac;
    var spk_ms_buf: [71]u8 = undefined;
    const spk_ms = build_multisig_2of2(&spk_ms_buf);
    const spk_null = [_]u8{ 0x6a, 0x05, 'h', 'e', 'l', 'l', 'o' };

    const fee: u64 = 20_000;
    const total: u64 = @intCast(cb1_out.value);
    const v0_amt: u64 = 100_000_000;
    const v1_amt: u64 = 123_456_789;
    const v2_amt: u64 = 50_000_000;
    const v3_amt: u64 = 25_000_000;
    const v4_amt: u64 = total - fee - v0_amt - v1_amt - v2_amt - v3_amt;
    var tx1_buf: [1024]u8 = undefined;
    const tx1_raw = try build_v4_op_true_spend(&tx1_buf, cb1_txid, 0, &.{
        .{ .value = v0_amt, .script = &.{0x51} },
        .{ .value = v1_amt, .script = &spk_p2pkh },
        .{ .value = v2_amt, .script = spk_p2sh },
        .{ .value = v3_amt, .script = &spk_p2pk },
        .{ .value = v4_amt, .script = spk_ms },
        .{ .value = 0, .script = &spk_null },
    });
    const r1 = try svc.submit(tx1_raw, test_time + 200);
    const tx1_id = r1.ids.txid;

    // 4) Pending spend hides cb1:0 when include_mempool=true, visible when include_mempool=false.
    try testing.expect((try coins.encode(svc, cb1_txid, 0, true, &out_buf)) == null);
    const cb1_no_mp = (try coins.encode(svc, cb1_txid, 0, false, &out_buf)).?;
    var cb1_nm_j = try parse_valid_object(cb1_no_mp);
    defer cb1_nm_j.deinit();
    try testing.expectEqual(@as(i64, 101), cb1_nm_j.obj().get("confirmations").?.integer);

    // 5) Mempool outputs visible when include_mempool=true, null when include_mempool=false.
    try testing.expect((try coins.encode(svc, tx1_id, 1, false, &out_buf)) == null);
    try testing.expect((try coins.encode(svc, tx1_id, 6, true, &out_buf)) == null);

    // Check P2PKH output (vout 1): confirmations=0, version=4, coinbase=false, reqSigs=1, tm...
    const mp_p2pkh = (try coins.encode(svc, tx1_id, 1, true, &out_buf)).?;
    var p2pkh_j = try parse_valid_object(mp_p2pkh);
    defer p2pkh_j.deinit();
    const o1 = p2pkh_j.obj();
    try testing.expectEqualStrings(&tip101_hex, o1.get("bestblock").?.string);
    try testing.expectEqual(@as(i64, 0), o1.get("confirmations").?.integer);
    try testing.expectEqual(@as(i64, 4), o1.get("version").?.integer);
    try testing.expect(!o1.get("coinbase").?.bool);
    try testing.expectApproxEqAbs(@as(f64, 1.23456789), o1.get("value").?.float, 1e-12);
    const spk1 = o1.get("scriptPubKey").?.object;
    try testing.expectEqualStrings("pubkeyhash", spk1.get("type").?.string);
    try testing.expectEqual(@as(i64, 1), spk1.get("reqSigs").?.integer);
    const addrs1 = spk1.get("addresses").?.array.items;
    try testing.expectEqual(@as(usize, 1), addrs1.len);
    const dec1 = try funding.decode_base58check_script(addrs1[0].string, .regtest);
    try testing.expectEqualSlices(u8, &spk_p2pkh, dec1.slice());

    // Check P2SH (vout 2), P2PK (vout 3), multisig (vout 4), nulldata (vout 5).
    const mp_p2sh = (try coins.encode(svc, tx1_id, 2, true, &out_buf)).?;
    var p2sh_j = try parse_valid_object(mp_p2sh);
    defer p2sh_j.deinit();
    const spk2 = p2sh_j.obj().get("scriptPubKey").?.object;
    try testing.expectEqualStrings("scripthash", spk2.get("type").?.string);
    try testing.expectEqual(@as(i64, 1), spk2.get("reqSigs").?.integer);
    const dec2 = try funding.decode_base58check_script(
        spk2.get("addresses").?.array.items[0].string,
        .regtest,
    );
    try testing.expectEqualSlices(u8, spk_p2sh, dec2.slice());

    const mp_p2pk = (try coins.encode(svc, tx1_id, 3, true, &out_buf)).?;
    var p2pk_j = try parse_valid_object(mp_p2pk);
    defer p2pk_j.deinit();
    try testing.expectEqualStrings(
        "pubkey",
        p2pk_j.obj().get("scriptPubKey").?.object.get("type").?.string,
    );

    const mp_ms = (try coins.encode(svc, tx1_id, 4, true, &out_buf)).?;
    var ms_j = try parse_valid_object(mp_ms);
    defer ms_j.deinit();
    try testing.expectEqualStrings(
        "multisig",
        ms_j.obj().get("scriptPubKey").?.object.get("type").?.string,
    );

    const mp_null = (try coins.encode(svc, tx1_id, 5, true, &out_buf)).?;
    var null_j = try parse_valid_object(mp_null);
    defer null_j.deinit();
    const spk5 = null_j.obj().get("scriptPubKey").?.object;
    try testing.expectEqualStrings("nulldata", spk5.get("type").?.string);
    try testing.expectEqualStrings("OP_RETURN 68656c6c6f", spk5.get("asm").?.string);
    try testing.expect(spk5.get("reqSigs") == null);
    try testing.expect(spk5.get("addresses") == null);

    // 6) Child tx spends tx1:0 in mempool -> tx1:0 hidden, child:0 visible.
    var tx2_buf: [512]u8 = undefined;
    const tx2_raw = try build_v4_op_true_spend(&tx2_buf, tx1_id, 0, &.{
        .{ .value = v0_amt - 10_000, .script = &spk_p2pkh },
    });
    const r2 = try svc.submit(tx2_raw, test_time + 210);
    try testing.expect((try coins.encode(svc, tx1_id, 0, true, &out_buf)) == null);
    try testing.expect((try coins.encode(svc, r2.ids.txid, 0, true, &out_buf)) != null);

    // 7) Mine block 102: cb1:0 and tx1:0 are spent on-chain; tx1:2 and tx2:0 have 1 confirmation.
    _ = try svc.generate(1, test_time + 300);
    try testing.expect((try coins.encode(svc, cb1_txid, 0, false, &out_buf)) == null);
    try testing.expect((try coins.encode(svc, tx1_id, 0, false, &out_buf)) == null);
    const conf_p2sh = (try coins.encode(svc, tx1_id, 2, false, &out_buf)).?;
    var conf_j = try parse_valid_object(conf_p2sh);
    defer conf_j.deinit();
    try testing.expectEqual(@as(i64, 1), conf_j.obj().get("confirmations").?.integer);
    try testing.expectEqual(@as(i64, 4), conf_j.obj().get("version").?.integer);
    try testing.expect(!conf_j.obj().get("coinbase").?.bool);
}

test "rpc_coins: modern NU7/NU8 exact tx version vs tip epoch, v7 legacy vs PQ, fallback scan" {
    const box = try TrialBox.create(0x22, true);
    defer box.destroy();
    const svc = &box.svc;
    const host = &box.host;

    // Heights 1..24 are NU7 (v6 coinbases); heights 25..105 are NU8 (v7 coinbases).
    _ = try svc.generate(105, test_time + 100);
    const cb1 = try first_tx_in_block(box, 1);
    const cb25 = try first_tx_in_block(box, 25);
    const cb105 = try first_tx_in_block(box, 105);
    try testing.expectEqual(@as(u32, 6), cb1.standard_tx().version);
    try testing.expectEqual(@as(u32, 7), cb25.standard_tx().version);
    try testing.expectEqual(@as(u32, 7), cb105.standard_tx().version);

    var out_buf: [4096]u8 = undefined;

    // 1) At NU8 tip (height 105), height-1 coinbase reports exact version=6 (NOT tip epoch v7!).
    const r_cb1 = (try coins.encode(svc, cb1.ids().txid, 0, true, &out_buf)).?;
    var j_cb1 = try parse_valid_object(r_cb1);
    defer j_cb1.deinit();
    try testing.expectEqual(@as(i64, 6), j_cb1.obj().get("version").?.integer);
    try testing.expectEqual(@as(i64, 105), j_cb1.obj().get("confirmations").?.integer);
    try testing.expect(j_cb1.obj().get("coinbase").?.bool);

    // 2) Height-25 coinbase reports version=7, confirmations=81; height-105 immature reports 1.
    const r_cb25 = (try coins.encode(svc, cb25.ids().txid, 0, true, &out_buf)).?;
    var j_cb25 = try parse_valid_object(r_cb25);
    defer j_cb25.deinit();
    try testing.expectEqual(@as(i64, 7), j_cb25.obj().get("version").?.integer);
    try testing.expectEqual(@as(i64, 81), j_cb25.obj().get("confirmations").?.integer);

    // 3) Submit real NU8 v7 tx spending mature v6 coinbase cb1:0 into legacy P2PKH + ZIP 273 PQ!
    const cb1_out = blk: {
        var r = try c.Reader.init(cb1.standard_tx().outputs);
        break :blk try tx.Output.read(&r);
    };
    const spk_p2pkh = fix.p2pkh_script(0x5566);
    const pq_commit: c.Hash = @splat(0x7c);
    const fee: u64 = 15_000;
    const total: u64 = @intCast(cb1_out.value);
    const leg_amt: u64 = total / 2;
    const pq_amt: u64 = total - fee - leg_amt;
    var v7_buf: [2048]u8 = undefined;
    const v7_raw = try fix.build_v7_tx(&v7_buf, .{
        .leg_in = &.{.{ .hash = cb1.ids().txid, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = leg_amt, .script = &spk_p2pkh }},
        .pq_out = &.{.{ .value = pq_amt, .commitment = pq_commit }},
        .delta_t = @intCast(fee),
        .delta_fee = -@as(i64, @intCast(fee)),
    });
    const rec_v7 = try svc.submit(v7_raw, test_time + 200);
    const v7_txid = rec_v7.ids.txid;

    // Mempool v7 legacy output (vout 0) returns version=7; v7 PQ output (vout 1) returns null!
    const mp_v7 = (try coins.encode(svc, v7_txid, 0, true, &out_buf)).?;
    var j_mp_v7 = try parse_valid_object(mp_v7);
    defer j_mp_v7.deinit();
    try testing.expectEqual(@as(i64, 7), j_mp_v7.obj().get("version").?.integer);
    try testing.expectEqual(@as(i64, 0), j_mp_v7.obj().get("confirmations").?.integer);
    try testing.expect(!j_mp_v7.obj().get("coinbase").?.bool);
    try testing.expectEqualStrings(
        "pubkeyhash",
        j_mp_v7.obj().get("scriptPubKey").?.object.get("type").?.string,
    );
    try testing.expect((try coins.encode(svc, v7_txid, 1, true, &out_buf)) == null);
    try testing.expect((try coins.encode(svc, v7_txid, 0, false, &out_buf)) == null);

    // Confirm v7 tx in block 106; legacy output vout 0 is present, PQ output vout 1 is null.
    _ = try svc.generate(1, test_time + 300);
    try testing.expectEqual(@as(u32, 106), host.catalog.height);
    const conf_v7 = (try coins.encode(svc, v7_txid, 0, false, &out_buf)).?;
    var j_conf_v7 = try parse_valid_object(conf_v7);
    defer j_conf_v7.deinit();
    try testing.expectEqual(@as(i64, 7), j_conf_v7.obj().get("version").?.integer);
    try testing.expectEqual(@as(i64, 1), j_conf_v7.obj().get("confirmations").?.integer);
    try testing.expect((try coins.encode(svc, v7_txid, 1, false, &out_buf)) == null);

    // 4) Signed v7 spend of v7_txid:0 in mempool hides confirmed v7_txid:0 when include_mempool!
    var v7_child_buf: [2048]u8 = undefined;
    const v7_child_raw = try fix.sign_v7_p2pkh(&v7_child_buf, .{
        .prev_hash = v7_txid,
        .prev_index = 0,
        .spent_value = leg_amt,
        .sk_u64 = 0x5566,
        .leg_out = &.{.{ .value = leg_amt - 10_000, .script = &spk_p2pkh }},
        .fee = 10_000,
    });
    const rec_child = try svc.submit(v7_child_raw, test_time + 350);
    try testing.expect((try coins.encode(svc, v7_txid, 0, true, &out_buf)) == null);
    try testing.expect((try coins.encode(svc, v7_txid, 0, false, &out_buf)) != null);
    try testing.expect((try coins.encode(svc, rec_child.ids.txid, 0, true, &out_buf)) != null);

    // 5) With tx lookup index disabled, single-block scan_block_for_tx resolves exact versions.
    svc.indexed = false;
    const cb2_id = (try first_tx_in_block(box, 2)).ids().txid;
    const fb_v6 = (try coins.encode(svc, cb2_id, 0, false, &out_buf)).?;
    var j_fb6 = try parse_valid_object(fb_v6);
    defer j_fb6.deinit();
    try testing.expectEqual(@as(i64, 6), j_fb6.obj().get("version").?.integer);
    try testing.expectEqual(@as(i64, 105), j_fb6.obj().get("confirmations").?.integer);
    const fb_v7 = (try coins.encode(svc, v7_txid, 0, false, &out_buf)).?;
    var j_fb7 = try parse_valid_object(fb_v7);
    defer j_fb7.deinit();
    try testing.expectEqual(@as(i64, 7), j_fb7.obj().get("version").?.integer);
}

test "rpc_coins: fail-closed errors, buffer boundaries, and synthetic corrupt index detection" {
    const box = try TrialBox.create(0x33, false);
    defer box.destroy();
    const svc = &box.svc;
    const host = &box.host;
    _ = try svc.generate(2, test_time + 100);
    const cb2 = try first_tx_in_block(box, 2);
    const cb2_txid = cb2.ids().txid;

    var out_buf: [4096]u8 = undefined;

    // 1) Unknown txid and huge output index return null cleanly.
    try testing.expect((try coins.encode(svc, @splat(0xde), 0, true, &out_buf)) == null);
    try testing.expect(
        (try coins.encode(svc, cb2_txid, std.math.maxInt(u32), true, &out_buf)) == null,
    );

    // 2) Exact buffer boundary: every size < full_len fails closed with error.NoSpace.
    const full = (try coins.encode(svc, cb2_txid, 0, true, &out_buf)).?;
    try testing.expectError(error.NoSpace, coins.encode(svc, cb2_txid, 0, true, out_buf[0..0]));
    try testing.expectError(error.NoSpace, coins.encode(svc, cb2_txid, 0, true, out_buf[0..32]));
    try testing.expectError(
        error.NoSpace,
        coins.encode(svc, cb2_txid, 0, true, out_buf[0 .. full.len - 1]),
    );

    // 3) Stopped host and preparing index fail closed with NodeStopped.
    host.stopped = true;
    try testing.expectError(error.NodeStopped, coins.encode(svc, cb2_txid, 0, true, &out_buf));
    host.stopped = false;
    const saved_state = host.index.state;
    host.index.state = .preparing;
    try testing.expectError(error.NodeStopped, coins.encode(svc, cb2_txid, 0, true, &out_buf));
    host.index.state = saved_state;

    // 4) Stale pending stamp fails closed with IndexOutOfSync.
    svc.pending.stamp.generation +%= 1;
    try testing.expectError(error.IndexOutOfSync, coins.encode(svc, cb2_txid, 0, true, &out_buf));
    svc.pending.stamp = host.index.stamp;

    // 5) Synthetic orphan UTXO not present in block at coin.height fails closed with CorruptIndex.
    const ghost_txid: c.Hash = @splat(0xaa);
    try host.index.begin(host.index.stamp);
    try host.index.insert(idx.outpoint(ghost_txid, 0), .{
        .amount = 50_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    host.index.publish(host.head.chain.tip);
    svc.pending.stamp = host.index.stamp;
    try testing.expectError(error.CorruptIndex, coins.encode(svc, ghost_txid, 0, true, &out_buf));
}

test "rpc_coins: real Mainnet fixtures/nu7.zref transparent outputs roundtrip cleanly" {
    const blob = std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    ) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer testing.allocator.free(blob);
    var reader = try reference.Reader.init(blob);

    var p2pkh_checked: u32 = 0;
    var p2sh_checked: u32 = 0;
    var addr_buf: [40]u8 = undefined;
    for (0..12) |_| {
        const blk_rec = try reader.next();
        const parsed = try block.Parsed.parse(blk_rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const btx = try block_tx.BlockTx.read(&tr);
            const stx = btx.standard_tx();
            var ordr = try c.Reader.init(stx.outputs);
            for (0..stx.output_count) |_| {
                const out = try tx.Output.read(&ordr);
                if (out.script.len == 25 and out.script[0] == 0x76 and out.script[1] == 0xa9 and
                    out.script[2] == 0x14 and out.script[23] == 0x88 and out.script[24] == 0xac)
                {
                    const a = coins.encode_transparent_address(
                        .mainnet,
                        .pubkeyhash,
                        out.script[3..23].*,
                        &addr_buf,
                    );
                    try testing.expect(std.mem.startsWith(u8, a, "t1"));
                    const back = try funding.decode_base58check_script(a, .mainnet);
                    try testing.expectEqualSlices(u8, out.script, back.slice());
                    p2pkh_checked += 1;
                } else if (out.script.len == 23 and out.script[0] == 0xa9 and
                    out.script[1] == 0x14 and out.script[22] == 0x87)
                {
                    const a = coins.encode_transparent_address(
                        .mainnet,
                        .scripthash,
                        out.script[2..22].*,
                        &addr_buf,
                    );
                    try testing.expect(std.mem.startsWith(u8, a, "t3"));
                    const back = try funding.decode_base58check_script(a, .mainnet);
                    try testing.expectEqualSlices(u8, out.script, back.slice());
                    p2sh_checked += 1;
                }
            }
        }
    }
    try testing.expect(p2pkh_checked + p2sh_checked > 0);
}
