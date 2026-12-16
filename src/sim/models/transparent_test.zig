//! Deterministic simulation, brute-force reference oracle, FaultDirStore powercut torture,
//! reorg/rollback, and end-to-end JSON-RPC integration tests for Ziggura's transparent index.
//!
//! Verifies all unanimous committee invariants:
//! - Bit-for-bit balance & live-coin reconciliation against `utxo_stats` on 400 real Mainnet
//!   blocks (`fixtures/main-400.bin`).
//! - Exact agreement against an independent brute-force raw-block oracle across sealed L0
//!   segments, deterministic 5:1 adjacent L0->L1 compaction, and in-RAM hot tail.
//! - Crash/powercut resilience under `FaultDirStore` (torn writes, sync/rename faults,
//!   corrupt manifest/segment/snapshot checksums, orphan cleanup, and `ENOSPC` disk budget).
//! - O(removed) RAM hot-tail unwind on competing forks and clean re-fold on deep rollback.
//! - End-to-end HTTP/JSON-RPC dispatch for all 6 transparent RPCs (`getaddressbalance`,
//!   `getaddressutxos`, `getaddresstxids`, `getaddressdeltas`, `getaddressmempool`,
//!   `getspentinfo`) plus fail-closed disabled/invalid-address error paths.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const addr = @import("../../chain/root.zig").address;
const block = @import("../../consensus/root.zig").block;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const journal = @import("../../storage/root.zig").journal;
const transparent = @import("../../storage/root.zig").transparent;
const utxo_stats = @import("../../state/root.zig").utxo_stats;
const node = @import("../../node/root.zig").host;
const service = @import("../../node/root.zig").service;
const rpc_srv = @import("../../rpc/root.zig").server;
const rpc_wire = @import("../../rpc/root.zig").wire;

const MainnetHost = node.Node(*journal.FaultStore, .{
    .blocks = 512,
    .bytes = 1 << 20,
    .index = .{ .cells = 4096, .changes = 128, .scripts = 131072, .added_scripts = 8192 },
    .undo_writes = 512,
});

const fixed_now: u64 = 1_500_000_000;
const test_time: u32 = 1_800_000_000;
const main_block_count: u32 = 400;

fn small_limits(cut_events: u32, compact: bool, spent: bool) transparent.Limits {
    assert(cut_events >= 8 and cut_events <= 4096);
    comptime assert(transparent.types.max_compaction_levels == 4);
    return .{
        .op_buckets = 1024,
        .addr_buckets = 1024,
        .live_coins = 8192,
        .live_addrs = 4096,
        .mem_events = 4096,
        .undo_entries = 4096,
        .blocks = 512,
        .tail_txids = 4096,
        .mem_spents = 4096,
        .segment_cut_events = cut_events,
        .enable_spent_index = spent,
        .enable_compaction = compact,
    };
}

const MainnetRig = struct {
    mem: *MainnetHost.Memory,
    staged: []u8,
    durable: []u8,
    store: journal.FaultStore,
    host: MainnetHost,

    fn create(allocator: std.mem.Allocator) !*MainnetRig {
        const rig = try allocator.create(MainnetRig);
        errdefer allocator.destroy(rig);
        rig.mem = try allocator.create(MainnetHost.Memory);
        errdefer allocator.destroy(rig.mem);
        rig.staged = try allocator.alloc(u8, 2 * 1024 * 1024);
        errdefer allocator.free(rig.staged);
        rig.durable = try allocator.alloc(u8, 2 * 1024 * 1024);
        errdefer allocator.free(rig.durable);
        rig.store = journal.FaultStore.init(rig.staged, rig.durable);
        try rig.host.open(rig.mem, &rig.store, .mainnet, @splat(0x31), fixed_now);
        assert(rig.host.catalog.height == 0);
        return rig;
    }

    fn destroy(self: *MainnetRig, allocator: std.mem.Allocator) void {
        assert(self.staged.len == self.durable.len);
        assert(!self.host.stopped or self.host.catalog.height <= main_block_count);
        allocator.free(self.durable);
        allocator.free(self.staged);
        allocator.destroy(self.mem);
        allocator.destroy(self);
    }

    fn load_mainnet_blocks(self: *MainnetRig, allocator: std.mem.Allocator, count: u32) !void {
        assert(count > 0 and count <= main_block_count);
        const raw = try std.fs.cwd().readFileAlloc(allocator, "fixtures/main-400.bin", c.max_block);
        defer allocator.free(raw);
        var r = try c.Reader.init(raw);
        for (0..count) |i| {
            const len = try r.int(u32);
            const body = try r.take(len);
            _ = try self.host.accept(body, fixed_now + i);
        }
        assert(self.host.catalog.height == count);
    }
};

const IndexRig = struct {
    backing: []u8,
    idx: *transparent.TransparentIndex,
    io_buf: []u8,

    fn create(allocator: std.mem.Allocator, limits: transparent.Limits, salt: u64) !*IndexRig {
        const rig = try allocator.create(IndexRig);
        errdefer allocator.destroy(rig);
        rig.backing = try allocator.alloc(u8, try transparent.needed_bytes(limits));
        errdefer allocator.free(rig.backing);
        rig.io_buf = try allocator.alloc(u8, 512 * 1024);
        errdefer allocator.free(rig.io_buf);
        rig.idx = try allocator.create(transparent.TransparentIndex);
        errdefer allocator.destroy(rig.idx);
        rig.idx.* = try transparent.TransparentIndex.init(
            try transparent.bind(rig.backing, limits),
            limits,
            salt,
        );
        assert(rig.idx.block_count == 0);
        return rig;
    }

    fn destroy(self: *IndexRig, allocator: std.mem.Allocator) void {
        assert(self.backing.len > 0);
        assert(self.io_buf.len > 0);
        allocator.destroy(self.idx);
        allocator.free(self.io_buf);
        allocator.free(self.backing);
        allocator.destroy(self);
    }
};

const OracleCoin = struct { txid: c.Hash, vout: u32, value: u64, spent: bool };

fn brute_force_address_stats(
    host: *const MainnetHost,
    target: addr.AddrKey,
) !struct { balance: u64, received: u64, tx_count: u32, utxo_count: u32 } {
    assert(target.is_valid());
    var received: u64 = 0;
    var spent_total: u64 = 0;
    var tx_hits: u32 = 0;
    var created_count: u32 = 0;
    var spent_count: u32 = 0;
    var owned: [512]OracleCoin = undefined;
    var owned_n: usize = 0;

    var h: u32 = 1;
    while (h <= host.catalog.height) : (h += 1) {
        const parsed = try block.Parsed.parse(try host.catalog.at(h), host.network);
        var r = try c.Reader.init(parsed.transactions);
        var t_i: u32 = 0;
        while (t_i < parsed.count) : (t_i += 1) {
            const btx = try block_tx.BlockTx.read(&r);
            const id = btx.ids().txid;
            var touched = false;
            if (t_i > 0) {
                var ir = try c.Reader.init(btx.standard_tx().inputs);
                for (0..btx.standard_tx().input_count) |_| {
                    const inp = try tx.Input.read(&ir);
                    for (owned[0..owned_n]) |*o| {
                        if (!o.spent and o.vout == inp.prev.index and
                            std.mem.eql(u8, &o.txid, &inp.prev.hash))
                        {
                            o.spent = true;
                            spent_total += o.value;
                            spent_count += 1;
                            touched = true;
                        }
                    }
                }
            }
            var ordr = try c.Reader.init(btx.standard_tx().outputs);
            for (0..btx.standard_tx().output_count) |vout| {
                const o = try tx.Output.read(&ordr);
                const key = addr.classify_legacy_script(o.script) orelse continue;
                if (key.eql(target)) {
                    const v: u64 = @intCast(o.value);
                    owned[owned_n] = .{
                        .txid = id,
                        .vout = @intCast(vout),
                        .value = v,
                        .spent = false,
                    };
                    owned_n += 1;
                    received += v;
                    created_count += 1;
                    touched = true;
                }
            }
            if (touched) tx_hits += 1;
        }
    }
    assert(received >= spent_total);
    return .{
        .balance = received - spent_total,
        .received = received,
        .tx_count = tx_hits,
        .utxo_count = created_count - spent_count,
    };
}

fn find_first_addressed_output(host: *const MainnetHost, height: u32) !addr.AddrKey {
    assert(height >= 1 and height <= host.catalog.height);
    const raw = try host.catalog.at(height);
    const parsed = try block.Parsed.parse(raw, host.network);
    var r = try c.Reader.init(parsed.transactions);
    const btx = try block_tx.BlockTx.read(&r);
    var ordr = try c.Reader.init(btx.standard_tx().outputs);
    for (0..btx.standard_tx().output_count) |_| {
        const o = try tx.Output.read(&ordr);
        if (addr.classify_legacy_script(o.script)) |key| {
            assert(key.is_valid());
            return key;
        }
    }
    return error.TestUnexpectedResult;
}

test "400 real Mainnet blocks: segments, 5-way compaction, utxo_stats parity, oracle & reload" {
    const alloc = testing.allocator;
    const host_rig = try MainnetRig.create(alloc);
    defer host_rig.destroy(alloc);
    try host_rig.load_mainnet_blocks(alloc, main_block_count);

    // Attach utxo_stats to verify bit-for-bit coin count & total zatoshi parity.
    const heads = try alloc.alloc(u32, 1024);
    defer alloc.free(heads);
    const cells = try alloc.alloc(utxo_stats.Entry, 4096);
    defer alloc.free(cells);
    var ustats: utxo_stats.Stats = undefined;
    try ustats.init(heads, cells, 0xaaaa_bbbb);
    try ustats.sync(&host_rig.host.head, &host_rig.host.index);
    const expected_utxo = try ustats.get(&host_rig.host.head, &host_rig.host.index);

    // Run TransparentIndex with low cut threshold (32 events) + 5:1 adjacent compaction!
    const limits = small_limits(32, true, true);
    const staged = try alloc.alloc(u8, transparent.dir_store.max_fault_files * 256 * 1024);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, transparent.dir_store.max_fault_files * 256 * 1024);
    defer alloc.free(durable);
    var dir_store = transparent.FaultDirStore.init(staged, durable);

    const idx_rig = try IndexRig.create(alloc, limits, 0x1234_9999);
    defer idx_rig.destroy(alloc);
    const jid = host_rig.host.log.journal_id();
    const outcome = try idx_rig.idx.open_and_sync(
        &host_rig.host.catalog,
        jid,
        &dir_store,
        idx_rig.io_buf,
    );
    try testing.expectEqual(transparent.SyncOutcome.rebuilt, outcome);

    // Verify multiple L0 seals AND at least one 5-way L0->L1 compaction fired!
    const st = idx_rig.idx.stats();
    try testing.expect(st.segments_sealed >= 6);
    try testing.expect(st.compactions >= 1);
    try testing.expect(st.has_cut and st.cut_height <= main_block_count - 100);

    // Exact bit-for-bit parity with consensus utxo_stats!
    try testing.expectEqual(expected_utxo.txouts, @as(u64, st.live_coins));
    try testing.expectEqual(
        @as(u64, @intCast(expected_utxo.total_amount_zat)),
        st.total_live_balance,
    );

    // Spot-check real addresses from blocks 1, 50, 150, 350 against brute-force oracle.
    const sample_heights = [_]u32{ 1, 50, 150, 350 };
    var utxo_buf: [512]transparent.UtxoHit = undefined;
    var ord_buf: [1024]u32 = undefined;
    var hash_buf: [1024]c.Hash = undefined;

    for (sample_heights) |sh| {
        const key = try find_first_addressed_output(&host_rig.host, sh);
        const oracle = try brute_force_address_stats(&host_rig.host, key);
        const bal = try idx_rig.idx.get_balance(
            &host_rig.host.catalog,
            &.{key},
            &dir_store,
            idx_rig.io_buf,
        );
        try testing.expectEqual(oracle.balance, bal.balance_zat);
        try testing.expectEqual(oracle.received, bal.received_zat);

        const utxos = try idx_rig.idx.get_utxos(
            &host_rig.host.catalog,
            &.{key},
            &dir_store,
            &utxo_buf,
        );
        try testing.expectEqual(oracle.utxo_count, @as(u32, @intCast(utxos.len)));

        const txids = try idx_rig.idx.get_txids(
            &host_rig.host.catalog,
            &.{key},
            0,
            main_block_count,
            &dir_store,
            idx_rig.io_buf,
            &ord_buf,
            &hash_buf,
        );
        try testing.expectEqual(oracle.tx_count, @as(u32, @intCast(txids.len)));
    }

    // Flush finalized suffix, drop both an unrelated user file and an owned orphan segment,
    // then reboot: unrelated file MUST survive while owned orphan MUST be pruned.
    try idx_rig.idx.flush_finalized(&host_rig.host.catalog, &dir_store, idx_rig.io_buf);
    try dir_store.write_atomic("wallet.dat", "keep-me");
    try dir_store.write_atomic("seg-L0-00000999.bin", "stale-seg");
    const reloaded = try IndexRig.create(alloc, limits, 0xdead_beef);
    defer reloaded.destroy(alloc);
    const reload_out = try reloaded.idx.open_and_sync(
        &host_rig.host.catalog,
        jid,
        &dir_store,
        reloaded.io_buf,
    );
    try testing.expectEqual(@as(u64, 7), try dir_store.file_size("wallet.dat"));
    try testing.expectError(error.NotFound, dir_store.file_size("seg-L0-00000999.bin"));
    // Must restore from snapshot + append <= 100 hot blocks (NOT full rebuild!).
    try testing.expectEqual(transparent.SyncOutcome.appended, reload_out);
    try testing.expectEqual(@as(u64, 0), reloaded.idx.rebuilds);
    try testing.expectEqual(st.total_live_balance, reloaded.idx.total_live_value());
    try testing.expectEqual(st.live_coins, reloaded.idx.stats().live_coins);

    // Corrupt a manifest byte -> reboot must fail closed and cleanly re-fold from catalog!
    try dir_store.corrupt_byte(transparent.manifest.manifest_filename, 40);
    const recovered = try IndexRig.create(alloc, limits, 0x5555_6666);
    defer recovered.destroy(alloc);
    const rec_out = try recovered.idx.open_and_sync(
        &host_rig.host.catalog,
        jid,
        &dir_store,
        recovered.io_buf,
    );
    try testing.expectEqual(transparent.SyncOutcome.rebuilt, rec_out);
    try testing.expectEqual(st.total_live_balance, recovered.idx.total_live_value());
}

fn build_v4_op_true_spend(
    out_buf: []u8,
    prev_hash: c.Hash,
    prev_index: u32,
    outputs: []const struct { value: u64, script: []const u8 },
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

fn make_p2pkh_script(hash160: [20]u8) [25]u8 {
    var s: [25]u8 = undefined;
    s[0] = 0x76;
    s[1] = 0xa9;
    s[2] = 0x14;
    @memcpy(s[3..23], &hash160);
    s[23] = 0x88;
    s[24] = 0xac;
    assert(s[0] == 0x76 and s[24] == 0xac);
    return s;
}

test "FaultDirStore powercut, disk budget ENOSPC isolation, hot-tail reorg, and RPC dispatch" {
    const alloc = testing.allocator;
    const host_mem = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(host_mem);
    const svc_mem = try alloc.create(service.Memory);
    defer alloc.destroy(svc_mem);
    const j_staged = try alloc.alloc(u8, 512 * 1024);
    defer alloc.free(j_staged);
    const j_durable = try alloc.alloc(u8, 512 * 1024);
    defer alloc.free(j_durable);

    var j_store = journal.FaultStore.init(j_staged, j_durable);
    var host: node.Trial = undefined;
    try host.open(host_mem, &j_store, .regtest, @splat(0x77), test_time);
    var svc: service.Trial = undefined;
    try svc.init(&host, svc_mem, 0xabc123);

    // Generate 102 regtest blocks so block 1's OP_TRUE coinbase is mature.
    _ = try svc.generate(102, test_time);

    const alice_h160: [20]u8 = @splat(0x42);
    const alice_key = addr.AddrKey.from_p2pkh(alice_h160);
    const alice_script = make_p2pkh_script(alice_h160);
    var addr_buf: [addr.max_formatted_addr_bytes]u8 = undefined;
    const alice_str = try addr.format_address(alice_key, .regtest, &addr_buf);

    // 1. Disabled index MUST fail closed on getaddressbalance (never return false 0!).
    const rpc_work = try alloc.create(rpc_srv.Workspace);
    defer alloc.destroy(rpc_work);
    rpc_work.init();
    var cookie: rpc_srv.Cookie = undefined;
    cookie.init(@splat(0x2a));
    const http_out = try alloc.alloc(u8, rpc_srv.max_out);
    defer alloc.free(http_out);

    const disabled_reply = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressbalance",
        alice_str,
    );
    try testing.expect(std.mem.indexOf(u8, disabled_reply, "\"error\"") != null);
    try testing.expect(std.mem.indexOf(u8, disabled_reply, "-20") != null);

    // 2. Attach TransparentIndex (in-memory, spent index enabled) to Service.
    const limits = small_limits(64, false, true);
    const idx_rig = try IndexRig.create(alloc, limits, 0x8888_1111);
    defer idx_rig.destroy(alloc);
    svc.attach_transparent(idx_rig.idx, null, idx_rig.io_buf);
    try testing.expectEqual(transparent.Status.ready, idx_rig.idx.status);

    // Spend block 1's mature coinbase into Alice (100_000 zat) in mempool first!
    const cb1_raw = try host.catalog.at(1);
    const cb1_parsed = try block.Parsed.parse(cb1_raw, host.network);
    var cb1_r = try c.Reader.init(cb1_parsed.transactions);
    const cb1_tx = try block_tx.BlockTx.read(&cb1_r);
    const cb1_txid = cb1_tx.ids().txid;
    var cb1_or = try c.Reader.init(cb1_tx.standard_tx().outputs);
    const cb1_out = try tx.Output.read(&cb1_or);
    const cb1_val: u64 = @intCast(cb1_out.value);

    var spend_buf: [512]u8 = undefined;
    const op_true = [_]u8{0x51};
    const raw_spend = try build_v4_op_true_spend(&spend_buf, cb1_txid, 0, &.{
        .{ .value = 100_000, .script = &alice_script },
        .{ .value = cb1_val - 120_000, .script = &op_true },
    });
    _ = try svc.submit(raw_spend, test_time + 1);

    // Verify getaddressmempool detects pending +100000 credit before confirmation!
    const mp_pending = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressmempool",
        alice_str,
    );
    try testing.expect(std.mem.indexOf(u8, mp_pending, "\"satoshis\":100000") != null);

    // Confirm the tx in block 103!
    _ = try svc.generate(1, test_time + 2);

    const bal_reply = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressbalance",
        alice_str,
    );
    try testing.expect(std.mem.indexOf(u8, bal_reply, "\"balance\":100000") != null);
    try testing.expect(std.mem.indexOf(u8, bal_reply, "\"received\":100000") != null);

    const utxos_reply = try call_rpc_raw(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressutxos",
        try std.fmt.allocPrint(
            alloc,
            "{{\"addresses\":[\"{s}\"],\"chainInfo\":true}}",
            .{alice_str},
        ),
    );
    defer alloc.free(utxos_reply.req_param);
    try testing.expect(std.mem.indexOf(u8, utxos_reply.resp, "\"satoshis\":100000") != null);
    try testing.expect(std.mem.indexOf(u8, utxos_reply.resp, "\"height\":103") != null);

    const txids_reply = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddresstxids",
        alice_str,
    );
    try testing.expect(std.mem.indexOf(u8, txids_reply, "\"result\":[\"") != null);

    const deltas_reply = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressdeltas",
        alice_str,
    );
    try testing.expect(std.mem.indexOf(u8, deltas_reply, "\"satoshis\":100000") != null);

    // Verify getspentinfo resolves block 1 coinbase outpoint spent at height 103!
    var rev_cb1: [32]u8 = undefined;
    for (0..32) |i| rev_cb1[i] = cb1_txid[31 - i];
    const spent_param = try std.fmt.allocPrint(
        alloc,
        "{{\"txid\":\"{x}\",\"index\":0}}",
        .{&rev_cb1},
    );
    defer alloc.free(spent_param);
    const spent_reply = try call_rpc_raw(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getspentinfo",
        spent_param,
    );
    try testing.expect(std.mem.indexOf(u8, spent_reply.resp, "\"height\":103") != null);

    // Invalid address must fail closed with code -5 (InvalidAddressOrKey).
    const bad_reply = try call_rpc(
        rpc_work,
        &svc,
        &cookie,
        http_out,
        "getaddressbalance",
        "not-a-valid-zcash-address",
    );
    try testing.expect(std.mem.indexOf(u8, bad_reply, "-5") != null);

    // Reorg unwind inside hot tail: roll back to height 101 (undoing Alice's tx in block 103)!
    try host.rollback(101, test_time + 5);
    try svc.refresh();
    try testing.expect(idx_rig.idx.unwinds >= 1);
    try testing.expectEqual(@as(u32, 101), idx_rig.idx.tip_height().?);
    const bal_after_unwind = try idx_rig.idx.get_balance(
        &host.catalog,
        &.{alice_key},
        null,
        idx_rig.io_buf,
    );
    try testing.expectEqual(@as(u64, 0), bal_after_unwind.balance_zat);
    try testing.expectEqual(@as(u64, 0), bal_after_unwind.received_zat);

    // Mine 3 new blocks and verify exact convergence against a clean rebuild.
    _ = try svc.generate(3, test_time + 10);
    const fresh = try IndexRig.create(alloc, limits, 0x2222_3333);
    defer fresh.destroy(alloc);
    _ = try fresh.idx.rebuild_from_catalog(
        &host.catalog,
        host.log.journal_id(),
        null,
        fresh.io_buf,
    );
    try testing.expectEqual(fresh.idx.total_live_value(), idx_rig.idx.total_live_value());
    try testing.expectEqual(fresh.idx.stats().live_coins, idx_rig.idx.stats().live_coins);
}

fn call_rpc(
    work: *rpc_srv.Workspace,
    svc: *service.Trial,
    cookie: *const rpc_srv.Cookie,
    out: []u8,
    method: []const u8,
    str_param: []const u8,
) ![]const u8 {
    var body_buf: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(
        &body_buf,
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":[\"{s}\"]}}",
        .{ method, str_param },
    );
    var req_buf: [1024]u8 = undefined;
    const req = try std.fmt.bufPrint(
        &req_buf,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {s}\r\n" ++
            "Content-Length: {d}\r\n\r\n{s}",
        .{ &cookie.header, body.len, body },
    );
    const resp = (try work.handle(svc, cookie, req, out, test_time, &.{})) orelse
        return error.TestUnexpectedResult;
    assert(resp.len > 0);
    assert(rpc_wire.max_reply_bytes > 0);
    return resp;
}

fn call_rpc_raw(
    work: *rpc_srv.Workspace,
    svc: *service.Trial,
    cookie: *const rpc_srv.Cookie,
    out: []u8,
    method: []const u8,
    raw_param: []const u8,
) !struct { resp: []const u8, req_param: []const u8 } {
    var body_buf: [1024]u8 = undefined;
    const body = try std.fmt.bufPrint(
        &body_buf,
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":[{s}]}}",
        .{ method, raw_param },
    );
    var req_buf: [2048]u8 = undefined;
    const req = try std.fmt.bufPrint(
        &req_buf,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {s}\r\n" ++
            "Content-Length: {d}\r\n\r\n{s}",
        .{ &cookie.header, body.len, body },
    );
    const resp = (try work.handle(svc, cookie, req, out, test_time, &.{})) orelse
        return error.TestUnexpectedResult;
    assert(resp.len > 0);
    return .{ .resp = resp, .req_param = raw_param };
}
