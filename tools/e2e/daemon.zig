//! Exercise real private loopback sockets, RPC auth, writer lock, stalled HTTP,
//! live follow, 6 node statistics RPCs, 3 concurrent QUIC clients, restart & submitblock.
//! Replaces `tools/tests/node/daemon_test.py`.
const std = @import("std");
const print = std.debug.print;
const h = @import("harness.zig");
const cp = @import("count_prefix");

fn expect_str_eq(a: []const u8, b: []const u8) !void {
    if (!std.mem.eql(u8, a, b)) return error.AssertionFailed;
}

fn query_tip(
    alloc: std.mem.Allocator,
    api: *const h.Daemon,
    height: i64,
    tip: []const u8,
) ![]u8 {
    {
        var r = try api.call_json(alloc, "getblockchaininfo", "[]");
        defer r.deinit();
        const obj = r.value.object.get("result").?.object;
        if (obj.get("blocks").?.integer != height) return error.HeightMismatch;
        try expect_str_eq(obj.get("bestblockhash").?.string, tip);
    }
    {
        var r = try api.call_json(alloc, "getblockcount", "[]");
        defer r.deinit();
        if (r.value.object.get("result").?.integer != height) return error.HeightMismatch;
    }
    {
        const p = try std.fmt.allocPrint(alloc, "[{d}]", .{height});
        defer alloc.free(p);
        var r = try api.call_json(alloc, "getblockhash", p);
        defer r.deinit();
        try expect_str_eq(r.value.object.get("result").?.string, tip);
    }
    {
        var r = try api.call_json(alloc, "getbestblockhash", "[]");
        defer r.deinit();
        try expect_str_eq(r.value.object.get("result").?.string, tip);
    }
    for ([_][]const u8{ "sapling", "orchard", "ironwood" }) |pool| {
        for ([_]u32{ 0, 65535 }) |start| {
            const p = try std.fmt.allocPrint(alloc, "[\"{s}\",{d},32]", .{ pool, start });
            defer alloc.free(p);
            var r = try api.call_json(alloc, "z_getsubtreesbyindex", p);
            defer r.deinit();
            const res = r.value.object.get("result").?.object;
            try expect_str_eq(res.get("pool").?.string, pool);
            if (res.get("subtrees").?.array.items.len != 0) return error.NonEmptySubtrees;
        }
    }
    const tip_p1 = try std.fmt.allocPrint(alloc, "[\"{s}\",1]", .{tip});
    defer alloc.free(tip_p1);
    var blk = try api.call_json(alloc, "getblock", tip_p1);
    defer blk.deinit();
    const bobj = blk.value.object.get("result").?.object;
    if (bobj.get("height").?.integer != height) return error.BlockHeightMismatch;
    const coinbase = bobj.get("tx").?.array.items[0].string;

    const cb_p = try std.fmt.allocPrint(alloc, "[\"{s}\"]", .{coinbase});
    defer alloc.free(cb_p);
    var raw_res = try api.call_json(alloc, "getrawtransaction", cb_p);
    defer raw_res.deinit();
    const raw_tx = try alloc.dupe(u8, raw_res.value.object.get("result").?.string);
    errdefer alloc.free(raw_tx);

    if (height > 0) {
        const gto_p = try std.fmt.allocPrint(alloc, "[\"{s}\",0]", .{coinbase});
        defer alloc.free(gto_p);
        var out_r = try api.call_json(alloc, "gettxout", gto_p);
        defer out_r.deinit();
        const oobj = out_r.value.object.get("result").?.object;
        if (!oobj.get("coinbase").?.bool) return error.ExpectedCoinbase;
        try expect_str_eq(oobj.get("bestblock").?.string, tip);
        if (oobj.get("confirmations").?.integer != 1) return error.BadConfirmations;
    }

    const hdr_p = try std.fmt.allocPrint(alloc, "[\"{s}\",false]", .{tip});
    defer alloc.free(hdr_p);
    var hdr_r = try api.call_json(alloc, "getblockheader", hdr_p);
    defer hdr_r.deinit();
    const hdr_hex = hdr_r.value.object.get("result").?.string;
    const hdr_bytes = try alloc.alloc(u8, hdr_hex.len / 2);
    defer alloc.free(hdr_bytes);
    _ = try std.fmt.hexToBytes(hdr_bytes, hdr_hex);
    var computed_buf: [64]u8 = undefined;
    try expect_str_eq(cp.hash_to_display_hex(cp.sha256d(hdr_bytes), &computed_buf), tip);
    return raw_tx;
}

fn check_metrics(
    alloc: std.mem.Allocator,
    api: *const h.Daemon,
    height: i64,
    tip: []const u8,
    modern: bool,
) ![]u8 {
    {
        var net = try api.call_json(alloc, "getnetworkinfo", "[]");
        defer net.deinit();
        var peers = try api.call_json(alloc, "getpeerinfo", "[]");
        defer peers.deinit();
        const nobj = net.value.object.get("result").?.object;
        if (!nobj.get("networkactive").?.bool or !nobj.get("localrelay").?.bool) {
            return error.BadNetworkInfo;
        }
        const pc: i64 = @intCast(peers.value.object.get("result").?.array.items.len);
        if (nobj.get("connections").?.integer != pc) return error.PeerCountMismatch;
    }
    {
        var mp = try api.call_json(alloc, "getmempoolinfo", "[]");
        defer mp.deinit();
        const mobj = mp.value.object.get("result").?.object;
        if (mobj.get("size").?.integer != 0 or !mobj.get("loaded").?.bool) {
            return error.BadMempoolInfo;
        }
    }
    {
        const p = try std.fmt.allocPrint(alloc, "[{d}]", .{height});
        defer alloc.free(p);
        var bs = try api.call_json(alloc, "getblockstats", p);
        defer bs.deinit();
        const sobj = bs.value.object.get("result").?.object;
        const want_v7: i64 = if (modern and height >= 25) 1 else 0;
        if (sobj.get("v7_txs").?.integer != want_v7) return error.V7StatsMismatch;
        if (!sobj.get("fees_available").?.bool or sobj.get("totalfee").?.integer != 0) {
            return error.BadBlockStats;
        }
    }
    {
        const bad_p = try std.fmt.allocPrint(alloc, "[{d},[\"invalid-field\"]]", .{height});
        defer alloc.free(bad_p);
        const rep = try api.post_raw(alloc, "getblockstats", bad_p, null, false, 500);
        defer rep.deinit(alloc);
        if (std.mem.indexOf(u8, rep.body, "-8") == null) return error.ExpectedCodeNeg8;
    }
    {
        const win: i64 = @min(height, 7);
        const p = try std.fmt.allocPrint(alloc, "[{d}]", .{win});
        defer alloc.free(p);
        var cts = try api.call_json(alloc, "getchaintxstats", p);
        defer cts.deinit();
        const cobj = cts.value.object.get("result").?.object;
        if (cobj.get("txcount").?.integer != height + 1) return error.BadChainTxStats;
    }
    var coins = try api.call_json(alloc, "gettxoutsetinfo", "[]");
    defer coins.deinit();
    const co = coins.value.object.get("result").?.object;
    if (co.get("height").?.integer != height or co.get("transactions").?.integer != height) {
        return error.BadTxoutSetInfo;
    }
    try expect_str_eq(co.get("bestblock").?.string, tip);
    const comm = co.get("utxo_commitment").?.string;
    if (comm.len != 64) return error.BadUtxoCommitment;
    return alloc.dupe(u8, comm);
}

const QuicJob = struct {
    binary: []const u8,
    profile: []const u8,
    chain: []const u8,
    udp_str: []const u8,
    node_id: []const u8,
    height_str: []const u8,
    tip: []const u8,
    ok: bool = false,
};

fn run_quic_worker(job: *QuicJob) void {
    const alloc = std.heap.page_allocator;
    const out = h.run_node(
        alloc,
        job.binary,
        "quic",
        job.profile,
        job.chain,
        &.{ job.udp_str, job.node_id, job.height_str },
        true,
    ) catch return;
    defer alloc.free(out);
    job.ok = std.mem.indexOf(u8, out, job.tip) != null;
}

pub fn run_suite(
    alloc: std.mem.Allocator,
    binary: []const u8,
    count: u32,
    modern: bool,
) !void {
    const profile: []const u8 = if (modern) "modern" else "regtest";
    var root = try h.TempDir.create(alloc, "zig-daemon");
    defer root.deinit(alloc);

    const source = try root.child(alloc, "source");
    defer alloc.free(source);
    const follower = try root.child(alloc, "follower");
    defer alloc.free(follower);
    const copy = try root.child(alloc, "copy");
    defer alloc.free(copy);
    for ([_][]const u8{ source, follower, copy }) |chain| {
        alloc.free(try h.run_node(alloc, binary, "init", profile, chain, &.{}, true));
    }

    var clients: [3][]u8 = undefined;
    for (0..3) |i| {
        const cname = try std.fmt.allocPrint(alloc, "quic-{d}", .{i});
        defer alloc.free(cname);
        clients[i] = try root.child(alloc, cname);
        alloc.free(try h.run_node(alloc, binary, "init", profile, clients[i], &.{}, true));
    }
    defer for (clients) |c| alloc.free(c);

    var identity: [64]u8 = undefined;
    var old_auth: []u8 = &.{};
    defer if (old_auth.len > 0) alloc.free(old_auth);
    var tip: [64]u8 = undefined;

    {
        var a = try h.Daemon.start(alloc, binary, source, .{ .network = profile });
        defer a.stop(alloc) catch {};
        // Writer lock prevents second command on open journal.
        alloc.free(try h.run_node(alloc, binary, "status", profile, source, &.{}, false));

        // Unauthenticated and bad-auth requests return 401.
        (try a.post_raw(alloc, "generate", "[1]", "", false, 401)).deinit(alloc);
        (try a.post_raw(alloc, "generate", "[1]", "Basic d3Jvbmc=", false, 401)).deinit(alloc);
        (try a.post_raw(alloc, "gettxoutsetinfo", "[]", "", false, 401)).deinit(alloc);

        // Stalled HTTP socket must not block valid RPC calls.
        const addr = try std.net.Address.parseIp4(h.host_ip, a.port);
        const stalled = try std.net.tcpConnectToAddress(addr);
        defer stalled.close();
        try stalled.writeAll("POST / HTTP/1.1\r\n");

        const gen_p = try std.fmt.allocPrint(alloc, "[{d}]", .{count});
        defer alloc.free(gen_p);
        var gen_r = try a.call_json(alloc, "generate", gen_p);
        defer gen_r.deinit();
        const gen_arr = gen_r.value.object.get("result").?.array.items;
        if (gen_arr.len != count) return error.UnexpectedBlockCount;
        @memcpy(&tip, gen_arr[count - 1].string);

        const raw_cb = try query_tip(alloc, &a, count, &tip);
        defer alloc.free(raw_cb);
        (try a.post_raw(alloc, "getblockcount", "[]", null, true, 204)).deinit(alloc);
        print(
            "PASS auth, writer lock, stalled request, {d} hashes, raw data\n",
            .{count},
        );

        {
            var b = try h.Daemon.start(alloc, binary, follower, .{
                .network = profile,
                .upstream = a.peer,
            });
            defer b.stop(alloc) catch {};
            try b.wait_tip(alloc, &tip, 25_000);
            alloc.free(try query_tip(alloc, &b, count, &tip));

            const comm_a = try check_metrics(alloc, &a, count, &tip, modern);
            defer alloc.free(comm_a);
            const comm_b = try check_metrics(alloc, &b, count, &tip, modern);
            defer alloc.free(comm_b);
            try expect_str_eq(comm_a, comm_b);
            print("PASS six node statistics methods, filters, and matching UTXO commitments\n", .{});

            var g7 = try a.call_json(alloc, "generate", "[7]");
            defer g7.deinit();
            @memcpy(&tip, g7.value.object.get("result").?.array.items[6].string);
            try b.wait_tip(alloc, &tip, 25_000);
            alloc.free(try query_tip(alloc, &b, count + 7, &tip));

            var peer_buf: [16]u8 = undefined;
            const peer_s = std.fmt.bufPrint(&peer_buf, "{d}", .{b.peer}) catch unreachable;
            const sync_out = try h.run_node(alloc, binary, "sync", profile, copy, &.{peer_s}, true);
            defer alloc.free(sync_out);
            if (std.mem.indexOf(u8, sync_out, &tip) == null) return error.SyncTipMissing;

            var udp_buf: [16]u8 = undefined;
            const udp_s = std.fmt.bufPrint(&udp_buf, "{d}", .{b.udp}) catch unreachable;
            var h_buf: [16]u8 = undefined;
            const h_s = std.fmt.bufPrint(&h_buf, "{d}", .{count + 7}) catch unreachable;
            var jobs: [3]QuicJob = undefined;
            var threads: [3]std.Thread = undefined;
            for (0..3) |i| {
                jobs[i] = .{
                    .binary = binary,
                    .profile = profile,
                    .chain = clients[i],
                    .udp_str = udp_s,
                    .node_id = &b.node_id,
                    .height_str = h_s,
                    .tip = &tip,
                };
                threads[i] = try std.Thread.spawn(.{}, run_quic_worker, .{&jobs[i]});
            }
            var best_r = try b.call_json(alloc, "getbestblockhash", "[]");
            defer best_r.deinit();
            try expect_str_eq(best_r.value.object.get("result").?.string, &tip);
            for (0..3) |i| {
                threads[i].join();
                if (!jobs[i].ok) return error.QuicClientFailed;
            }
            print("PASS three simultaneous QUIC clients and an RPC read\n", .{});
            print("PASS live follow, 7 new blocks, downstream sync\n", .{});
            try b.stop(alloc);
        }

        identity = a.node_id;
        old_auth = try alloc.dupe(u8, a.auth);
        try a.stop(alloc);
    }

    const all_chains = [_][]const u8{ source, follower, copy, clients[0], clients[1], clients[2] };
    var first_fp: []u8 = &.{};
    defer if (first_fp.len > 0) alloc.free(first_fp);
    for (all_chains) |chain| {
        const fp = try h.run_node(alloc, binary, "fingerprint", profile, chain, &.{}, true);
        defer alloc.free(fp);
        if (std.mem.indexOf(u8, fp, &tip) == null) return error.FingerprintTipMissing;
        const nl = std.mem.indexOfScalar(u8, fp, '\n') orelse fp.len;
        const line = fp[0..nl];
        if (!std.mem.startsWith(u8, line, "state ") or line.len != 70) {
            return error.BadFingerprintLine;
        }
        if (first_fp.len == 0) {
            first_fp = try alloc.dupe(u8, line);
        } else {
            try expect_str_eq(first_fp, line);
        }
    }
    print("PASS six identical state fingerprints {s}\n", .{first_fp});

    {
        var restarted = try h.Daemon.start(alloc, binary, source, .{ .network = profile });
        defer restarted.stop(alloc) catch {};
        try expect_str_eq(&restarted.node_id, &identity);
        if (std.mem.eql(u8, restarted.auth, old_auth)) return error.CookieNotRotated;
        (try restarted.post_raw(alloc, "generate", "[1]", old_auth, false, 401)).deinit(alloc);
        alloc.free(try query_tip(alloc, &restarted, count + 7, &tip));
        try restarted.stop(alloc);
    }

    const mined = try h.run_node(alloc, binary, "mine", profile, copy, &.{ "1", "12345" }, true);
    defer alloc.free(mined);
    const line0 = mined[0..(std.mem.indexOfScalar(u8, mined, '\n') orelse mined.len)];
    var toks = std.mem.tokenizeScalar(u8, line0, ' ');
    _ = toks.next() orelse return error.BadMineOutput;
    _ = toks.next() orelse return error.BadMineOutput;
    const new_hash = toks.next() orelse return error.BadMineOutput;
    const new_hex = toks.next() orelse return error.BadMineOutput;

    {
        var importer = try h.Daemon.start(alloc, binary, follower, .{ .network = profile });
        defer importer.stop(alloc) catch {};
        const sub_p = try std.fmt.allocPrint(alloc, "[\"{s}\"]", .{new_hex});
        defer alloc.free(sub_p);
        var sub_r = try importer.call_json(alloc, "submitblock", sub_p);
        defer sub_r.deinit();
        if (sub_r.value.object.get("result").? != .null) return error.SubmitBlockRejected;
        alloc.free(try query_tip(alloc, &importer, count + 8, new_hash));
        try importer.stop(alloc);
    }

    const st_out = try h.run_node(alloc, binary, "status", profile, follower, &.{}, true);
    defer alloc.free(st_out);
    if (std.mem.indexOf(u8, st_out, new_hash) == null) return error.StatusTipMissing;

    var it = root.dir.iterate();
    while (try it.next()) |ent| {
        if (std.mem.startsWith(u8, ent.name, ".ziggura-rpc-")) return error.CookieFileLeaked;
    }
    print("PASS restart, cookie rotation, submitblock, height {d}\n", .{count + 8});
}
