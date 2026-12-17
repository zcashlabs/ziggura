//! Exercise persistent identity, pinned QUIC follower, reconnection, and bad pin rejection.
//! Replaces `tools/tests/network/pin_test.py`.
const std = @import("std");
const print = std.debug.print;
const h = @import("harness.zig");

pub fn run_suite(alloc: std.mem.Allocator, binary: []const u8, modern: bool) !void {
    const profile: []const u8 = if (modern) "modern" else "regtest";
    var root = try h.TempDir.create(alloc, "zig-pin");
    defer root.deinit(alloc);

    const a = try root.child(alloc, "source");
    defer alloc.free(a);
    const b = try root.child(alloc, "follower");
    defer alloc.free(b);
    const c = try root.child(alloc, "witness");
    defer alloc.free(c);
    for ([_][]const u8{ a, b, c }) |path| {
        alloc.free(try h.run_node(alloc, binary, "init", profile, path, &.{}, true));
    }

    var pin: [64]u8 = undefined;
    var port: u16 = 0;
    var old_auth: []u8 = &.{};
    defer if (old_auth.len > 0) alloc.free(old_auth);
    var first_tip: [64]u8 = undefined;
    var genesis_tip: [64]u8 = undefined;

    var reader_opt: ?h.Daemon = null;
    defer if (reader_opt) |*r| r.stop(alloc) catch {};
    var wrong_opt: ?h.Daemon = null;
    defer if (wrong_opt) |*w| w.stop(alloc) catch {};

    {
        var writer = try h.Daemon.start(alloc, binary, a, .{ .network = profile });
        defer writer.stop(alloc) catch {};
        pin = writer.node_id;
        port = writer.udp;
        old_auth = try alloc.dupe(u8, writer.auth);

        var gen_res = try writer.call_json(alloc, "generate", "[33]");
        defer gen_res.deinit();
        const gen_arr = gen_res.value.object.get("result").?.array.items;
        if (gen_arr.len != 33) return error.UnexpectedBlockCount;
        @memcpy(&first_tip, gen_arr[32].string);

        const good_seed = try std.fmt.allocPrint(alloc, "{s}@{d}", .{ &pin, port });
        defer alloc.free(good_seed);
        reader_opt = try h.Daemon.start(alloc, binary, b, .{
            .network = profile,
            .seeds = &.{good_seed},
        });
        const bad_seed = try std.fmt.allocPrint(
            alloc,
            "{s}@{d}",
            .{ &reader_opt.?.node_id, port },
        );
        defer alloc.free(bad_seed);
        wrong_opt = try h.Daemon.start(alloc, binary, c, .{
            .network = profile,
            .seeds = &.{bad_seed},
        });

        var g_res = try wrong_opt.?.call_json(alloc, "getbestblockhash", "[]");
        defer g_res.deinit();
        @memcpy(&genesis_tip, g_res.value.object.get("result").?.string);

        try reader_opt.?.wait_tip(alloc, &first_tip, 25_000);
        if (std.mem.eql(u8, &genesis_tip, &first_tip)) return error.GenesisEqualsTip;

        var wc = try wrong_opt.?.call_json(alloc, "getblockcount", "[]");
        defer wc.deinit();
        if (wc.value.object.get("result").?.integer != 0) return error.WrongPinSynced;

        var wp = try wrong_opt.?.call_json(alloc, "getpeerinfo", "[]");
        defer wp.deinit();
        if (wp.value.object.get("result").?.array.items.len != 0) return error.WrongPinConnected;

        var rp = try reader_opt.?.call_json(alloc, "getpeerinfo", "[]");
        defer rp.deinit();
        var saw_v2 = false;
        for (rp.value.object.get("result").?.array.items) |item| {
            const obj = item.object;
            if (!obj.get("inbound").?.bool and
                std.mem.eql(u8, obj.get("subver").?.string, "p2p-v2/5"))
            {
                saw_v2 = true;
            }
        }
        if (!saw_v2) return error.MissingP2pV2Peer;
        print("PASS pinned follower reached height 33, bad pin stayed at genesis\n", .{});
        try writer.stop(alloc);
    }

    var timer = try std.time.Timer.start();
    {
        var restarted = try h.Daemon.start(alloc, binary, a, .{
            .network = profile,
            .port = port,
        });
        defer restarted.stop(alloc) catch {};
        if (!std.mem.eql(u8, &restarted.node_id, &pin)) return error.IdentityChanged;
        if (std.mem.eql(u8, restarted.auth, old_auth)) return error.CookieNotRotated;

        var bt = try restarted.call_json(alloc, "getbestblockhash", "[]");
        defer bt.deinit();
        if (!std.mem.eql(u8, bt.value.object.get("result").?.string, &first_tip)) {
            return error.TipLostOnRestart;
        }

        var g2 = try restarted.call_json(alloc, "generate", "[6]");
        defer g2.deinit();
        const second_tip = g2.value.object.get("result").?.array.items[5].string;
        try reader_opt.?.wait_tip(alloc, second_tip, 25_000);

        var wt = try wrong_opt.?.call_json(alloc, "getbestblockhash", "[]");
        defer wt.deinit();
        if (!std.mem.eql(u8, wt.value.object.get("result").?.string, &genesis_tip)) {
            return error.WrongPinMoved;
        }
        const elapsed_s = @as(f64, @floatFromInt(timer.read())) / 1e9;
        print("PASS followed 6 new blocks after restart in {d:.2} s\n", .{elapsed_s});
        try restarted.stop(alloc);
    }

    try reader_opt.?.stop(alloc);
    reader_opt = null;
    try wrong_opt.?.stop(alloc);
    wrong_opt = null;

    var key_count: u32 = 0;
    var it = root.dir.iterate();
    while (try it.next()) |ent| {
        if (!std.mem.startsWith(u8, ent.name, ".ziggura-node-")) continue;
        if (!std.mem.endsWith(u8, ent.name, ".key")) continue;
        const st = try root.dir.statFile(ent.name);
        if ((st.mode & 0o777) != 0o600) return error.BadKeyMode;
        key_count += 1;
    }
    if (key_count != 3) return error.WrongKeyCount;

    const left = try h.run_node(alloc, binary, "fingerprint", profile, a, &.{}, true);
    defer alloc.free(left);
    const right = try h.run_node(alloc, binary, "fingerprint", profile, b, &.{}, true);
    defer alloc.free(right);
    if (!std.mem.eql(u8, left, right)) return error.FingerprintMismatch;
    print("PASS private key modes, rotating cookies, unchanged pins and identical state\n", .{});
}
