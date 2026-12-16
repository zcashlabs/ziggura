//! Acquire connection buffers only for the selected network operation.
const std = @import("std");
const assert = std.debug.assert;
const node = @import("../node/root.zig").host;
const ibd = @import("../daemon/root.zig").ibd;
const ibd_v2 = @import("../daemon/root.zig").ibd_v2;
const transport = @import("../daemon/root.zig").tcp;
const udp = @import("../daemon/root.zig").udp;
const endpoint = @import("../p2p/root.zig").endpoint;
const print = @import("io.zig").print;

pub fn handshake(allocator: std.mem.Allocator, args: *std.process.ArgIterator) !void {
    const remote = try endpoint.parse(args.next() orelse return error.MissingPort);
    const id = try udp.node_id(args.next() orelse return error.MissingNodeId);
    if (args.next() != null) return error.InvalidArguments;
    const connection = try allocator.create(udp.Connection);
    defer allocator.destroy(connection);
    try connection.open(remote, id);
    defer connection.close();
    errdefer connection.describe_error();
    try connection.handshake();
    try connection.finish();
    const actual = connection.client.session.peer_node_id().?;
    const protocol = connection.client.session.negotiated_alpn().?;
    const t = &connection.client.transport;
    assert(t.online and t.confirmed);
    assert(t.stats.packets > 0);
    try print("authenticated {s} {s} packets {d} received {d} sent\n", .{
        protocol,
        std.fmt.bytesToHex(actual, .lower),
        t.stats.packets,
        t.stats.sent,
    });
}

pub fn tcp(
    allocator: std.mem.Allocator,
    host: *node.Production,
    action: union(enum) { serve: u16, sync: struct { remote: std.net.Address, target: ?u32 } },
) !void {
    const buffers = try allocator.create(transport.Memory);
    defer allocator.destroy(buffers);
    const result = switch (action) {
        .sync => |spec| try transport.follow(host, buffers, spec.remote, spec.target),
        .serve => |port| try transport.serve(host, buffers, port),
    };
    return progress(result);
}

pub fn ibd_run(
    allocator: std.mem.Allocator,
    host: *node.Production,
    args: *std.process.ArgIterator,
) !void {
    var use_v2 = false;
    var force_discover = false;
    var target: ?u32 = null;
    var peers: [32]std.net.Address = undefined;
    var peer_count: usize = 0;
    var v2_seeds: [32]ibd_v2.Seed = undefined;
    var v2_count: usize = 0;
    for (0..36) |_| {
        const arg = args.next() orelse break;
        if (std.mem.eql(u8, arg, "--v2")) {
            use_v2 = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--discover")) {
            force_discover = true;
            continue;
        }
        if (target == null and peer_count == 0 and v2_count == 0) {
            if (std.fmt.parseUnsigned(u32, arg, 10)) |h| {
                target = if (h == 0) null else h;
                continue;
            } else |_| {}
        }
        if (use_v2 or std.mem.indexOfScalar(u8, arg, '@') != null) {
            use_v2 = true;
            if (v2_count == v2_seeds.len) return error.TooManyPeers;
            v2_seeds[v2_count] = try ibd_v2.parse_seed(arg);
            v2_count += 1;
        } else {
            if (peer_count == peers.len) return error.TooManyPeers;
            peers[peer_count] = try endpoint.parse(arg);
            peer_count += 1;
        }
    }
    if (args.next() != null) return error.InvalidArguments;
    if (use_v2 and peer_count > 0) return error.InvalidArguments;
    const res = if (use_v2)
        try ibd_v2.run(host, v2_seeds[0..v2_count], target, force_discover or v2_count == 0)
    else
        try ibd.run(allocator, host, peers[0..peer_count], target);
    assert(peer_count <= peers.len and v2_count <= v2_seeds.len);
    const label = if (use_v2) "ibd-v2" else "ibd";
    try print(
        "{s} committed {d} bytes {d} ms {d} remote {d} hedges {d} disconnects {d} bans {d}\n",
        .{
            label,
            res.committed,
            res.downloaded_bytes,
            res.elapsed_ms,
            res.best_remote_height,
            res.hedges,
            res.disconnects,
            res.bans,
        },
    );
}

fn progress(result: transport.Stats) !void {
    try print(
        "accepted {d} removed {d} served {d} advertised {d} " ++
            "frames {d} read {d} wrote {d} ms {d}\n",
        .{
            result.accepted,
            result.removed,
            result.served,
            result.remote,
            result.frames,
            result.received,
            result.sent,
            result.elapsed_ms,
        },
    );
}
