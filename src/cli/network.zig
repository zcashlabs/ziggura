//! Acquire connection buffers only for the selected network operation.
const std = @import("std");
const assert = std.debug.assert;
const node = @import("../node/root.zig").host;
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
