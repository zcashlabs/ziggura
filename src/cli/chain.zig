//! Validate node command options before attaching to a persistent chain.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const node = @import("../node/root.zig").host;
const batch = @import("../state/root.zig").verify_batch;
const transport = @import("../daemon/root.zig").tcp;
const udp = @import("../daemon/root.zig").udp;
const endpoint = @import("../p2p/root.zig").endpoint;
const daemon = @import("../daemon/root.zig").server;
const udp_serve = @import("../daemon/root.zig").udp_serve;
const print = @import("io.zig").print;
const read_into = @import("io.zig").read_into;
const group_limit = @import("io.zig").group_limit;
const session = @import("session.zig");
const diagnostics = @import("diagnostics.zig");
const production = @import("generation.zig");
const networking = @import("network.zig");

pub const Operation = enum {
    init,
    status,
    verify,
    import,
    load,
    dump,
    sync,
    ibd,
    serve,
    mine,
    fill,
    quic,
    listen,
    daemon,
    fingerprint,
    compare,
};
const Params = struct {
    port: u16 = 0,
    remote: ?std.net.Address = null,
    target: ?u32 = null,
    id: ?[32]u8 = null,
    connections: u16 = 1,
    listener: daemon.Config = .{},
    other: ?[]const u8 = null,
};

fn options(op: Operation, args: *std.process.ArgIterator) !Params {
    if (op == .import or op == .mine or op == .load or op == .dump or op == .fill or op == .ibd) {
        return .{};
    }
    if (op == .daemon) return .{ .listener = try daemon.Config.parse(args) };
    var params = Params{};
    if (op == .compare) params.other = args.next() orelse return error.MissingPath;
    if (op == .serve or op == .listen) {
        const port = args.next() orelse return error.MissingPort;
        params.port = try std.fmt.parseUnsigned(u16, port, 10);
    }
    if (op == .sync or op == .quic) {
        params.remote = try endpoint.parse(args.next() orelse return error.MissingPort);
    }
    if (op == .quic) params.id = try udp.node_id(args.next() orelse return error.MissingNodeId);
    if (op == .listen) {
        if (args.next()) |count| params.connections = try std.fmt.parseUnsigned(u16, count, 10);
    }
    if (op == .sync or op == .quic) {
        if (args.next()) |height| params.target = try std.fmt.parseUnsigned(u32, height, 10);
    }
    if (args.next() != null) return error.InvalidArguments;
    assert((op == .sync or op == .quic) == (params.remote != null));
    assert(params.target == null or op == .sync or op == .quic);
    return params;
}

pub fn run(
    allocator: std.mem.Allocator,
    op: Operation,
    args: *std.process.ArgIterator,
    requested: ?u32,
    fast_sync: bool,
) !void {
    const name = args.next() orelse return error.MissingNetwork;
    const modern = std.mem.eql(u8, name, "modern");
    const network = if (modern)
        rules.Network.regtest
    else
        std.meta.stringToEnum(rules.Network, name) orelse return error.Network;
    const path = args.next() orelse return error.MissingPath;
    const params = try options(op, args);
    const auto = network != .regtest and op != .init;
    const count = requested orelse if (auto) session.default_workers() else 1;
    var pool: batch.Pool = undefined;
    const workers = try session.start_workers(&pool, allocator, count);
    defer if (workers) |p| p.deinit();
    var host: node.Production = undefined;
    var files = try session.attach_configured(
        &host,
        path,
        op == .init,
        network,
        modern,
        workers,
        .{ .fast_sync = fast_sync, .checkpoint = op != .verify },
    );
    defer files.close();
    const dir = files.dir;
    switch (op) {
        .init => try std.posix.fsync(dir.fd),
        .status => {},
        .verify => try diagnostics.verify(allocator, &host),
        .fingerprint => try diagnostics.fingerprint(allocator, &host),
        .compare => try diagnostics.compare(allocator, &host, params.other.?),
        .daemon => try daemon.run(&host, dir, params.listener),
        .import => try import_files(&host, args),
        .load, .dump => try handle_archive(&host, op, args),
        .mine, .fill => try production.mine(allocator, &host, args, op == .fill),
        .sync => try networking.tcp(allocator, &host, .{
            .sync = .{ .remote = params.remote.?, .target = params.target },
        }),
        .ibd => try networking.ibd_run(allocator, &host, args),
        .serve => try networking.tcp(allocator, &host, .{ .serve = params.port }),
        .listen => {
            const s = try udp_serve.serve(&host, params.port, params.connections);
            try print("p2p-v2/5 served {d} headers {d} read {d} wrote {d}\n", .{
                s.blocks_served, s.headers_served, s.bytes_read, s.bytes_written,
            });
        },
        .quic => {
            const s = try udp.follow(&host, params.remote.?, params.id.?, params.target);
            try print("p2p-v2/5 accepted {d} removed {d} headers {d} read {d} wrote {d}\n", .{
                s.blocks_accepted, s.removed, s.headers_received, s.bytes_read, s.bytes_written,
            });
        },
    }
    assert(host.head.chain.height == host.catalog.height);
    try print("{s} height {d} hash {s} records {d} entries {d} bytes {d}\n", .{
        name,
        host.catalog.height,
        &c.display(host.catalog.tip()),
        host.log.record_count(),
        host.index.live,
        host.log.committed_tail(),
    });
}

fn handle_archive(host: *node.Production, op: Operation, args: *std.process.ArgIterator) !void {
    const archive = @import("../node/root.zig").archive;
    const path = args.next() orelse return error.MissingPath;
    const first = if (args.next()) |arg| try std.fmt.parseUnsigned(u32, arg, 10) else 1;
    const limit = if (op == .load) try group_limit(args) else 1;
    if (args.next() != null) return error.InvalidArguments;
    assert(op == .load or op == .dump);
    const info = if (op == .load)
        try archive.load_grouped(host, path, first, try transport.seconds(), limit)
    else
        try archive.dump(host, path, first);
    const summary = &info.summary;
    assert(info.last <= host.catalog.height);
    assert(summary.records == info.last - info.first + 1);
    try print("{s} heights {d}..{d} reused {d} records {d} bytes {d} sha256 {x}\n", .{
        @tagName(op),    info.first,    info.last,       info.reused,
        summary.records, summary.bytes, &summary.sha256,
    });
}

fn import_files(host: *node.Production, args: *std.process.ArgIterator) !void {
    const start = host.catalog.height;
    for (0..host.catalog.entries.len) |_| {
        const path = args.next() orelse break;
        const bytes = try read_into(path, &host.memory.scratch);
        _ = try host.accept(bytes, try transport.seconds());
    } else return error.CatalogFull;
    if (start == host.catalog.height) return error.MissingPath;
    assert(start < host.catalog.height);
    assert(host.catalog.height < host.catalog.entries.len);
}
