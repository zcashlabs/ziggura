//! Single owner, explicit clocks, loopback listeners and explicit numeric upstreams.
//! Once a turn starts, ascending slot indices determine the order of effects.
//! No syscall in the signal handler, no abandoned journal write on SIGTERM.
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const net = @import("socket.zig");
const stream = @import("clients.zig");
const service = @import("../node/root.zig").service;
const archive = @import("../storage/root.zig").tx_archive;
const transparent = @import("../storage/root.zig").transparent;
const utxo = @import("../state/root.zig").utxo_stats;
const clock = @import("tcp.zig");
const node = @import("../node/root.zig").host;
const node_mining = @import("../node/root.zig").mining;
const rpc = @import("../rpc/root.zig").server;
const Allocator = std.mem.Allocator;
const Slots = stream.Slots;
const datagram = @import("datagrams.zig");
const streams = stream.connections + stream.clients;
const max_wait_ms = 25;
const driver = @import("../p2p/root.zig").driver;
const reserve_flags: p.MAP = blk: {
    var flags: p.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(p.MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

comptime {
    assert(reserve_flags.TYPE == .PRIVATE and reserve_flags.ANONYMOUS);
}

const endpoints = @import("../p2p/root.zig").endpoint;
const Peer = @import("../p2p/root.zig").peer_book.Endpoint;
const Seed = struct { id: [32]u8, target: Peer };

pub const Config = struct {
    peer_port: u16 = 0,
    rpc_port: u16 = 0,
    duration_ms: u64 = 0,
    upstream: ?std.net.Address = null,
    seeds: [8]Seed = undefined,
    seed_count: u8 = 0,
    discover: bool = false,
    propagate: bool = false,
    miner_address: ?[]const u8 = null,
    miner_pq_lock: ?[]const u8 = null,
    transparent_index: bool = false,
    spent_index: bool = false,
    index_dir: ?[]const u8 = null,
    index_disk_budget_mb: u64 = 0,

    pub fn parse(args: *std.process.ArgIterator) !Config {
        const peer = args.next() orelse return error.MissingPort;
        const api = args.next() orelse return error.MissingRpcPort;
        var config = Config{
            .peer_port = try std.fmt.parseUnsigned(u16, peer, 10),
            .rpc_port = try std.fmt.parseUnsigned(u16, api, 10),
        };
        if (args.next()) |ms| config.duration_ms = try std.fmt.parseUnsigned(u64, ms, 10);
        if (args.next()) |destination| {
            if (!std.mem.eql(u8, destination, "0")) {
                config.upstream = try endpoints.parse(destination);
            }
        }
        while (args.next()) |arg| {
            if (try config.parse_flag(arg, args)) continue;
            try config.add_seed(arg);
        }
        try config.validate(config.peer_port, config.rpc_port);
        assert(config.peer_port == 0 or config.peer_port != config.rpc_port);
        assert(config.seed_count <= config.seeds.len);
        return config;
    }

    fn parse_flag(self: *Config, arg: []const u8, args: *std.process.ArgIterator) !bool {
        assert(arg.len > 0);
        if (std.mem.eql(u8, arg, "--propagate")) {
            if (self.propagate) return error.DuplicateOption;
            self.propagate = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--discover")) {
            if (self.discover) return error.DuplicateOption;
            self.discover = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--miner-address")) {
            if (self.miner_address != null or self.miner_pq_lock != null) {
                return error.DuplicateOption;
            }
            self.miner_address = args.next() orelse return error.MissingAddress;
            return true;
        }
        if (std.mem.eql(u8, arg, "--miner-pq-lock")) {
            if (self.miner_address != null or self.miner_pq_lock != null) {
                return error.DuplicateOption;
            }
            self.miner_pq_lock = args.next() orelse return error.MissingAddress;
            return true;
        }
        return self.parse_index_flag(arg, args);
    }

    fn parse_index_flag(self: *Config, arg: []const u8, args: *std.process.ArgIterator) !bool {
        assert(arg.len > 0);
        if (std.mem.eql(u8, arg, "--transparent-index")) {
            if (self.transparent_index) return error.DuplicateOption;
            self.transparent_index = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--spent-index")) {
            if (self.spent_index) return error.DuplicateOption;
            self.spent_index = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--index-dir")) {
            if (self.index_dir != null) return error.DuplicateOption;
            self.index_dir = args.next() orelse return error.InvalidArguments;
            return true;
        }
        if (std.mem.eql(u8, arg, "--index-disk-budget-mb")) {
            if (self.index_disk_budget_mb != 0) return error.DuplicateOption;
            const raw = args.next() orelse return error.InvalidArguments;
            const mb = try std.fmt.parseUnsigned(u64, raw, 10);
            if (mb == 0) return error.InvalidArguments;
            self.index_disk_budget_mb = mb;
            return true;
        }
        assert(self.seed_count <= self.seeds.len);
        return false;
    }

    fn add_seed(self: *Config, arg: []const u8) !void {
        if (self.seed_count == self.seeds.len) return error.SeedLimit;
        const split = std.mem.indexOfScalar(u8, arg, '@') orelse return error.InvalidSeed;
        const id = try @import("udp/client.zig").node_id(arg[0..split]);
        const address = endpoints.parse(arg[split + 1 ..]) catch return error.InvalidSeed;
        const target = try endpoints.to_peer(address);
        for (self.seeds[0..self.seed_count]) |known| {
            if (known.target.eql(target)) return error.DuplicateEndpoint;
            if (std.mem.eql(u8, &known.id, &id)) return error.DuplicateIdentity;
        }
        self.seeds[self.seed_count] = .{ .id = id, .target = target };
        self.seed_count += 1;
        assert(self.seed_count <= self.seeds.len);
    }

    fn validate(self: Config, peer: u16, api: u16) !void {
        if (peer != 0 and peer == api) return error.ConflictingPorts;
        if (self.spent_index and !self.transparent_index) return error.InvalidArguments;
        const has_idx_opt = self.index_dir != null or self.index_disk_budget_mb != 0;
        if (has_idx_opt and !self.transparent_index) return error.InvalidArguments;
        if (self.upstream) |address| {
            if (address.eql(net.address(peer)) or address.eql(net.address(api))) {
                return error.SelfConnection;
            }
        }
        assert(self.rpc_port == 0 or api == self.rpc_port);
        assert(self.peer_port == 0 or peer == self.peer_port);
    }
};

var quitting = std.atomic.Value(bool).init(false);
fn stop(signal: i32) callconv(.c) void {
    // Stay async-signal-safe. The main loop finishes the current turn.
    comptime assert(p.SIG.INT != p.SIG.TERM);
    comptime assert(@sizeOf(bool) == 1);
    if (signal == p.SIG.INT or signal == p.SIG.TERM) quitting.store(true, .monotonic);
}

fn cookie_file(dir: std.fs.Dir, auth: *rpc.Cookie, buf: *[64]u8) ![]const u8 {
    var seed: [32]u8 = undefined;
    std.crypto.random.bytes(&seed);
    defer std.crypto.secureZero(u8, &seed);
    auth.init(seed);
    var suffix: [12]u8 = undefined;
    std.crypto.random.bytes(&suffix);
    const path = try std.fmt.bufPrint(buf, ".ziggura-rpc-{s}", .{
        std.fmt.bytesToHex(suffix, .lower),
    });
    const file = try dir.createFile(path, .{ .exclusive = true, .mode = 0o600 });
    errdefer dir.deleteFile(path) catch {};
    defer file.close();
    try file.writeAll(&auth.bytes);
    const info = try file.stat();
    if (info.kind != .file or info.mode & 0o077 != 0) return error.InsecureCookieFile;
    assert(info.size == auth.bytes.len);
    assert(path.len <= buf.len);
    return path;
}

const Loop = struct {
    state: service.Memory,
    owner: service.Production,
    history: archive.Archive,
    utxos: utxo.Stats,
    transparent_idx: transparent.TransparentIndex,
    transparent_store: transparent.FsDirStore,
    transparent_dir: ?std.fs.Dir,
    transparent_map: ?[]align(std.heap.page_size_min) u8,
    slots: Slots,
    udp: datagram.Endpoint,
    timer: std.time.Timer,
    auth: rpc.Cookie,
    sync: std.net.Server,
    rpc_server: std.net.Server,

    fn advance(self: *Loop, duration: u64) !bool {
        const slots = &self.slots;
        const before = self.timer.read() / std.time.ns_per_ms;
        if (duration != 0 and before >= duration) return false;
        slots.connect(.{ .ms = before, .seconds = try clock.seconds() });
        const udp = &self.udp;
        var fds: [streams + 4]net.Poll = undefined;
        slots.interests(fds[0..streams]);
        fds[streams] = net.reader(&self.sync);
        fds[streams + 1] = net.reader(&self.rpc_server);
        fds[streams + 2] = udp.interest();
        fds[streams + 3] = udp.path.interest();
        const limit = if (duration == 0) max_wait_ms else @min(max_wait_ms, duration - before);
        const replay = &self.state.replay;
        const timeout = if (replay.active())
            0
        else
            udp.wait_ms(self.timer.read() / std.time.ns_per_us, limit);
        const count = try p.poll(&fds, @intCast(timeout));
        assert(count <= fds.len);
        if (quitting.load(.monotonic)) return false;
        const us = self.timer.read() / std.time.ns_per_us;
        const now = us / std.time.us_per_ms;
        assert(now >= before);
        if (duration != 0 and now >= duration) return false;
        const when = driver.Clock{ .ms = now, .seconds = try clock.seconds() };
        try udp.accept_path(fds[streams + 3].revents, us);
        try udp.advance(self.owner.host, us, when.seconds, fds[streams + 2].revents);
        try self.owner.requeue_pending(when.seconds);
        try slots.advance(fds[0..streams], when, &self.auth, udp);
        // Accept last so that a newly occupied slot cannot see a stale poll result.
        for (fds[streams..][0..2], 0..) |listener, i| {
            if (listener.revents & (net.fatal | net.hup) != 0) return error.ListenerFailed;
            if (listener.revents & net.input == 0) continue;
            const source = if (i == 0) &self.sync else &self.rpc_server;
            if (try net.accept(source)) |remote| try slots.accept(remote, when, i != 0);
        }
        if (self.owner.host.stopped) return error.RecoveryRequired;
        return true;
    }

    const heads_bytes = utxo.max_heads * @sizeOf(u32);
    const cells_bytes = @as(usize, utxo.max_entries) * @sizeOf(utxo.Entry);
    const utxo_bytes = heads_bytes + cells_bytes;

    fn attach_utxos(self: *Loop, buf: []u8, salt: u64) !void {
        assert(buf.len == utxo_bytes);
        const heads: []u32 = @alignCast(std.mem.bytesAsSlice(u32, buf[0..heads_bytes]));
        const cells: []utxo.Entry = @alignCast(std.mem.bytesAsSlice(
            utxo.Entry,
            buf[heads_bytes..],
        ));
        assert(cells.len == utxo.max_entries);
        try self.utxos.init(heads, cells, salt);
        self.owner.attach_utxos(&self.utxos);
        if (self.utxos.poisoned) {
            std.debug.print("UTXO statistics unavailable for this chain.\n", .{});
        }
    }

    // 512 MiB MAP_NORESERVE I/O scratch: zero RSS until touched, safely covers a full
    // default 4,194,304-event L0 segment (postings + dicts + spents) and 5:1 compaction.
    const transparent_io_bytes: usize = 512 * 1024 * 1024;

    fn open_transparent(self: *Loop, dir: std.fs.Dir, config: Config, salt: u64) !void {
        self.transparent_dir = null;
        self.transparent_map = null;
        if (!config.transparent_index) return;
        const limits = transparent.Limits{
            .enable_spent_index = config.spent_index,
            .enable_compaction = true,
        };
        const arena_bytes = try transparent.needed_bytes(limits);
        const total = std.mem.alignForward(usize, arena_bytes, 8) + transparent_io_bytes;
        const mapped = try p.mmap(
            null,
            total,
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        errdefer p.munmap(mapped);

        const idx_dir = if (config.index_dir) |custom_path|
            try std.fs.cwd().makeOpenPath(custom_path, .{ .iterate = true })
        else
            try dir.makeOpenPath(".ziggura-transparent", .{ .iterate = true });
        errdefer {
            var d = idx_dir;
            d.close();
        }
        const budget = std.math.mul(u64, config.index_disk_budget_mb, 1024 * 1024) catch
            return error.InvalidArguments;
        const backing = try transparent.bind(mapped[0..arena_bytes], limits);
        self.transparent_idx = try transparent.TransparentIndex.init(backing, limits, salt);
        self.transparent_store = transparent.FsDirStore.init(idx_dir, budget);
        self.transparent_dir = idx_dir;
        self.transparent_map = mapped;

        const io_off = std.mem.alignForward(usize, arena_bytes, 8);
        self.owner.attach_transparent(
            &self.transparent_idx,
            &self.transparent_store,
            mapped[io_off..][0..transparent_io_bytes],
        );
        if (self.transparent_idx.status != .ready) {
            std.debug.print("Transparent index unavailable for this chain.\n", .{});
        }
        assert(self.transparent_map != null);
    }

    fn close_transparent(self: *Loop) void {
        if (self.transparent_map == null) return;
        assert(self.transparent_dir != null);
        if (!self.owner.host.stopped) self.owner.flush_transparent();
        self.owner.transparent = null;
        self.owner.transparent_store = null;
        self.owner.transparent_io = &.{};
        self.transparent_store.deinit();
        if (self.transparent_dir) |*d| d.close();
        self.transparent_dir = null;
        if (self.transparent_map) |m| p.munmap(m);
        self.transparent_map = null;
        assert(self.transparent_map == null);
    }

    fn run(self: *Loop, host: *node.Production, dir: std.fs.Dir, config: Config) !void {
        // Reserve virtual address space once. Only bucket heads and the
        // prefix of entries needed by the selected chain are written.
        const bytes = utxo_bytes + try archive.needed_bytes(.{});
        const data = try p.mmap(
            null,
            bytes,
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        defer p.munmap(data);
        const salt = std.crypto.random.int(u64);
        const memory = try archive.bind(data[utxo_bytes..], .{});
        self.history = try archive.Archive.init(memory, salt);
        try self.owner.init_with_history(host, &self.state, salt, &self.history);
        try configure_mining(&self.owner, host.network, config);
        try self.attach_utxos(data[0..utxo_bytes], std.crypto.random.int(u64));
        try self.open_transparent(dir, config, std.crypto.random.int(u64));
        defer self.close_transparent();
        if (!self.owner.indexed) {
            std.debug.print("Transaction index unavailable. Admission is disabled.\n", .{});
        }
        self.sync = try net.listen(config.peer_port);
        defer self.sync.deinit();
        self.rpc_server = try net.listen(config.rpc_port);
        defer self.rpc_server.deinit();
        const udp = &self.udp;
        try udp.init(&self.owner, dir, config.peer_port);
        defer udp.close();
        if (config.discover) try udp.enable_discovery(dir, try clock.seconds());
        if (config.propagate) try udp.enable_propagation();
        for (config.seeds[0..config.seed_count]) |seed| {
            if (seed.target.eql(Peer.loopback_v4(udp.port))) return error.SelfConnection;
            try udp.dial.add_endpoint(seed.target, seed.id);
        }
        const port = self.sync.listen_address.getPort();
        const api = self.rpc_server.listen_address.getPort();
        try config.validate(port, api);
        const slots = &self.slots;
        try slots.init(&self.owner, port, config.upstream, try clock.seconds());
        defer slots.close();
        var cookie_path: [64]u8 = undefined;
        defer self.auth.clear();
        const name = try cookie_file(dir, &self.auth, &cookie_path);
        defer dir.deleteFile(name) catch |err| {
            std.debug.print("Unable to remove cookie {s} ({s})\n", .{ name, @errorName(err) });
        };
        var line: [256]u8 = undefined;
        self.timer = try std.time.Timer.start();
        try std.fs.File.stdout().writeAll(try std.fmt.bufPrint(
            &line,
            "daemon 127.0.0.1 p2p {d} rpc {d} cookie {s} quic {d} {s}\n",
            .{ port, api, name, udp.port, &udp.node_id },
        ));
        assert(port != api);
        while (!quitting.load(.monotonic)) {
            if (!try self.advance(config.duration_ms)) break;
        }
        assert(!host.stopped);
        try std.fs.File.stdout().writeAll(try std.fmt.bufPrint(
            &line,
            "shutdown changes {d} channel_errors {d} mempool {d}\n",
            .{ self.owner.changes, slots.errors, self.owner.pending.pool.count },
        ));
    }
};

fn configure_mining(
    owner: *service.Production,
    network: anytype,
    config: Config,
) !void {
    assert(owner.mining_payout == null);
    if (config.miner_address == null and config.miner_pq_lock == null) return;
    owner.mining_payout = try node_mining.parse_payout(
        network,
        config.miner_address,
        config.miner_pq_lock,
    );
    assert(owner.mining_payout != null);
}

pub fn run(host: *node.Production, dir: std.fs.Dir, config: Config) !void {
    assert(!host.stopped);
    comptime assert(streams <= 32);
    const allocator: Allocator = std.heap.page_allocator;
    const loop = try allocator.create(Loop);
    defer allocator.destroy(loop);
    const action = p.Sigaction{
        .handler = .{ .handler = stop },
        .mask = p.sigemptyset(),
        .flags = 0,
    };
    quitting.store(false, .monotonic);
    var interrupt: p.Sigaction = undefined;
    var term: p.Sigaction = undefined;
    p.sigaction(p.SIG.INT, &action, &interrupt);
    defer p.sigaction(p.SIG.INT, &interrupt, null);
    p.sigaction(p.SIG.TERM, &action, &term);
    defer p.sigaction(p.SIG.TERM, &term, null);
    try loop.run(host, dir, config);
}

test "listeners reject collisions before opening a file or socket" {
    const config = Config{ .upstream = net.address(402) };
    const alt = Config{ .upstream = try endpoints.parse("127.0.0.2:402") };
    const v6 = Config{ .upstream = try endpoints.parse("[::1]:402") };
    try alt.validate(402, 0);
    try v6.validate(0, 402);
    try config.validate(0, 0);
    try config.validate(400, 401);
    try std.testing.expectError(error.SelfConnection, config.validate(400, 402));
    try std.testing.expectError(error.SelfConnection, config.validate(402, 0));
    try std.testing.expectError(error.ConflictingPorts, config.validate(403, 403));
}
