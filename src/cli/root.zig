//! The process boundary owns OS resources. Core state transitions cannot read the clock.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const headers = @import("../consensus/root.zig").headers;
const reference = @import("../audit/root.zig").reference;
const node = @import("../node/root.zig").host;
const batch = @import("../state/root.zig").verify_batch;
const audit = @import("../audit/root.zig").replay;
const sim = @import("../sim/root.zig").network;
const model = @import("../sim/root.zig").coins;
const cuts = @import("../sim/root.zig").powercut;
const regtest = @import("../node/root.zig").regtest;
const journal = @import("../storage/root.zig").journal;
const transport = @import("../daemon/root.zig").tcp;
const udp = @import("../daemon/root.zig").udp;
const endpoint = @import("../p2p/root.zig").endpoint;
const daemon = @import("../daemon/root.zig").server;
const udp_serve = @import("../daemon/root.zig").udp_serve;

const help =
    \\zakura-zig 0.1.0-dev    local research node
    \\
    \\  --workers N COMMAND ...          verify blocks with 1..8 workers (node or audit)
    \\  replay [fixtures/nu7.zref]       check the fixed 401-block recording
    \\  audit [fixtures/nu7.zref]        execute 286 blocks from a partial recorded parent
    \\  inspect NETWORK HEIGHT PATH      inspect a raw block and proof of work
    \\
    \\  handshake PEER NODE_ID           verify a p2p-v2/5 peer over QUIC
    \\  propagate SEED [CASES]            test discovery, relay and propagation together
    \\  swarm SEED [CASES]                exercise simultaneous QUIC clients and faults
    \\  chaos SEED [CASES [strict]]       exercise authenticated QUIC with packet faults
    \\  verify NETWORK LOG               check journal, catalog, coins, notes and balances
    \\  compare NETWORK LOG OTHER         locate the first divergent block and keys
    \\  fingerprint NETWORK LOG           hash logical state after complete recovery
    \\  proptest SEED [CASES [MODEL]]    core, headers, pool, v7, forks, bp, groups, utxos, all
    \\  simulate SEED [CASES]            replay selected network and crash cases
    \\  powercut SEED [STEPS]            test reordered, short and failed disk operations
    \\  daemon NETWORK LOG PORT RPC_PORT [DURATION_MS [TCP_PEER [QUIC_ID@PEER ...]]]
    \\    options after TCP_PEER          --discover and --propagate (modern only for BPv1)
    \\  init NETWORK LOG                 create a new chain at genesis
    \\  status NETWORK LOG               reopen and verify the selected chain
    \\  import NETWORK LOG BLOCK...      verify and commit from raw block files
    \\  load NETWORK LOG STREAM [FIRST [GROUP]]  verify framed blocks starting at 1
    \\  dump NETWORK LOG STREAM [FIRST]  save a new archive starting at 1
    \\  sync NETWORK LOG PEER [HEIGHT]   follow an explicit TCP peer
    \\  quic NETWORK LOG PEER ID [HEIGHT]  follow a pinned QUIC peer
    \\  listen NETWORK LOG PORT [COUNT]  serve sequential authenticated QUIC peers
    \\  serve NETWORK LOG PORT           serve one loopback peer (0 selects a port)
    \\  fill regtest LOG COUNT SEED [GROUP]  build a private scale test, up to 1,048,576
    \\  mine regtest LOG COUNT SEED      append reproducible private blocks and print hex
    \\
    \\NETWORK is mainnet, testnet, regtest or modern (Regtest NU7 at 1, NU8 at 25).
    \\GROUP commits 1..160 verified blocks together on disk. Default is 1.
    \\PEER is a loopback port, IPv4:port or [IPv6]:port. Listeners stay on loopback.
    \\This experimental build may reject valid blocks. Do not use for funds.
    \\
;

fn print(comptime fmt: []const u8, args: anytype) !void {
    var buffer: [2048]u8 = undefined;
    const message = try std.fmt.bufPrint(&buffer, fmt, args);
    assert(message.len <= buffer.len);
    assert(message.len > 0);
    try std.fs.File.stdout().writeAll(message);
}

pub fn main() void {
    dispatch() catch |err| {
        std.debug.print("zakura-zig: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn dispatch() !void {
    var args = std.process.args();
    defer args.deinit();
    if (!args.skip()) return error.InvalidArguments;
    var operation = args.next() orelse return std.fs.File.stdout().writeAll(help);
    var pool: batch.Pool = undefined;
    var workers: ?*batch.Pool = null;
    defer if (workers) |p| p.deinit();
    if (std.mem.eql(u8, operation, "--workers")) {
        const value = args.next() orelse return error.InvalidWorkerCount;
        const count = std.fmt.parseUnsigned(u32, value, 10) catch return error.InvalidWorkerCount;
        operation = args.next() orelse return error.InvalidArguments;
        if (std.meta.stringToEnum(Operation, operation) == null and
            !std.mem.eql(u8, operation, "audit")) return error.InvalidArguments;
        if (count != 1) {
            try pool.init(std.heap.page_allocator, count);
            workers = &pool;
        }
    }
    if (std.mem.eql(u8, operation, "--help") or std.mem.eql(u8, operation, "-h")) {
        if (args.next() != null) return error.InvalidArguments;
        return std.fs.File.stdout().writeAll(help);
    }
    const full = std.mem.eql(u8, operation, "audit");
    if (full or std.mem.eql(u8, operation, "replay")) {
        const path = args.next() orelse "fixtures/nu7.zref";
        if (args.next() != null) return error.InvalidArguments;
        if (full) return differential(path, workers);
        return replay(path);
    }
    if (std.mem.eql(u8, operation, "inspect")) {
        const net = args.next() orelse return error.MissingNetwork;
        const network = std.meta.stringToEnum(rules.Network, net) orelse return error.Network;
        const value = args.next() orelse return error.MissingHeight;
        const height = try std.fmt.parseUnsigned(u32, value, 10);
        const path = args.next() orelse return error.MissingPath;
        if (args.next() != null) return error.InvalidArguments;
        return inspect(network, height, path);
    }
    if (std.mem.eql(u8, operation, "proptest")) return proptest(&args);
    if (std.mem.eql(u8, operation, "propagate")) return propagate(&args);
    if (std.mem.eql(u8, operation, "swarm")) return swarm(&args);
    if (std.mem.eql(u8, operation, "chaos")) return chaos(&args);
    if (std.mem.eql(u8, operation, "simulate")) return simulation(&args);
    if (std.mem.eql(u8, operation, "powercut")) return powercut(&args);
    if (std.mem.eql(u8, operation, "handshake")) return handshake(&args);
    const mode = std.meta.stringToEnum(Operation, operation) orelse return error.InvalidArguments;
    return run_node(mode, &args, workers);
}

fn handshake(args: *std.process.ArgIterator) !void {
    const remote = try endpoint.parse(args.next() orelse return error.MissingPort);
    const id = try udp.node_id(args.next() orelse return error.MissingNodeId);
    if (args.next() != null) return error.InvalidArguments;
    const allocator = std.heap.page_allocator;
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

fn read_into(path: []const u8, buffer: []u8) ![]const u8 {
    assert(buffer.len > 0);
    assert(buffer.len <= reference.file_size);
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    if ((try file.stat()).kind != .file) return error.NotRegularFile;
    const size = try file.readAll(buffer);
    var tail: [1]u8 = undefined;
    if (try file.read(&tail) != 0) return error.InputTooLarge;
    assert(size <= buffer.len);
    return buffer[0..size];
}

fn replay(path: []const u8) !void {
    const allocator = std.heap.page_allocator;
    const buffer = try allocator.alloc(u8, reference.file_size);
    defer allocator.free(buffer);
    const recording = try read_into(path, buffer);
    const stats = try reference.run(recording);
    assert(stats.blocks == reference.count);
    assert(stats.transactions >= stats.blocks);
    try print(
        "Checked {d} blocks and {d} transactions, heights {d} to {d}.\n" ++
            "Equihash, proof of work, txid trees and authorization roots matched.\n" ++
            "Contextual header checks {d}. History matches {d} using recorded note roots.\n" ++
            "Structural replay only. Shielded proofs and spends are outside this check.\n" ++
            "Last block {s}\n",
        .{
            stats.blocks,             stats.transactions,    reference.first,       reference.last,
            stats.contextual_headers, stats.history_matches, &c.display(stats.tip),
        },
    );
}

fn inspect(network: rules.Network, height: u32, path: []const u8) !void {
    const allocator = std.heap.page_allocator;
    const buffer = try allocator.alloc(u8, c.max_block);
    defer allocator.free(buffer);
    const bytes = try read_into(path, buffer);
    const parsed = try block.Parsed.parse(bytes, network);
    const report = try block.inspect(bytes, .{ .height = height, .network = network });
    _ = try headers.check_pow(network, &parsed.header);
    assert(parsed.count > 0);
    assert(report.inputs > 0);
    try print(
        "{s} height {d}    {s}\n" ++
            "{d} transactions, {d} transparent inputs, {d} transparent outputs.\n" ++
            "Structure checked. No contextual authorization or publication.\n",
        .{
            @tagName(network), height,        &c.display(parsed.header.hash),
            parsed.count,      report.inputs, report.outputs,
        },
    );
}

const Operation = enum {
    init,
    status,
    verify,
    import,
    load,
    dump,
    sync,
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
    if (op == .import or op == .mine or op == .load or op == .dump or op == .fill) return .{};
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

fn open_log(op: Operation, dir: std.fs.Dir, base: []const u8) !std.fs.File {
    const file = if (op == .init)
        try dir.createFile(base, .{
            .exclusive = true,
            .read = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .mode = 0o600,
        })
    else
        try dir.openFile(base, .{
            .mode = .read_write,
            .lock = .exclusive,
            .lock_nonblocking = true,
        });
    errdefer file.close();
    const info = try file.stat();
    if (info.kind != .file) return error.NotRegularFile;
    if (op != .init and info.size == 0) return error.EmptyJournal;
    assert(info.kind == .file);
    assert(op != .init or info.size == 0);
    return file;
}

const OpenFiles = struct {
    dir: std.fs.Dir,
    file: std.fs.File,
    storage: @import("../node/root.zig").storage.Storage,

    fn close(self: *OpenFiles) void {
        assert(self.dir.fd != self.file.handle);
        assert(self.storage.mapping.len != 0);
        self.storage.close();
        self.file.close();
        self.dir.close();
    }
};

fn attach(
    host: *node.Production,
    path: []const u8,
    op: Operation,
    network: rules.Network,
    modern: bool,
    workers: ?*batch.Pool,
) !OpenFiles {
    var dir = try std.fs.cwd().openDir(std.fs.path.dirname(path) orelse ".", .{ .iterate = true });
    errdefer dir.close();
    const base = std.fs.path.basename(path);
    const file = try open_log(op, dir, base);
    errdefer file.close();
    const storage = try @import("../node/root.zig").storage.Storage.open(file);
    errdefer storage.close();
    var id: journal.JournalId = undefined;
    std.crypto.random.bytes(&id);
    try host.open_with_workers(
        storage.memory,
        journal.FileStore.init(file),
        network,
        id,
        try transport.seconds(),
        modern,
        storage.mapping,
        workers,
    );
    assert(!host.stopped);
    assert(host.network == network and host.modern == modern);
    return .{ .dir = dir, .file = file, .storage = storage };
}

fn run_node(op: Operation, args: *std.process.ArgIterator, workers: ?*batch.Pool) !void {
    const name = args.next() orelse return error.MissingNetwork;
    const modern = std.mem.eql(u8, name, "modern");
    const network = if (modern)
        rules.Network.regtest
    else
        std.meta.stringToEnum(rules.Network, name) orelse return error.Network;
    const path = args.next() orelse return error.MissingPath;
    const params = try options(op, args);
    const allocator = std.heap.page_allocator;
    const buffers = try allocator.create(transport.Memory);
    defer allocator.destroy(buffers);
    var host: node.Production = undefined;
    var files = try attach(&host, path, op, network, modern, workers);
    defer files.close();
    const dir = files.dir;
    switch (op) {
        .init => try std.posix.fsync(dir.fd),
        .status => {},
        .verify => try verify(&host),
        .fingerprint => try fingerprint(&host),
        .compare => try compare(&host, params.other.?),
        .daemon => try daemon.run(&host, dir, params.listener),
        .import => try import_files(&host, args),
        .load, .dump => try handle_archive(&host, op, args),
        .mine, .fill => try mine(&host, args, op == .fill),
        .sync => try progress(try transport.follow(&host, buffers, params.remote.?, params.target)),
        .serve => try progress(try transport.serve(&host, buffers, params.port)),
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

fn differential(path: []const u8, workers: ?*batch.Pool) !void {
    const allocator = std.heap.page_allocator;
    const memory = try allocator.create(audit.Memory);
    defer allocator.destroy(memory);
    const buffer = try allocator.alloc(u8, reference.file_size);
    defer allocator.free(buffer);
    const bytes = try read_into(path, buffer);
    const stats = audit.run_with_workers(bytes, memory, workers) catch |err| {
        std.debug.print("Stopped at height {d} before publication.\n", .{memory.height});
        return err;
    };
    assert(stats.blocks == 286);
    assert(stats.transactions >= stats.blocks);
    try print(
        "Matched {d} blocks, {d} transactions, {d} transparent spends, {d} zatoshis in fees.\n" ++
            "Checked {d} Groth16 proofs, {d} Halo 2 proofs and {d} shielded signatures.\n" ++
            "Mempool admitted and confirmed {d}, fee policy declined {d}.\n" ++
            "Rejected {d} modified authorizations at the expected checks.\n" ++
            "Staged {d} nullifiers. Matched every final note root and pool balance.\n" ++
            "Assumes the supplied coins, anchors, balances and note frontiers.\n" ++
            "Nullifiers before the recording are outside this check.\n" ++
            "Last block {s}\n",
        .{
            stats.blocks,
            stats.transactions,
            stats.inputs,
            stats.fees,
            stats.proofs,
            stats.bundles,
            stats.signatures,
            stats.admitted,
            stats.policy_rejected,
            stats.rejected,
            stats.nullifiers,
            &c.display(stats.tip),
        },
    );
}

fn simulation(args: *std.process.ArgIterator) !void {
    const start = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, start, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "1", 10);
    if (args.next() != null) return error.InvalidArguments;
    if (count < 1 or count > sim.max_cases) return error.InvalidCaseCount;
    const allocator = std.heap.page_allocator;
    const lab = try allocator.create(sim.Lab);
    defer allocator.destroy(lab);
    const report = lab.run(seed, count) catch |err| {
        std.debug.print("Replay failing case with simulate {d} 1 ({s})\n", .{
            lab.current, @tagName(lab.fault),
        });
        return err;
    };
    const changes = try model.run(seed, 4096);
    assert(report.cases == count);
    assert(report.restarts >= report.cases);
    try print(
        "Seed {d} cases {d} blocks {d} injected failures {d} restarts {d}\n" ++
            "Checked {d} frames in {d} fragments. Transcript {s}\n" ++
            "Index model published {d} rejected {d} reversed {d}. Digest {s}\n",
        .{
            seed,
            count,
            report.blocks,
            report.rejected,
            report.restarts,
            report.frames,
            report.fragments,
            &c.display(report.digest),
            changes.published,
            changes.rejected,
            changes.reversed,
            &c.display(changes.digest),
        },
    );
}

fn group_limit(args: *std.process.ArgIterator) !u32 {
    const raw = args.next() orelse return 1;
    const n = std.fmt.parseUnsigned(u32, raw, 10) catch return error.InvalidGroupSize;
    if (n == 0 or n > journal.replacement_max) return error.InvalidGroupSize;
    assert(n >= 1);
    assert(n <= journal.replacement_max);
    return n;
}

const Generated = struct {
    random: @import("../common/root.zig").seed.Random,
    assembly: *regtest.Workspace,
    last_len: u32 = 0,

    pub fn next(
        self: *Generated,
        parent: *const @import("../state/root.zig").ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        const params = regtest.Params{ .tag = self.random.next(), .nonce = self.random.next() };
        const out = scratch[0..512];
        const raw = if (parent.modern)
            try regtest.modern_candidate(parent, params, self.assembly, out)
        else
            try regtest.candidate(parent, params, out);
        assert(raw.ptr == out.ptr);
        assert(raw.len > 0 and raw.len <= out.len);
        self.last_len = @intCast(raw.len);
        return raw;
    }
};

fn mine(host: *node.Production, args: *std.process.ArgIterator, quiet: bool) !void {
    if (host.network != .regtest) return error.PrivateNetworkOnly;
    const blocks = args.next() orelse return error.MissingCount;
    const start = args.next() orelse return error.MissingSeed;
    const limit = if (quiet) try group_limit(args) else 1;
    if (args.next() != null) return error.InvalidArguments;
    const count = try std.fmt.parseUnsigned(u32, blocks, 10);
    const max: u32 = if (quiet) 1 << 20 else 4096;
    if (count < 1 or count > max) return error.BadStepCount;
    if (count >= host.catalog.entries.len - host.catalog.height) return error.CatalogFull;
    const seed = try std.fmt.parseUnsigned(u64, start, 0);
    const before = host.catalog.height;
    const now = try transport.seconds();
    const allocation = std.heap.page_allocator;
    const assembly = try allocation.create(regtest.Workspace);
    defer allocation.destroy(assembly);
    var source = Generated{ .random = .{ .state = seed }, .assembly = assembly };
    var done: u32 = 0;
    for (0..count) |_| {
        const n = @min(limit, count - done);
        const accepted = try host.append_offline(&source, n, now);
        assert(accepted == n);
        done += accepted;
        if (quiet) {
            if (host.catalog.height % 32768 < n) {
                try print("height {d} occupied {d} slots {d}\n", .{
                    host.catalog.height, host.index.live, host.index.table.len,
                });
            }
        } else {
            assert(n == 1);
            const bytes = host.memory.scratch[0..source.last_len];
            try print("mined {d} {s} {x}\n", .{
                host.catalog.height, &c.display(host.catalog.tip()), bytes,
            });
        }
        if (done == count) break;
    }
    assert(host.catalog.height == before + count);
}

fn powercut(args: *std.process.ArgIterator) !void {
    const start = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, start, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "256", 10);
    if (args.next() != null) return error.InvalidArguments;
    const stats = try cuts.run(seed, count);
    assert(stats.steps == count);
    assert(stats.final_height <= 6);
    try print(
        "Seed {d} steps {d} faults {d} restarts {d} rollbacks {d} short I/O steps {d}\n" ++
            "Reordered crashes {d}, dropped writes {d}, recovered tails {d}. Digest {s}\n",
        .{
            seed,
            stats.steps,
            stats.faults_injected,
            stats.restarts,
            stats.rollbacks,
            stats.short_io_steps,
            stats.reordered_crashes,
            stats.drop_crashes,
            stats.recovered_tail_events,
            &c.display(stats.digest),
        },
    );
}

fn verify(host: *node.Production) !void {
    const stats = try @import("../node/root.zig").invariants.check(host);
    assert(stats.height == host.head.chain.height);
    assert(stats.live_entries == host.index.live);
    try print(
        "Checked {d} blocks, {d} live entries, {d} tombstones\n" ++
            "Coins {d} PQ {d} total {d} zatoshis\n" ++
            "Notes Sprout {d} Sapling {d} Orchard {d} Ironwood {d}\n" ++
            "Nullifiers {d} Sprout {d} anchors {d} Sprout {d} history leaves {d}\n",
        .{
            stats.catalog_blocks,
            stats.live_entries,
            stats.tombstones,
            stats.coins,
            stats.pq_coins,
            stats.transparent_coin_sum,
            stats.note_counts[0],
            stats.note_counts[1],
            stats.note_counts[2],
            stats.note_counts[3],
            stats.nullifiers,
            stats.sprout_nullifiers,
            stats.anchors,
            stats.sprout_anchors,
            stats.history_leaves,
        },
    );
    try fingerprint(host);
}

fn fingerprint(host: *node.Production) !void {
    const digest = @import("../node/root.zig").digest;
    const allocator = std.heap.page_allocator;
    const storage = try allocator.alloc(u32, digest.required_storage(host));
    defer allocator.free(storage);
    const stamp = host.index.stamp;
    const result = try digest.compute(host, storage);
    try print("state {x}\n", .{result});
    assert(host.index.stamp.same(stamp));
    assert(!host.stopped);
}

fn compare(left: *node.Production, path: []const u8) !void {
    const diff = @import("../node/root.zig").compare;
    var right: node.Production = undefined;
    const work = &left.memory.work;
    var files = try attach(&right, path, .compare, left.network, left.modern, work.workers);
    defer files.close();
    const allocator = std.heap.page_allocator;
    const a = try allocator.alloc(u32, diff.required_workspace(left));
    defer allocator.free(a);
    const b = try allocator.alloc(u32, diff.required_workspace(&right));
    defer allocator.free(b);
    const r = try diff.compare(left, &right, a, b);
    assert(left.network == right.network and left.modern == right.modern);
    assert(r.left_height == left.catalog.height and r.right_height == right.catalog.height);
    if (r.equal) {
        try print("Equal state at height {d} digest {x}\n", .{ r.left_height, &r.left_digest });
        return;
    }
    try print("Left {d} {x}\nRight {d} {x}\n", .{
        r.left_height, &r.left_digest, r.right_height, &r.right_digest,
    });
    if (r.first_block_divergence) |first| {
        try print("First differing height {d}\n", .{first.height});
        if (first.left_hash) |id| try print("Left block {s}\n", .{&c.display(id)});
        if (first.right_hash) |id| try print("Right block {s}\n", .{&c.display(id)});
    }
    try print("Missing on left {d} right {d}. Changed coins {d} anchors {d} nullifiers {d}\n", .{
        r.missing_in_left,    r.missing_in_right, r.changed_coins, r.changed_anchors,
        r.changed_nullifiers,
    });
    if (r.first_key_diff) |key| {
        try print("First key {x} {s}\n", .{ &key.key, @tagName(key.kind) });
    }
    for (r.balances.left_balances, r.balances.right_balances, 0..) |x, y, i| {
        if (x != y) try print("Pool {d} left {d} right {d}\n", .{ i, x, y });
    }
    try print("History differs {}. Note tree mask {d}. Balance mask {d}\n", .{
        r.history_differs, r.note_trees_diff_mask, r.balances.mask,
    });
    return error.StateMismatch;
}

fn chaos(args: *std.process.ArgIterator) !void {
    const value = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, value, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "32", 10);
    const strict = if (args.next()) |arg| blk: {
        if (!std.mem.eql(u8, arg, "strict")) return error.InvalidArguments;
        break :blk true;
    } else false;
    if (args.next() != null) return error.InvalidArguments;
    var lab = try @import("../sim/root.zig").quic.Lab.init(std.heap.page_allocator);
    defer lab.deinit();
    lab.strict = strict;
    const s = lab.run(seed, count) catch |err| {
        if (lab.last_failure) |f| {
            std.debug.print(
                "Failure at seed {d}, profile {s}, after {d} us, height {d}/{d}\n",
                .{ f.case_seed, @tagName(f.profile), f.now_us, f.follower_height, f.target_height },
            );
            std.debug.print(
                "Client and server phases {s}/{s}, sent {d}/{d}, probes {d}/{d}, PTO {d}/{d} us\n",
                .{
                    @tagName(f.client_link_phase),
                    @tagName(f.server_link_phase),
                    f.client_stats.sent,
                    f.server_stats.sent,
                    f.client_stats.probes,
                    f.server_stats.probes,
                    f.client_pto,
                    f.server_pto,
                },
            );
        }
        return err;
    };
    assert(s.cases == count);
    assert(s.seed == seed);
    try print(
        "QUIC seed {d} cases {d} handshakes {d} blocks {d} restarts {d}\n" ++
            "Cases retried {d}, reconnects {d}, previously committed blocks {d}\n" ++
            "Packets {d} dropped {d} duplicated {d} corrupt {d} reordered {d} old {d}\n" ++
            "Digest {x}\n",
        .{
            seed,
            count,
            s.handshakes,
            s.blocks,
            s.restarts,
            s.retried_cases,
            s.reconnects,
            s.resumed_blocks,
            s.packets,
            s.dropped,
            s.duplicated,
            s.corrupted,
            s.reordered,
            s.old_injected,
            s.digest,
        },
    );
}

fn proptest(args: *std.process.ArgIterator) !void {
    const value = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, value, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "256", 10);
    const suite_name = args.next() orelse "core";
    if (args.next() != null) return error.InvalidArguments;
    const all = std.mem.eql(u8, suite_name, "all");
    inline for (.{
        .{ "core", @import("../sim/root.zig").property },
        .{ "headers", @import("../sim/root.zig").header_model },
        .{ "pool", @import("../sim/root.zig").txpool_model },
        .{ "v7", @import("../sim/root.zig").v7_model },
        .{ "forks", @import("../sim/root.zig").fork_model },
        .{ "bp", @import("../sim/root.zig").bp_model },
        .{ "groups", @import("../sim/root.zig").group_model },
        .{ "utxos", @import("../sim/root.zig").utxo_model },
    }) |entry| {
        if (all or std.mem.eql(u8, suite_name, entry[0])) {
            try check_model(entry[1], entry[0], seed, count);
            if (!all) return;
        }
    }
    if (!all) return error.UnknownModel;
    assert(suite_name.len == 3);
    assert(count > 0);
}

fn check_model(comptime property: type, comptime name: []const u8, seed: u64, count: u32) !void {
    var fail = property.Failure{};
    const s = property.run(std.heap.page_allocator, seed, count, &fail) catch |err| {
        if (err == error.PropertyFailed) {
            std.debug.print("Replay with proptest {d} 1 {s}\n", .{ fail.seed, name });
            const suite = if (@hasField(property.Failure, "suite")) @tagName(fail.suite) else name;
            std.debug.print("{s} failed {s} in {d} steps", .{
                suite, @tagName(fail.class), fail.steps,
            });
            if (@hasField(property.Failure, "minimized")) {
                std.debug.print(", shrank to {d} steps in {d} rounds", .{
                    fail.minimized, fail.shrink_rounds,
                });
            }
            std.debug.print("\n{s}\n", .{fail.text()});
        }
        return err;
    };
    assert(s.seed == seed);
    assert(s.cases == count);
    if (!std.mem.eql(u8, name, "core")) try print("Model {s}\n", .{name});
    try print("Properties seed {d} cases {d} steps {d}\nDigest {x}\n", .{
        s.seed, s.cases, s.steps, s.digest,
    });
}

fn swarm(args: *std.process.ArgIterator) !void {
    const value = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, value, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "32", 10);
    if (args.next() != null) return error.InvalidArguments;
    var lab = try @import("../sim/root.zig").quic.Swarm.init(std.heap.page_allocator);
    defer lab.deinit();
    const s = lab.run(seed, count) catch |err| {
        if (lab.last_failure) |f| {
            std.debug.print("Replay with swarm {d} 1\n", .{f.case_seed});
            std.debug.print("{s} at {d} us, peer heights {any}, target {d}, reconnects {any}\n", .{
                @tagName(f.profile), f.now_us, f.peer_heights, f.target_height, f.peer_reconnects,
            });
        }
        return err;
    };
    assert(s.seed == seed);
    assert(s.cases == count);
    try print("Swarm seed {d} cases {d} peers {d} blocks {d} restarts {d}\n", .{
        s.seed, s.cases, s.peers_synced, s.blocks, s.restarts,
    });
    try print("Reconnects {d} resumed blocks {d} faulty peers {d} expired {d}\n", .{
        s.reconnects, s.resumed_blocks, s.faulty_isolated, s.stalled_expired,
    });
    try print("Hub clean closes {d} late closes {d} expired slots {d}\n", .{
        s.hub_clean_closes, s.late_closes, s.hub_expired,
    });
    try print("Packets {d} dropped {d} duplicates {d} corrupt {d} reordered {d}\nDigest {x}\n", .{
        s.packets, s.dropped, s.duplicated, s.corrupted, s.reordered, s.digest,
    });
}

fn propagate(args: *std.process.ArgIterator) !void {
    const lab = @import("../sim/root.zig").propagation;
    const value = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, value, 0);
    const count = try std.fmt.parseUnsigned(u32, args.next() orelse "32", 10);
    if (args.next() != null) return error.InvalidArguments;
    if (count == 0 or count > lab.max_cases) return error.InvalidCaseCount;
    const runner = try lab.Runner.create(std.heap.page_allocator);
    defer runner.destroy(std.heap.page_allocator);
    const s = runner.run_cases(seed, count) catch |err| {
        if (runner.failing_seed()) |failed| {
            std.debug.print("Replay with propagate {d} 1\n", .{failed});
        }
        return err;
    };
    const r = &s.receipts;
    const net = &s.network;
    assert(s.seed == seed and s.cases == count);
    assert(s.blocks >= @as(u64, count) * lab.blocks_per_case);
    assert(s.accepted == s.blocks and s.accepted == r.bp_accepted + r.sync_accepted);
    try print("Propagation seed {d} cases {d} expected {d} accepted {d}\n", .{
        s.seed, s.cases, s.blocks, s.accepted,
    });
    try print("BPv1 accepted {d} recovered {d} fallbacks {d} part requests {d} parts {d}\n", .{
        r.bp_accepted, r.bp_recovered, r.bp_fallbacks, r.bp_requests_sent, r.bp_parts_received,
    });
    try print("Sync accepted {d} superseded {d} relayed {d} signed peers {d}\n", .{
        r.sync_accepted, r.sync_drained, r.txs_relayed, r.discovery_peers_learned,
    });
    try print("Sent {d} dropped {d} reordered {d} duplicated {d} probes {d}\nDigest {x}\n", .{
        net.packets_sent, net.packets_lost, net.packets_reordered, net.packets_duplicated,
        net.probes_sent,  s.digest,
    });
}
