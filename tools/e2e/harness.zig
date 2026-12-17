//! Native Zig E2E test harness: disposable temp directories, subprocess control,
//! daemon lifecycle management, and authenticated HTTP/1.1 JSON-RPC 2.0 client.
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;

pub const host_ip = "127.0.0.1";
pub const default_timeout_ms: i32 = 25_000;

var tmp_seq: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

pub const TempDir = struct {
    path: []u8,
    dir: std.fs.Dir,

    pub fn create(alloc: std.mem.Allocator, prefix: []const u8) !TempDir {
        const seq = tmp_seq.fetchAdd(1, .monotonic);
        const ts: u64 = @intCast(@max(@as(i128, 0), std.time.nanoTimestamp()));
        const path = try std.fmt.allocPrint(
            alloc,
            "/tmp/{s}-{x}-{d}",
            .{ prefix, ts & 0xffff_ffff, seq },
        );
        errdefer alloc.free(path);
        std.fs.deleteTreeAbsolute(path) catch {};
        try std.fs.makeDirAbsolute(path);
        const dir = try std.fs.openDirAbsolute(path, .{ .iterate = true });
        return .{ .path = path, .dir = dir };
    }

    pub fn child(self: *const TempDir, alloc: std.mem.Allocator, name: []const u8) ![]u8 {
        return std.fs.path.join(alloc, &.{ self.path, name });
    }

    pub fn deinit(self: *TempDir, alloc: std.mem.Allocator) void {
        self.dir.close();
        std.fs.deleteTreeAbsolute(self.path) catch {};
        alloc.free(self.path);
    }
};

pub const CmdResult = struct {
    code: u8,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: CmdResult, alloc: std.mem.Allocator) void {
        alloc.free(self.stdout);
        alloc.free(self.stderr);
    }
};

pub fn run_capture(alloc: std.mem.Allocator, argv: []const []const u8) !CmdResult {
    assert(argv.len >= 1);
    const res = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = argv,
        .max_output_bytes = 64 * 1024 * 1024,
    });
    const code: u8 = switch (res.term) {
        .Exited => |c| c,
        else => 255,
    };
    return .{ .code = code, .stdout = res.stdout, .stderr = res.stderr };
}

pub fn run_node(
    alloc: std.mem.Allocator,
    binary: []const u8,
    command: []const u8,
    network: []const u8,
    chain: []const u8,
    extra: []const []const u8,
    expect_ok: bool,
) ![]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.appendSlice(alloc, &.{ binary, command, network, chain });
    try argv.appendSlice(alloc, extra);
    const res = try run_capture(alloc, argv.items);
    errdefer res.deinit(alloc);
    if (expect_ok and res.code != 0) {
        std.debug.print(
            "FAIL {s} exited {d}: {s}\n",
            .{ command, res.code, res.stderr },
        );
        return error.CommandFailed;
    }
    if (!expect_ok and res.code == 0) {
        std.debug.print("FAIL {s} succeeded unexpectedly\n", .{command});
        return error.UnexpectedSuccess;
    }
    alloc.free(res.stderr);
    return res.stdout;
}

pub fn run_node_workers(
    alloc: std.mem.Allocator,
    binary: []const u8,
    workers: u32,
    command: []const u8,
    network: []const u8,
    chain: []const u8,
    extra: []const []const u8,
) ![]u8 {
    var wbuf: [16]u8 = undefined;
    const wstr = std.fmt.bufPrint(&wbuf, "{d}", .{workers}) catch unreachable;
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.appendSlice(alloc, &.{ binary, "--workers", wstr, command, network, chain });
    try argv.appendSlice(alloc, extra);
    const res = try run_capture(alloc, argv.items);
    errdefer res.deinit(alloc);
    if (res.code != 0 or res.stderr.len != 0) {
        std.debug.print(
            "FAIL {s} exited {d} stderr={s}\n",
            .{ command, res.code, res.stderr },
        );
        return error.CommandFailed;
    }
    alloc.free(res.stderr);
    return res.stdout;
}

pub const DaemonOpts = struct {
    network: []const u8 = "regtest",
    upstream: u16 = 0,
    port: u16 = 0,
    workers: ?u32 = null,
    seeds: []const []const u8 = &.{},
    extra_args: []const []const u8 = &.{},
    startup_limit_ms: i32 = default_timeout_ms,
};

pub const HttpReply = struct {
    status: u16,
    body: []u8,

    pub fn deinit(self: HttpReply, alloc: std.mem.Allocator) void {
        alloc.free(self.body);
    }
};

pub const Daemon = struct {
    child: std.process.Child,
    peer: u16,
    port: u16,
    udp: u16,
    node_id: [64]u8,
    cookie_path: []u8,
    auth: []u8,
    stopped: bool = false,

    pub fn start(
        alloc: std.mem.Allocator,
        binary: []const u8,
        chain_path: []const u8,
        opts: DaemonOpts,
    ) !Daemon {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(alloc);
        var wbuf: [16]u8 = undefined;
        var pbuf: [16]u8 = undefined;
        var ubuf: [16]u8 = undefined;
        try argv.append(alloc, binary);
        if (opts.workers) |w| {
            try argv.append(alloc, "--workers");
            try argv.append(alloc, std.fmt.bufPrint(&wbuf, "{d}", .{w}) catch unreachable);
        }
        try argv.appendSlice(alloc, &.{
            "daemon",
            opts.network,
            chain_path,
            std.fmt.bufPrint(&pbuf, "{d}", .{opts.port}) catch unreachable,
            "0",
            "0",
            std.fmt.bufPrint(&ubuf, "{d}", .{opts.upstream}) catch unreachable,
        });
        try argv.appendSlice(alloc, opts.seeds);
        try argv.appendSlice(alloc, opts.extra_args);

        var child = std.process.Child.init(argv.items, alloc);
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Pipe;
        try child.spawn();
        errdefer {
            _ = p.kill(child.id, p.SIG.KILL) catch {};
            _ = child.wait() catch {};
        }

        const line = try read_line_timeout(alloc, child.stdout.?, opts.startup_limit_ms);
        defer alloc.free(line);
        const parsed = try parse_ready_line(line);

        const parent = std.fs.path.dirname(chain_path) orelse ".";
        const cookie_path = try std.fs.path.join(alloc, &.{ parent, parsed.cookie });
        errdefer alloc.free(cookie_path);

        const cfile = try std.fs.openFileAbsolute(cookie_path, .{});
        defer cfile.close();
        const st = try cfile.stat();
        if ((st.mode & 0o777) != 0o600) return error.BadCookiePermissions;
        var raw_cookie: [512]u8 = undefined;
        const clen = try cfile.readAll(&raw_cookie);
        const b64_len = std.base64.standard.Encoder.calcSize(clen);
        const auth = try alloc.alloc(u8, 6 + b64_len);
        @memcpy(auth[0..6], "Basic ");
        _ = std.base64.standard.Encoder.encode(auth[6..], raw_cookie[0..clen]);

        return .{
            .child = child,
            .peer = parsed.peer,
            .port = parsed.port,
            .udp = parsed.udp,
            .node_id = parsed.node_id,
            .cookie_path = cookie_path,
            .auth = auth,
        };
    }

    pub fn stop(self: *Daemon, alloc: std.mem.Allocator) !void {
        if (self.stopped) return;
        self.stopped = true;
        defer alloc.free(self.cookie_path);
        defer alloc.free(self.auth);

        _ = p.kill(self.child.id, p.SIG.TERM) catch {};
        const trace = try self.child.stdout.?.readToEndAlloc(alloc, 4 * 1024 * 1024);
        defer alloc.free(trace);
        const errs = try self.child.stderr.?.readToEndAlloc(alloc, 4 * 1024 * 1024);
        defer alloc.free(errs);
        const term = try self.child.wait();
        switch (term) {
            .Exited => |code| if (code != 0) {
                std.debug.print("FAIL daemon exit {d}: {s}\n{s}\n", .{ code, trace, errs });
                return error.DaemonNonZeroExit;
            },
            else => return error.DaemonSignalExit,
        }
        if (std.fs.accessAbsolute(self.cookie_path, .{})) |_| {
            return error.CookieLeftBehind;
        } else |_| {}
        if (std.mem.indexOf(u8, trace, "shutdown ") == null) {
            std.debug.print("FAIL missing shutdown trace: {s}\n", .{trace});
            return error.MissingShutdownTrace;
        }
    }

    pub fn post_raw(
        self: *const Daemon,
        alloc: std.mem.Allocator,
        method: []const u8,
        params_json: []const u8,
        auth_opt: ?[]const u8,
        notify: bool,
        expected_status: u16,
    ) !HttpReply {
        const body = if (notify)
            try std.fmt.allocPrint(
                alloc,
                "{{\"jsonrpc\":\"2.0\",\"method\":\"{s}\",\"params\":{s}}}",
                .{ method, params_json },
            )
        else
            try std.fmt.allocPrint(
                alloc,
                "{{\"jsonrpc\":\"2.0\",\"method\":\"{s}\",\"params\":{s},\"id\":42}}",
                .{ method, params_json },
            );
        defer alloc.free(body);

        const auth_hdr: []const u8 = auth_opt orelse self.auth;
        const req = if (auth_hdr.len > 0)
            try std.fmt.allocPrint(
                alloc,
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n" ++
                    "Content-Type: application/json\r\nAuthorization: {s}\r\n" ++
                    "Content-Length: {d}\r\n\r\n{s}",
                .{ auth_hdr, body.len, body },
            )
        else
            try std.fmt.allocPrint(
                alloc,
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n" ++
                    "Content-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ body.len, body },
            );
        defer alloc.free(req);

        const addr = try std.net.Address.parseIp4(host_ip, self.port);
        const stream = try std.net.tcpConnectToAddress(addr);
        defer stream.close();
        try stream.writeAll(req);

        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        var buf: [16 * 1024]u8 = undefined;
        var reads: u32 = 0;
        while (reads < 65_536) : (reads += 1) {
            const n = try stream.read(&buf);
            if (n == 0) break;
            try resp.appendSlice(alloc, buf[0..n]);
        }
        const sep = std.mem.indexOf(u8, resp.items, "\r\n\r\n") orelse return error.MalformedHttp;
        const hdr_end = std.mem.indexOf(u8, resp.items[0..sep], "\r\n") orelse sep;
        const status_line = resp.items[0..hdr_end];
        var parts = std.mem.tokenizeScalar(u8, status_line, ' ');
        _ = parts.next() orelse return error.MalformedHttp;
        const code_str = parts.next() orelse return error.MalformedHttp;
        const status = try std.fmt.parseUnsigned(u16, code_str, 10);
        const resp_body = try alloc.dupe(u8, resp.items[sep + 4 ..]);
        errdefer alloc.free(resp_body);
        if (status != expected_status) {
            std.debug.print(
                "FAIL RPC {s} status={d} expected={d} body={s}\n",
                .{ method, status, expected_status, resp_body[0..@min(resp_body.len, 240)] },
            );
            return error.UnexpectedHttpStatus;
        }
        return .{ .status = status, .body = resp_body };
    }

    pub fn call_json(
        self: *const Daemon,
        alloc: std.mem.Allocator,
        method: []const u8,
        params_json: []const u8,
    ) !std.json.Parsed(std.json.Value) {
        const reply = try self.post_raw(alloc, method, params_json, null, false, 200);
        defer reply.deinit(alloc);
        const parsed = try std.json.parseFromSlice(
            std.json.Value,
            alloc,
            reply.body,
            .{ .allocate = .alloc_always },
        );
        errdefer parsed.deinit();
        const obj = parsed.value.object;
        if (obj.get("error")) |err_v| {
            if (err_v != .null) {
                std.debug.print("FAIL RPC {s} error: {s}\n", .{ method, reply.body });
                return error.RpcError;
            }
        }
        if (obj.get("id")) |id_v| {
            if (id_v != .integer or id_v.integer != 42) return error.WrongRpcId;
        } else return error.WrongRpcId;
        return parsed;
    }

    pub fn wait_tip(
        self: *const Daemon,
        alloc: std.mem.Allocator,
        target_hex: []const u8,
        timeout_ms: u64,
    ) !void {
        var timer = try std.time.Timer.start();
        var iter: u32 = 0;
        while (iter < 10_000) : (iter += 1) {
            var res = try self.call_json(alloc, "getbestblockhash", "[]");
            const got = res.value.object.get("result").?.string;
            const matched = std.mem.eql(u8, got, target_hex);
            res.deinit();
            if (matched) return;
            if (timer.read() / std.time.ns_per_ms >= timeout_ms) return error.WaitTipTimeout;
            std.Thread.sleep(50 * std.time.ns_per_ms);
        }
        return error.WaitTipTimeout;
    }
};

const ReadyInfo = struct {
    peer: u16,
    port: u16,
    udp: u16,
    cookie: []const u8,
    node_id: [64]u8,
};

fn parse_ready_line(line: []const u8) !ReadyInfo {
    var it = std.mem.tokenizeScalar(u8, std.mem.trim(u8, line, " \r\n"), ' ');
    const tok0 = it.next() orelse return error.BadAnnouncement;
    const tok1 = it.next() orelse return error.BadAnnouncement;
    const tok2 = it.next() orelse return error.BadAnnouncement;
    const peer_s = it.next() orelse return error.BadAnnouncement;
    const tok4 = it.next() orelse return error.BadAnnouncement;
    const port_s = it.next() orelse return error.BadAnnouncement;
    const tok6 = it.next() orelse return error.BadAnnouncement;
    const cookie = it.next() orelse return error.BadAnnouncement;
    const tok8 = it.next() orelse return error.BadAnnouncement;
    const udp_s = it.next() orelse return error.BadAnnouncement;
    const nid = it.next() orelse return error.BadAnnouncement;
    if (!std.mem.eql(u8, tok0, "daemon") or !std.mem.eql(u8, tok1, "127.0.0.1") or
        !std.mem.eql(u8, tok2, "p2p") or !std.mem.eql(u8, tok4, "rpc") or
        !std.mem.eql(u8, tok6, "cookie") or !std.mem.eql(u8, tok8, "quic") or
        nid.len != 64)
    {
        return error.BadAnnouncement;
    }
    var node_id: [64]u8 = undefined;
    @memcpy(&node_id, nid);
    return .{
        .peer = try std.fmt.parseUnsigned(u16, peer_s, 10),
        .port = try std.fmt.parseUnsigned(u16, port_s, 10),
        .udp = try std.fmt.parseUnsigned(u16, udp_s, 10),
        .cookie = cookie,
        .node_id = node_id,
    };
}

fn read_line_timeout(alloc: std.mem.Allocator, file: std.fs.File, timeout_ms: i32) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var fds = [_]p.pollfd{.{ .fd = file.handle, .events = p.POLL.IN, .revents = 0 }};
    var steps: u32 = 0;
    while (steps < 4096) : (steps += 1) {
        const ready = try p.poll(&fds, timeout_ms);
        if (ready == 0) return error.StartupTimeout;
        var ch: [1]u8 = undefined;
        const n = try file.read(&ch);
        if (n == 0) break;
        if (ch[0] == '\n') break;
        try out.append(alloc, ch[0]);
    }
    return out.toOwnedSlice(alloc);
}
