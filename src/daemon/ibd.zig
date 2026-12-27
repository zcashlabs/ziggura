//! Thin non-blocking poll(2) multi-peer TCP adapter for the TigerStyle pipelined IBD engine.
//!
//! Reserves one MAP_NORESERVE block-body Arena + fixed 32-peer socket table up front.
//! Zero heap allocations in the steady-state poll loop; delegates all scheduling, hedging,
//! and peer accountability decisions to `src/p2p/ibd/scheduler.zig`.
const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const p = std.posix;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const wire = @import("../wire/root.zig").legacy;
const peer = @import("../p2p/root.zig").peer;
const ibd = @import("../p2p/root.zig").ibd;
const discovery = @import("../p2p/root.zig").peer_discovery;
const node = @import("../node/root.zig").host;
const sock = @import("socket.zig");
const tcp = @import("tcp.zig");

const Host = node.Production;
const max_peers = ibd.max_peers;
const max_book: u16 = 512;
const max_addrs_per_peer: u16 = 32;
const connect_timeout_ms: u64 = 5_000;
const tx_cap: u32 = 64 * 1024;
const dial_cooldown_ms: u64 = 120_000;
const report_interval_ms: u64 = 2_000;
const checkpoint_stride: u32 = 50_000;
const max_reads_per_turn: u32 = 256;
const max_turns: u64 = 100_000_000;
const invalid_fd: p.socket_t = -1;

const reserve_flags = @import("../common/root.zig").memory.reserve_flags;

comptime {
    assert(max_book >= max_peers);
}

var quitting = std.atomic.Value(bool).init(false);

fn handle_signal(sig: i32) callconv(.c) void {
    comptime assert(p.SIG.INT != p.SIG.TERM);
    if (sig == p.SIG.INT or sig == p.SIG.TERM) quitting.store(true, .monotonic);
}

pub const Result = struct {
    committed: u64 = 0,
    downloaded_bytes: u64 = 0,
    elapsed_ms: u64 = 0,
    best_remote_height: u32 = 0,
    hedges: u64 = 0,
    disconnects: u64 = 0,
    bans: u64 = 0,
};

const BookEntry = struct {
    addr: net.Address = undefined,
    last_dial_ms: u64 = 0,
    tried: bool = false,
    connected: bool = false,
    banned: bool = false,
};

const Conn = struct {
    fd: p.socket_t = invalid_fd,
    connecting: bool = false,
    connect_started_ms: u64 = 0,
    addrs_ingested: u16 = 0,
    book_idx: u16 = 0,
    addr: net.Address = undefined,
    decoder: peer.Decoder = undefined,
    rx: [peer.max_frame]u8 = undefined,
    tx: [tx_cap]u8 = undefined,
    tx_head: u32 = 0,
    tx_tail: u32 = 0,

    fn is_open(self: *const Conn) bool {
        assert(self.tx_head <= self.tx_tail);
        assert(self.tx_tail <= tx_cap);
        return self.fd != invalid_fd;
    }

    fn pending_tx(self: *const Conn) u32 {
        assert(self.tx_head <= self.tx_tail);
        return self.tx_tail - self.tx_head;
    }

    fn enqueue(self: *Conn, network: rules.Network, msg: peer.Message) bool {
        if (self.tx_head == self.tx_tail) {
            self.tx_head = 0;
            self.tx_tail = 0;
        } else if (self.tx_head > 0) {
            const rem = self.tx_tail - self.tx_head;
            std.mem.copyForwards(u8, self.tx[0..rem], self.tx[self.tx_head..self.tx_tail]);
            self.tx_head = 0;
            self.tx_tail = rem;
        }
        const avail = self.tx[self.tx_tail..];
        const frame = msg.encode(network, avail) catch return false;
        self.tx_tail += @intCast(frame.len);
        assert(self.tx_tail <= tx_cap);
        return true;
    }

    fn close(self: *Conn) void {
        if (self.fd != invalid_fd) {
            p.close(self.fd);
            self.fd = invalid_fd;
        }
        self.connecting = false;
        self.connect_started_ms = 0;
        self.addrs_ingested = 0;
        self.tx_head = 0;
        self.tx_tail = 0;
        assert(!self.is_open());
    }
};

const Runner = struct {
    engine_storage: ibd.Engine,
    engine: *ibd.Engine,
    conns: [max_peers]Conn,
    book: [max_book]BookEntry,
    book_len: u16 = 0,
    msg_buf: [64 * 1024]u8,
    auth_parents: [Host.checkpoint_max_window]c.Hash = undefined,
    auth_hashes: [Host.checkpoint_max_window]c.Hash = undefined,
    last_report_ms: u64 = 0,
    last_report_height: u32 = 0,
    last_report_bytes: u64 = 0,
    last_report_commit_ms: u64 = 0,
    total_commit_ms: u64 = 0,
    last_checkpoint_height: u32 = 0,

    fn map() !*Runner {
        const raw = try p.mmap(
            null,
            @sizeOf(Runner),
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        assert(raw.len == @sizeOf(Runner));
        return @ptrCast(@alignCast(raw.ptr));
    }

    fn unmap(self: *Runner) void {
        const ptr: [*]align(std.heap.page_size_min) u8 = @ptrCast(@alignCast(self));
        assert(@intFromPtr(ptr) % std.heap.page_size_min == 0);
        p.munmap(ptr[0..@sizeOf(Runner)]);
    }

    fn init_state(
        self: *Runner,
        host: *const Host,
        target: ?u32,
        crawl: bool,
        arena: *ibd.Arena,
    ) void {
        const genesis = host.catalog.entries[0].hash;
        self.engine = &self.engine_storage;
        self.engine.init(
            host.network,
            host.catalog.height,
            host.catalog.tip(),
            genesis,
            target,
            crawl,
            arena,
        );
        for (&self.conns) |*cn| {
            cn.fd = invalid_fd;
            cn.connecting = false;
            cn.tx_head = 0;
            cn.tx_tail = 0;
        }
        self.book_len = 0;
        self.last_report_ms = 0;
        self.last_report_height = host.catalog.height;
        self.last_report_bytes = 0;
        self.last_report_commit_ms = 0;
        self.total_commit_ms = 0;
        self.last_checkpoint_height = host.catalog.height;
        assert(self.engine.committed_height == host.catalog.height);
    }

    fn add_peer_addr(self: *Runner, addr: net.Address) void {
        if (addr.getPort() == 0 or self.book_len >= max_book) return;
        for (self.book[0..self.book_len]) |entry| {
            if (entry.addr.eql(addr)) return;
        }
        self.book[self.book_len] = .{ .addr = addr };
        self.book_len += 1;
        assert(self.book_len <= max_book);
    }

    fn ingest_addr_payload(
        self: *Runner,
        slot: u8,
        payload: []const u8,
        network: rules.Network,
    ) void {
        assert(network != .regtest and slot < max_peers);
        const cn = &self.conns[slot];
        if (cn.addrs_ingested >= max_addrs_per_peer) return;
        var cursor = discovery.read_addr_header(payload) catch return;
        const limit = @min(cursor.total, 128);
        for (0..limit) |_| {
            if (cn.addrs_ingested >= max_addrs_per_peer) break;
            const entry = cursor.next() orelse break;
            if (entry.endpoint.port == 0) continue;
            if (!discovery.is_publicly_routable(entry.endpoint.ip)) continue;
            const before = self.book_len;
            self.add_peer_addr(endpoint_to_net_addr(entry.endpoint));
            if (self.book_len > before) cn.addrs_ingested += 1;
        }
        assert(self.book_len <= max_book);
    }

    fn dial_up(self: *Runner, now_ms: u64, now_sec: i64) void {
        assert(self.book_len <= max_book);
        for (0..max_peers) |s| {
            if (self.conns[s].is_open()) continue;
            const idx = self.pick_book_entry(now_ms) orelse break;
            self.open_conn(@intCast(s), idx, now_ms, now_sec);
        }
    }

    fn pick_book_entry(self: *const Runner, now_ms: u64) ?u16 {
        assert(self.book_len <= max_book);
        for (self.book[0..self.book_len], 0..) |entry, i| {
            if (entry.connected or entry.banned) continue;
            if (!entry.tried or now_ms >= entry.last_dial_ms + dial_cooldown_ms) {
                return @intCast(i);
            }
        }
        return null;
    }

    fn open_conn(self: *Runner, slot: u8, book_idx: u16, now_ms: u64, now_sec: i64) void {
        assert(slot < max_peers and book_idx < self.book_len);
        const entry = &self.book[book_idx];
        entry.tried = true;
        entry.last_dial_ms = now_ms;
        const remote = sock.dial_address(entry.addr) catch return;
        tune_socket(remote.fd);
        const cn = &self.conns[slot];
        cn.fd = remote.fd;
        cn.connecting = remote.connecting;
        cn.connect_started_ms = now_ms;
        cn.addrs_ingested = 0;
        cn.book_idx = book_idx;
        cn.addr = entry.addr;
        cn.tx_head = 0;
        cn.tx_tail = 0;
        cn.decoder = peer.Decoder.init(self.engine.network, &cn.rx);
        entry.connected = true;
        if (!cn.connecting) self.start_handshake(slot, now_ms, now_sec);
        assert(cn.is_open());
    }

    fn start_handshake(self: *Runner, slot: u8, now_ms: u64, now_sec: i64) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const wire_addr = net_addr_to_wire(cn.addr);
        const msg = self.engine.connect_peer(
            slot,
            wire_addr,
            tcp.random_u64(),
            now_ms,
            now_sec,
            &self.msg_buf,
        ) catch {
            self.drop_conn(slot, now_ms, false);
            return;
        };
        if (!cn.enqueue(self.engine.network, msg)) {
            self.drop_conn(slot, now_ms, false);
        }
    }

    fn drop_conn(self: *Runner, slot: u8, now_ms: u64, ban: bool) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if (cn.is_open()) {
            const idx = cn.book_idx;
            cn.close();
            if (idx < self.book_len) {
                self.book[idx].connected = false;
                if (ban) self.book[idx].banned = true;
            }
        }
        self.engine.on_disconnect(slot, now_ms);
        assert(!cn.is_open());
    }

    fn poll_once(self: *Runner, arena: *ibd.Arena, now_ms: u64, now_sec: i64) !void {
        var fds: [max_peers]p.pollfd = undefined;
        var slots: [max_peers]u8 = undefined;
        var nfds: usize = 0;
        for (0..max_peers) |s| {
            const cn = &self.conns[s];
            if (!cn.is_open()) continue;
            if (cn.connecting and now_ms >= cn.connect_started_ms + connect_timeout_ms) {
                self.drop_conn(@intCast(s), now_ms, false);
                continue;
            }
            var ev: i16 = if (cn.connecting) p.POLL.OUT else p.POLL.IN;
            if (!cn.connecting and cn.pending_tx() > 0) ev |= p.POLL.OUT;
            fds[nfds] = .{ .fd = cn.fd, .events = ev, .revents = 0 };
            slots[nfds] = @intCast(s);
            nfds += 1;
        }
        if (nfds == 0) {
            var empty: [0]p.pollfd = .{};
            _ = p.poll(&empty, 25) catch {};
            return;
        }
        const ready = try p.poll(fds[0..nfds], 10);
        if (ready == 0) return;
        for (0..nfds) |i| {
            const rev = fds[i].revents;
            if (rev == 0) continue;
            self.service_socket(slots[i], rev, arena, now_ms, now_sec);
        }
        assert(nfds <= max_peers);
    }

    fn service_socket(
        self: *Runner,
        slot: u8,
        rev: i16,
        arena: *ibd.Arena,
        now_ms: u64,
        now_sec: i64,
    ) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if ((rev & (p.POLL.ERR | p.POLL.NVAL)) != 0) {
            self.drop_conn(slot, now_ms, false);
            return;
        }
        if (cn.connecting) {
            if ((rev & p.POLL.OUT) == 0) return;
            p.getsockoptError(cn.fd) catch {
                self.drop_conn(slot, now_ms, false);
                return;
            };
            cn.connecting = false;
            self.start_handshake(slot, now_ms, now_sec);
            return;
        }
        if ((rev & p.POLL.OUT) != 0) self.flush_tx(slot, now_ms);
        if (cn.is_open() and (rev & (p.POLL.IN | p.POLL.HUP)) != 0) {
            self.drain_rx(slot, arena, now_ms);
        }
    }

    fn flush_tx(self: *Runner, slot: u8, now_ms: u64) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        while (cn.pending_tx() > 0) {
            const slice = cn.tx[cn.tx_head..cn.tx_tail];
            const n = p.send(cn.fd, slice, p.MSG.NOSIGNAL) catch |err| switch (err) {
                error.WouldBlock => return,
                else => {
                    self.drop_conn(slot, now_ms, false);
                    return;
                },
            };
            if (n == 0) {
                self.drop_conn(slot, now_ms, false);
                return;
            }
            cn.tx_head += @intCast(n);
            if (cn.tx_head == cn.tx_tail) {
                cn.tx_head = 0;
                cn.tx_tail = 0;
            }
        }
        assert(cn.tx_head <= cn.tx_tail);
    }

    fn drain_rx(self: *Runner, slot: u8, arena: *ibd.Arena, now_ms: u64) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        for (0..max_reads_per_turn) |_| {
            if (!cn.is_open()) break;
            const n = p.read(cn.fd, cn.decoder.writable()) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    self.drop_conn(slot, now_ms, false);
                    break;
                },
            };
            if (n == 0) {
                self.drop_conn(slot, now_ms, false);
                break;
            }
            const ready = cn.decoder.received(@intCast(n)) catch {
                self.drop_conn(slot, now_ms, false);
                break;
            };
            if (!ready) continue;
            const frame = cn.decoder.frame() catch {
                self.drop_conn(slot, now_ms, false);
                break;
            };
            const eff = self.engine.on_frame(slot, frame, now_ms, arena);
            switch (eff) {
                .none => {},
                .send => |msg| {
                    if (!cn.enqueue(self.engine.network, msg)) {
                        self.drop_conn(slot, now_ms, false);
                        break;
                    }
                },
                .addr_payload => |ap| {
                    if (self.engine.crawl_peers) {
                        self.ingest_addr_payload(slot, ap, self.engine.network);
                    }
                },
                .disconnect => {
                    self.drop_conn(slot, now_ms, false);
                    break;
                },
            }
            cn.decoder.release();
        }
        if (cn.is_open() and cn.pending_tx() > 0) self.flush_tx(slot, now_ms);
    }

    fn dispatch_outbound(self: *Runner, now_ms: u64) void {
        assert(self.engine.committed_height <= self.engine.discovered_height);
        var order: [max_peers]u8 = undefined;
        const n = self.engine.ordered_ready_peers(&order);
        for (order[0..n]) |slot| {
            const cn = &self.conns[slot];
            if (!cn.is_open() or cn.connecting or cn.pending_tx() > tx_cap / 2) continue;
            const msg = self.engine.next_outbound(slot, now_ms, &self.msg_buf) catch {
                self.drop_conn(slot, now_ms, false);
                continue;
            } orelse continue;
            if (!cn.enqueue(self.engine.network, msg)) {
                self.drop_conn(slot, now_ms, false);
                continue;
            }
            if (cn.is_open() and cn.pending_tx() > 0) self.flush_tx(slot, now_ms);
        }
    }

    fn authenticate_ready_group(
        self: *Runner,
        host: *Host,
        arena: *const ibd.Arena,
        count: u32,
    ) u32 {
        assert(count > 0 and count <= ibd.group_max);
        const base = self.engine.committed_height;
        if (!host.fast_sync or base >= host.checkpoint_max_height()) return count;
        var until = host.checkpoint_authenticated_until(base);
        if (until < base + count) {
            const avail = self.engine.window_filled_height -| base;
            const scan_limit = @min(avail, Host.checkpoint_max_window);
            var n: u32 = 0;
            while (n < scan_limit) : (n += 1) {
                const h = base + 1 + n;
                const ws = &self.engine.window[h & ibd.types.window_mask];
                if (ws.height != h or ws.state != .ready or ws.body_len < 36) break;
                const raw = arena.slice_const(h, ws.body_len);
                self.auth_parents[n] = raw[4..36].*;
                self.auth_hashes[n] = self.engine.hash_at(h);
            }
            if (n > 0) {
                _ = host.authenticate_checkpoints(
                    base,
                    self.engine.committed_tip,
                    self.auth_parents[0..n],
                    self.auth_hashes[0..n],
                ) catch {};
                until = host.checkpoint_authenticated_until(base);
            }
        }
        if (until > base and until < base + count) {
            const aligned = until - base;
            assert(aligned > 0 and aligned < count);
            return aligned;
        }
        assert(count <= ibd.group_max);
        return count;
    }

    fn commit_ready(
        self: *Runner,
        host: *Host,
        arena: *const ibd.Arena,
        timer: *tcp.Timer,
        now_sec: u32,
    ) !void {
        for (0..12) |_| {
            const t0 = tcp.elapsed_ms(timer);
            const raw_count = self.engine.ready_group_len(t0);
            if (raw_count == 0) break;
            const count = self.authenticate_ready_group(host, arena, raw_count);
            if (self.engine.first_malformed_in_group(arena, count)) |bad_h| {
                if (self.engine.quarantine_bad_block(bad_h, t0)) |bad_slot| {
                    self.drop_conn(bad_slot, t0, true);
                }
                break;
            }
            var src = self.engine.group_source(arena, count);
            const added = host.append_offline(&src, count, now_sec) catch |err| {
                if (is_storage_fault(host, err)) return err;
                try self.isolate_group(host, arena, count, tcp.elapsed_ms(timer), now_sec);
                break;
            };
            assert(added == count);
            const t1 = tcp.elapsed_ms(timer);
            self.total_commit_ms +|= t1 -| t0;
            self.engine.mark_committed(count, host.catalog.tip(), t1);
            if (host.catalog.height >= self.last_checkpoint_height + checkpoint_stride) {
                host.save_checkpoint() catch {};
                self.last_checkpoint_height = host.catalog.height;
            }
        }
    }

    fn isolate_group(
        self: *Runner,
        host: *Host,
        arena: *const ibd.Arena,
        count: u32,
        now_ms: u64,
        now_sec: u32,
    ) !void {
        assert(count > 0 and count <= ibd.group_max);
        for (0..count) |_| {
            const h = self.engine.committed_height + 1;
            const ws = &self.engine.window[h & ibd.types.window_mask];
            assert(ws.state == .ready and ws.height == h);
            const raw = arena.slice_const(h, ws.body_len);
            _ = host.accept(raw, now_sec) catch |err| {
                if (is_storage_fault(host, err)) return err;
                if (self.engine.quarantine_bad_block(h, now_ms)) |bad_slot| {
                    self.drop_conn(bad_slot, now_ms, true);
                }
                return;
            };
            self.engine.mark_committed(1, host.catalog.tip(), now_ms);
        }
    }

    fn is_storage_fault(host: *const Host, err: anyerror) bool {
        if (host.stopped or host.log.is_poisoned()) return true;
        return switch (err) {
            error.RecoveryRequired,
            error.CatalogFull,
            error.Full,
            error.NoSpace,
            error.Io,
            error.Unexpected,
            => true,
            else => false,
        };
    }

    fn maybe_report(self: *Runner, now_ms: u64) void {
        if (now_ms < self.last_report_ms + report_interval_ms) return;
        const dt_ms = now_ms - self.last_report_ms;
        if (dt_ms == 0) return;
        const dh = self.engine.committed_height - self.last_report_height;
        const db = self.engine.stats.downloaded_bytes - self.last_report_bytes;
        const dc = self.total_commit_ms -| self.last_report_commit_ms;
        const bps = (@as(u64, dh) * 1000) / dt_ms;
        const mbps = @as(f64, @floatFromInt(db)) / (@as(f64, @floatFromInt(dt_ms)) * 1000.0);
        const goal = @min(self.engine.target_height, self.engine.best_remote_height);
        var line: [256]u8 = undefined;
        const out = std.fmt.bufPrint(
            &line,
            "ibd height {d}/{d} {d} blk/s {d:.2} MB/s commit {d}ms peers {d}/{d} in {d} q {d}\n",
            .{
                self.engine.committed_height,
                goal,
                bps,
                mbps,
                dc,
                self.engine.ready_peer_count,
                self.book_len,
                self.engine.in_flight_total(),
                self.engine.discovered_height - self.engine.committed_height,
            },
        ) catch return;
        std.fs.File.stdout().writeAll(out) catch {};
        self.last_report_ms = now_ms;
        self.last_report_height = self.engine.committed_height;
        self.last_report_bytes = self.engine.stats.downloaded_bytes;
        self.last_report_commit_ms = self.total_commit_ms;
        assert(self.last_report_height == self.engine.committed_height);
    }
};

fn tune_socket(fd: p.socket_t) void {
    assert(fd >= 0);
    const one: i32 = 1;
    p.setsockopt(fd, p.IPPROTO.TCP, p.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
    const rcvbuf: i32 = 2 * 1024 * 1024;
    p.setsockopt(fd, p.SOL.SOCKET, p.SO.RCVBUF, std.mem.asBytes(&rcvbuf)) catch {};
    assert(rcvbuf == 2 * 1024 * 1024);
}

fn net_addr_to_wire(addr: net.Address) wire.NetAddr {
    const port = addr.getPort();
    assert(port != 0);
    if (addr.any.family == p.AF.INET) {
        return wire.NetAddr.ipv4(0, std.mem.asBytes(&addr.in.sa.addr).*, port);
    }
    assert(addr.any.family == p.AF.INET6);
    return .{ .services = 0, .ip = addr.in6.sa.addr, .port = port };
}

fn endpoint_to_net_addr(ep: discovery.Endpoint) net.Address {
    assert(ep.port != 0);
    return switch (ep.ip) {
        .v4 => |octets| net.Address.initIp4(octets, ep.port),
        .v6 => |octets| net.Address.initIp6(octets, ep.port, 0, 0),
    };
}

fn is_public_net_addr(addr: net.Address) bool {
    const port = addr.getPort();
    if (port == 0) return false;
    if (addr.any.family == p.AF.INET) {
        const octets: [4]u8 = std.mem.asBytes(&addr.in.sa.addr).*;
        assert(octets.len == 4);
        return discovery.is_publicly_routable(.{ .v4 = octets });
    }
    if (addr.any.family == p.AF.INET6) {
        assert(addr.in6.sa.addr.len == 16);
        return discovery.is_publicly_routable(.{ .v6 = addr.in6.sa.addr });
    }
    return false;
}

fn seed_from_dns(
    allocator: std.mem.Allocator,
    runner: *Runner,
    network: rules.Network,
) void {
    const seeds: []const struct { host: []const u8, port: u16 } = switch (network) {
        .testnet => &.{
            .{ .host = "dnsseed.testnet.z.cash", .port = 18233 },
            .{ .host = "testnet.seeder.zfnd.org", .port = 18233 },
        },
        .mainnet => &.{
            .{ .host = "dnsseed.z.cash", .port = 8233 },
            .{ .host = "dnsseed.str4d.xyz", .port = 8233 },
        },
        .regtest => &.{},
    };
    for (seeds) |seed| {
        const list = net.getAddressList(allocator, seed.host, seed.port) catch continue;
        defer list.deinit();
        for (list.addrs) |addr| {
            if (is_public_net_addr(addr)) runner.add_peer_addr(addr);
        }
    }
    assert(runner.book_len <= max_book);
}

fn drive_loop(runner: *Runner, host: *Host, arena: *ibd.Arena, timer: *tcp.Timer) !void {
    assert(!host.stopped);
    for (0..max_turns) |_| {
        if (quitting.load(.monotonic) or runner.engine.is_complete()) break;
        const now_ms = tcp.elapsed_ms(timer);
        const now_sec = try tcp.seconds();
        runner.dial_up(now_ms, now_sec);
        runner.dispatch_outbound(now_ms);
        try runner.poll_once(arena, now_ms, now_sec);
        const dead_mask = runner.engine.tick(tcp.elapsed_ms(timer));
        if (dead_mask != 0) {
            for (0..max_peers) |s| {
                if ((dead_mask & (@as(u64, 1) << @intCast(s))) != 0) {
                    runner.drop_conn(@intCast(s), tcp.elapsed_ms(timer), false);
                }
            }
        }
        try runner.commit_ready(host, arena, timer, try tcp.seconds());
        runner.maybe_report(tcp.elapsed_ms(timer));
    }
    if (!quitting.load(.monotonic) and !runner.engine.is_complete()) {
        return error.SyncIncomplete;
    }
    assert(host.head.chain.height == host.catalog.height);
}

/// Runs multi-peer pipelined IBD from `host.catalog.height` up to `target` (or live tip).
pub fn run(
    allocator: std.mem.Allocator,
    host: *Host,
    explicit_peers: []const net.Address,
    target: ?u32,
) !Result {
    assert(!host.stopped);
    if (target) |goal| {
        if (goal < host.catalog.height) return error.TargetBehind;
        if (goal == host.catalog.height) return .{};
    }
    const runner = try Runner.map();
    defer runner.unmap();
    var arena_val = try ibd.Arena.map();
    defer arena_val.unmap();
    const arena = &arena_val;

    const crawl = host.network != .regtest and explicit_peers.len == 0;
    runner.init_state(host, target, crawl, arena);
    if (explicit_peers.len > 0) {
        for (explicit_peers) |addr| runner.add_peer_addr(addr);
    } else {
        seed_from_dns(allocator, runner, host.network);
    }
    if (runner.book_len == 0) return error.NoPeersAvailable;

    var timer = try tcp.start_timer();
    quitting.store(false, .monotonic);
    const act = p.Sigaction{
        .handler = .{ .handler = handle_signal },
        .mask = p.sigemptyset(),
        .flags = 0,
    };
    var prev_int: p.Sigaction = undefined;
    var prev_term: p.Sigaction = undefined;
    p.sigaction(p.SIG.INT, &act, &prev_int);
    defer p.sigaction(p.SIG.INT, &prev_int, null);
    p.sigaction(p.SIG.TERM, &act, &prev_term);
    defer p.sigaction(p.SIG.TERM, &prev_term, null);
    defer {
        for (0..max_peers) |s| runner.conns[s].close();
        host.save_checkpoint() catch {};
    }

    try drive_loop(runner, host, arena, &timer);
    return .{
        .committed = runner.engine.stats.committed_blocks,
        .downloaded_bytes = runner.engine.stats.downloaded_bytes,
        .elapsed_ms = tcp.elapsed_ms(&timer),
        .best_remote_height = runner.engine.best_remote_height,
        .hedges = runner.engine.stats.hedges_issued,
        .disconnects = runner.engine.stats.disconnects,
        .bans = runner.engine.stats.bans,
    };
}
