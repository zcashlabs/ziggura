//! Thin non-blocking poll(2) multi-peer QUIC `p2p-v2/5` adapter for pipelined range IBD.
//!
//! Reserves one `MAP_NORESERVE` runner + 4,096-block `ibd.Arena` up front; zero heap
//! allocations in the steady-state poll loop. Drives Stream 4 v2 discovery, Stream 5 v9
//! continuous header streaming, and Stream 6 v3 multi-range block downloads directly into
//! `host.append_offline` (160-block parallel grouped commits).
const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const p = std.posix;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const quic = @import("../quic/root.zig").connection;
const quic_streams = @import("../quic/root.zig").streams;
const tls = @import("../quic/root.zig").tls;
const wire_root = @import("../wire/root.zig");
const wire_v2 = wire_root.v2;
const disc_record = wire_root.discovery.record;
const ibd = @import("../p2p/root.zig").ibd;
const v2_sched = ibd.v2_scheduler;
const v2_exchange = @import("../p2p/root.zig").v2_exchange;
const v2_link = @import("../p2p/root.zig").v2_link;
const v2_link_bp = @import("../p2p/root.zig").v2_link_bp;
const v2_mux = @import("../p2p/root.zig").v2_link_mux;
const disc_local = @import("../p2p/root.zig").discovery_local;
const disc_session = @import("../p2p/root.zig").discovery_session;
const endpoint = @import("../p2p/root.zig").endpoint;
const node = @import("../node/root.zig").host;
const legacy_ibd = @import("ibd.zig");
const tcp = @import("tcp.zig");
const udp = @import("udp/client.zig");

const Host = node.Production;
const max_peers = v2_sched.max_peers;
const max_book: u16 = 128;
const handshake_timeout_us: u64 = 10 * std.time.us_per_s;
const keepalive_interval_us: u64 = 5 * std.time.us_per_s;
const dial_cooldown_ms: u64 = 30_000;
const report_interval_ms: u64 = 2_000;
const checkpoint_stride: u32 = 50_000;
const max_udp_reads_per_turn: u32 = 256;
const max_udp_sends_per_turn: u32 = 128;
const max_stream_reads_per_turn: u32 = 128;
const max_turns: u64 = 100_000_000;
const udp_buf_request: i32 = 7_340_032;
const invalid_fd: p.socket_t = -1;

pub const Result = legacy_ibd.Result;

pub const Seed = struct {
    addr: net.Address,
    node_id: [32]u8,
};

const reserve_flags = @import("../common/root.zig").memory.reserve_flags;

comptime {
    assert(max_book >= max_peers);
    assert(keepalive_interval_us < handshake_timeout_us);
}

var quitting = std.atomic.Value(bool).init(false);

fn handle_signal(sig: i32) callconv(.c) void {
    comptime assert(p.SIG.INT != p.SIG.TERM);
    if (sig == p.SIG.INT or sig == p.SIG.TERM) quitting.store(true, .monotonic);
}

/// Parses `<64-hex-node-id>@<ip:port>` into a pinned P2P v2 `Seed`.
pub fn parse_seed(text: []const u8) !Seed {
    const at = std.mem.indexOfScalar(u8, text, '@') orelse return error.InvalidArguments;
    if (at != 64 or at + 1 >= text.len) return error.InvalidArguments;
    const id = try udp.node_id(text[0..at]);
    const addr = try endpoint.parse(text[at + 1 ..]);
    if (addr.getPort() == 0) return error.InvalidPort;
    assert(addr.getPort() != 0);
    assert(text.len > 65);
    return .{ .addr = addr, .node_id = id };
}

const BookEntry = struct {
    addr: net.Address = undefined,
    node_id: [32]u8 = @splat(0),
    last_dial_ms: u64 = 0,
    tried: bool = false,
    connected: bool = false,
    banned: bool = false,
    pinned: bool = false,
};

const PeerConn = struct {
    fd: p.socket_t = invalid_fd,
    book_idx: u16 = 0,
    remote_id: [32]u8 = @splat(0),
    started_us: u64 = 0,
    last_received_us: u64 = 0,
    last_keepalive_us: u64 = 0,
    v2_started: bool = false,
    disc_active: bool = false,
    seen_peer_bidi_seq: u64 = 0,
    bytes_written: u64 = 0,
    memory: quic.Memory = undefined,
    client: quic.Client = undefined,
    exchange: v2_exchange.Exchange = undefined,
    disc_session: disc_session.Session = undefined,
    discards: v2_mux.DiscardSet = .{},
    pending_tx: v2_mux.PendingTx = .{},
    tx_buf: [v2_mux.max_tx_bytes]u8 = undefined,
    control_rx: [v2_link.control_rx_bytes]u8 = undefined,
    header_rx: [v2_link.header_rx_bytes]u8 = undefined,
    block_rx: [v2_link.block_rx_bytes]u8 = undefined,
    rx_chunk: [v2_link.rx_chunk_bytes]u8 = undefined,

    fn is_open(self: *const PeerConn) bool {
        assert(!self.v2_started or self.fd != invalid_fd);
        assert(!self.disc_active or self.v2_started);
        return self.fd != invalid_fd;
    }

    fn close(self: *PeerConn, outbox: *[quic.mtu]u8) void {
        if (self.fd != invalid_fd) {
            const t = &self.client.transport;
            if (t.online) {
                if (t.close(outbox, 0)) |bytes| {
                    _ = p.sendto(self.fd, bytes, p.MSG.NOSIGNAL, null, 0) catch {};
                } else |_| {}
            }
            self.client.clear();
            p.close(self.fd);
            self.fd = invalid_fd;
        }
        if (self.disc_active) self.disc_session.close_local();
        self.v2_started = false;
        self.disc_active = false;
        self.seen_peer_bidi_seq = 0;
        self.pending_tx.clear();
        self.discards = .{};
        assert(!self.is_open());
    }
};

const Runner = struct {
    engine_storage: v2_sched.V2Engine,
    engine: *v2_sched.V2Engine,
    identity: tls.ZakuraIdentity,
    disc_book_storage: disc_session.Book,
    disc_book: *disc_session.Book,
    disc_enabled: bool = false,
    conns: [max_peers]PeerConn,
    book: [max_book]BookEntry,
    book_len: u16 = 0,
    inbox: [quic.max_datagram]u8,
    outbox: [quic.mtu]u8,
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
        enable_discovery: bool,
        now_sec: u64,
        arena: *ibd.Arena,
    ) !void {
        var seed: [32]u8 = undefined;
        udp.fill_random(&seed);
        defer std.crypto.secureZero(u8, &seed);
        try self.identity.init_in_place(seed);
        const genesis = host.catalog.entries[0].hash;
        self.engine = &self.engine_storage;
        self.disc_book = &self.disc_book_storage;
        self.engine.init(
            host.network,
            host.catalog.height,
            host.catalog.tip(),
            genesis,
            target,
            arena,
        );
        for (&self.conns) |*cn| {
            cn.fd = invalid_fd;
            cn.v2_started = false;
            cn.disc_active = false;
            cn.seen_peer_bidi_seq = 0;
            cn.pending_tx.clear();
            cn.discards = .{};
        }
        self.book_len = 0;
        self.disc_enabled = false;
        if (enable_discovery) try self.init_discovery(host.network, now_sec);
        self.last_report_ms = 0;
        self.last_report_height = host.catalog.height;
        self.last_report_bytes = 0;
        self.last_report_commit_ms = 0;
        self.total_commit_ms = 0;
        self.last_checkpoint_height = host.catalog.height;
        assert(self.engine.committed_height == host.catalog.height);
    }

    fn init_discovery(self: *Runner, network: rules.Network, now_sec: u64) !void {
        var disc_key: [32]u8 = undefined;
        udp.fill_random(&disc_key);
        self.disc_book.init(.{
            .local_node_id = self.identity.node_id,
            .disclosure_key = disc_key,
            .scope = if (network == .regtest) .local_allowed else .public_only,
        });
        var sign_rand: [32]u8 = undefined;
        udp.fill_random(&sign_rand);
        const ctx = disc_local.context_for(network, now_sec);
        const seq = @max(@as(u64, 1), now_sec);
        const expires = now_sec + disc_local.default_record_ttl_secs;
        const services = [_][]const u8{
            disc_record.service_discovery,
            disc_record.service_header_sync,
            disc_record.service_block_sync,
        };
        var raw_buf: [disc_record.max_record_bytes]u8 = undefined;
        const signed = try disc_record.sign(
            &raw_buf,
            &self.identity,
            ctx,
            seq,
            expires,
            &.{},
            &services,
            sign_rand,
        );
        _ = try self.disc_book.ingest_local(signed, ctx);
        self.disc_enabled = true;
        assert(self.disc_book.local_record() != null);
    }

    fn add_seed(self: *Runner, seed: Seed, pinned: bool) void {
        if (seed.addr.getPort() == 0) return;
        if (std.mem.eql(u8, &seed.node_id, &self.identity.node_id)) return;
        for (self.book[0..self.book_len]) |*entry| {
            if (!std.mem.eql(u8, &entry.node_id, &seed.node_id)) continue;
            if (pinned) entry.pinned = true;
            if (!entry.connected and !entry.banned) entry.addr = seed.addr;
            return;
        }
        const entry = BookEntry{
            .addr = seed.addr,
            .node_id = seed.node_id,
            .pinned = pinned,
        };
        if (self.book_len < max_book) {
            self.book[self.book_len] = entry;
            self.book_len += 1;
        } else if (self.evict_book_slot()) |victim| {
            self.book[victim] = entry;
        }
        assert(self.book_len <= max_book);
    }

    fn evict_book_slot(self: *const Runner) ?u16 {
        assert(self.book_len == max_book);
        var victim: ?u16 = null;
        var oldest: u64 = std.math.maxInt(u64);
        for (0..self.book_len) |i| {
            const e = &self.book[i];
            if (e.connected or e.pinned) continue;
            if (e.banned) return @intCast(i);
            if (!e.tried) continue;
            if (e.last_dial_ms < oldest) {
                oldest = e.last_dial_ms;
                victim = @intCast(i);
            }
        }
        assert(victim == null or victim.? < max_book);
        return victim;
    }

    fn ingest_discovered_peers(self: *Runner) void {
        if (!self.disc_enabled) return;
        for (&self.disc_book.entries) |*entry| {
            if (!entry.occupied or entry.is_local or entry.addr_count == 0) continue;
            self.add_seed(.{
                .addr = entry.addrs[0],
                .node_id = entry.node_id,
            }, false);
        }
        assert(self.book_len <= max_book);
    }

    fn drop_conn(self: *Runner, slot: u8, now_ms: u64, ban: bool) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if (!cn.is_open()) return;
        const bidx = cn.book_idx;
        cn.close(&self.outbox);
        if (bidx < self.book_len) {
            self.book[bidx].connected = false;
            self.book[bidx].last_dial_ms = now_ms;
            if (ban) self.book[bidx].banned = true;
        }
        self.engine.on_disconnect(slot, now_ms);
        assert(!cn.is_open());
    }

    fn dial_up(self: *Runner, now_ms: u64, now_us: u64) void {
        for (0..max_peers) |i| {
            if (self.conns[i].is_open()) continue;
            const bidx = self.pick_dial_candidate(now_ms) orelse return;
            self.open_peer(@intCast(i), bidx, now_ms, now_us);
        }
        assert(self.book_len <= max_book);
    }

    fn pick_dial_candidate(self: *const Runner, now_ms: u64) ?u16 {
        for (0..self.book_len) |i| {
            const e = &self.book[i];
            if (e.connected or e.banned) continue;
            if (!e.tried or now_ms >= e.last_dial_ms + dial_cooldown_ms) {
                assert(i < self.book_len);
                return @intCast(i);
            }
        }
        return null;
    }

    fn open_peer(self: *Runner, slot: u8, bidx: u16, now_ms: u64, now_us: u64) void {
        assert(slot < max_peers and bidx < self.book_len);
        const entry = &self.book[bidx];
        entry.tried = true;
        entry.last_dial_ms = now_ms;
        const fd = p.socket(
            entry.addr.any.family,
            p.SOCK.DGRAM | p.SOCK.CLOEXEC | p.SOCK.NONBLOCK,
            p.IPPROTO.UDP,
        ) catch return;
        tune_udp_socket(fd);
        p.connect(fd, &entry.addr.any, entry.addr.getOsSockLen()) catch {
            p.close(fd);
            return;
        };
        const cn = &self.conns[slot];
        var entropy: quic.Entropy = undefined;
        udp.fill_entropy(&entropy);
        defer entropy.clear();
        cn.client.init(&cn.memory, &self.identity, entry.node_id, &entropy) catch {
            p.close(fd);
            return;
        };
        cn.fd = fd;
        cn.book_idx = bidx;
        cn.remote_id = entry.node_id;
        cn.started_us = now_us;
        cn.last_received_us = now_us;
        cn.last_keepalive_us = now_us;
        cn.v2_started = false;
        cn.disc_active = false;
        cn.seen_peer_bidi_seq = 0;
        cn.bytes_written = 0;
        cn.pending_tx.clear();
        cn.discards = .{};
        entry.connected = true;
        self.flush_quic(slot, now_us, now_ms);
    }

    fn flush_quic(self: *Runner, slot: u8, now_us: u64, now_ms: u64) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if (!cn.is_open()) return;
        const t = &cn.client.transport;
        for (0..max_udp_sends_per_turn) |_| {
            const bytes = (t.send(&self.outbox, now_us) catch {
                self.drop_conn(slot, now_ms, false);
                return;
            }) orelse return;
            const n = p.sendto(cn.fd, bytes, p.MSG.NOSIGNAL, null, 0) catch |err| switch (err) {
                error.WouldBlock => return,
                else => {
                    self.drop_conn(slot, now_ms, false);
                    return;
                },
            };
            if (n != bytes.len) {
                self.drop_conn(slot, now_ms, false);
                return;
            }
        }
    }

    fn poll_io(self: *Runner, timer: *tcp.Timer) !void {
        var fds: [max_peers]p.pollfd = undefined;
        var map_slot: [max_peers]u8 = undefined;
        var n_fds: usize = 0;
        const now_us = tcp.elapsed_us(timer);
        const now_ms = now_us / std.time.us_per_ms;
        for (0..max_peers) |i| {
            const slot: u8 = @intCast(i);
            const cn = &self.conns[slot];
            if (!cn.is_open()) continue;
            if (!self.tick_quic_conn(slot, now_us, now_ms)) continue;
            fds[n_fds] = .{ .fd = cn.fd, .events = p.POLL.IN, .revents = 0 };
            map_slot[n_fds] = slot;
            n_fds += 1;
        }
        if (n_fds == 0) {
            var dummy: [1]p.pollfd = undefined;
            _ = p.poll(dummy[0..0], 20) catch {};
            return;
        }
        const timeout_ms: i32 = if (self.engine.in_flight_total() > 0) 5 else 20;
        const ready = p.poll(fds[0..n_fds], timeout_ms) catch return;
        if (ready == 0) return;
        const rx_us = tcp.elapsed_us(timer);
        const rx_ms = rx_us / std.time.us_per_ms;
        for (0..n_fds) |k| {
            const rev = fds[k].revents;
            if (rev == 0) continue;
            const slot = map_slot[k];
            if ((rev & (p.POLL.ERR | p.POLL.HUP | p.POLL.NVAL)) != 0) {
                self.drop_conn(slot, rx_ms, false);
                continue;
            }
            if ((rev & p.POLL.IN) != 0) self.drain_udp(slot, rx_us, rx_ms);
        }
    }

    fn tick_quic_conn(self: *Runner, slot: u8, now_us: u64, now_ms: u64) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const t = &cn.client.transport;
        if (!t.confirmed and now_us > cn.started_us + handshake_timeout_us) {
            self.drop_conn(slot, now_ms, false);
            return false;
        }
        if (now_us > t.idle_deadline(cn.last_received_us)) {
            self.drop_conn(slot, now_ms, false);
            return false;
        }
        if (t.confirmed and now_us >= cn.last_received_us + keepalive_interval_us and
            now_us >= cn.last_keepalive_us + keepalive_interval_us)
        {
            const app_idx = @intFromEnum(quic.Space.application);
            if (t.probe[app_idx] == 0) {
                t.probe[app_idx] = 1;
                cn.last_keepalive_us = now_us;
            }
        }
        t.tick(now_us) catch {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        self.flush_quic(slot, now_us, now_ms);
        return cn.is_open();
    }

    fn drain_udp(self: *Runner, slot: u8, now_us: u64, now_ms: u64) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const t = &cn.client.transport;
        for (0..max_udp_reads_per_turn) |_| {
            const n = p.recv(cn.fd, &self.inbox, p.MSG.DONTWAIT) catch |err| switch (err) {
                error.WouldBlock => return,
                else => {
                    self.drop_conn(slot, now_ms, false);
                    return;
                },
            };
            if (n == 0) continue;
            const before = t.stats.packets;
            cn.client.receive(self.inbox[0..n], now_us) catch {
                self.drop_conn(slot, now_ms, false);
                return;
            };
            if (t.stats.packets != before) cn.last_received_us = now_us;
        }
        assert(cn.is_open());
    }

    fn pump_peers(
        self: *Runner,
        host: *const Host,
        arena: *ibd.Arena,
        timer: *tcp.Timer,
        now_sec: u64,
    ) void {
        const now_us = tcp.elapsed_us(timer);
        const now_ms = now_us / std.time.us_per_ms;
        const head = &host.head;
        const cat_src = v2_exchange.CatalogSource.init(&host.catalog, head.chain.work);
        const source = cat_src.as_source();
        for (0..max_peers) |i| {
            const slot: u8 = @intCast(i);
            const cn = &self.conns[slot];
            if (!cn.is_open()) continue;
            const client = &cn.client;
            const transport = &client.transport;
            if (!transport.confirmed) continue;
            if (!cn.v2_started) {
                if (!self.start_v2_peer(slot, host.network, now_ms)) continue;
            }
            self.pump_one_peer(slot, source, arena, now_ms, now_sec);
            if (cn.is_open()) self.flush_quic(slot, tcp.elapsed_us(timer), now_ms);
        }
        self.dispatch_ranges(now_ms, source, timer);
        self.ingest_discovered_peers();
        assert(self.engine.ready_peer_count <= max_peers);
    }

    fn start_v2_peer(self: *Runner, slot: u8, network: rules.Network, now_ms: u64) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const session = &cn.client.session;
        const alpn = session.negotiated_alpn() orelse {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        const proto = wire_v2.protocol_for_alpn(alpn) orelse {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        var cfg = v2_exchange.Config.for_network(
            .initiator,
            network,
            self.identity.node_id,
            cn.remote_id,
        );
        cfg.handshake.supported_capabilities &= ~wire_root.tx_relay.cap_tx_relay;
        cfg.handshake.supported_capabilities &= ~v2_link_bp.capability;
        if (self.disc_enabled) {
            cfg.handshake.supported_capabilities |= disc_session.capability;
        }
        cfg.selected_protocol = proto;
        cfg.limits = v2_link.default_limits;
        cn.exchange = v2_exchange.Exchange.init(cfg, .{
            .control_rx = &cn.control_rx,
            .header_rx = &cn.header_rx,
            .block_rx = &cn.block_rx,
        }) catch {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        var nonce: [32]u8 = undefined;
        udp.fill_random(&nonce);
        cn.exchange.start(now_ms, nonce) catch {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        cn.v2_started = true;
        self.engine.activate_peer(slot, now_ms);
        assert(cn.v2_started);
        return true;
    }

    fn pump_one_peer(
        self: *Runner,
        slot: u8,
        source: v2_exchange.ChainSource,
        arena: *ibd.Arena,
        now_ms: u64,
        now_sec: u64,
    ) void {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const mux = &cn.client.transport.mux;
        _ = mux.reap_closed();
        cn.exchange.tick(now_ms) catch {
            self.drop_conn(slot, now_ms, false);
            return;
        };
        if (!self.flush_pending_tx(slot, mux, now_ms)) return;
        v2_mux.drain_ignored_streams(mux, &cn.discards, &cn.rx_chunk);
        if (!self.admit_peer_streams(slot, mux, now_ms)) return;
        if (!self.read_all_streams(slot, mux, source, arena, now_ms)) return;
        if (!self.drive_header_actions(slot, now_ms)) return;
        if (!self.drain_exchange_outbound(slot, mux, source, now_ms)) return;
        self.pump_discovery(slot, mux, now_ms, now_sec);
    }

    fn flush_pending_tx(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        const sid = cn.pending_tx.stream_id;
        const outcome = cn.pending_tx.flush(&cn.tx_buf, mux, &cn.bytes_written) catch {
            self.drop_conn(slot, now_ms, false);
            return false;
        };
        if (outcome == .stream_reset) {
            cn.exchange.on_stream_reset(sid, v2_exchange.control.close_neutral, now_ms) catch {
                self.drop_conn(slot, now_ms, false);
                return false;
            };
        }
        return true;
    }

    fn admit_peer_streams(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        for (0..16) |_| {
            if (cn.seen_peer_bidi_seq >= mux.next_peer_bidi_seq) break;
            if (!cn.exchange.is_established()) break;
            const sid = quic_streams.make_stream_id(.server, .bidi, cn.seen_peer_bidi_seq) catch {
                self.drop_conn(slot, now_ms, false);
                return false;
            };
            cn.seen_peer_bidi_seq += 1;
            cn.exchange.on_stream_opened(sid, now_ms) catch |err| switch (err) {
                error.PendingStreamsFull => {
                    cn.discards.add(sid);
                    v2_mux.abort_mux_stream(mux, sid, v2_exchange.control.close_resource);
                    continue;
                },
                else => {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                },
            };
        }
        return true;
    }

    fn read_all_streams(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        source: v2_exchange.ChainSource,
        arena: *ibd.Arena,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if (cn.exchange.ctrl.control_stream_id) |cid| {
            if (!self.read_one_stream(slot, mux, cid, source, arena, now_ms)) return false;
        }
        var pi: usize = 0;
        while (pi < cn.exchange.pending_len) {
            const sid = cn.exchange.pending[pi].stream_id;
            const before = cn.exchange.pending_len;
            if (!self.read_one_stream(slot, mux, sid, source, arena, now_ms)) return false;
            if (cn.exchange.pending_len == before) pi += 1;
        }
        if (cn.exchange.header_stream) |hs| {
            if (!self.read_one_stream(slot, mux, hs.stream_id, source, arena, now_ms)) {
                return false;
            }
        }
        cn.exchange.set_expected_hashes(self.engine.expected_hashes());
        if (cn.exchange.block_stream) |bs| {
            if (!self.read_one_stream(slot, mux, bs.stream_id, source, arena, now_ms)) {
                return false;
            }
        }
        return true;
    }

    fn read_one_stream(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        sid: u64,
        source: v2_exchange.ChainSource,
        arena: *ibd.Arena,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        for (0..max_stream_reads_per_turn) |_| {
            const rd = mux.read_stream(sid, &cn.rx_chunk) catch |err| switch (err) {
                error.StreamNotFound, error.StreamClosed => return true,
                error.StreamReset => {
                    _ = mux.ack_reset(sid) catch {};
                    cn.exchange.on_stream_reset(
                        sid,
                        v2_exchange.control.close_neutral,
                        now_ms,
                    ) catch {
                        self.drop_conn(slot, now_ms, false);
                        return false;
                    };
                    return true;
                },
                else => {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                },
            };
            if (rd.bytes == 0 and !rd.fin) return true;
            var off: usize = 0;
            var fed_empty_fin = false;
            while (off < rd.bytes or (rd.fin and !fed_empty_fin)) {
                if (rd.bytes == 0) fed_empty_fin = true;
                const res = cn.exchange.feed_stream_data(
                    sid,
                    cn.rx_chunk[off..rd.bytes],
                    rd.fin,
                    now_ms,
                    source,
                ) catch {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                };
                off += res.consumed;
                const rejected = res.event == .stream_rejected;
                if (!self.handle_v2_event(slot, mux, res.event, arena, now_ms)) return false;
                if (rejected) return true;
                if (rd.bytes > 0 and off == rd.bytes) break;
                if (res.consumed == 0 and rd.bytes > 0) break;
            }
            if (rd.fin) return true;
        }
        return true;
    }

    fn handle_v2_event(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        event: v2_exchange.Event,
        arena: *ibd.Arena,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        switch (event) {
            .none, .handshake_complete, .stream_opened, .header_subscribe, .block_request => {},
            .stream_rejected => |rej| {
                cn.discards.add(rej.stream_id);
                v2_mux.abort_mux_stream(mux, rej.stream_id, rej.error_code);
            },
            .header_status => |st| self.engine.on_header_status(slot, st, now_ms),
            .block_status => |st| self.engine.on_block_status(slot, st, now_ms),
            .headers_page => |*pg| {
                if (!self.engine.on_headers_page(slot, pg, now_ms)) {
                    self.drop_conn(slot, now_ms, true);
                    return false;
                }
                cn.exchange.set_expected_hashes(self.engine.expected_hashes());
            },
            .headers_outcome => self.engine.on_headers_outcome(slot, now_ms),
            .candidate_block => |*cand| {
                if (!self.engine.on_candidate_block(slot, cand, now_ms, arena)) {
                    self.drop_conn(slot, now_ms, true);
                    return false;
                }
            },
            .blocks_done => |ending| self.engine.on_blocks_done(slot, ending, now_ms),
            .range_unavailable => |ending| {
                if (!self.engine.on_range_unavailable(slot, ending, now_ms)) {
                    self.drop_conn(slot, now_ms, true);
                    return false;
                }
            },
        }
        return true;
    }

    fn drive_header_actions(self: *Runner, slot: u8, now_ms: u64) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        if (!cn.exchange.is_established()) return true;
        const hs = &(cn.exchange.headers orelse return true);
        const act = self.engine.poll_header_action(
            slot,
            now_ms,
            hs.pending_sub_tx != null,
            hs.sub != null,
        );
        switch (act) {
            .none => {},
            .open => |op| {
                hs.open_custom_subscription(
                    op.sub_id,
                    op.target_hash,
                    op.target_height,
                    op.acknowledged,
                    op.locators[0..op.locator_count],
                    op.locator_heights[0..op.locator_count],
                    op.credit_headers,
                    op.credit_bytes,
                ) catch {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                };
            },
            .grant => |gr| {
                hs.queue_custom_grant(
                    gr.sub_id,
                    gr.seq,
                    gr.target_hash,
                    gr.acknowledged,
                    gr.add_headers,
                    gr.add_bytes,
                ) catch {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                };
            },
            .close => |cl| {
                hs.queue_custom_close(cl.sub_id, cl.seq, cl.target_hash, cl.acknowledged) catch {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                };
            },
        }
        return true;
    }

    fn dispatch_ranges(
        self: *Runner,
        now_ms: u64,
        source: v2_exchange.ChainSource,
        timer: *tcp.Timer,
    ) void {
        assert(self.engine.ready_peer_count <= max_peers);
        for (0..64) |_| {
            const assign = self.engine.next_range_assignment(now_ms) orelse break;
            const cn = &self.conns[assign.slot];
            if (!cn.is_open() or !cn.v2_started) {
                self.drop_conn(assign.slot, now_ms, false);
                continue;
            }
            const bs = &(cn.exchange.blocks orelse {
                self.drop_conn(assign.slot, now_ms, false);
                continue;
            });
            bs.request_range(assign.start_height, assign.count) catch {
                self.drop_conn(assign.slot, now_ms, false);
                continue;
            };
            const mux = &cn.client.transport.mux;
            if (self.drain_exchange_outbound(assign.slot, mux, source, now_ms)) {
                self.flush_quic(assign.slot, tcp.elapsed_us(timer), now_ms);
            }
        }
    }

    fn drain_exchange_outbound(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        source: v2_exchange.ChainSource,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const cn = &self.conns[slot];
        for (0..64) |_| {
            if (cn.pending_tx.active) {
                if (!self.flush_pending_tx(slot, mux, now_ms)) return false;
                if (cn.pending_tx.active) return true;
            }
            const action = (cn.exchange.poll_action(source, &cn.tx_buf) catch {
                self.drop_conn(slot, now_ms, false);
                return false;
            }) orelse return true;
            switch (action) {
                .open_stream => |op| {
                    cn.pending_tx.arm(op.role, op.stream_id, op.bytes.len, op.fin, true);
                },
                .send_bytes => |sb| {
                    cn.pending_tx.arm(sb.role, sb.stream_id, sb.bytes.len, sb.fin, false);
                },
                .reset_stream => |rs| {
                    cn.discards.add(rs.stream_id);
                    v2_mux.abort_mux_stream(mux, rs.stream_id, rs.error_code);
                },
                .close_connection => {
                    self.drop_conn(slot, now_ms, false);
                    return false;
                },
            }
        }
        return true;
    }

    fn pump_discovery(
        self: *Runner,
        slot: u8,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        now_sec: u64,
    ) void {
        assert(slot < max_peers);
        if (!self.disc_enabled) return;
        const cn = &self.conns[slot];
        const ex = &cn.exchange;
        if (!ex.is_established() or !ex.established_streams_queued) return;
        if (ex.need_open_header or ex.need_open_block or cn.pending_tx.needs_open) return;
        const neg = ex.negotiated() orelse return;
        if ((neg.accepted_capabilities & disc_session.capability) == 0) return;
        if (!cn.disc_active) {
            cn.disc_session.init(
                self.disc_book,
                cn.remote_id,
                .client,
                now_ms,
                now_sec,
            ) catch return;
            cn.disc_active = true;
        }
        cn.disc_session.pump(mux, now_ms, now_sec) catch {
            cn.disc_session.close_local();
            cn.disc_active = false;
        };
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
        for (0..32) |_| {
            const now_ms = tcp.elapsed_ms(timer);
            const raw_count = self.engine.ready_group_len(now_ms);
            if (raw_count == 0) return;
            const count = self.authenticate_ready_group(host, arena, raw_count);
            if (self.engine.first_malformed_in_group(arena, count)) |bad_h| {
                if (self.engine.quarantine_bad_block(bad_h, now_ms)) |bad_slot| {
                    self.drop_conn(bad_slot, now_ms, true);
                }
                break;
            }
            const t0 = tcp.elapsed_ms(timer);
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
            "ibd-v2 height {d}/{d} {d} blk/s {d:.2} MB/s commit {d}ms peers {d}/{d} in {d} q {d}\n",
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

fn tune_udp_socket(fd: p.socket_t) void {
    assert(fd >= 0);
    const sz: i32 = udp_buf_request;
    p.setsockopt(fd, p.SOL.SOCKET, p.SO.RCVBUF, std.mem.asBytes(&sz)) catch {};
    p.setsockopt(fd, p.SOL.SOCKET, p.SO.SNDBUF, std.mem.asBytes(&sz)) catch {};
    assert(sz == udp_buf_request);
}

fn seed_defaults(runner: *Runner, network: rules.Network) void {
    const testnet_seeds = [_][]const u8{
        "884eb8c4e0d6005bd3a6e086df064efc12b866632dababa4249b2ceb42d43982@167.99.103.111:8234",
        "1d0dd618bb699637322dcbf20a0830fe9078733ba13c3ee01768bfb518653064@164.92.209.78:8234",
        "b5410aedf93d00bbc9f93405a4c054b30289da9b76269432a5e6e0e132f0480c@206.189.148.0:8234",
    };
    const list: []const []const u8 = switch (network) {
        .testnet => &testnet_seeds,
        .mainnet, .regtest => &.{},
    };
    for (list) |spec| {
        const seed = parse_seed(spec) catch unreachable;
        runner.add_seed(seed, true);
    }
    assert(runner.book_len <= max_book);
}

fn drive_loop(runner: *Runner, host: *Host, arena: *ibd.Arena, timer: *tcp.Timer) !void {
    assert(!host.stopped);
    for (0..max_turns) |_| {
        if (quitting.load(.monotonic) or runner.engine.is_complete()) break;
        const now_us = tcp.elapsed_us(timer);
        const now_ms = now_us / std.time.us_per_ms;
        runner.dial_up(now_ms, now_us);
        try runner.poll_io(timer);
        runner.pump_peers(host, arena, timer, try tcp.seconds());
        if (runner.engine.tick(tcp.elapsed_ms(timer))) |stalled| {
            runner.drop_conn(stalled, tcp.elapsed_ms(timer), false);
        }
        try runner.commit_ready(host, arena, timer, try tcp.seconds());
        runner.maybe_report(tcp.elapsed_ms(timer));
    }
    if (!quitting.load(.monotonic) and !runner.engine.is_complete()) {
        return error.SyncIncomplete;
    }
    assert(host.head.chain.height == host.catalog.height);
}

/// Runs multi-peer pipelined P2P v2 (`p2p-v2/5` QUIC) IBD from `host.catalog.height`.
pub fn run(
    host: *Host,
    explicit_seeds: []const Seed,
    target: ?u32,
    allow_discovery: bool,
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

    const discover = allow_discovery and (host.network != .regtest or explicit_seeds.len > 0);
    try runner.init_state(host, target, discover, try tcp.seconds(), arena);
    defer runner.identity.wipe();
    if (explicit_seeds.len > 0) {
        for (explicit_seeds) |s| runner.add_seed(s, true);
    } else {
        seed_defaults(runner, host.network);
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
        for (0..max_peers) |s| runner.conns[s].close(&runner.outbox);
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

test "daemon/ibd_v2: parse_seed validates hex node_id and endpoint" {
    const valid = "1d0dd618bb699637322dcbf20a0830fe9078733ba13c3ee01768bfb518653064" ++
        "@164.92.209.78:8234";
    const parsed = try parse_seed(valid);
    try std.testing.expectEqual(@as(u16, 8234), parsed.addr.getPort());
    try std.testing.expectEqual(@as(u8, 0x1d), parsed.node_id[0]);
    try std.testing.expectEqual(@as(u8, 0x64), parsed.node_id[31]);
    try std.testing.expectError(error.InvalidArguments, parse_seed("164.92.209.78:8234"));
    try std.testing.expectError(error.InvalidArguments, parse_seed("deadbeef@164.92.209.78:8234"));
}
