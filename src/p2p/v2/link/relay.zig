//! Bounded relay attachment and 13-byte prelude demultiplexer for `v2_link.Link(Host)`.
//!
//! Keeps `v2_link.Link(Host)` free of `service.Memory` and `v2_relay_link.Adapter` storage:
//! callers allocate and own `*service.Service(Host)` and `*v2_relay_link.Adapter(Host)` at
//! startup and attach them via `Link.enable_relay(owner, relay)` right after `Link.init`.
//!
//! Stream isolation without modifying `v2_exchange`:
//! - When `cap_tx_relay` (`1 << 11`) is negotiated, `PreludeSniffer` reads at most the first
//!   13 bytes (`v2.codec.stream_prelude_min_bytes`) from each peer-opened bidirectional stream
//!   after the control stream (`seq >= 1`), leaving byte 13+ untouched in `StreamMux`.
//! - Valid persistent kind 9 / kind 10 preludes (`flags & 1 == 0`) are handed off to
//!   `v2_relay_link.Adapter.accept_handoff` without entering `v2_exchange` or `v2_link.discards`.
//! - All other streams (kind 5 header sync, kind 6 block sync, unknown kinds, malformed/truncated
//!   preludes) are forwarded verbatim to `v2_exchange` so sync and close semantics are unchanged.
//!
//! Provenance and licensing:
//! - Zakura `p2p-v2/5` `StreamPrelude` (13 B), `ZAKURA_CAP_TX_RELAY` (`1 << 11`), kind 9/10
//!   multi-stream layout, and close taxonomy: stock Zakura
//!   (`zakura-network/src/zakura/{handler,tx_relay}`, dual-licensed MIT / Apache-2.0).
//! - QUIC stream read semantics (`read_stream` bounded slice): RFC 9000 (IETF Simplified BSD)
//!   and local `src/quic/streams/root.zig`, `src/p2p/v2/relay/link.zig`.

const std = @import("std");
const assert = std.debug.assert;
const quic_streams = @import("../../../quic/root.zig").streams;
const service = @import("../../../node/root.zig").service;
const txpool = @import("../../../mempool/root.zig").pool;
const v2 = @import("../../../wire/root.zig").v2;
const v2_exchange = @import("../exchange/root.zig");
const v2_relay = @import("../relay/root.zig");
const v2_relay_link = @import("../relay/link.zig");

/// Maximum concurrent peer-opened bidirectional streams awaiting 13-byte prelude classification.
pub const max_sniff_streams: usize = 16;

/// Exact 13-byte base `StreamPrelude` header length read before demultiplexing.
pub const sniff_bytes: usize = v2.codec.stream_prelude_min_bytes;

/// Maximum ALPN byte length copied into `Attachment`.
const max_alpn_bytes: usize = 32;

comptime {
    assert(sniff_bytes == 13);
    assert(max_sniff_streams >= v2_exchange.max_pending_streams);
    assert(@sizeOf(PreludeSniffer) <= 1024);
}

/// Forwarded non-relay stream (sync, unknown, or malformed prelude) for `v2_exchange`.
pub const ExchangeStream = struct {
    stream_id: u64,
    bytes: [sniff_bytes]u8,
    len: u8,
    fin: bool,
};

/// Result of polling one ready or expired slot from `PreludeSniffer`.
pub const SniffOutcome = union(enum) {
    none,
    relay_handoff: v2_relay_link.Handoff,
    exchange_stream: ExchangeStream,
    prelude_timeout: u64,
};

/// Bounded 13-byte prelude classifier that never consumes byte 13+ from `StreamMux`.
pub const PreludeSniffer = struct {
    pub const Slot = struct {
        active: bool = false,
        stream_id: u64 = 0,
        opened_ms: u64 = 0,
        buf: [sniff_bytes]u8 = [_]u8{0} ** sniff_bytes,
        len: u8 = 0,
        fin: bool = false,
    };

    slots: [max_sniff_streams]Slot = [_]Slot{.{}} ** max_sniff_streams,
    active_count: u8 = 0,

    pub fn clear(self: *PreludeSniffer) void {
        for (&self.slots) |*s| s.* = .{};
        self.active_count = 0;
        assert(self.active_count == 0);
        assert(!self.slots[0].active);
    }

    pub fn contains(self: *const PreludeSniffer, stream_id: u64) bool {
        assert(self.active_count <= max_sniff_streams);
        for (&self.slots) |*s| {
            if (s.active and s.stream_id == stream_id) {
                assert(self.active_count > 0);
                return true;
            }
        }
        return false;
    }

    /// Registers one peer-opened bidirectional stream for 13-byte prelude inspection.
    pub fn add(self: *PreludeSniffer, stream_id: u64, now_ms: u64) bool {
        assert(self.active_count <= max_sniff_streams);
        if (self.contains(stream_id)) return true;
        for (&self.slots) |*s| {
            if (!s.active) {
                s.* = .{
                    .active = true,
                    .stream_id = stream_id,
                    .opened_ms = now_ms,
                };
                self.active_count += 1;
                assert(self.active_count <= max_sniff_streams);
                return true;
            }
        }
        assert(self.active_count == max_sniff_streams);
        return false;
    }

    /// Returns earliest monotonic prelude timeout across all pending sniffed streams.
    pub fn earliest_deadline_ms(self: *const PreludeSniffer, timeout_ms: u64) ?u64 {
        assert(self.active_count <= max_sniff_streams);
        var best: ?u64 = null;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            const d = s.opened_ms +| timeout_ms;
            best = if (best) |cur| @min(cur, d) else d;
        }
        assert((best != null) == (self.active_count > 0));
        return best;
    }

    /// Reads up to 13 bytes per pending slot and returns the first classified or timed-out stream.
    pub fn poll_one(
        self: *PreludeSniffer,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        timeout_ms: u64,
        bytes_read_out: *u64,
    ) quic_streams.Error!SniffOutcome {
        assert(self.active_count <= max_sniff_streams);
        if (self.active_count == 0) return .none;
        for (&self.slots) |*slot| {
            if (!slot.active) continue;
            const out = try self.step_slot(slot, mux, now_ms, timeout_ms, bytes_read_out);
            if (out != .none) {
                assert(self.active_count < max_sniff_streams);
                return out;
            }
        }
        assert(self.active_count <= max_sniff_streams);
        return .none;
    }

    fn step_slot(
        self: *PreludeSniffer,
        slot: *Slot,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        timeout_ms: u64,
        bytes_read_out: *u64,
    ) quic_streams.Error!SniffOutcome {
        assert(slot.active);
        assert(slot.len < sniff_bytes);
        const sid = slot.stream_id;
        const info = mux.stream_info(sid) catch {
            self.release_slot(slot);
            return .none;
        };
        const rs = info.recv_state orelse return .none;
        if (rs == .reset_recvd) {
            _ = mux.ack_reset(sid) catch {};
            self.release_slot(slot);
            return .none;
        }
        if (info.readable_bytes > 0 or rs == .data_recvd) {
            const dst = slot.buf[slot.len..sniff_bytes];
            const rd = mux.read_stream(sid, dst) catch |err| switch (err) {
                error.StreamReset, error.StreamNotFound => {
                    self.release_slot(slot);
                    return .none;
                },
                else => return err,
            };
            slot.len += @intCast(rd.bytes);
            if (rd.fin) slot.fin = true;
            bytes_read_out.* +|= rd.bytes;
        }
        if (slot.len == sniff_bytes) return self.classify_full_slot(slot);
        if (slot.fin) return self.take_exchange_stream(slot);
        if (now_ms >= slot.opened_ms +| timeout_ms) {
            self.release_slot(slot);
            return .{ .prelude_timeout = sid };
        }
        return .none;
    }

    fn classify_full_slot(self: *PreludeSniffer, slot: *Slot) SniffOutcome {
        assert(slot.active and slot.len == sniff_bytes);
        const sid = slot.stream_id;
        const fin = slot.fin;
        const pre = v2.decode_stream_prelude(&slot.buf) catch {
            return self.take_exchange_stream(slot);
        };
        if (pre.request_id == null and
            v2_relay_link.classify_stream_kind(pre.stream_kind) == .tx_relay)
        {
            self.release_slot(slot);
            assert(pre.stream_kind == v2_relay.data_stream_kind or
                pre.stream_kind == v2_relay.state_stream_kind);
            return .{ .relay_handoff = .{
                .stream_id = sid,
                .prelude = pre,
                .tail = &.{},
                .fin = fin,
            } };
        }
        return self.take_exchange_stream(slot);
    }

    fn take_exchange_stream(self: *PreludeSniffer, slot: *Slot) SniffOutcome {
        assert(slot.active and slot.len <= sniff_bytes);
        const out = ExchangeStream{
            .stream_id = slot.stream_id,
            .bytes = slot.buf,
            .len = slot.len,
            .fin = slot.fin,
        };
        self.release_slot(slot);
        assert(!slot.active);
        return .{ .exchange_stream = out };
    }

    fn release_slot(self: *PreludeSniffer, slot: *Slot) void {
        assert(slot.active and self.active_count > 0);
        slot.* = .{};
        self.active_count -= 1;
        assert(self.active_count < max_sniff_streams);
    }
};

/// Non-owning attachment linking `v2_link.Link(Host)` to caller-owned `Service` and `Adapter`.
pub fn Attachment(comptime Host: type) type {
    const Service = service.Service(Host);
    const RelayAdapter = v2_relay_link.Adapter(Host);

    return struct {
        const Self = @This();

        owner: ?*Service = null,
        adapter: ?*RelayAdapter = null,
        alpn_buf: [max_alpn_bytes]u8 = [_]u8{0} ** max_alpn_bytes,
        alpn_len: u8 = 0,
        short_id_key: u64 = 1,
        initialized: bool = false,
        negotiated: bool = false,
        sniffer: PreludeSniffer = .{},

        /// Resets attachment state during `Link.init`, saving ALPN and deterministic short-ID key.
        pub fn reset(
            self: *Self,
            alpn: []const u8,
            local_node_id: [32]u8,
            remote_node_id: [32]u8,
            local_nonce: [32]u8,
        ) void {
            assert(alpn.len > 0);
            self.owner = null;
            self.adapter = null;
            self.initialized = false;
            self.negotiated = false;
            self.sniffer.clear();
            const copy_len: usize = @min(alpn.len, max_alpn_bytes);
            @memcpy(self.alpn_buf[0..copy_len], alpn[0..copy_len]);
            self.alpn_len = @intCast(copy_len);
            self.short_id_key = derive_short_id_key(local_node_id, remote_node_id, local_nonce);
            assert(self.short_id_key != 0);
        }

        /// Binds caller-owned `owner` and `adapter` right after `Link.init`.
        pub fn attach(self: *Self, owner: *Service, adapter: *RelayAdapter) void {
            assert(!self.initialized);
            self.owner = owner;
            self.adapter = adapter;
            self.negotiated = false;
            adapter.disable();
            assert(self.is_attached());
        }

        pub fn is_attached(self: *const Self) bool {
            assert((self.owner == null) == (self.adapter == null));
            assert(!self.negotiated or self.owner != null);
            return self.owner != null and self.adapter != null;
        }

        pub fn needs_sniffing(self: *const Self) bool {
            assert(!self.negotiated or self.is_attached());
            if (!self.negotiated) return false;
            const ad = self.adapter orelse return false;
            assert(self.initialized);
            return ad.is_enabled() and !ad.is_closed();
        }

        pub fn is_active(self: *const Self) bool {
            assert(!self.negotiated or self.is_attached());
            if (!self.negotiated) return false;
            const ad = self.adapter orelse return false;
            assert(self.initialized);
            return ad.is_active();
        }

        pub fn owns_stream(self: *const Self, stream_id: u64) bool {
            assert(!self.negotiated or self.is_attached());
            if (self.sniffer.contains(stream_id)) return true;
            const ad = self.adapter orelse return false;
            assert(self.owner != null);
            return ad.owns_stream(stream_id);
        }

        /// Activates `adapter` once after control handshake negotiates `cap_tx_relay` (`1 << 11`).
        pub fn maybe_init_after_handshake(
            self: *Self,
            role: v2_relay.Role,
            neg: v2_exchange.Negotiated,
            now_ms: u64,
        ) v2_relay_link.Adapter(Host).Error!void {
            if (!self.is_attached() or self.initialized) return;
            const ad = self.adapter.?;
            const wire_id: u64 = if (role == .initiator) 1 else 0;
            const enabled = try ad.init_from_negotiated(
                role,
                self.alpn_buf[0..self.alpn_len],
                neg.accepted_capabilities,
                neg.limits,
                wire_id,
                self.short_id_key,
                now_ms,
            );
            self.initialized = true;
            self.negotiated = enabled;
            assert(self.initialized);
            assert(self.negotiated == ad.is_enabled());
        }

        pub fn announce_tx(self: *Self, ids: txpool.Ids) bool {
            assert(!self.negotiated or self.is_attached());
            if (!self.negotiated) return false;
            const ad = self.adapter orelse return false;
            assert(self.initialized);
            return ad.announce_tx(v2_relay.TxId.from_digest_ids(ids));
        }

        pub fn forget_tx(self: *Self, ids: txpool.Ids) void {
            assert(!self.negotiated or self.is_attached());
            if (!self.negotiated) return;
            const ad = self.adapter orelse return;
            assert(self.initialized);
            ad.forget_tx(v2_relay.TxId.from_digest_ids(ids));
        }

        pub fn close_local(self: *Self) void {
            self.sniffer.clear();
            if (self.adapter) |ad| ad.close_local();
            assert(self.sniffer.active_count == 0);
            assert(self.adapter == null or !self.adapter.?.is_enabled() or
                self.adapter.?.is_closed());
        }

        pub fn stats(self: *const Self) ?v2_relay_link.Stats {
            assert((self.owner == null) == (self.adapter == null));
            const ad = self.adapter orelse return null;
            const out = ad.stats();
            assert(out.enabled == ad.is_enabled());
            return out;
        }

        pub fn next_wake_ms(self: *const Self, now_ms: u64, prelude_timeout_ms: u64) ?u64 {
            assert((self.owner == null) == (self.adapter == null));
            var best = self.sniffer.earliest_deadline_ms(prelude_timeout_ms);
            if (self.adapter) |ad| {
                if (ad.next_wake_ms(now_ms)) |d| {
                    best = if (best) |cur| @min(cur, d) else d;
                }
            }
            assert(self.sniffer.active_count <= max_sniff_streams);
            return best;
        }
    };
}

/// Converts a `v2_relay_link` close action to `v2_exchange.CloseAction` preserving error code.
pub fn map_relay_close(maybe_ca: ?v2_relay_link.CloseAction) v2_exchange.CloseAction {
    const ca = maybe_ca orelse return .{
        .error_code = v2_exchange.control.close_neutral,
        .reason = .stream_protocol_fault,
    };
    const reason: v2_exchange.CloseReason = switch (ca.reason) {
        .local_shutdown => .local_shutdown,
        .bad_hello, .no_hello_first, .hello_twice => .bad_prelude,
        else => .stream_protocol_fault,
    };
    assert(ca.error_code <= v2_exchange.control.close_unknown_stream);
    assert(reason != .none);
    return .{ .error_code = ca.error_code, .reason = reason };
}

/// Derives a deterministic non-zero 64-bit short-ID key from connection identities and nonce.
pub fn derive_short_id_key(
    local_node_id: [32]u8,
    remote_node_id: [32]u8,
    local_nonce: [32]u8,
) u64 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zakura-tx-relay-short-id-key-v1");
    h.update(&local_node_id);
    h.update(&remote_node_id);
    h.update(&local_nonce);
    const out = h.finalResult();
    const raw = std.mem.readInt(u64, out[0..8], .little);
    const key: u64 = if (raw == 0) 0x5a41_4b55_5241_5458 else raw;
    assert(key != 0);
    assert(out.len == 32);
    return key;
}

const testing = std.testing;

test "v2_link_relay: PreludeSniffer classifies kind 9/10 without consuming byte 13+" {
    var slots: [4]quic_streams.StreamSlot = undefined;
    var rbuf: [4 * 1024]u8 = undefined;
    var rrng: [4 * 16]quic_streams.RecvRange = undefined;
    var sbuf: [4 * 1024]u8 = undefined;
    var srng: [4 * 16]quic_streams.ByteRange = undefined;
    var inflight: [64]quic_streams.InFlightFrame = undefined;
    var mux = try quic_streams.StreamMux.init(.{
        .streams = &slots,
        .recv_bytes = &rbuf,
        .recv_ranges = &rrng,
        .send_bytes = &sbuf,
        .send_ranges = &srng,
        .in_flight = &inflight,
    }, .{
        .role = .server,
        .recv_buf_per_stream = 1024,
        .recv_ranges_per_stream = 16,
        .send_buf_per_stream = 1024,
        .send_ranges_per_stream = 16,
        .local_initial_max_data = 16384,
        .local_initial_max_stream_data_bidi_local = 1024,
        .local_initial_max_stream_data_bidi_remote = 1024,
        .local_initial_max_stream_data_uni = 1024,
        .local_initial_max_streams_bidi = 8,
        .local_initial_max_streams_uni = 8,
        .peer_initial_max_data = 16384,
        .peer_initial_max_stream_data_bidi_local = 1024,
        .peer_initial_max_stream_data_bidi_remote = 1024,
        .peer_initial_max_stream_data_uni = 1024,
        .peer_initial_max_streams_bidi = 8,
        .peer_initial_max_streams_uni = 8,
    });

    var pre_bytes: [21]u8 = undefined;
    _ = try v2_relay.wire.encode_session_prelude(&pre_bytes, .{
        .stream_kind = v2_relay.data_stream_kind,
        .stream_version = v2_relay.data_stream_version,
        .max_frame_bytes = v2_relay.data_frame_cap,
        .wire_id = 0x1122_3344_5566_7788,
    });
    try mux.on_frame(.{ .stream = .{
        .stream_id = 12,
        .offset = 0,
        .fin = false,
        .data = &pre_bytes,
    } });

    var sniffer = PreludeSniffer{};
    try testing.expect(sniffer.add(12, 1_000));
    var read_total: u64 = 0;
    const out = try sniffer.poll_one(&mux, 1_010, 3_000, &read_total);
    try testing.expectEqual(@as(u64, 13), read_total);
    try testing.expectEqual(@as(u64, 12), out.relay_handoff.stream_id);
    try testing.expectEqual(v2_relay.data_stream_kind, out.relay_handoff.prelude.stream_kind);

    // Trailing 8-byte wire_id MUST remain untouched inside StreamMux.
    var tail: [16]u8 = undefined;
    const rd = try mux.read_stream(12, &tail);
    try testing.expectEqual(@as(u32, 8), rd.bytes);
    try testing.expectEqualSlices(u8, pre_bytes[13..21], tail[0..8]);
}
