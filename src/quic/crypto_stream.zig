//! Bounded pure RFC 9000 / RFC 9001 QUIC CRYPTO stream (one instance per encryption level).
//!
//! Combines a fixed-capacity 64 KiB send buffer with packet-level ACK, loss, and PTO probe
//! tracking, `quic_wire_frame` CRYPTO frame encoding, and a fixed-capacity 64 KiB receive
//! reassembly buffer built directly on `reassembly.zig` (`StreamKind.crypto`).
//!
//! Public contract:
//!   - One `Stream` per encryption level (Initial, Handshake, 1-RTT Application).
//!   - Zero heap allocation, zero sockets/IO, zero interior self-referential pointers.
//!   - `init(self: *Stream)` initializes in-place; `clear(self: *Stream)` securely wipes all
//!     buffers and tracking state via `std.crypto.secureZero`.
//!   - Receive: `push(offset, data)` handles reorder, duplicates, partial overlaps, and
//!     atomic rejection on conflict/overflow/limit; `readable()` always returns ALL contiguous
//!     unread bytes as one slice; `consume(n)` advances the prefix and frees space.
//!   - Send: `write(data)` stages bytes atomically; `pending()` reports whether unsent, lost,
//!     or probed bytes are ready; `poll(pn, out)` writes one full CRYPTO frame (`0x06`) via
//!     `quic_wire_frame` fitting within `out.len` (or `null` if nothing fits/pending);
//!     `ack(pn)` / `lost(pn)` update packet-level state; `probe()` queues the oldest
//!     unacknowledged range for immediate PTO without discarding in-flight tracking;
//!     `probe_pair()` queues up to two distinct earliest unacknowledged fragments for
//!     RFC 9002 two-probe PTO without adding state or altering `probe()` / `in_flight`.
//!
//! Provenance & licenses:
//!   - CRYPTO frame semantics (no FIN/RESET, buffer limit `CRYPTO_BUFFER_EXCEEDED`,
//!     retransmission on loss, PTO probing, encryption-level discard) follow IETF RFC 9000
//!     (§7.5, §13.3, §19.6), RFC 9001 (§4.1, §4.9), and RFC 9002 (§6.2.4), May 2021
//!     (IETF Trust Legal Provisions / Simplified BSD License).
//!   - Wire framing uses `quic_wire_frame.zig` / `quic_wire_varint.zig`; inbound reassembly
//!     uses `reassembly.zig`; deterministic test schedules use `seed.zig` (SplitMix64,
//!     Steele et al. 2014, public domain / CC0). Clean-room Zig implementation for `zakura-zig`.

const std = @import("std");
const assert = std.debug.assert;
const reassembly = @import("reassembly.zig");
const wire_frame = @import("wire/frame.zig");
const varint = @import("wire/varint.zig");
const seed_mod = @import("../common/root.zig").seed;

/// Fixed per-flight receive buffer capacity (64 KiB, room for multiple TLS records).
pub const recv_capacity: u32 = 64 * 1024;
/// Fixed per-flight send buffer capacity (64 KiB, room for multiple TLS records).
pub const send_capacity: u32 = 64 * 1024;
/// Maximum disjoint out-of-order receive intervals tracked simultaneously.
pub const max_recv_ranges: u32 = 128;
/// Maximum tracked in-flight CRYPTO frame transmissions per encryption level.
pub const max_in_flight: u32 = 256;
/// Maximum QUIC 62-bit stream offset and packet number (2^62 - 1, RFC 9000 §12.3, §16).
pub const max_quic_offset: u64 = varint.varint_max;
pub const max_packet_number: u64 = varint.packet_number_max;

const bitset_words: u32 = send_capacity / 64;

pub const Error = error{
    OffsetOverflow,
    BufferFull,
    RangeTableFull,
    ConflictingData,
    SendBufferFull,
    InFlightFull,
    InvalidPacketNumber,
    WireError,
};

comptime {
    assert(recv_capacity == 65_536);
    assert(send_capacity == 65_536);
    assert(send_capacity % 64 == 0);
    assert(bitset_words == 1024);
    assert(max_recv_ranges >= 64);
    assert(max_in_flight == 256);
    assert(max_quic_offset == reassembly.max_quic_offset);
    assert(max_packet_number == 0x3fff_ffff_ffff_ffff);
}

const InFlight = struct {
    pn: u64 = 0,
    offset: u64 = 0,
    len: u32 = 0,
};

/// Single-encryption-level QUIC CRYPTO stream with bounded 64 KiB receive + 64 KiB send state.
/// Contains zero interior pointers and is safe against value moves while preferring in-place init.
pub const Stream = struct {
    recv_buf: [recv_capacity]u8,
    recv_ranges: [max_recv_ranges]reassembly.Range,
    recv_base: u64,
    recv_rel_read: u32,
    recv_rel_highest: u32,
    recv_range_count: u32,
    recv_buffered_bytes: u32,

    send_buf: [send_capacity]u8,
    acked_bits: [bitset_words]u64,
    retransmit_bits: [bitset_words]u64,
    in_flight: [max_in_flight]InFlight,
    send_base: u64,
    send_ack_base: u64,
    send_sent_high: u64,
    send_write_offset: u64,
    acked_count: u32,
    retransmit_count: u32,
    in_flight_count: u32,

    const Self = @This();

    /// Initializes `self` in-place with zeroed buffers and empty send/receive state.
    pub fn init(self: *Self) void {
        @memset(&self.recv_buf, 0);
        @memset(&self.recv_ranges, .{ .start = 0, .end = 0 });
        self.recv_base = 0;
        self.recv_rel_read = 0;
        self.recv_rel_highest = 0;
        self.recv_range_count = 0;
        self.recv_buffered_bytes = 0;

        @memset(&self.send_buf, 0);
        @memset(&self.acked_bits, 0);
        @memset(&self.retransmit_bits, 0);
        @memset(&self.in_flight, .{});
        self.send_base = 0;
        self.send_ack_base = 0;
        self.send_sent_high = 0;
        self.send_write_offset = 0;
        self.acked_count = 0;
        self.retransmit_count = 0;
        self.in_flight_count = 0;
        self.assert_invariants();
    }

    /// Securely wipes all buffers and tracking state, resetting to clean initial state.
    pub fn clear(self: *Self) void {
        self.assert_invariants();
        std.crypto.secureZero(u8, &self.recv_buf);
        std.crypto.secureZero(u8, &self.send_buf);
        std.crypto.secureZero(u64, &self.acked_bits);
        std.crypto.secureZero(u64, &self.retransmit_bits);
        @memset(&self.recv_ranges, .{ .start = 0, .end = 0 });
        @memset(&self.in_flight, .{});
        self.recv_base = 0;
        self.recv_rel_read = 0;
        self.recv_rel_highest = 0;
        self.recv_range_count = 0;
        self.recv_buffered_bytes = 0;
        self.send_base = 0;
        self.send_ack_base = 0;
        self.send_sent_high = 0;
        self.send_write_offset = 0;
        self.acked_count = 0;
        self.retransmit_count = 0;
        self.in_flight_count = 0;
        self.assert_invariants();
    }

    /// Inserts inbound CRYPTO frame bytes at logical `offset`. Rejects overflow, buffer limit,
    /// range-table exhaustion, and conflicting overlaps atomically.
    pub fn push(self: *Self, offset: u64, data: []const u8) Error!void {
        self.assert_invariants();
        const end = std.math.add(u64, offset, data.len) catch return error.OffsetOverflow;
        if (end > max_quic_offset) return error.OffsetOverflow;

        const read_pos = self.recv_offset();
        if (end <= read_pos) return;
        const win_limit = @min(max_quic_offset, read_pos + @as(u64, recv_capacity));
        if (end > win_limit) return error.BufferFull;

        if (end > self.recv_base + @as(u64, recv_capacity)) {
            assert(self.recv_rel_read > 0);
            self.compact_recv();
        }

        var eff_offset = offset;
        var eff_data = data;
        if (eff_offset < self.recv_base) {
            const trim: usize = @intCast(self.recv_base - eff_offset);
            assert(trim <= eff_data.len);
            eff_offset = self.recv_base;
            eff_data = eff_data[trim..];
        }
        assert(eff_offset >= self.recv_base);

        const rel_off = eff_offset - self.recv_base;
        assert(rel_off + eff_data.len <= recv_capacity);

        var rx = self.bind_reassembler();
        _ = rx.push(rel_off, eff_data, false) catch |err| return map_reassembly_err(err);
        self.save_reassembler(&rx);
        self.assert_invariants();
    }

    /// Returns ALL contiguous unread bytes available from the current receive offset as one slice.
    pub fn readable(self: *const Self) []const u8 {
        self.assert_invariants();
        if (self.recv_range_count == 0) return &.{};
        const first = self.recv_ranges[0];
        if (first.start > self.recv_rel_read) return &.{};
        assert(first.start == self.recv_rel_read);
        const start: usize = @intCast(first.start);
        const end: usize = @intCast(first.end);
        assert(end <= recv_capacity);
        return self.recv_buf[start..end];
    }

    /// Consumes `n` bytes from the front of `readable()` and frees receive space.
    /// Caller contract: `n <= self.readable().len`.
    pub fn consume(self: *Self, n: u32) void {
        self.assert_invariants();
        assert(n <= self.readable().len);
        if (n == 0) return;

        var rx = self.bind_reassembler();
        rx.drop(n) catch unreachable;
        self.save_reassembler(&rx);

        // O(1) window reset whenever all buffered bytes have been consumed (zero copy).
        if (self.recv_rel_read == self.recv_rel_highest and self.recv_range_count == 0) {
            self.recv_base += self.recv_rel_read;
            self.recv_rel_read = 0;
            self.recv_rel_highest = 0;
        }
        self.assert_invariants();
    }

    /// Appends outbound TLS CRYPTO bytes to the fixed 64 KiB send buffer atomically.
    pub fn write(self: *Self, data: []const u8) Error!void {
        self.assert_invariants();
        const new_end = std.math.add(u64, self.send_write_offset, data.len) catch {
            return error.OffsetOverflow;
        };
        if (new_end > max_quic_offset) return error.OffsetOverflow;
        if (data.len == 0) return;

        const unacked = self.send_unacked();
        if (data.len > @as(usize, send_capacity - unacked)) return error.SendBufferFull;

        const rel_write: u64 = self.send_write_offset - self.send_base;
        if (rel_write + data.len > send_capacity) {
            self.compact_send();
        }

        const dst_start: usize = @intCast(self.send_write_offset - self.send_base);
        assert(dst_start + data.len <= send_capacity);
        @memcpy(self.send_buf[dst_start .. dst_start + data.len], data);
        self.send_write_offset = new_end;
        self.assert_invariants();
    }

    /// Returns whether any unsent, lost, or PTO-probed CRYPTO bytes are ready to transmit.
    pub fn pending(self: *const Self) bool {
        self.assert_invariants();
        const has_fresh = self.send_sent_high < self.send_write_offset;
        assert(self.retransmit_count <= send_capacity);
        return self.retransmit_count > 0 or has_fresh;
    }

    /// Emits at most one full RFC 9000 CRYPTO frame (`0x06`) into `out` under packet number `pn`,
    /// returning wire bytes written or `null` if nothing is pending or no frame fits in `out`.
    pub fn poll(self: *Self, pn: u64, out: []u8) Error!?u32 {
        self.assert_invariants();
        if (pn > max_packet_number) return error.InvalidPacketNumber;
        if (!self.pending()) return null;
        if (self.in_flight_count == max_in_flight) return error.InFlightFull;

        const from_retransmit = self.retransmit_count > 0;
        const range = if (from_retransmit)
            self.next_retransmit_run()
        else
            reassembly.Range{ .start = self.send_sent_high, .end = self.send_write_offset };

        assert(range.start < range.end);
        const fit_len = max_crypto_payload_len(range.start, out.len);
        if (fit_len == 0) return null;

        const avail_len: u32 = @intCast(range.end - range.start);
        const send_len: u32 = @min(avail_len, fit_len);
        assert(send_len >= 1);

        const rel_start: u32 = @intCast(range.start - self.send_base);
        const payload = self.send_buf[rel_start .. rel_start + send_len];
        const frame: wire_frame.Frame = .{
            .crypto = .{ .offset = range.start, .data = payload },
        };
        const encoded = wire_frame.encode_frame(out, &frame, .initial) catch {
            return error.WireError;
        };
        assert(encoded.len > 0 and encoded.len <= out.len);

        if (from_retransmit) {
            const cleared = bitset_clear_range(
                &self.retransmit_bits,
                rel_start,
                rel_start + send_len,
            );
            assert(cleared == send_len);
            self.retransmit_count -= cleared;
        } else {
            self.send_sent_high += send_len;
        }
        self.in_flight[self.in_flight_count] = .{
            .pn = pn,
            .offset = range.start,
            .len = send_len,
        };
        self.in_flight_count += 1;
        self.assert_invariants();
        return @intCast(encoded.len);
    }

    /// Marks all CRYPTO ranges carried in acknowledged packet `pn` as acknowledged and advances
    /// the send window when contiguous prefix bytes are confirmed.
    pub fn ack(self: *Self, pn: u64) void {
        self.assert_invariants();
        var i: u32 = 0;
        while (i < self.in_flight_count) {
            const entry = self.in_flight[i];
            if (entry.pn == pn) {
                self.mark_range_acked(entry.offset, entry.len);
                self.remove_in_flight(i);
            } else {
                i += 1;
            }
        }
        self.advance_ack_base();
        self.retire_acked_in_flight();
        self.assert_invariants();
    }

    /// Re-queues all unacknowledged CRYPTO bytes carried in lost packet `pn` for retransmission.
    pub fn lost(self: *Self, pn: u64) void {
        self.assert_invariants();
        var i: u32 = 0;
        while (i < self.in_flight_count) {
            const entry = self.in_flight[i];
            if (entry.pn == pn) {
                self.requeue_unacked_range(entry.offset, entry.len);
                self.remove_in_flight(i);
            } else {
                i += 1;
            }
        }
        self.assert_invariants();
    }

    /// Marks the oldest unacknowledged sent range for immediate PTO retransmission without
    /// declaring original in-flight packets lost (RFC 9002 §6.2.4).
    pub fn probe(self: *Self) void {
        self.assert_invariants();
        if (self.send_ack_base == self.send_sent_high) return;

        const start = self.send_ack_base;
        const start_rel: u32 = @intCast(start - self.send_base);
        const sent_rel: u32 = @intCast(self.send_sent_high - self.send_base);
        const first_acked_rel = bitset_find_first_set(&self.acked_bits, start_rel, sent_rel) orelse
            sent_rel;
        assert(first_acked_rel > start_rel);
        const first_acked = self.send_base + first_acked_rel;

        var oldest_pn: ?u64 = null;
        var probe_end: u64 = first_acked;
        for (self.in_flight[0..self.in_flight_count]) |entry| {
            const entry_end = entry.offset + entry.len;
            if (entry.offset <= start and entry_end > start) {
                if (oldest_pn == null or entry.pn < oldest_pn.?) {
                    oldest_pn = entry.pn;
                    probe_end = @min(first_acked, entry_end);
                }
            }
        }

        const end_rel: u32 = @intCast(probe_end - self.send_base);
        assert(end_rel > start_rel and end_rel <= first_acked_rel);
        const added = bitset_set_masked(
            &self.retransmit_bits,
            &self.acked_bits,
            start_rel,
            end_rel,
        );
        self.retransmit_count += added;
        assert(self.pending());
        self.assert_invariants();
    }

    /// Marks up to two distinct earliest unacknowledged sent CRYPTO fragments for
    /// immediate RFC 9002 two-packet PTO probing, prioritizing the first unacked gap
    /// together with the second if available and never resending acknowledged bytes.
    /// Leaves original `in_flight` tracking and `probe()` behavior untouched; adds no state.
    pub fn probe_pair(self: *Self) void {
        self.assert_invariants();
        if (self.send_ack_base == self.send_sent_high) return;

        const ack_rel: u32 = @intCast(self.send_ack_base - self.send_base);
        const first = self.next_probe_fragment(ack_rel) orelse unreachable;
        const first_start_rel: u32 = @intCast(first.start - self.send_base);
        const first_end_rel: u32 = @intCast(first.end - self.send_base);
        assert(first_end_rel > first_start_rel);
        self.retransmit_count += bitset_set_masked(
            &self.retransmit_bits,
            &self.acked_bits,
            first_start_rel,
            first_end_rel,
        );

        if (self.next_probe_fragment(first_end_rel)) |second| {
            const second_start_rel: u32 = @intCast(second.start - self.send_base);
            const second_end_rel: u32 = @intCast(second.end - self.send_base);
            assert(second_start_rel >= first_end_rel);
            assert(second_end_rel > second_start_rel);
            self.retransmit_count += bitset_set_masked(
                &self.retransmit_bits,
                &self.acked_bits,
                second_start_rel,
                second_end_rel,
            );
        }

        assert(self.pending());
        self.assert_invariants();
    }

    fn next_probe_fragment(self: *const Self, from_rel: u32) ?reassembly.Range {
        const ack_rel: u32 = @intCast(self.send_ack_base - self.send_base);
        const sent_rel: u32 = @intCast(self.send_sent_high - self.send_base);
        assert(from_rel >= ack_rel and from_rel <= sent_rel);
        if (from_rel == sent_rel) return null;

        const start_rel = bitset_find_first_clear(&self.acked_bits, from_rel, sent_rel);
        if (start_rel == sent_rel) return null;
        const first_acked_rel = bitset_find_first_set(&self.acked_bits, start_rel, sent_rel) orelse
            sent_rel;
        assert(first_acked_rel > start_rel);

        const start = self.send_base + start_rel;
        const first_acked = self.send_base + first_acked_rel;
        var oldest_pn: ?u64 = null;
        var frag_end: u64 = first_acked;
        var next_in_flight_start: u64 = first_acked;
        for (self.in_flight[0..self.in_flight_count]) |entry| {
            const entry_end = entry.offset + entry.len;
            if (entry.offset <= start and entry_end > start) {
                if (oldest_pn == null or entry.pn < oldest_pn.?) {
                    oldest_pn = entry.pn;
                    frag_end = @min(first_acked, entry_end);
                }
            } else if (entry.offset > start and entry.offset < next_in_flight_start) {
                next_in_flight_start = entry.offset;
            }
        }
        if (oldest_pn == null) frag_end = next_in_flight_start;
        assert(frag_end > start and frag_end <= first_acked);
        return .{ .start = start, .end = frag_end };
    }

    pub fn recv_offset(self: *const Self) u64 {
        assert(self.recv_rel_read <= recv_capacity);
        const off = self.recv_base + self.recv_rel_read;
        assert(off <= max_quic_offset);
        return off;
    }

    pub fn recv_buffered(self: *const Self) u32 {
        assert(self.recv_buffered_bytes <= recv_capacity);
        assert(self.recv_rel_read <= self.recv_rel_highest);
        return self.recv_buffered_bytes;
    }

    pub fn send_offset(self: *const Self) u64 {
        assert(self.send_write_offset >= self.send_ack_base);
        assert(self.send_write_offset <= max_quic_offset);
        return self.send_write_offset;
    }

    pub fn send_acked(self: *const Self) u64 {
        assert(self.send_ack_base >= self.send_base);
        assert(self.send_ack_base <= self.send_write_offset);
        return self.send_ack_base;
    }

    pub fn send_unacked(self: *const Self) u32 {
        const diff = self.send_write_offset - self.send_ack_base;
        assert(diff <= send_capacity);
        assert(self.send_ack_base <= self.send_write_offset);
        return @intCast(diff);
    }

    pub fn send_space(self: *const Self) u32 {
        const unacked = self.send_unacked();
        assert(unacked <= send_capacity);
        return send_capacity - unacked;
    }

    pub fn in_flight_len(self: *const Self) u32 {
        assert(self.in_flight_count <= max_in_flight);
        assert(self.send_sent_high <= self.send_write_offset);
        return self.in_flight_count;
    }

    fn bind_reassembler(self: *Self) reassembly.Reassembler {
        assert(self.recv_rel_read <= self.recv_rel_highest);
        assert(self.recv_rel_highest <= recv_capacity);
        return .{
            .storage = &self.recv_buf,
            .ranges = &self.recv_ranges,
            .kind = .crypto,
            .stream_state = .recv,
            .range_count = self.recv_range_count,
            .buffered = self.recv_buffered_bytes,
            .read_offset_pos = self.recv_rel_read,
            .highest_offset_pos = self.recv_rel_highest,
            .max_offset_limit = recv_capacity,
            .known_final_size = null,
            .reset_code_value = null,
        };
    }

    fn save_reassembler(self: *Self, rx: *const reassembly.Reassembler) void {
        assert(rx.kind == .crypto);
        assert(rx.highest_offset() <= recv_capacity);
        self.recv_range_count = @intCast(rx.active_ranges().len);
        self.recv_buffered_bytes = rx.buffered_bytes();
        self.recv_rel_read = @intCast(rx.read_offset());
        self.recv_rel_highest = @intCast(rx.highest_offset());
    }

    fn compact_recv(self: *Self) void {
        const shift = self.recv_rel_read;
        assert(shift > 0);
        assert(shift <= self.recv_rel_highest);

        const rem = self.recv_rel_highest - shift;
        if (rem > 0) {
            std.mem.copyForwards(u8, self.recv_buf[0..rem], self.recv_buf[shift .. shift + rem]);
        }
        std.crypto.secureZero(u8, self.recv_buf[rem .. shift + rem]);
        for (self.recv_ranges[0..self.recv_range_count]) |*r| {
            assert(r.start >= shift);
            r.start -= shift;
            r.end -= shift;
        }
        self.recv_base += shift;
        self.recv_rel_read = 0;
        self.recv_rel_highest = rem;
    }

    fn compact_send(self: *Self) void {
        const shift: u32 = @intCast(self.send_ack_base - self.send_base);
        assert(shift > 0);
        assert(shift <= send_capacity);

        const unacked = self.send_unacked();
        if (unacked > 0) {
            std.mem.copyForwards(
                u8,
                self.send_buf[0..unacked],
                self.send_buf[shift .. shift + unacked],
            );
        }
        std.crypto.secureZero(u8, self.send_buf[unacked .. shift + unacked]);
        bitset_shift_down(&self.acked_bits, shift);
        bitset_shift_down(&self.retransmit_bits, shift);
        self.send_base = self.send_ack_base;
    }

    fn next_retransmit_run(self: *const Self) reassembly.Range {
        assert(self.retransmit_count > 0);
        const ack_rel: u32 = @intCast(self.send_ack_base - self.send_base);
        const sent_rel: u32 = @intCast(self.send_sent_high - self.send_base);
        const run_start = bitset_find_first_set(&self.retransmit_bits, ack_rel, sent_rel).?;
        const run_end = bitset_find_first_clear(&self.retransmit_bits, run_start, sent_rel);
        assert(run_end > run_start);
        return .{ .start = self.send_base + run_start, .end = self.send_base + run_end };
    }

    fn mark_range_acked(self: *Self, offset: u64, len: u32) void {
        assert(len > 0);
        const end = offset + len;
        if (end <= self.send_ack_base) return;
        const clamped_start = @max(offset, self.send_ack_base);
        const clamped_end = @min(end, self.send_sent_high);
        if (clamped_start >= clamped_end) return;

        const rel_start: u32 = @intCast(clamped_start - self.send_base);
        const rel_end: u32 = @intCast(clamped_end - self.send_base);
        assert(rel_end <= send_capacity);
        self.acked_count += bitset_set_range(&self.acked_bits, rel_start, rel_end);
        self.retransmit_count -= bitset_clear_range(&self.retransmit_bits, rel_start, rel_end);
    }

    fn requeue_unacked_range(self: *Self, offset: u64, len: u32) void {
        assert(len > 0);
        const end = offset + len;
        if (end <= self.send_ack_base) return;
        const clamped_start = @max(offset, self.send_ack_base);
        const clamped_end = @min(end, self.send_sent_high);
        if (clamped_start >= clamped_end) return;

        const rel_start: u32 = @intCast(clamped_start - self.send_base);
        const rel_end: u32 = @intCast(clamped_end - self.send_base);
        assert(rel_end <= send_capacity);
        const added = bitset_set_masked(
            &self.retransmit_bits,
            &self.acked_bits,
            rel_start,
            rel_end,
        );
        self.retransmit_count += added;
    }

    fn advance_ack_base(self: *Self) void {
        const old_rel: u32 = @intCast(self.send_ack_base - self.send_base);
        const sent_rel: u32 = @intCast(self.send_sent_high - self.send_base);
        const new_rel = bitset_find_first_clear(&self.acked_bits, old_rel, sent_rel);
        if (new_rel > old_rel) {
            const cleared_ack = bitset_clear_range(&self.acked_bits, old_rel, new_rel);
            const cleared_retx = bitset_clear_range(&self.retransmit_bits, old_rel, new_rel);
            assert(cleared_ack == new_rel - old_rel);
            assert(cleared_retx == 0);
            self.acked_count -= cleared_ack;
            self.send_ack_base = self.send_base + new_rel;
        }
        // O(1) window reset whenever all written bytes are acknowledged.
        if (self.send_ack_base == self.send_write_offset and self.send_base < self.send_ack_base) {
            const wipe_len: usize = @intCast(self.send_ack_base - self.send_base);
            std.crypto.secureZero(u8, self.send_buf[0..wipe_len]);
            self.send_base = self.send_ack_base;
            assert(self.acked_count == 0);
            assert(self.retransmit_count == 0);
        }
    }

    fn retire_acked_in_flight(self: *Self) void {
        assert(self.in_flight_count <= max_in_flight);
        var i: u32 = 0;
        while (i < self.in_flight_count) {
            const entry = self.in_flight[i];
            if (self.is_range_fully_acked(entry.offset, entry.len)) {
                self.remove_in_flight(i);
            } else {
                i += 1;
            }
        }
        assert(self.in_flight_count <= max_in_flight);
    }

    fn is_range_fully_acked(self: *const Self, offset: u64, len: u32) bool {
        assert(len > 0);
        const end = offset + len;
        if (end <= self.send_ack_base) return true;
        const clamped_start = @max(offset, self.send_ack_base);
        const rel_start: u32 = @intCast(clamped_start - self.send_base);
        const rel_end: u32 = @intCast(@min(end, self.send_sent_high) - self.send_base);
        assert(rel_start <= rel_end);
        return bitset_find_first_clear(&self.acked_bits, rel_start, rel_end) == rel_end;
    }

    fn remove_in_flight(self: *Self, idx: u32) void {
        assert(idx < self.in_flight_count);
        assert(self.in_flight_count <= max_in_flight);
        const last = self.in_flight_count - 1;
        self.in_flight[idx] = self.in_flight[last];
        self.in_flight[last] = .{};
        self.in_flight_count = last;
    }

    fn assert_invariants(self: *const Self) void {
        assert(self.recv_rel_read <= self.recv_rel_highest);
        assert(self.recv_rel_highest <= recv_capacity);
        assert(self.recv_range_count <= max_recv_ranges);
        assert(self.recv_buffered_bytes <= recv_capacity - self.recv_rel_read);
        assert(self.recv_base <= max_quic_offset);
        assert(self.recv_base + self.recv_rel_highest <= max_quic_offset);

        assert(self.send_base <= self.send_ack_base);
        assert(self.send_ack_base <= self.send_sent_high);
        assert(self.send_sent_high <= self.send_write_offset);
        assert(self.send_write_offset <= max_quic_offset);
        assert(self.send_write_offset - self.send_base <= send_capacity);
        assert(self.in_flight_count <= max_in_flight);

        const ack_rel: u32 = @intCast(self.send_ack_base - self.send_base);
        const sent_rel: u32 = @intCast(self.send_sent_high - self.send_base);
        assert(self.acked_count <= sent_rel - ack_rel);
        assert(self.retransmit_count <= sent_rel - ack_rel);
        if (ack_rel < sent_rel) {
            assert((self.acked_bits[ack_rel >> 6] & (@as(u64, 1) << @intCast(ack_rel & 63))) == 0);
        }
    }
};

fn map_reassembly_err(err: reassembly.Error) Error {
    comptime assert(@sizeOf(Error) > 0);
    const mapped: Error = switch (err) {
        error.OffsetOverflow => error.OffsetOverflow,
        error.BufferFull, error.FlowControlLimit => error.BufferFull,
        error.RangeTableFull => error.RangeTableFull,
        error.ConflictingData => error.ConflictingData,
        else => unreachable,
    };
    assert(mapped != error.WireError);
    return mapped;
}

/// Computes the exact maximum CRYPTO frame payload length fitting in `out_len` at `offset`.
fn max_crypto_payload_len(offset: u64, out_len: usize) u32 {
    assert(offset <= max_quic_offset);
    const off_vi: usize = varint.encoded_len(offset) catch unreachable;
    const fixed_hdr: usize = 1 + off_vi;
    if (out_len <= fixed_hdr + 1) return 0;

    const rem = out_len - fixed_hdr;
    const max_len: usize = if (rem <= 64)
        rem - 1
    else if (rem == 65)
        63
    else if (rem <= 16_385)
        rem - 2
    else if (rem <= 16_387)
        16_383
    else
        @min(@as(usize, send_capacity), rem - 4);

    const len_u32: u32 = @intCast(@min(max_len, @as(usize, send_capacity)));
    const len_vi: usize = varint.encoded_len(len_u32) catch unreachable;
    assert(fixed_hdr + len_vi + len_u32 <= out_len);
    return len_u32;
}

fn word_mask(lo: u6, hi_excl: u7) u64 {
    assert(lo < hi_excl);
    assert(hi_excl <= 64);
    const width: u7 = hi_excl - @as(u7, lo);
    const ones: u64 = if (width == 64)
        std.math.maxInt(u64)
    else
        (@as(u64, 1) << @intCast(width)) - 1;
    return ones << lo;
}

fn bitset_set_range(bits: *[bitset_words]u64, start: u32, end: u32) u32 {
    assert(start <= end);
    assert(end <= send_capacity);
    if (start == end) return 0;
    const first_w = start >> 6;
    const last_w = (end - 1) >> 6;
    var added: u32 = 0;
    for (first_w..last_w + 1) |w| {
        const lo: u6 = if (w == first_w) @intCast(start & 63) else 0;
        const hi_excl: u7 = if (w == last_w) @intCast(((end - 1) & 63) + 1) else 64;
        const mask = word_mask(lo, hi_excl);
        added += @popCount(mask & ~bits[w]);
        bits[w] |= mask;
    }
    return added;
}

fn bitset_clear_range(bits: *[bitset_words]u64, start: u32, end: u32) u32 {
    assert(start <= end);
    assert(end <= send_capacity);
    if (start == end) return 0;
    const first_w = start >> 6;
    const last_w = (end - 1) >> 6;
    var cleared: u32 = 0;
    for (first_w..last_w + 1) |w| {
        const lo: u6 = if (w == first_w) @intCast(start & 63) else 0;
        const hi_excl: u7 = if (w == last_w) @intCast(((end - 1) & 63) + 1) else 64;
        const mask = word_mask(lo, hi_excl);
        cleared += @popCount(bits[w] & mask);
        bits[w] &= ~mask;
    }
    return cleared;
}

fn bitset_set_masked(
    dst: *[bitset_words]u64,
    exclude: *const [bitset_words]u64,
    start: u32,
    end: u32,
) u32 {
    assert(start <= end);
    assert(end <= send_capacity);
    if (start == end) return 0;
    const first_w = start >> 6;
    const last_w = (end - 1) >> 6;
    var added: u32 = 0;
    for (first_w..last_w + 1) |w| {
        const lo: u6 = if (w == first_w) @intCast(start & 63) else 0;
        const hi_excl: u7 = if (w == last_w) @intCast(((end - 1) & 63) + 1) else 64;
        const add_mask = word_mask(lo, hi_excl) & ~exclude[w];
        added += @popCount(add_mask & ~dst[w]);
        dst[w] |= add_mask;
    }
    return added;
}

fn bitset_find_first_set(bits: *const [bitset_words]u64, from: u32, limit: u32) ?u32 {
    assert(from <= limit);
    assert(limit <= send_capacity);
    if (from == limit) return null;
    const first_w = from >> 6;
    const last_w = (limit - 1) >> 6;
    for (first_w..last_w + 1) |w| {
        const lo: u6 = if (w == first_w) @intCast(from & 63) else 0;
        const hi_excl: u7 = if (w == last_w) @intCast(((limit - 1) & 63) + 1) else 64;
        const masked = bits[w] & word_mask(lo, hi_excl);
        if (masked != 0) {
            return @as(u32, @intCast(w << 6)) + @ctz(masked);
        }
    }
    return null;
}

fn bitset_find_first_clear(bits: *const [bitset_words]u64, from: u32, limit: u32) u32 {
    assert(from <= limit);
    assert(limit <= send_capacity);
    if (from == limit) return limit;
    const first_w = from >> 6;
    const last_w = (limit - 1) >> 6;
    for (first_w..last_w + 1) |w| {
        const lo: u6 = if (w == first_w) @intCast(from & 63) else 0;
        const hi_excl: u7 = if (w == last_w) @intCast(((limit - 1) & 63) + 1) else 64;
        const zeros = (~bits[w]) & word_mask(lo, hi_excl);
        if (zeros != 0) {
            return @as(u32, @intCast(w << 6)) + @ctz(zeros);
        }
    }
    return limit;
}

fn bitset_shift_down(bits: *[bitset_words]u64, shift: u32) void {
    assert(shift > 0);
    assert(shift <= send_capacity);
    const word_shift = shift >> 6;
    const bit_shift: u6 = @intCast(shift & 63);
    for (0..bitset_words) |w| {
        const src = w + word_shift;
        if (src >= bitset_words) {
            bits[w] = 0;
        } else if (bit_shift == 0) {
            bits[w] = bits[src];
        } else {
            const lo_part = bits[src] >> bit_shift;
            const hi_part: u64 = if (src + 1 < bitset_words)
                bits[src + 1] << @intCast(64 - @as(u7, bit_shift))
            else
                0;
            bits[w] = lo_part | hi_part;
        }
    }
}

// ============================================================================
// Tests: Known Wire Vectors, ACK/Loss/PTO, Value-Move Safety, NU7 & Oracle
// ============================================================================

test "quic_crypto_stream: wire encoding, varint boundaries, multi-record flight and clear" {
    const alloc = std.testing.allocator;
    const sender = try alloc.create(Stream);
    defer alloc.destroy(sender);
    const receiver = try alloc.create(Stream);
    defer alloc.destroy(receiver);
    sender.init();
    receiver.init();

    // Multi-record TLS flight staged via separate write calls.
    const rec1 = "TLS13-EncryptedExtensions-Payload";
    const rec2 = "TLS13-Certificate-Chain-Payload-0123456789";
    const rec3 = "TLS13-CertificateVerify-And-Finished";
    try sender.write(rec1);
    try sender.write(rec2);
    try sender.write(rec3);
    try std.testing.expect(sender.pending());
    const full = rec1 ++ rec2 ++ rec3;

    // Tiny output buffers must return null without mutating state.
    var tiny: [3]u8 = undefined;
    try std.testing.expectEqual(@as(?u32, null), try sender.poll(0, &tiny));
    try std.testing.expectEqual(@as(u32, 0), sender.in_flight_len());

    // Exact varint boundary sizes (out.len = 4 -> 1 byte; 67 -> 63 bytes; 68 -> 63 bytes).
    var pkt0: [16]u8 = undefined;
    var pkt1: [256]u8 = undefined;
    var pkt2: [256]u8 = undefined;
    const w0 = (try sender.poll(0, pkt0[0..4])).?;
    try std.testing.expectEqual(@as(u32, 4), w0);
    const d0 = try wire_frame.decode_frame(pkt0[0..w0], .initial);
    try std.testing.expectEqual(@as(u64, 0), d0.frame.crypto.offset);
    try std.testing.expectEqualSlices(u8, full[0..1], d0.frame.crypto.data);

    // Send remaining bytes in 2 more packets, deliver out-of-order + duplicate to receiver.
    const w1 = (try sender.poll(1, pkt1[0..67])).?;
    const d1 = try wire_frame.decode_frame(pkt1[0..w1], .handshake);
    try std.testing.expectEqual(@as(usize, 63), d1.frame.crypto.data.len);
    const w2 = (try sender.poll(2, &pkt2)).?;
    const d2 = try wire_frame.decode_frame(pkt2[0..w2], .application);
    try std.testing.expect(!sender.pending());

    // Verify exact optimality of `max_crypto_payload_len` across all varint transitions.
    for ([_]u64{ 0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, max_quic_offset }) |off| {
        const off_vi = try varint.encoded_len(off);
        for (0..80) |out_len| {
            const fit = max_crypto_payload_len(off, out_len);
            if (fit > 0) {
                const len_vi = try varint.encoded_len(fit);
                try std.testing.expect(1 + off_vi + len_vi + fit <= out_len);
            }
            if (fit < send_capacity) {
                const next_vi = try varint.encoded_len(fit + 1);
                try std.testing.expect(1 + off_vi + next_vi + (fit + 1) > out_len);
            }
        }
        for (16_380..16_405) |out_len| {
            const fit = max_crypto_payload_len(off, out_len);
            if (fit > 0) {
                const len_vi = try varint.encoded_len(fit);
                try std.testing.expect(1 + off_vi + len_vi + fit <= out_len);
            }
            if (fit < send_capacity) {
                const next_vi = try varint.encoded_len(fit + 1);
                try std.testing.expect(1 + off_vi + next_vi + (fit + 1) > out_len);
            }
        }
    }

    // Straddling compaction regression: offset < recv_base AND end > recv_base + recv_capacity.
    const straddle = try alloc.create(Stream);
    defer alloc.destroy(straddle);
    straddle.init();
    var fill_buf: [2048]u8 = @splat(0x42);
    try straddle.push(0, &fill_buf);
    try straddle.push(4000, fill_buf[0..100]); // Leave an out-of-order gap so consume won't reset.
    straddle.consume(1500);
    // Now recv_base = 0, recv_rel_read = 1500; push straddling 0..1500 and extending past 65536!
    const huge = try alloc.alloc(u8, recv_capacity + 100);
    defer alloc.free(huge);
    @memset(huge, 0x42);
    try straddle.push(100, huge);
    try std.testing.expectEqual(@as(usize, recv_capacity - 1300), straddle.readable().len);

    try receiver.push(d2.frame.crypto.offset, d2.frame.crypto.data);
    try std.testing.expectEqual(@as(usize, 0), receiver.readable().len);
    try receiver.push(d1.frame.crypto.offset, d1.frame.crypto.data);
    try receiver.push(d0.frame.crypto.offset, d0.frame.crypto.data);
    // Duplicate push after contiguous delivery must be idempotent.
    try receiver.push(d1.frame.crypto.offset, d1.frame.crypto.data);
    try std.testing.expectEqualSlices(u8, full, receiver.readable());

    receiver.consume(@intCast(rec1.len));
    try std.testing.expectEqualSlices(u8, rec2 ++ rec3, receiver.readable());
    receiver.consume(@intCast(rec2.len + rec3.len));
    try std.testing.expectEqual(@as(usize, 0), receiver.readable().len);

    // Secure wipe zeroes both buffers and resets stream cleanly.
    sender.clear();
    receiver.clear();
    for (sender.send_buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
    for (receiver.recv_buf) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expect(!sender.pending());
}

test "quic_crypto_stream: out-of-order ack, loss, coalesced pn, PTO probe and value-move safety" {
    const alloc = std.testing.allocator;
    const s_orig = try alloc.create(Stream);
    defer alloc.destroy(s_orig);
    const s = try alloc.create(Stream);
    defer alloc.destroy(s);
    s_orig.init();

    var data: [300]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 37 +% 5);
    try s_orig.write(&data);

    // Move `Stream` by value and wipe original to prove zero interior self-referential pointers.
    s.* = s_orig.*;
    s_orig.clear();

    var p0: [110]u8 = undefined;
    var p1: [110]u8 = undefined;
    var p2: [200]u8 = undefined;
    const n0 = (try s.poll(10, &p0)).?;
    const n1 = (try s.poll(11, &p1)).?;
    const n2 = (try s.poll(11, &p2)).?; // Coalesced in same packet pn=11!
    try std.testing.expect(!s.pending());
    const f0 = (try wire_frame.decode_frame(p0[0..n0], .initial)).frame.crypto;
    const f1 = (try wire_frame.decode_frame(p1[0..n1], .initial)).frame.crypto;
    const f2 = (try wire_frame.decode_frame(p2[0..n2], .initial)).frame.crypto;
    try std.testing.expectEqual(@as(usize, 300), f0.data.len + f1.data.len + f2.data.len);

    // Out-of-order ACK of pn=11 (both frames!) keeps send_acked at 0 until pn=10 is acked.
    s.ack(11);
    try std.testing.expectEqual(@as(u64, 0), s.send_acked());
    try std.testing.expect(!s.pending());

    // PTO probe marks oldest unacknowledged (f0) without removing pn=10 from in_flight.
    s.probe();
    try std.testing.expect(s.pending());
    var probe_pkt: [200]u8 = undefined;
    const np = (try s.poll(12, &probe_pkt)).?;
    const fp = (try wire_frame.decode_frame(probe_pkt[0..np], .initial)).frame.crypto;
    try std.testing.expectEqual(f0.offset, fp.offset);
    try std.testing.expectEqualSlices(u8, f0.data, fp.data);
    try std.testing.expect(!s.pending());

    // If original pn=10 is declared lost, f0 re-queues; then ACK of probe pn=12 clears everything!
    s.lost(10);
    try std.testing.expect(s.pending());
    s.ack(12);
    try std.testing.expect(!s.pending());
    try std.testing.expectEqual(@as(u64, 300), s.send_acked());
    try std.testing.expectEqual(@as(u32, 0), s.in_flight_len());
}

test "quic_crypto_stream: >64KiB multi-flight compaction and atomic negative error checks" {
    const alloc = std.testing.allocator;
    const s = try alloc.create(Stream);
    defer alloc.destroy(s);
    s.init();

    // Negative checks on send and receive are atomic.
    var big: [64]u8 = @splat(0xaa);
    try std.testing.expectError(error.OffsetOverflow, s.push(max_quic_offset, "x"));
    try std.testing.expectError(error.BufferFull, s.push(recv_capacity, "x"));
    try s.push(10, "hello");
    try std.testing.expectError(error.ConflictingData, s.push(8, "01heXlo"));
    try std.testing.expectEqual(@as(u32, 5), s.recv_buffered());
    try std.testing.expectEqual(@as(usize, 0), s.readable().len);
    s.clear();

    // Test SendBufferFull + InvalidPacketNumber + InFlightFull atomically.
    var chunk: [16_384]u8 = @splat(0x5a);
    for (0..4) |_| try s.write(&chunk);
    try std.testing.expectEqual(@as(u32, 0), s.send_space());
    try std.testing.expectError(error.SendBufferFull, s.write(&big));
    try std.testing.expectError(error.InvalidPacketNumber, s.poll(max_packet_number + 1, &big));
    var wire: [16]u8 = undefined;
    for (0..max_in_flight) |pn| {
        _ = (try s.poll(@intCast(pn), &wire)).?;
    }
    try std.testing.expectError(error.InFlightFull, s.poll(max_in_flight, &wire));
    s.clear();

    // Stream 140 KiB (> 2x capacity) with active out-of-order gaps crossing 64 KiB boundary.
    var off: u64 = 0;
    var send_pn: u64 = 0;
    var pkt: [2048]u8 = undefined;
    var expected: [4096]u8 = undefined;
    while (off < 140 * 1024) {
        const step: u32 = 3000;
        for (expected[0..step], 0..) |*b, i| b.* = @truncate((off + i) *% 131 +% 7);
        try s.write(expected[0..step]);
        while (try s.poll(send_pn, &pkt)) |n| {
            const f = (try wire_frame.decode_frame(pkt[0..n], .application)).frame.crypto;
            try s.push(f.offset, f.data);
            s.ack(send_pn);
            send_pn += 1;
        }
        // Leave a 500-byte unconsumed tail on every iteration so compaction actually moves gaps.
        const avail = s.readable();
        try std.testing.expect(avail.len >= step);
        const keep: usize = if (off + step < 140 * 1024) 500 else 0;
        const drain: u32 = @intCast(avail.len - keep);
        for (avail[0..drain], 0..) |b, i| {
            const want: u8 = @truncate((s.recv_offset() + i) *% 131 +% 7);
            try std.testing.expectEqual(want, b);
        }
        s.consume(drain);
        off += step;
    }
    try std.testing.expectEqual(@as(usize, 0), s.readable().len);
    try std.testing.expectEqual(off, s.recv_offset());
    try std.testing.expectEqual(off, s.send_acked());
}

test "quic_crypto_stream: real NU7 transactions from fixtures/nu7.zref round-trip under loss" {
    const codec = @import("../common/root.zig").codec;
    const tx_mod = @import("../chain/root.zig").transaction;
    const block_mod = @import("../consensus/root.zig").block;
    const reference = @import("../testing/root.zig").reference;

    const alloc = std.testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const sender = try alloc.create(Stream);
    defer alloc.destroy(sender);
    const receiver = try alloc.create(Stream);
    defer alloc.destroy(receiver);

    var ref_reader = try reference.Reader.init(zref);
    var rng: seed_mod.Random = .{ .state = 0x9001_2026_0001 };
    var pkt: [1200]u8 = undefined;
    var txs_checked: u32 = 0;
    var saw_v4 = false;
    var saw_v5 = false;
    var saw_v6 = false;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        if (rec.height != reference.activation - 1 and rec.height != reference.activation and
            rec.height != reference.last) continue;
        const parsed = try block_mod.Parsed.parse(rec.bytes, .mainnet);
        var tr = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const orig = try tx_mod.Tx.read(&tr);
            if (orig.raw.len > 32 * 1024) continue;
            sender.init();
            receiver.init();
            try sender.write(orig.raw);
            var pn: u64 = 0;
            for (0..512) |_| {
                if (receiver.readable().len == orig.raw.len and !sender.pending()) break;
                if (!sender.pending() and sender.send_unacked() > 0) sender.probe();
                if (try sender.poll(pn, pkt[0 .. 128 + rng.below(900)])) |w| {
                    if (rng.below(4) == 0) {
                        sender.lost(pn);
                    } else {
                        const f = (try wire_frame.decode_frame(pkt[0..w], .handshake)).frame.crypto;
                        try receiver.push(f.offset, f.data);
                        sender.ack(pn);
                    }
                    pn += 1;
                }
            }
            const got = receiver.readable();
            try std.testing.expectEqualSlices(u8, orig.raw, got);
            const dec = try tx_mod.Tx.decode(got);
            try std.testing.expectEqual(orig.version, dec.version);
            try std.testing.expectEqual(orig.output_value, dec.output_value);
            if (dec.version == 4) saw_v4 = true;
            if (dec.version == 5) saw_v5 = true;
            if (dec.version == 6) saw_v6 = true;
            txs_checked += 1;
        }
    }
    try std.testing.expect(txs_checked >= 10);
    try std.testing.expect(saw_v4 and saw_v5 and saw_v6);
}

const WirePacket = struct {
    pn: u64 = 0,
    wire_len: u32 = 0,
    bytes: [1200]u8 = undefined,
};

const DiffEnv = struct {
    const total_bytes: usize = 96 * 1024;
    const net_cap: usize = 32;

    sender: Stream,
    receiver: Stream,
    truth: [total_bytes]u8,
    net: [net_cap]WirePacket,
    net_len: u32,
    sent_written: usize,
    recv_consumed: usize,
    next_pn: u64,

    fn init(self: *DiffEnv, rng: *seed_mod.Random) void {
        assert(total_bytes > send_capacity);
        assert(net_cap <= max_in_flight);
        self.sender.init();
        self.receiver.init();
        rng.fill(&self.truth);
        self.net_len = 0;
        self.sent_written = 0;
        self.recv_consumed = 0;
        self.next_pn = 0;
    }

    fn deliver_packet(self: *DiffEnv, idx: u32, rng: *seed_mod.Random) !void {
        assert(idx < self.net_len);
        const pkt = self.net[idx];
        const dec = try wire_frame.decode_frame(pkt.bytes[0..pkt.wire_len], .handshake);
        const f = dec.frame.crypto;
        assert(f.offset + f.data.len <= total_bytes);
        try std.testing.expectEqualSlices(
            u8,
            self.truth[@intCast(f.offset)..@intCast(f.offset + f.data.len)],
            f.data,
        );
        // Deliver honest frame (possibly partial-overlap or duplicated) or drop on window full.
        if (self.receiver.push(f.offset, f.data)) |_| {
            if (rng.below(4) == 0 and f.data.len >= 4) {
                const sub = f.data.len / 2;
                try self.receiver.push(f.offset + sub, f.data[sub..]);
                if (f.offset >= self.receiver.recv_offset()) {
                    var bad: [16]u8 = undefined;
                    const bad_len = @min(sub, bad.len);
                    @memcpy(bad[0..bad_len], f.data[0..bad_len]);
                    bad[0] ^= 0xff;
                    try std.testing.expectError(
                        error.ConflictingData,
                        self.receiver.push(f.offset, bad[0..bad_len]),
                    );
                }
            }
            self.sender.ack(pkt.pn);
        } else |err| {
            try std.testing.expect(err == error.BufferFull or err == error.RangeTableFull);
            self.sender.lost(pkt.pn);
        }
        self.net[idx] = self.net[self.net_len - 1];
        self.net_len -= 1;
    }

    fn step(self: *DiffEnv, rng: *seed_mod.Random) !void {
        assert(self.recv_consumed <= self.sent_written);
        assert(self.sent_written <= total_bytes);

        // 1. Write new bytes into sender when space permits.
        if (self.sent_written < total_bytes and rng.below(3) != 0) {
            const left = total_bytes - self.sent_written;
            const want = 1 + rng.below(@intCast(@min(left, 4096)));
            const slice = self.truth[self.sent_written .. self.sent_written + want];
            if (self.sender.write(slice)) |_| {
                self.sent_written += want;
            } else |err| {
                try std.testing.expectEqual(error.SendBufferFull, err);
            }
        }

        // 2. Poll packets into the reordered/lossy network queue.
        if (self.sender.pending() and self.net_len < net_cap) {
            const mtu = 16 + rng.below(1184);
            if (try self.sender.poll(self.next_pn, self.net[self.net_len].bytes[0..mtu])) |w| {
                self.net[self.net_len].pn = self.next_pn;
                self.net[self.net_len].wire_len = w;
                self.net_len += 1;
                self.next_pn += 1;
            }
        } else if (self.sender.send_unacked() > 0 and rng.below(5) == 0) {
            self.sender.probe();
        }

        // 3. Randomly drop or deliver a packet out of order.
        if (self.net_len > 0) {
            const pick = rng.below(self.net_len);
            if (rng.below(4) == 0) {
                const dropped_pn = self.net[pick].pn;
                self.net[pick] = self.net[self.net_len - 1];
                self.net_len -= 1;
                self.sender.lost(dropped_pn);
            } else {
                try self.deliver_packet(pick, rng);
            }
        }

        // 4. Verify readable prefix against truth oracle and consume partial/full prefix.
        const avail = self.receiver.readable();
        if (avail.len > 0) {
            const start = self.recv_consumed;
            try std.testing.expectEqualSlices(u8, self.truth[start .. start + avail.len], avail);
            const take: u32 = 1 + rng.below(@intCast(avail.len));
            self.receiver.consume(take);
            self.recv_consumed += take;
            try std.testing.expectEqual(@as(u64, self.recv_consumed), self.receiver.recv_offset());
        }
    }
};

test "quic_crypto_stream: differential deterministic property test over >64KiB lossy channel" {
    const alloc = std.testing.allocator;
    const env = try alloc.create(DiffEnv);
    defer alloc.destroy(env);

    for ([_]u64{ 0x1111_9001, 0x2222_9001, 0x3333_9001 }) |seed| {
        var rng: seed_mod.Random = .{ .state = seed };
        env.init(&rng);
        for (0..4000) |_| {
            if (env.recv_consumed == DiffEnv.total_bytes and
                env.sender.send_acked() == DiffEnv.total_bytes and
                !env.sender.pending()) break;
            try env.step(&rng);
        }
        try std.testing.expectEqual(DiffEnv.total_bytes, env.sent_written);
        try std.testing.expectEqual(DiffEnv.total_bytes, env.recv_consumed);
        try std.testing.expectEqual(@as(u64, DiffEnv.total_bytes), env.sender.send_acked());
        try std.testing.expectEqual(@as(u64, DiffEnv.total_bytes), env.receiver.recv_offset());
        try std.testing.expect(!env.sender.pending());
        try std.testing.expectEqual(@as(u32, 0), env.sender.in_flight_len());
    }
}

fn poll_decoded_crypto(
    stream: *Stream,
    pn: u64,
    out: []u8,
) !?wire_frame.CryptoFrame {
    assert(out.len <= 2048);
    const written = (try stream.poll(pn, out)) orelse return null;
    assert(written > 0 and written <= out.len);
    const dec = try wire_frame.decode_frame(out[0..written], .initial);
    try std.testing.expectEqual(written, dec.consumed);
    return dec.frame.crypto;
}

test "quic_crypto_stream: probe_pair schedules two distinct old packets and smaller MTU safely" {
    const alloc = std.testing.allocator;
    const s = try alloc.create(Stream);
    defer alloc.destroy(s);
    s.init();

    var payload: [360]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i *% 17 +% 3);
    try s.write(&payload);

    // Send 3 MTU-bounded packets: pn=0 [0..120), pn=1 [120..240), pn=2 [240..360).
    // At offset 0..240 (1..2B varint) + len 120 (2B varint) + 1B type = 124..125B wire.
    var wire_buf: [512]u8 = undefined;
    const f0 = (try poll_decoded_crypto(s, 0, wire_buf[0..124])).?;
    const f1 = (try poll_decoded_crypto(s, 1, wire_buf[0..125])).?;
    const f2 = (try poll_decoded_crypto(s, 2, wire_buf[0..125])).?;
    try std.testing.expectEqual(@as(u64, 0), f0.offset);
    try std.testing.expectEqual(@as(usize, 120), f0.data.len);
    try std.testing.expectEqual(@as(u64, 120), f1.offset);
    try std.testing.expectEqual(@as(usize, 120), f1.data.len);
    try std.testing.expectEqual(@as(u64, 240), f2.offset);
    try std.testing.expectEqual(@as(usize, 120), f2.data.len);
    try std.testing.expect(!s.pending());

    // Snapshot original in-flight array before probe_pair: must have ZERO side effects on it.
    const snap_flight_count = s.in_flight_count;
    const snap_flight = s.in_flight;
    s.probe_pair();
    try std.testing.expectEqual(snap_flight_count, s.in_flight_count);
    try std.testing.expectEqualSlices(
        InFlight,
        snap_flight[0..snap_flight_count],
        s.in_flight[0..s.in_flight_count],
    );
    // Idempotent second call before polling.
    const retx_before = s.retransmit_count;
    s.probe_pair();
    try std.testing.expectEqual(retx_before, s.retransmit_count);

    // Two consecutive probe polls emit TWO DISTINCT earliest fragments (pn=0 then pn=1, not pn=2).
    var wire_a: [512]u8 = undefined;
    var wire_b: [512]u8 = undefined;
    const p0 = (try poll_decoded_crypto(s, 3, wire_a[0..124])).?;
    const p1 = (try poll_decoded_crypto(s, 4, wire_b[0..125])).?;
    try std.testing.expectEqual(@as(u64, 0), p0.offset);
    try std.testing.expectEqualSlices(u8, payload[0..120], p0.data);
    try std.testing.expectEqual(@as(u64, 120), p1.offset);
    try std.testing.expectEqualSlices(u8, payload[120..240], p1.data);
    try std.testing.expect(!s.pending());

    // Smaller MTU safety: shrink MTU so each probe fits only 50 payload bytes; tiny buf atomic.
    s.probe_pair();
    try std.testing.expect((try s.poll(5, wire_a[0..3])) == null);
    try std.testing.expect(s.pending());
    const m0 = (try poll_decoded_crypto(s, 5, wire_a[0..53])).?;
    const m1 = (try poll_decoded_crypto(s, 6, wire_b[0..53])).?;
    try std.testing.expectEqual(@as(u64, 0), m0.offset);
    try std.testing.expectEqual(@as(usize, 50), m0.data.len);
    try std.testing.expectEqual(@as(u64, 50), m1.offset);
    try std.testing.expectEqual(@as(usize, 50), m1.data.len);
    try std.testing.expectEqualSlices(u8, payload[0..50], m0.data);
    try std.testing.expectEqualSlices(u8, payload[50..100], m1.data);
    try std.testing.expect(s.pending());

    // Existing probe() behavior remains unchanged (still queues only oldest single fragment).
    s.init();
    try s.write(payload[0..240]);
    _ = (try poll_decoded_crypto(s, 0, wire_buf[0..124])).?;
    _ = (try poll_decoded_crypto(s, 1, wire_buf[0..125])).?;
    s.probe();
    const single = (try poll_decoded_crypto(s, 2, wire_buf[0..512])).?;
    try std.testing.expectEqual(@as(u64, 0), single.offset);
    try std.testing.expectEqual(@as(usize, 120), single.data.len);
    try std.testing.expect(!s.pending());
}

test "quic_crypto_stream: probe_pair partial ACK, single gap, retransmission, late ACK" {
    const alloc = std.testing.allocator;
    const s = try alloc.create(Stream);
    defer alloc.destroy(s);
    s.init();

    var payload: [320]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i *% 29 +% 11);
    try s.write(&payload);

    // 4 packets of 80 bytes: pn=0 [0..80), pn=1 [80..160), pn=2 [160..240), pn=3 [240..320).
    var wire_buf: [512]u8 = undefined;
    for (0..4) |i| {
        const cap: usize = if (i == 0) 84 else 85;
        const f = (try poll_decoded_crypto(s, i, wire_buf[0..cap])).?;
        try std.testing.expectEqual(@as(u64, i * 80), f.offset);
        try std.testing.expectEqual(@as(usize, 80), f.data.len);
    }
    try std.testing.expect(!s.pending());

    // Partial ACK of pn=1 [80..160): two earliest gaps are [0..80) and [160..240).
    // Even with a large 512B buffer, ACKed bytes [80..160) are NEVER resent and pn=3 stays idle.
    s.ack(1);
    s.probe_pair();
    var wire_a: [512]u8 = undefined;
    var wire_b: [512]u8 = undefined;
    const g0 = (try poll_decoded_crypto(s, 10, &wire_a)).?;
    const g1 = (try poll_decoded_crypto(s, 11, &wire_b)).?;
    try std.testing.expectEqual(@as(u64, 0), g0.offset);
    try std.testing.expectEqualSlices(u8, payload[0..80], g0.data);
    try std.testing.expectEqual(@as(u64, 160), g1.offset);
    try std.testing.expectEqualSlices(u8, payload[160..240], g1.data);
    try std.testing.expect(!s.pending());

    // Late ACK arriving AFTER probe_pair() and BEFORE poll() must suppress ACKed bytes.
    s.probe_pair();
    s.ack(0); // Advances send_ack_base past [0..160)!
    const after_late = (try poll_decoded_crypto(s, 12, &wire_buf)).?;
    try std.testing.expectEqual(@as(u64, 160), after_late.offset);
    try std.testing.expectEqualSlices(u8, payload[160..240], after_late.data);
    try std.testing.expect(!s.pending());

    // Single remaining gap: ACK pn=3 [240..320), leaving ONLY [160..240) unacked.
    s.ack(3);
    s.probe_pair();
    const only_gap = (try poll_decoded_crypto(s, 13, &wire_buf)).?;
    try std.testing.expectEqual(@as(u64, 160), only_gap.offset);
    try std.testing.expectEqualSlices(u8, payload[160..240], only_gap.data);
    try std.testing.expect(!s.pending());

    // All ACKed -> probe_pair is a clean no-op.
    s.ack(2);
    s.probe_pair();
    try std.testing.expect(!s.pending());

    // Retransmission + lost interaction: lost(pn=20) removes [0..100) from in_flight while
    // pn=21 [100..200) and pn=22 [200..300) stay in flight; probe_pair adds ONLY [100..200).
    s.init();
    try s.write(payload[0..300]);
    _ = (try poll_decoded_crypto(s, 20, wire_buf[0..104])).?;
    _ = (try poll_decoded_crypto(s, 21, wire_buf[0..105])).?;
    _ = (try poll_decoded_crypto(s, 22, wire_buf[0..105])).?;
    s.lost(20);
    s.probe_pair();
    try std.testing.expectEqual(@as(u32, 200), s.retransmit_count);
    const r0 = (try poll_decoded_crypto(s, 23, wire_buf[0..104])).?;
    const r1 = (try poll_decoded_crypto(s, 24, wire_buf[0..105])).?;
    try std.testing.expectEqual(@as(u64, 0), r0.offset);
    try std.testing.expectEqual(@as(u64, 100), r1.offset);
    try std.testing.expect(!s.pending());

    // Retransmitted pn=23 (newer pn) + pn=21 (older pn): probe_pair still prioritizes [0..100)
    // followed by [100..200), leaving pn=22 [200..300) unqueued.
    s.probe_pair();
    try std.testing.expectEqual(@as(u32, 200), s.retransmit_count);
}

test "quic_crypto_stream: probe_pair splits single partially-ACKed packet & real NU7 payload" {
    const reference = @import("../testing/root.zig").reference;
    const alloc = std.testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);
    var ref_reader = try reference.Reader.init(zref);
    const rec = try ref_reader.next();
    try std.testing.expect(rec.bytes.len >= 300);

    const sender = try alloc.create(Stream);
    defer alloc.destroy(sender);
    const receiver = try alloc.create(Stream);
    defer alloc.destroy(receiver);
    sender.init();
    receiver.init();

    // Advance send_base > 0 first so compaction / non-zero base offset arithmetic is exercised.
    var wire_buf: [512]u8 = undefined;
    try sender.write(rec.bytes[0..64]);
    const pre = (try poll_decoded_crypto(sender, 0, &wire_buf)).?;
    try receiver.push(pre.offset, pre.data);
    receiver.consume(64);
    sender.ack(0);
    try std.testing.expectEqual(@as(u64, 64), sender.send_acked());

    // Stage 300 real NU7 block bytes at offset 64..364.
    const body = rec.bytes[0..300];
    try sender.write(body);
    // Send pn=1 covering ALL [64..364), then ACK middle [164..264) as a smaller retransmit.
    const big = (try poll_decoded_crypto(sender, 1, &wire_buf)).?;
    try std.testing.expectEqual(@as(u64, 64), big.offset);
    try std.testing.expectEqual(@as(usize, 300), big.data.len);
    sender.mark_range_acked(164, 100);
    try receiver.push(164, body[100..200]);

    // probe_pair splits single in-flight pn=1 around the ACKed middle into two distinct gaps.
    sender.probe_pair();
    var wire_l: [512]u8 = undefined;
    var wire_r: [512]u8 = undefined;
    const left = (try poll_decoded_crypto(sender, 2, &wire_l)).?;
    const right = (try poll_decoded_crypto(sender, 3, &wire_r)).?;
    try std.testing.expectEqual(@as(u64, 64), left.offset);
    try std.testing.expectEqualSlices(u8, body[0..100], left.data);
    try std.testing.expectEqual(@as(u64, 264), right.offset);
    try std.testing.expectEqualSlices(u8, body[200..300], right.data);
    try std.testing.expect(!sender.pending());

    try receiver.push(left.offset, left.data);
    try receiver.push(right.offset, right.data);
    try std.testing.expectEqualSlices(u8, body, receiver.readable());
}
