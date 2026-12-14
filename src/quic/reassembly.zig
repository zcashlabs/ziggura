//! Bounded, zero-heap QUIC receive-stream reassembly primitive.
//!
//! Applies identically to QUIC handshake CRYPTO streams (no FIN/RESET) and regular QUIC
//! application streams (transactions, blocks, control). All storage is caller-supplied:
//! a byte ring buffer for unread data and a fixed-capacity sorted range table for coalesced
//! received intervals. Rejected operations fail closed and leave all state untouched.
//!
//! Protocol provenance & licenses:
//!   - QUIC stream states, final-size immutability, flow-control ceiling, overlapping data,
//!     RESET_STREAM, and CRYPTO frame semantics follow IETF RFC 9000 ("QUIC: A UDP-Based
//!     Multiplexed and Secure Transport", May 2021; IETF Trust Legal Provisions / RFC 5378):
//!       * `max_quic_offset = 2^62 - 1` (RFC 9000 §16, §19.4, §19.8, §20.2)
//!       * Receive-stream state machine (RFC 9000 §3.2, Figure 3)
//!       * Monotonic stream flow-control limits (RFC 9000 §4.1)
//!       * Final-size immutability / `FINAL_SIZE_ERROR` (RFC 9000 §4.5)
//!       * Conflicting overlapping data -> `PROTOCOL_VIOLATION` (RFC 9000 §2.2)
//!       * CRYPTO streams forbid FIN and RESET_STREAM (RFC 9000 §7.5, §19.6)
//!   - Original clean-room Zig implementation for `zakura-zig`. No sockets or packet framing.

const std = @import("std");
const assert = std.debug.assert;

/// Maximum QUIC variable-length integer / stream offset / application error code (2^62 - 1).
/// Source: IETF RFC 9000 §16, §19.4, §19.8, §20.2.
pub const max_quic_offset: u64 = (@as(u64, 1) << 62) - 1;

/// Upper bound on a single caller-supplied byte ring buffer (64 MiB).
pub const max_buffer_bytes: u32 = 64 * 1024 * 1024;

/// Upper bound on caller-supplied interval table slots per stream.
pub const max_ranges: u32 = 65_536;

/// Distinguishes regular QUIC streams from handshake CRYPTO streams (RFC 9000 §7.5, §19.6).
pub const StreamKind = enum(u8) {
    stream,
    crypto,
};

/// QUIC receive-stream lifecycle states (RFC 9000 §3.2, Figure 3).
pub const State = enum(u8) {
    recv,
    size_known,
    data_recvd,
    data_read,
    reset_recvd,
    reset_read,
};

/// Half-open logical byte interval `[start, end)` currently buffered in the ring.
pub const Range = struct {
    start: u64,
    end: u64,
};

/// Explicit stream configuration passed to `Reassembler.init`.
pub const Options = struct {
    kind: StreamKind = .stream,
    max_stream_offset: u64,
    initial_offset: u64 = 0,
};

/// Byte accounting returned by a successful `push`.
pub const PushResult = struct {
    new_bytes: u64,
    duplicate_bytes: u64,
};

/// Outcome of reading contiguous bytes from the front of the stream.
pub const ReadResult = struct {
    bytes: u32,
    fin: bool,
};

pub const Error = error{
    InvalidConfig,
    OffsetOverflow,
    FlowControlLimit,
    LimitDecrease,
    BufferFull,
    RangeTableFull,
    FinalSize,
    ConflictingData,
    FinNotAllowed,
    ResetNotAllowed,
    InvalidErrorCode,
    StreamReset,
    NotEnoughData,
    NotReset,
};

comptime {
    assert(max_quic_offset == 0x3fff_ffff_ffff_ffff);
    assert(max_quic_offset + @as(u64, max_buffer_bytes) < std.math.maxInt(u64));
    assert(max_buffer_bytes >= 2_000_000);
    assert(max_ranges >= 1);
    assert(@sizeOf(Range) == 16);
}

const MergePlan = struct {
    first_idx: u32,
    after_idx: u32,
    overlap_bytes: u64,
};

/// Bounded zero-heap receive-stream reassembler backed by caller-owned `storage` and `ranges`.
pub const Reassembler = struct {
    storage: []u8,
    ranges: []Range,
    kind: StreamKind,
    stream_state: State,
    range_count: u32,
    buffered: u32,
    read_offset_pos: u64,
    highest_offset_pos: u64,
    max_offset_limit: u64,
    known_final_size: ?u64,
    reset_code_value: ?u64,

    const Self = @This();

    /// Initializes a receive-stream reassembler over caller-supplied `storage` and `ranges`.
    pub fn init(storage: []u8, ranges: []Range, options: Options) Error!Self {
        if (storage.len == 0 or storage.len > max_buffer_bytes) return error.InvalidConfig;
        if (ranges.len == 0 or ranges.len > max_ranges) return error.InvalidConfig;
        if (options.max_stream_offset > max_quic_offset) return error.OffsetOverflow;
        if (options.initial_offset > options.max_stream_offset) return error.InvalidConfig;

        const self: Self = .{
            .storage = storage,
            .ranges = ranges,
            .kind = options.kind,
            .stream_state = .recv,
            .range_count = 0,
            .buffered = 0,
            .read_offset_pos = options.initial_offset,
            .highest_offset_pos = options.initial_offset,
            .max_offset_limit = options.max_stream_offset,
            .known_final_size = null,
            .reset_code_value = null,
        };
        self.assert_invariants();
        return self;
    }

    /// Inserts an incoming stream/CRYPTO chunk at logical `offset` with optional `fin`.
    /// All checks run before any buffer or metadata write, so every error is atomic.
    pub fn push(self: *Self, offset: u64, data: []const u8, fin: bool) Error!PushResult {
        self.assert_invariants();
        if (self.kind == .crypto and fin) return error.FinNotAllowed;

        const end = std.math.add(u64, offset, data.len) catch return error.OffsetOverflow;
        if (end > max_quic_offset) return error.OffsetOverflow;
        if (end > self.max_offset_limit) return error.FlowControlLimit;
        try self.check_final_size_for_push(end, fin);

        if (self.is_reset()) {
            const result: PushResult = .{ .new_bytes = 0, .duplicate_bytes = data.len };
            assert(result.new_bytes + result.duplicate_bytes == data.len);
            return result;
        }

        if (data.len == 0 or end <= self.read_offset_pos) {
            return self.commit_metadata_only_push(end, data.len, fin);
        }

        const seg_start = @max(offset, self.read_offset_pos);
        assert(seg_start < end);
        if (end > self.buffer_window_end()) return error.BufferFull;

        const seg_offset: usize = @intCast(seg_start - offset);
        const seg_data = data[seg_offset..];
        const plan = try self.plan_and_verify_merge(seg_start, end, seg_data);

        return self.commit_buffered_push(seg_start, end, seg_data, data.len, fin, plan);
    }

    /// Copies up to `out.len` contiguous unread bytes into `out`, advancing `read_offset`
    /// and freeing ring-buffer space. Returns `error.StreamReset` if the stream was reset.
    pub fn read(self: *Self, out: []u8) Error!ReadResult {
        self.assert_invariants();
        if (self.is_reset()) return error.StreamReset;

        const avail = self.available();
        const want: u32 = @intCast(@min(out.len, @as(usize, max_buffer_bytes)));
        const count: u32 = @min(avail, want);
        if (count > 0) {
            self.ring_read(self.read_offset_pos, out[0..count]);
            self.consume_prefix(count);
        }
        self.assert_invariants();
        return .{
            .bytes = count,
            .fin = self.stream_state == .data_read,
        };
    }

    /// Returns the largest zero-copy contiguous prefix slice currently available without
    /// wrapping around the ring buffer. Pair with `drop(slice.len)` to consume in place.
    pub fn peek(self: *const Self) []const u8 {
        self.assert_invariants();
        const avail = self.available();
        if (avail == 0) return &.{};

        const cap: u32 = @intCast(self.storage.len);
        const start: u32 = @intCast(self.read_offset_pos % cap);
        const len: u32 = @min(avail, cap - start);
        assert(len > 0);
        assert(start + len <= cap);
        return self.storage[start .. start + len];
    }

    /// Discards `count` contiguous unread prefix bytes, advancing `read_offset` and freeing
    /// ring-buffer space. Rejects atomically if `count > available()` or if reset.
    pub fn drop(self: *Self, count: u32) Error!void {
        self.assert_invariants();
        if (self.is_reset()) return error.StreamReset;
        if (count > self.available()) return error.NotEnoughData;
        if (count == 0) return;

        self.consume_prefix(count);
        self.assert_invariants();
    }

    /// Processes a QUIC `RESET_STREAM` frame (`final_size`, `error_code`, RFC 9000 §3.2/§19.4).
    /// Always checks `final_size` consistency; preserves already-complete streams (`data_recvd`
    /// / `data_read`) and discards buffered data only when transitioning from `recv`/`size_known`.
    pub fn reset(self: *Self, final_size_val: u64, error_code: u64) Error!void {
        self.assert_invariants();
        if (self.kind == .crypto) return error.ResetNotAllowed;
        if (error_code > max_quic_offset) return error.InvalidErrorCode;
        if (final_size_val > max_quic_offset) return error.OffsetOverflow;
        if (final_size_val > self.max_offset_limit) return error.FlowControlLimit;

        if (self.known_final_size) |known| {
            if (final_size_val != known) return error.FinalSize;
        } else {
            if (final_size_val < self.highest_offset_pos) return error.FinalSize;
        }

        switch (self.stream_state) {
            .data_recvd, .data_read, .reset_recvd, .reset_read => {
                assert(self.known_final_size.? == final_size_val);
                return;
            },
            .recv, .size_known => {
                self.known_final_size = final_size_val;
                if (final_size_val > self.highest_offset_pos) {
                    self.highest_offset_pos = final_size_val;
                }
                self.reset_code_value = error_code;
                self.range_count = 0;
                self.buffered = 0;
                self.stream_state = .reset_recvd;
                self.assert_invariants();
            },
        }
    }

    /// Acknowledges a peer reset (`reset_recvd` -> `reset_read`) and returns its error code.
    pub fn ack_reset(self: *Self) Error!u64 {
        self.assert_invariants();
        switch (self.stream_state) {
            .reset_recvd => {
                self.stream_state = .reset_read;
                const code = self.reset_code_value.?;
                assert(code <= max_quic_offset);
                return code;
            },
            .reset_read => {
                const code = self.reset_code_value.?;
                assert(code <= max_quic_offset);
                return code;
            },
            else => return error.NotReset,
        }
    }

    /// Monotonically advances the logical stream flow-control limit (`MAX_STREAM_DATA`).
    pub fn increase_limit(self: *Self, new_max_stream_offset: u64) Error!void {
        self.assert_invariants();
        if (new_max_stream_offset > max_quic_offset) return error.OffsetOverflow;
        if (new_max_stream_offset < self.max_offset_limit) return error.LimitDecrease;
        self.max_offset_limit = new_max_stream_offset;
        assert(self.max_offset_limit >= self.highest_offset_pos);
        self.assert_invariants();
    }

    pub fn state(self: *const Self) State {
        assert(self.storage.len > 0);
        assert(self.range_count <= self.ranges.len);
        return self.stream_state;
    }

    pub fn is_finished(self: *const Self) bool {
        assert(self.storage.len > 0);
        if (self.stream_state == .data_read) assert(self.known_final_size != null);
        return self.stream_state == .data_read;
    }

    pub fn is_reset(self: *const Self) bool {
        assert(self.storage.len > 0);
        const reset_flag = self.stream_state == .reset_recvd or self.stream_state == .reset_read;
        assert(reset_flag == (self.reset_code_value != null));
        return reset_flag;
    }

    pub fn reset_code(self: *const Self) ?u64 {
        assert(self.storage.len > 0);
        if (self.reset_code_value) |code| assert(code <= max_quic_offset);
        return self.reset_code_value;
    }

    pub fn final_size(self: *const Self) ?u64 {
        assert(self.storage.len > 0);
        if (self.known_final_size) |fs| assert(fs <= self.max_offset_limit);
        return self.known_final_size;
    }

    pub fn read_offset(self: *const Self) u64 {
        assert(self.read_offset_pos <= self.highest_offset_pos);
        assert(self.highest_offset_pos <= self.max_offset_limit);
        return self.read_offset_pos;
    }

    pub fn contiguous_end(self: *const Self) u64 {
        assert(self.range_count <= self.ranges.len);
        const end = self.read_offset_pos + self.available();
        assert(end <= self.highest_offset_pos);
        return end;
    }

    pub fn highest_offset(self: *const Self) u64 {
        assert(self.highest_offset_pos >= self.read_offset_pos);
        assert(self.highest_offset_pos <= max_quic_offset);
        return self.highest_offset_pos;
    }

    pub fn max_stream_offset(self: *const Self) u64 {
        assert(self.max_offset_limit <= max_quic_offset);
        assert(self.max_offset_limit >= self.highest_offset_pos);
        return self.max_offset_limit;
    }

    /// Highest logical offset currently backed by caller `storage` from `read_offset`,
    /// clamped to `max_quic_offset`.
    pub fn buffer_window_end(self: *const Self) u64 {
        assert(self.read_offset_pos <= max_quic_offset);
        assert(self.storage.len <= max_buffer_bytes);
        const raw_end = self.read_offset_pos + @as(u64, @intCast(self.storage.len));
        return @min(raw_end, max_quic_offset);
    }

    /// Effective logical offset ceiling accepted for new payload bytes right now.
    pub fn writable_window_end(self: *const Self) u64 {
        const end = @min(self.max_offset_limit, self.buffer_window_end());
        assert(end >= self.read_offset_pos);
        assert(end <= max_quic_offset);
        return end;
    }

    /// Contiguous unread bytes immediately readable starting at `read_offset`.
    pub fn available(self: *const Self) u32 {
        assert(self.range_count <= self.ranges.len);
        if (self.range_count == 0) return 0;
        const first = self.ranges[0];
        if (first.start > self.read_offset_pos) return 0;
        assert(first.start == self.read_offset_pos);
        const len: u32 = @intCast(first.end - first.start);
        assert(len <= self.buffered);
        return len;
    }

    /// Total unread bytes (contiguous + out-of-order) currently held in `storage`.
    pub fn buffered_bytes(self: *const Self) u32 {
        assert(self.buffered <= self.storage.len);
        assert(self.available() <= self.buffered);
        return self.buffered;
    }

    pub fn buffer_capacity(self: *const Self) u32 {
        assert(self.storage.len > 0);
        assert(self.storage.len <= max_buffer_bytes);
        return @intCast(self.storage.len);
    }

    pub fn active_ranges(self: *const Self) []const Range {
        assert(self.range_count <= self.ranges.len);
        assert(self.storage.len > 0);
        return self.ranges[0..self.range_count];
    }

    fn check_final_size_for_push(self: *const Self, end: u64, fin: bool) Error!void {
        assert(end <= max_quic_offset);
        assert(end <= self.max_offset_limit);
        if (self.known_final_size) |known| {
            if (fin and end != known) return error.FinalSize;
            if (end > known) return error.FinalSize;
        } else {
            if (fin and end < self.highest_offset_pos) return error.FinalSize;
        }
    }

    fn commit_metadata_only_push(
        self: *Self,
        end: u64,
        data_len: usize,
        fin: bool,
    ) PushResult {
        assert(!self.is_reset());
        assert(data_len == 0 or end <= self.read_offset_pos);
        if (end > self.highest_offset_pos) self.highest_offset_pos = end;
        if (fin) self.known_final_size = end;
        self.recompute_state();
        self.assert_invariants();
        return .{ .new_bytes = 0, .duplicate_bytes = data_len };
    }

    fn plan_and_verify_merge(
        self: *const Self,
        seg_start: u64,
        seg_end: u64,
        seg_data: []const u8,
    ) Error!MergePlan {
        assert(seg_start >= self.read_offset_pos);
        assert(seg_start < seg_end);
        assert(seg_end - seg_start == seg_data.len);

        var first_idx: u32 = 0;
        while (first_idx < self.range_count) : (first_idx += 1) {
            if (self.ranges[first_idx].end >= seg_start) break;
        }
        var after_idx: u32 = first_idx;
        while (after_idx < self.range_count) : (after_idx += 1) {
            if (self.ranges[after_idx].start > seg_end) break;
        }

        const merged_count = after_idx - first_idx;
        if (merged_count == 0 and self.range_count == self.ranges.len) {
            return error.RangeTableFull;
        }

        var overlap_bytes: u64 = 0;
        for (self.ranges[first_idx..after_idx]) |existing| {
            const ov_start = @max(seg_start, existing.start);
            const ov_end = @min(seg_end, existing.end);
            if (ov_start < ov_end) {
                const rel_start: usize = @intCast(ov_start - seg_start);
                const rel_len: usize = @intCast(ov_end - ov_start);
                if (!self.ring_eql(ov_start, seg_data[rel_start .. rel_start + rel_len])) {
                    return error.ConflictingData;
                }
                overlap_bytes += rel_len;
            }
        }
        assert(overlap_bytes <= seg_data.len);
        return .{
            .first_idx = first_idx,
            .after_idx = after_idx,
            .overlap_bytes = overlap_bytes,
        };
    }

    fn commit_buffered_push(
        self: *Self,
        seg_start: u64,
        seg_end: u64,
        seg_data: []const u8,
        total_data_len: usize,
        fin: bool,
        plan: MergePlan,
    ) PushResult {
        assert(seg_start < seg_end);
        assert(seg_end - seg_start == seg_data.len);
        assert(plan.overlap_bytes <= seg_data.len);

        self.ring_write(seg_start, seg_data);

        const merged_count = plan.after_idx - plan.first_idx;
        const merged_start = if (merged_count > 0)
            @min(seg_start, self.ranges[plan.first_idx].start)
        else
            seg_start;
        const merged_end = if (merged_count > 0)
            @max(seg_end, self.ranges[plan.after_idx - 1].end)
        else
            seg_end;

        const tail_count = self.range_count - plan.after_idx;
        if (merged_count == 0) {
            const dst = self.ranges[plan.first_idx + 1 .. plan.first_idx + 1 + tail_count];
            const src = self.ranges[plan.first_idx .. plan.first_idx + tail_count];
            std.mem.copyBackwards(Range, dst, src);
            self.range_count += 1;
        } else if (merged_count > 1) {
            const dst = self.ranges[plan.first_idx + 1 .. plan.first_idx + 1 + tail_count];
            const src = self.ranges[plan.after_idx .. plan.after_idx + tail_count];
            std.mem.copyForwards(Range, dst, src);
            self.range_count -= (merged_count - 1);
        }
        self.ranges[plan.first_idx] = .{ .start = merged_start, .end = merged_end };

        const new_bytes: u64 = @as(u64, seg_data.len) - plan.overlap_bytes;
        self.buffered += @intCast(new_bytes);
        if (seg_end > self.highest_offset_pos) self.highest_offset_pos = seg_end;
        if (fin) self.known_final_size = seg_end;
        self.recompute_state();
        self.assert_invariants();

        const duplicate_bytes = @as(u64, total_data_len) - new_bytes;
        assert(new_bytes + duplicate_bytes == total_data_len);
        return .{ .new_bytes = new_bytes, .duplicate_bytes = duplicate_bytes };
    }

    fn consume_prefix(self: *Self, count: u32) void {
        assert(count > 0);
        assert(count <= self.available());
        assert(self.range_count > 0);
        assert(self.ranges[0].start == self.read_offset_pos);

        self.read_offset_pos += count;
        self.buffered -= count;
        if (self.read_offset_pos == self.ranges[0].end) {
            const remaining = self.range_count - 1;
            const dst = self.ranges[0..remaining];
            const src = self.ranges[1..self.range_count];
            std.mem.copyForwards(Range, dst, src);
            self.range_count = remaining;
        } else {
            assert(self.read_offset_pos < self.ranges[0].end);
            self.ranges[0].start = self.read_offset_pos;
        }
        self.recompute_state();
    }

    fn recompute_state(self: *Self) void {
        assert(!self.is_reset());
        if (self.known_final_size) |fs| {
            assert(fs <= self.max_offset_limit);
            if (self.read_offset_pos == fs) {
                self.stream_state = .data_read;
            } else if (self.contiguous_end() == fs) {
                self.stream_state = .data_recvd;
            } else {
                self.stream_state = .size_known;
            }
        } else {
            self.stream_state = .recv;
        }
    }

    fn ring_write(self: *Self, logical_start: u64, bytes: []const u8) void {
        const cap: u32 = @intCast(self.storage.len);
        assert(bytes.len <= cap);
        assert(logical_start >= self.read_offset_pos);
        assert(logical_start + bytes.len <= self.buffer_window_end());

        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @intCast(bytes.len);
        const first: u32 = @min(len, cap - start);
        @memcpy(self.storage[start .. start + first], bytes[0..first]);
        if (len > first) {
            const rest = len - first;
            @memcpy(self.storage[0..rest], bytes[first..len]);
        }
    }

    fn ring_read(self: *const Self, logical_start: u64, out: []u8) void {
        const cap: u32 = @intCast(self.storage.len);
        assert(out.len <= cap);
        assert(logical_start >= self.read_offset_pos);
        assert(logical_start + out.len <= self.buffer_window_end());

        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @intCast(out.len);
        const first: u32 = @min(len, cap - start);
        @memcpy(out[0..first], self.storage[start .. start + first]);
        if (len > first) {
            const rest = len - first;
            @memcpy(out[first..len], self.storage[0..rest]);
        }
    }

    fn ring_eql(self: *const Self, logical_start: u64, expected: []const u8) bool {
        const cap: u32 = @intCast(self.storage.len);
        assert(expected.len <= cap);
        assert(logical_start >= self.read_offset_pos);
        assert(logical_start + expected.len <= self.buffer_window_end());

        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @intCast(expected.len);
        const first: u32 = @min(len, cap - start);
        if (!std.mem.eql(u8, self.storage[start .. start + first], expected[0..first])) {
            return false;
        }
        if (len > first) {
            const rest = len - first;
            if (!std.mem.eql(u8, self.storage[0..rest], expected[first..len])) return false;
        }
        return true;
    }

    fn assert_invariants(self: *const Self) void {
        assert(self.storage.len > 0);
        assert(self.storage.len <= max_buffer_bytes);
        assert(self.ranges.len > 0);
        assert(self.ranges.len <= max_ranges);
        assert(self.range_count <= self.ranges.len);
        assert(self.buffered <= self.storage.len);
        assert(self.max_offset_limit <= max_quic_offset);
        assert(self.read_offset_pos <= self.highest_offset_pos);
        assert(self.highest_offset_pos <= self.max_offset_limit);
        if (self.kind == .crypto) {
            assert(self.known_final_size == null);
            assert(self.reset_code_value == null);
            assert(self.stream_state == .recv);
        }
        if (self.known_final_size) |fs| {
            assert(fs <= self.max_offset_limit);
            assert(self.highest_offset_pos <= fs);
            assert(self.read_offset_pos <= fs);
        }
        if (self.reset_code_value != null) {
            assert(self.range_count == 0);
            assert(self.buffered == 0);
            assert(self.known_final_size != null);
        }

        const win_end = self.buffer_window_end();
        var sum: u64 = 0;
        for (self.ranges[0..self.range_count], 0..) |r, idx| {
            assert(r.start >= self.read_offset_pos);
            assert(r.start < r.end);
            assert(r.end <= win_end);
            assert(r.end <= self.highest_offset_pos);
            if (idx > 0) assert(self.ranges[idx - 1].end < r.start);
            sum += r.end - r.start;
        }
        assert(sum == self.buffered);
    }
};

// ============================================================================
// Tests: RFC 9000 State Machine, Real Zcash NU7 Transactions & Oracle Model
// ============================================================================

const Snapshot = struct {
    state: State,
    range_count: u32,
    buffered: u32,
    read_offset: u64,
    highest_offset: u64,
    max_stream_offset: u64,
    final_size: ?u64,
    reset_code: ?u64,

    fn capture(r: *const Reassembler) Snapshot {
        assert(r.storage.len > 0);
        assert(r.ranges.len > 0);
        return .{
            .state = r.state(),
            .range_count = @intCast(r.active_ranges().len),
            .buffered = r.buffered_bytes(),
            .read_offset = r.read_offset(),
            .highest_offset = r.highest_offset(),
            .max_stream_offset = r.max_stream_offset(),
            .final_size = r.final_size(),
            .reset_code = r.reset_code(),
        };
    }
};

test "init rejects invalid caller storage, range capacity and offset bounds" {
    var buf: [16]u8 = undefined;
    var ranges: [4]Range = undefined;
    var empty_buf: [0]u8 = .{};
    var empty_ranges: [0]Range = .{};

    try std.testing.expectError(error.InvalidConfig, Reassembler.init(&empty_buf, &ranges, .{
        .kind = .stream,
        .max_stream_offset = 16,
    }));
    try std.testing.expectError(error.InvalidConfig, Reassembler.init(&buf, &empty_ranges, .{
        .kind = .stream,
        .max_stream_offset = 16,
    }));
    try std.testing.expectError(error.OffsetOverflow, Reassembler.init(&buf, &ranges, .{
        .kind = .stream,
        .max_stream_offset = max_quic_offset + 1,
    }));
    try std.testing.expectError(error.InvalidConfig, Reassembler.init(&buf, &ranges, .{
        .kind = .stream,
        .max_stream_offset = 10,
        .initial_offset = 11,
    }));
}

test "RFC 9000 CRYPTO stream forbids FIN and RESET, handles overlap and prefix drain" {
    var buf: [29]u8 = undefined; // Deliberately prime buffer capacity.
    var ranges: [4]Range = undefined;
    var rx = try Reassembler.init(&buf, &ranges, .{
        .kind = .crypto,
        .max_stream_offset = 128,
    });

    const msg = "ClientHello-TLS13-Zcash-Handshake-Payload-0123456789";
    // Reject FIN and RESET atomically on CRYPTO streams (RFC 9000 §7.5, §19.6).
    const before = Snapshot.capture(&rx);
    try std.testing.expectError(error.FinNotAllowed, rx.push(0, msg[0..10], true));
    try std.testing.expectEqual(before, Snapshot.capture(&rx));
    try std.testing.expectError(error.ResetNotAllowed, rx.reset(10, 0));
    try std.testing.expectEqual(before, Snapshot.capture(&rx));

    // Deliver out-of-order with overlapping duplicate and wrap around prime ring buffer.
    _ = try rx.push(12, msg[12..25], false);
    try std.testing.expectEqual(@as(u32, 0), rx.available());
    const p2 = try rx.push(0, msg[0..16], false);
    try std.testing.expectEqual(@as(u64, 12), p2.new_bytes);
    try std.testing.expectEqual(@as(u64, 4), p2.duplicate_bytes);
    try std.testing.expectEqual(@as(u32, 25), rx.available());

    var out: [msg.len]u8 = undefined;
    var pos: usize = 0;
    while (rx.peek().len > 0) {
        const slice = rx.peek();
        @memcpy(out[pos .. pos + slice.len], slice);
        pos += slice.len;
        try rx.drop(@intCast(slice.len));
    }
    try std.testing.expectEqual(@as(usize, 25), pos);
    try std.testing.expectEqual(@as(u64, 25), rx.read_offset());

    // Push remaining bytes (overlapping consumed prefix `[20..25)`) into freed ring space.
    const p3 = try rx.push(20, msg[20..], false);
    try std.testing.expectEqual(@as(u64, msg.len - 25), p3.new_bytes);
    try std.testing.expectEqual(@as(u64, 5), p3.duplicate_bytes);

    const rr = try rx.read(out[pos..]);
    try std.testing.expectEqual(@as(u32, msg.len - 25), rr.bytes);
    try std.testing.expect(!rr.fin);
    try std.testing.expectEqualStrings(msg, &out);
    try std.testing.expectEqual(State.recv, rx.state());
}

test "RFC 9000 FIN, FINAL_SIZE, empty stream, high offset 2^62-1 and conflict atomicity" {
    // Empty stream with FIN at offset 0 transitions immediately to data_read.
    {
        var buf: [8]u8 = undefined;
        var ranges: [2]Range = undefined;
        var rx = try Reassembler.init(&buf, &ranges, .{
            .kind = .stream,
            .max_stream_offset = 8,
        });
        _ = try rx.push(0, "", true);
        try std.testing.expectEqual(State.data_read, rx.state());
        try std.testing.expect(rx.is_finished());
        var out: [4]u8 = undefined;
        const rr = try rx.read(&out);
        try std.testing.expectEqual(@as(u32, 0), rr.bytes);
        try std.testing.expect(rr.fin);
        try std.testing.expectError(error.FinalSize, rx.push(0, "a", false));
        try std.testing.expectError(error.FinalSize, rx.push(1, "", true));
        _ = try rx.push(0, "", true); // Idempotent duplicate FIN.
    }

    // Out-of-order FIN, FINAL_SIZE_ERROR rejections, and conflicting duplicate atomicity.
    {
        var buf: [16]u8 = undefined;
        var ranges: [4]Range = undefined;
        var rx = try Reassembler.init(&buf, &ranges, .{
            .kind = .stream,
            .max_stream_offset = 64,
        });
        _ = try rx.push(5, "world", false);
        const snap1 = Snapshot.capture(&rx);
        try std.testing.expectError(error.FinalSize, rx.push(0, "hell", true)); // end 4 < high 10
        try std.testing.expectEqual(snap1, Snapshot.capture(&rx));

        // Conflicting overlapping byte in `[5..10)` must reject without writing `[0..5)`.
        try std.testing.expectError(error.ConflictingData, rx.push(0, "helloW", false));
        try std.testing.expectEqual(snap1, Snapshot.capture(&rx));
        try std.testing.expectEqual(@as(u32, 0), rx.available());

        // Out-of-order empty FIN beyond ring window (within max_stream_offset) succeeds.
        _ = try rx.push(20, "", true);
        try std.testing.expectEqual(State.size_known, rx.state());
        try std.testing.expectEqual(@as(?u64, 20), rx.final_size());

        const snap2 = Snapshot.capture(&rx);
        try std.testing.expectError(error.FinalSize, rx.push(19, "ab", false)); // end 21 > 20
        try std.testing.expectError(error.FinalSize, rx.push(10, "01234", true)); // fin 15 != 20
        try std.testing.expectEqual(snap2, Snapshot.capture(&rx));
    }

    // Exact 2^62 - 1 (`max_quic_offset`) boundary and u64 overflow checks.
    {
        var buf: [16]u8 = undefined;
        var ranges: [4]Range = undefined;
        const base = max_quic_offset - 20;
        var rx = try Reassembler.init(&buf, &ranges, .{
            .kind = .stream,
            .max_stream_offset = max_quic_offset,
            .initial_offset = base,
        });
        try std.testing.expectError(
            error.OffsetOverflow,
            rx.push(std.math.maxInt(u64) - 2, "1234", false),
        );
        try std.testing.expectError(
            error.OffsetOverflow,
            rx.push(max_quic_offset, "x", false),
        );
        _ = try rx.push(base, "0123456789", false);
        var out: [20]u8 = undefined;
        const r1 = try rx.read(out[0..10]);
        try std.testing.expectEqual(@as(u32, 10), r1.bytes);
        try std.testing.expect(!r1.fin);

        _ = try rx.push(base + 10, "abcdefghij", true);
        try std.testing.expectEqual(@as(?u64, max_quic_offset), rx.final_size());
        try std.testing.expectEqual(State.data_recvd, rx.state());
        const r2 = try rx.read(out[10..20]);
        try std.testing.expectEqual(@as(u32, 10), r2.bytes);
        try std.testing.expect(r2.fin);
        try std.testing.expectEqualStrings("0123456789abcdefghij", &out);
    }
}

test "RFC 9000 RESET_STREAM transitions, late frames, completed stream preservation and limits" {
    var buf: [32]u8 = undefined;
    var ranges: [2]Range = undefined;
    var rx = try Reassembler.init(&buf, &ranges, .{
        .kind = .stream,
        .max_stream_offset = 16,
    });

    // Checkerboard gaps fill 2 range slots; 3rd disjoint gap fails atomically, bridging succeeds.
    _ = try rx.push(2, "ab", false);
    _ = try rx.push(8, "cd", false);
    const full_snap = Snapshot.capture(&rx);
    try std.testing.expectError(error.RangeTableFull, rx.push(12, "ef", false));
    try std.testing.expectEqual(full_snap, Snapshot.capture(&rx));
    _ = try rx.push(4, "0123", false); // Bridges {2,4} and {8,10} -> {2,10}, freeing a slot!
    try std.testing.expectEqual(@as(usize, 1), rx.active_ranges().len);

    // Flow control limit checks and monotonic `increase_limit`.
    try std.testing.expectError(error.FlowControlLimit, rx.push(15, "xy", false));
    try std.testing.expectError(error.LimitDecrease, rx.increase_limit(15));
    try rx.increase_limit(40);
    try std.testing.expectEqual(@as(u64, 40), rx.max_stream_offset());

    // Invalid reset attempts must be atomic.
    const pre_reset = Snapshot.capture(&rx);
    try std.testing.expectError(error.NotReset, rx.ack_reset());
    try std.testing.expectError(error.InvalidErrorCode, rx.reset(20, max_quic_offset + 1));
    try std.testing.expectError(error.FinalSize, rx.reset(9, 42)); // 9 < highest_offset 10
    try std.testing.expectError(error.FlowControlLimit, rx.reset(41, 42));
    try std.testing.expectEqual(pre_reset, Snapshot.capture(&rx));

    // Valid reset discards buffered ranges, blocks read/drop, and checks late frames.
    try rx.reset(25, 0x107);
    try std.testing.expectEqual(State.reset_recvd, rx.state());
    try std.testing.expectEqual(@as(u32, 0), rx.buffered_bytes());
    try std.testing.expectEqual(@as(?u64, 25), rx.final_size());
    try std.testing.expectError(error.StreamReset, rx.read(buf[0..1]));
    try std.testing.expectError(error.StreamReset, rx.drop(0));
    try std.testing.expectEqual(@as(u64, 0x107), try rx.ack_reset());
    try std.testing.expectEqual(State.reset_read, rx.state());

    // Late frames after reset: valid <= 25 ignored, > 25 or wrong FIN -> FinalSize.
    const late_ok = try rx.push(20, "12345", true);
    try std.testing.expectEqual(@as(u64, 0), late_ok.new_bytes);
    try std.testing.expectError(error.FinalSize, rx.push(25, "x", false));
    try std.testing.expectError(error.FinalSize, rx.push(20, "123", true));
    try std.testing.expectError(error.FinalSize, rx.reset(24, 0x107));
    try rx.reset(25, 0x999); // Duplicate matching reset keeps original error code.
    try std.testing.expectEqual(@as(?u64, 0x107), rx.reset_code());

    // Completed stream (`data_recvd`) ignores matching late RESET_STREAM and preserves data.
    var done = try Reassembler.init(&buf, &ranges, .{
        .kind = .stream,
        .max_stream_offset = 16,
    });
    _ = try done.push(0, "complete", true);
    try std.testing.expectEqual(State.data_recvd, done.state());
    try std.testing.expectError(error.FinalSize, done.reset(7, 1));
    try done.reset(8, 1);
    try std.testing.expectEqual(State.data_recvd, done.state());
    try std.testing.expect(!done.is_reset());
    var out: [8]u8 = undefined;
    const rr = try done.read(&out);
    try std.testing.expectEqual(@as(u32, 8), rr.bytes);
    try std.testing.expect(rr.fin);
    try std.testing.expectEqualStrings("complete", &out);
}

fn drain_some_bytes(
    rx: *Reassembler,
    out_buf: []u8,
    produced: *usize,
    rng: std.Random,
) !void {
    assert(produced.* <= out_buf.len);
    const avail = rx.available();
    if (avail == 0) return;
    if (rng.boolean()) {
        const take = rng.intRangeAtMost(usize, 1, @min(avail, 333));
        const rr = try rx.read(out_buf[produced.* .. produced.* + take]);
        produced.* += rr.bytes;
    } else {
        const slice = rx.peek();
        assert(slice.len > 0);
        const take = rng.intRangeAtMost(usize, 1, slice.len);
        @memcpy(out_buf[produced.* .. produced.* + take], slice[0..take]);
        try rx.drop(@intCast(take));
        produced.* += take;
    }
}

fn check_conflict_atomic(rx: *Reassembler, offset: usize, slice: []const u8) !void {
    assert(slice.len >= 2);
    var bad: [64]u8 = undefined;
    const bad_len = @min(slice.len, bad.len);
    @memcpy(bad[0..bad_len], slice[0..bad_len]);
    bad[bad_len / 2] ^= 0xff;
    const snap = Snapshot.capture(rx);
    try std.testing.expectError(error.ConflictingData, rx.push(offset, bad[0..bad_len], false));
    try std.testing.expectEqual(snap, Snapshot.capture(rx));
    assert(rx.state() == snap.state);
}

fn stream_bytes_adversarially(
    payload: []const u8,
    ring_buf: []u8,
    ranges: []Range,
    out_buf: []u8,
    rng: std.Random,
    inject_conflict: bool,
) !void {
    assert(out_buf.len >= payload.len);
    assert(ring_buf.len >= 64);

    var rx = try Reassembler.init(ring_buf, ranges, .{
        .kind = .stream,
        .max_stream_offset = payload.len,
    });

    var produced: usize = 0;
    var conflict_tested = false;
    var cursor: usize = 0;
    const max_steps: usize = payload.len * 4 + 256;

    for (0..max_steps) |_| {
        if (rx.is_finished()) break;

        const win_end: usize = @intCast(rx.writable_window_end());
        if (cursor < win_end) {
            const avail_win = win_end - cursor;
            const span = @min(avail_win, rng.intRangeAtMost(usize, 1, @min(avail_win, 512)));
            const mid = cursor + span / 2;
            const second_end = cursor + span;
            _ = try rx.push(mid, payload[mid..second_end], second_end == payload.len);

            if (inject_conflict and !conflict_tested and second_end - mid >= 2) {
                try check_conflict_atomic(&rx, mid, payload[mid..second_end]);
                conflict_tested = true;
            }

            const overlap_end = @min(second_end, mid + rng.intRangeAtMost(usize, 0, 32));
            const first_start = if (cursor >= 8) cursor - 8 else 0;
            _ = try rx.push(
                first_start,
                payload[first_start..overlap_end],
                overlap_end == payload.len,
            );
            cursor = second_end;
        } else if (payload.len == 0) {
            _ = try rx.push(0, "", true);
        }

        try drain_some_bytes(&rx, out_buf, &produced, rng);
    }

    try std.testing.expect(rx.is_finished());
    try std.testing.expectEqual(payload.len, produced);
    try std.testing.expectEqualSlices(u8, payload, out_buf[0..payload.len]);
    if (inject_conflict and payload.len >= 4) try std.testing.expect(conflict_tested);
}

test "real Zcash NU7 transactions and blocks from fixtures/nu7.zref reassembled out of order" {
    const codec = @import("../common/root.zig").codec;
    const tx_mod = @import("../chain/root.zig").transaction;
    const block_mod = @import("../consensus/root.zig").block;
    const reference = @import("../testing/root.zig").reference;

    const alloc = std.testing.allocator;
    const data = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(data);

    var ref_reader = try reference.Reader.init(data);
    var prng = std.Random.DefaultPrng.init(0x7a6b_7265_6173_736d);
    const rng = prng.random();

    // Small 4 KiB sliding ring buffer reassembles much larger real blocks & shielded txs.
    var ring_buf: [4096]u8 = undefined;
    var ranges: [64]Range = undefined;
    const scratch = try alloc.alloc(u8, codec.max_block);
    defer alloc.free(scratch);

    var blocks_checked: u32 = 0;
    var txs_checked: u32 = 0;
    var saw_v4 = false;
    var saw_v5 = false;
    var saw_v6 = false;

    for (0..reference.count) |i| {
        const rec = try ref_reader.next();
        // Sample blocks across pre-NU7, exact activation (3_543_405), and post-NU7 heights.
        const sample = (i < 3) or (rec.height >= reference.activation - 1 and
            rec.height <= reference.activation + 3) or (rec.height == reference.last);
        if (!sample) continue;

        // Reassemble the entire real raw block through the 4 KiB ring buffer and validate it.
        try stream_bytes_adversarially(rec.bytes, &ring_buf, &ranges, scratch, rng, i == 0);
        const parsed = try block_mod.Parsed.parse(scratch[0..rec.bytes.len], .mainnet);
        try std.testing.expectEqual(rec.hash, parsed.header.hash);
        const report = try parsed.inspect(.{ .network = .mainnet, .height = rec.height });
        try std.testing.expectEqual(rec.auth, report.auth_root);
        blocks_checked += 1;

        // Also reassemble each individual raw transaction inside the block and decode with Tx.
        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_scratch: [65536]u8 = undefined;
        for (0..parsed.count) |tx_idx| {
            const orig_tx = try tx_mod.Tx.read(&tx_reader);
            if (orig_tx.raw.len <= tx_scratch.len) {
                try stream_bytes_adversarially(
                    orig_tx.raw,
                    &ring_buf,
                    &ranges,
                    &tx_scratch,
                    rng,
                    tx_idx == 0,
                );
                const decoded = try tx_mod.Tx.decode(tx_scratch[0..orig_tx.raw.len]);
                try std.testing.expectEqual(orig_tx.version, decoded.version);
                try std.testing.expectEqual(orig_tx.input_count, decoded.input_count);
                try std.testing.expectEqual(orig_tx.output_count, decoded.output_count);
                try std.testing.expectEqual(orig_tx.output_value, decoded.output_value);
                if (decoded.version == 4) saw_v4 = true;
                if (decoded.version == 5) saw_v5 = true;
                if (decoded.version == 6) saw_v6 = true;
                txs_checked += 1;
            }
        }
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
    }
    try std.testing.expect(blocks_checked >= 8);
    try std.testing.expect(txs_checked >= 10);
    try std.testing.expect(saw_v4 and saw_v5 and saw_v6);
}

// ============================================================================
// Naive Per-Byte Reference Oracle & Adversarial Seeded Model Test
// ============================================================================

const NaiveOracle = struct {
    const capacity: usize = 2048;

    kind: StreamKind,
    stream_state: State = .recv,
    buf_cap: u32,
    max_ranges_cap: u32,
    read_pos: u64 = 0,
    highest_pos: u64 = 0,
    max_limit: u64,
    final_sz: ?u64 = null,
    reset_err: ?u64 = null,
    present: [capacity]bool = @splat(false),
    bytes: [capacity]u8 = @splat(0),

    fn init(kind: StreamKind, buf_cap: u32, max_ranges_cap: u32, max_limit: u64) NaiveOracle {
        assert(buf_cap > 0);
        assert(max_ranges_cap > 0);
        assert(max_limit <= capacity);
        return .{
            .kind = kind,
            .buf_cap = buf_cap,
            .max_ranges_cap = max_ranges_cap,
            .max_limit = max_limit,
        };
    }

    fn count_ranges_with(self: *const NaiveOracle, add_start: u64, add_end: u64) u32 {
        assert(add_start <= add_end);
        const hi: usize = @intCast(@max(self.highest_pos, add_end));
        var count: u32 = 0;
        var in_run = false;
        var i: usize = @intCast(self.read_pos);
        while (i < hi) : (i += 1) {
            const has = self.present[i] or (i >= add_start and i < add_end);
            if (has and !in_run) {
                count += 1;
                in_run = true;
            } else if (!has) {
                in_run = false;
            }
        }
        return count;
    }

    fn available(self: *const NaiveOracle) u32 {
        assert(self.read_pos <= capacity);
        var i: usize = @intCast(self.read_pos);
        const hi: usize = @intCast(self.highest_pos);
        while (i < hi and self.present[i]) : (i += 1) {}
        return @intCast(i - @as(usize, @intCast(self.read_pos)));
    }

    fn buffered(self: *const NaiveOracle) u32 {
        assert(self.read_pos <= capacity);
        var total: u32 = 0;
        var i: usize = @intCast(self.read_pos);
        const hi: usize = @intCast(self.highest_pos);
        while (i < hi) : (i += 1) {
            if (self.present[i]) total += 1;
        }
        return total;
    }

    fn is_reset(self: *const NaiveOracle) bool {
        assert(self.buf_cap > 0);
        return self.stream_state == .reset_recvd or self.stream_state == .reset_read;
    }

    fn update_state(self: *NaiveOracle) void {
        assert(!self.is_reset());
        if (self.final_sz) |fs| {
            if (self.read_pos == fs) {
                self.stream_state = .data_read;
            } else if (self.read_pos + self.available() == fs) {
                self.stream_state = .data_recvd;
            } else {
                self.stream_state = .size_known;
            }
        } else {
            self.stream_state = .recv;
        }
    }

    fn push(self: *NaiveOracle, offset: u64, data: []const u8, fin: bool) Error!PushResult {
        if (self.kind == .crypto and fin) return error.FinNotAllowed;
        const end = std.math.add(u64, offset, data.len) catch return error.OffsetOverflow;
        if (end > max_quic_offset) return error.OffsetOverflow;
        if (end > self.max_limit) return error.FlowControlLimit;
        if (self.final_sz) |fs| {
            if (fin and end != fs) return error.FinalSize;
            if (end > fs) return error.FinalSize;
        } else if (fin and end < self.highest_pos) {
            return error.FinalSize;
        }
        if (self.is_reset()) return .{ .new_bytes = 0, .duplicate_bytes = data.len };

        if (data.len == 0 or end <= self.read_pos) {
            if (end > self.highest_pos) self.highest_pos = end;
            if (fin) self.final_sz = end;
            self.update_state();
            return .{ .new_bytes = 0, .duplicate_bytes = data.len };
        }

        const seg_start = @max(offset, self.read_pos);
        if (end > self.read_pos + self.buf_cap) return error.BufferFull;
        if (self.count_ranges_with(seg_start, end) > self.max_ranges_cap) {
            return error.RangeTableFull;
        }
        var p: usize = @intCast(seg_start);
        while (p < end) : (p += 1) {
            const b = data[p - @as(usize, @intCast(offset))];
            if (self.present[p] and self.bytes[p] != b) return error.ConflictingData;
        }

        var new_bytes: u64 = 0;
        p = @intCast(seg_start);
        while (p < end) : (p += 1) {
            const b = data[p - @as(usize, @intCast(offset))];
            if (!self.present[p]) {
                self.present[p] = true;
                self.bytes[p] = b;
                new_bytes += 1;
            }
        }
        if (end > self.highest_pos) self.highest_pos = end;
        if (fin) self.final_sz = end;
        self.update_state();
        return .{ .new_bytes = new_bytes, .duplicate_bytes = @as(u64, data.len) - new_bytes };
    }

    fn read(self: *NaiveOracle, out: []u8) Error!ReadResult {
        if (self.is_reset()) return error.StreamReset;
        const avail = self.available();
        const n: u32 = @intCast(@min(@as(usize, avail), out.len));
        const start: usize = @intCast(self.read_pos);
        for (0..n) |i| {
            assert(self.present[start + i]);
            out[i] = self.bytes[start + i];
            self.present[start + i] = false;
        }
        self.read_pos += n;
        self.update_state();
        return .{ .bytes = n, .fin = self.stream_state == .data_read };
    }

    fn drop(self: *NaiveOracle, count: u32) Error!void {
        if (self.is_reset()) return error.StreamReset;
        if (count > self.available()) return error.NotEnoughData;
        const start: usize = @intCast(self.read_pos);
        for (0..count) |i| {
            assert(self.present[start + i]);
            self.present[start + i] = false;
        }
        self.read_pos += count;
        self.update_state();
    }

    fn reset(self: *NaiveOracle, final_size_val: u64, error_code: u64) Error!void {
        if (self.kind == .crypto) return error.ResetNotAllowed;
        if (error_code > max_quic_offset) return error.InvalidErrorCode;
        if (final_size_val > max_quic_offset) return error.OffsetOverflow;
        if (final_size_val > self.max_limit) return error.FlowControlLimit;
        if (self.final_sz) |fs| {
            if (final_size_val != fs) return error.FinalSize;
        } else if (final_size_val < self.highest_pos) {
            return error.FinalSize;
        }
        switch (self.stream_state) {
            .data_recvd, .data_read, .reset_recvd, .reset_read => return,
            .recv, .size_known => {
                self.final_sz = final_size_val;
                if (final_size_val > self.highest_pos) self.highest_pos = final_size_val;
                self.reset_err = error_code;
                @memset(&self.present, false);
                self.stream_state = .reset_recvd;
            },
        }
    }

    fn ack_reset(self: *NaiveOracle) Error!u64 {
        return switch (self.stream_state) {
            .reset_recvd => {
                self.stream_state = .reset_read;
                return self.reset_err.?;
            },
            .reset_read => self.reset_err.?,
            else => error.NotReset,
        };
    }

    fn increase_limit(self: *NaiveOracle, new_limit: u64) Error!void {
        if (new_limit > max_quic_offset) return error.OffsetOverflow;
        if (new_limit < self.max_limit) return error.LimitDecrease;
        assert(new_limit <= capacity);
        self.max_limit = new_limit;
    }
};

fn expect_matches_oracle(rx: *const Reassembler, oracle: *const NaiveOracle) !void {
    assert(rx.buffer_capacity() == oracle.buf_cap);
    try std.testing.expectEqual(oracle.stream_state, rx.state());
    try std.testing.expectEqual(oracle.read_pos, rx.read_offset());
    try std.testing.expectEqual(oracle.highest_pos, rx.highest_offset());
    try std.testing.expectEqual(oracle.max_limit, rx.max_stream_offset());
    try std.testing.expectEqual(oracle.final_sz, rx.final_size());
    try std.testing.expectEqual(oracle.reset_err, rx.reset_code());
    try std.testing.expectEqual(oracle.available(), rx.available());
    try std.testing.expectEqual(oracle.buffered(), rx.buffered_bytes());
}

fn oracle_step_push(
    rx: *Reassembler,
    oracle: *NaiveOracle,
    truth: *const [NaiveOracle.capacity]u8,
    rng: std.Random,
) !void {
    assert(rx.buffer_capacity() == oracle.buf_cap);
    const base_off: u64 = if (rng.uintLessThan(u8, 12) == 0)
        rng.intRangeAtMost(u64, 0, oracle.max_limit + 16)
    else
        rng.intRangeAtMost(
            u64,
            if (oracle.read_pos >= 8) oracle.read_pos - 8 else 0,
            @min(NaiveOracle.capacity - 1, oracle.read_pos + oracle.buf_cap + 12),
        );

    const max_len: usize = @min(48, NaiveOracle.capacity -| @as(usize, @intCast(base_off)));
    const len: usize = if (max_len == 0) 0 else rng.intRangeAtMost(usize, 0, max_len);
    const fin = rng.uintLessThan(u8, 14) == 0;

    var chunk: [48]u8 = undefined;
    if (len > 0) {
        const start_idx: usize = @intCast(base_off);
        @memcpy(chunk[0..len], truth[start_idx .. start_idx + len]);
        if (rng.uintLessThan(u8, 9) == 0) {
            chunk[rng.uintLessThan(usize, len)] ^= 0x55; // Adversarial conflicting byte!
        }
    }

    const before = Snapshot.capture(rx);
    const got = rx.push(base_off, chunk[0..len], fin);
    const want = oracle.push(base_off, chunk[0..len], fin);
    if (want) |want_res| {
        try std.testing.expectEqual(want_res, try got);
    } else |want_err| {
        try std.testing.expectError(want_err, got);
        try std.testing.expectEqual(before, Snapshot.capture(rx));
    }
}

fn oracle_step_read_or_peek(rx: *Reassembler, oracle: *NaiveOracle, rng: std.Random) !void {
    assert(rx.buffer_capacity() == oracle.buf_cap);
    const before = Snapshot.capture(rx);
    if (rng.boolean()) {
        var a: [64]u8 = @splat(0);
        var b: [64]u8 = @splat(0);
        const n = rng.intRangeAtMost(usize, 0, 64);
        const got = rx.read(a[0..n]);
        const want = oracle.read(b[0..n]);
        if (want) |w| {
            const g = try got;
            try std.testing.expectEqual(w, g);
            try std.testing.expectEqualSlices(u8, b[0..w.bytes], a[0..g.bytes]);
        } else |err| {
            try std.testing.expectError(err, got);
            try std.testing.expectEqual(before, Snapshot.capture(rx));
        }
    } else {
        const slice = rx.peek();
        if (slice.len == 0) {
            try std.testing.expectEqual(@as(u32, 0), oracle.available());
        } else {
            const take: u32 = @intCast(rng.intRangeAtMost(usize, 1, slice.len));
            var expected: [256]u8 = undefined;
            const oracle_res = try oracle.read(expected[0..take]);
            try std.testing.expectEqual(take, oracle_res.bytes);
            try std.testing.expectEqualSlices(u8, expected[0..take], slice[0..take]);
            try rx.drop(take);
        }
    }
    assert(rx.read_offset() == oracle.read_pos);
}

fn oracle_step_misc(rx: *Reassembler, oracle: *NaiveOracle, rng: std.Random) !void {
    assert(rx.buffer_capacity() == oracle.buf_cap);
    const before = Snapshot.capture(rx);
    switch (rng.uintLessThan(u8, 5)) {
        0 => try oracle_step_read_or_peek(rx, oracle, rng),
        1 => {
            const want_drop = rng.intRangeAtMost(u32, 0, oracle.available() + 4);
            const got = rx.drop(want_drop);
            const want = oracle.drop(want_drop);
            if (want) |_| try got else |err| {
                try std.testing.expectError(err, got);
                try std.testing.expectEqual(before, Snapshot.capture(rx));
            }
        },
        2 => {
            const fs = rng.intRangeAtMost(u64, 0, oracle.max_limit + 8);
            const code = if (rng.uintLessThan(u8, 10) == 0)
                max_quic_offset + 1
            else
                rng.intRangeAtMost(u64, 0, 1024);
            const got = rx.reset(fs, code);
            const want = oracle.reset(fs, code);
            if (want) |_| try got else |err| {
                try std.testing.expectError(err, got);
                try std.testing.expectEqual(before, Snapshot.capture(rx));
            }
        },
        3 => {
            const got = rx.ack_reset();
            const want = oracle.ack_reset();
            if (want) |w| try std.testing.expectEqual(w, try got) else |err| {
                try std.testing.expectError(err, got);
                try std.testing.expectEqual(before, Snapshot.capture(rx));
            }
        },
        4 => {
            const low = if (oracle.max_limit >= 4) oracle.max_limit - 4 else 0;
            const high = @min(NaiveOracle.capacity, oracle.max_limit + 96);
            const new_lim = rng.intRangeAtMost(u64, low, high);
            const got = rx.increase_limit(new_lim);
            const want = oracle.increase_limit(new_lim);
            if (want) |_| try got else |err| {
                try std.testing.expectError(err, got);
                try std.testing.expectEqual(before, Snapshot.capture(rx));
            }
        },
        else => unreachable,
    }
    assert(rx.state() == oracle.stream_state);
}

fn run_oracle_trial(
    seed: u64,
    kind: StreamKind,
    buf_cap: u32,
    range_cap: u32,
    init_limit: u64,
) !void {
    assert(buf_cap <= 256);
    assert(range_cap <= 16);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var truth: [NaiveOracle.capacity]u8 = undefined;
    rng.bytes(&truth);

    var storage_backing: [256]u8 = undefined;
    var range_backing: [16]Range = undefined;
    var rx = try Reassembler.init(storage_backing[0..buf_cap], range_backing[0..range_cap], .{
        .kind = kind,
        .max_stream_offset = init_limit,
    });
    var oracle = NaiveOracle.init(kind, buf_cap, range_cap, init_limit);

    for (0..350) |_| {
        if (rng.uintLessThan(u8, 10) < 6) {
            try oracle_step_push(&rx, &oracle, &truth, rng);
        } else {
            try oracle_step_misc(&rx, &oracle, rng);
        }
        try expect_matches_oracle(&rx, &oracle);
    }
}

test "adversarial seeded model tests match naive per-byte oracle across configs and kinds" {
    const configs = .{
        .{ 0x1111_2222_3333_4444, StreamKind.stream, @as(u32, 37), @as(u32, 4), @as(u64, 128) },
        .{ 0x5555_6666_7777_8888, StreamKind.stream, @as(u32, 64), @as(u32, 8), @as(u64, 256) },
        .{ 0x9999_aaaa_bbbb_cccc, StreamKind.stream, @as(u32, 13), @as(u32, 2), @as(u64, 64) },
        .{ 0xdead_beef_cafe_f00d, StreamKind.crypto, @as(u32, 53), @as(u32, 5), @as(u64, 256) },
        .{ 0x0123_4567_89ab_cdef, StreamKind.stream, @as(u32, 1), @as(u32, 1), @as(u64, 32) },
    };
    inline for (configs) |cfg| {
        try run_oracle_trial(cfg[0], cfg[1], cfg[2], cfg[3], cfg[4]);
    }
}
