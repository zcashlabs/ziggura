//! Native Zakura BPv1 (stream version 2) wire codecs, message-rule tables, `WantBitmap`,
//! zero-copy message views, and multi-stream session prelude codec.
//!
//! Provenance & Licenses:
//! - Capability bit `1 << 13` (`ZAKURA_CAP_BPV1`; bit `1 << 12` retired), two-stream persistent
//!   layout (Control kind 11, Data kind 12, stream version 2), seven message discriminators
//!   (`HeaderMeta = 1`, `Want = 4`, `StripeDone = 5`, `BlockDone = 6`, `Part = 8`, `Have = 9`,
//!   `WantEnd = 11`), exact payload bounds and frame caps (`CONTROL_FRAME_CAP = 59`,
//!   `DATA_FRAME_CAP = 2_006_286`), `WantBitmap` (11 bytes, bits `0..86`), `HaveFlags` /
//!   `HaveForm` (list vs bitmap), `WantEndReason`, and `PartPrefix` are derived from stock
//!   Zakura (`zakura-network/src/zakura/bpv1/{wire,profile}.rs`, MIT OR Apache-2.0).
//! - Multi-stream `SessionPrelude` (`13`-byte `v2_codec.StreamPrelude` + `8`-byte LE `wire_id`)
//!   follows stock Zakura `handler/service_session.rs` (MIT OR Apache-2.0) and
//!   `src/wire/v2/codec.zig`.
//! - Clean-room TigerStyle Zig: zero heap allocation, zero recursion, zero I/O, zero-copy views
//!   over caller-provided frame buffers, and no cyclic dependency on `bp_commitment.zig`.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../v2/codec.zig");
const profile = @import("profile.zig");

/// Control handshake capability bit for BPv1 stream version 2 (`1 << 12` is retired).
pub const capability: u64 = 1 << 13;

/// BPv1 two-stream persistent layout identifiers (Control kind 11, Data kind 12, version 2).
pub const control_stream_kind: u16 = 11;
pub const data_stream_kind: u16 = 12;
pub const stream_version: u16 = 2;

/// Protocol operational bounds matching stock Zakura `bpv1/wire.rs`.
pub const max_wants_inflight: u32 = 64;
pub const propagation_depth: u32 = 16;
pub const want_bitmap_bytes: usize = 11;
pub const have_flush_interval_ms: u64 = 2;
pub const control_budget_bytes: u32 = 512 * 1024;
pub const data_budget_bytes: u32 = 8 * 1024 * 1024;

/// Multi-stream persistent prelude byte length (`13`-byte `StreamPrelude` + `8`-byte `wire_id`).
pub const wire_id_bytes: u32 = 8;
pub const session_prelude_bytes: u32 = codec.stream_prelude_min_bytes + wire_id_bytes;

/// BPv1 frame `message_type` discriminators (carried only in the 8-byte `v2_codec` frame header).
pub const msg_header_meta: u16 = 1;
pub const msg_want: u16 = 4;
pub const msg_stripe_done: u16 = 5;
pub const msg_block_done: u16 = 6;
pub const msg_part: u16 = 8;
pub const msg_have: u16 = 9;
pub const msg_want_end: u16 = 11;

/// `Have` wire flags bits and bitmap byte limit (`ceil(512 * 86 / 8) = 5,504`).
pub const have_flag_push: u8 = 0b0000_0001;
pub const have_flag_relay: u8 = 0b0000_0010;
pub const have_flag_bitmap: u8 = 0b0000_0100;
pub const have_bitmap_max_bytes: u32 = (profile.w2_max_stripes * profile.w2_max_n + 7) / 8;

/// Exact payload byte bounds for each of the seven BPv1 messages.
pub const commitment_path_min_bytes: u32 = 1;
pub const commitment_path_max_bytes: u32 = 1 + profile.w2_max_commitment_path_depth * 32;
pub const coinbase_binding_min_bytes: u32 = 4 + 1 + 2 * commitment_path_min_bytes + 32;
pub const coinbase_binding_max_bytes: u32 =
    4 + profile.w2_max_coinbase_bytes + 2 * commitment_path_max_bytes + 32;
pub const header_meta_min_bytes: u32 =
    (2 + 1) + coinbase_binding_min_bytes + profile.coding_bytes + 32 + 32;
pub const header_meta_max_bytes: u32 =
    (2 + profile.w2_max_header_bytes) + coinbase_binding_max_bytes + profile.coding_bytes + 32 + 32;
pub const want_payload_bytes: u32 = 4 + 32 + 4 + want_bitmap_bytes;
pub const stripe_done_payload_bytes: u32 = 32 + 4;
pub const block_done_payload_bytes: u32 = 32;
pub const part_prefix_bytes: u32 = 32 + 4;
pub const part_payload_min_bytes: u32 = part_prefix_bytes + 1;
pub const part_payload_max_bytes: u32 =
    part_prefix_bytes + 1 + profile.w2_max_proof_depth * 32 + profile.w2_s_max;
pub const have_payload_min_bytes: u32 = 32 + 1 + 1;
pub const have_payload_max_bytes: u32 = 32 + 1 + 2 + 2 * profile.w2_max_have_indices;
pub const want_end_payload_bytes: u32 = 4 + 2 + 1;

/// Exact stream frame caps matching stock Zakura's registry (`(59, 2_006_286)`).
pub const control_frame_cap: u32 = codec.frame_header_bytes + want_payload_bytes;
pub const data_frame_cap: u32 = codec.frame_header_bytes + header_meta_max_bytes;

const PL = codec.PayloadLen;

/// Message rule table for Control stream (kind 11, version 2).
pub const control_rules = [_]codec.MessageRule{
    .{ .message_type = msg_want, .payload = PL.exact(want_payload_bytes) },
    .{ .message_type = msg_stripe_done, .payload = PL.exact(stripe_done_payload_bytes) },
    .{ .message_type = msg_block_done, .payload = PL.exact(block_done_payload_bytes) },
};

/// Message rule table for Data stream (kind 12, version 2).
pub const data_rules = [_]codec.MessageRule{
    .{
        .message_type = msg_header_meta,
        .payload = PL.between(header_meta_min_bytes, header_meta_max_bytes),
    },
    .{
        .message_type = msg_part,
        .payload = PL.between(part_payload_min_bytes, part_payload_max_bytes),
    },
    .{
        .message_type = msg_have,
        .payload = PL.between(have_payload_min_bytes, have_payload_max_bytes),
    },
    .{ .message_type = msg_want_end, .payload = PL.exact(want_end_payload_bytes) },
};

/// Combined message rule table across all seven BPv1 messages.
pub const all_rules = [_]codec.MessageRule{
    data_rules[0], control_rules[0], control_rules[1], control_rules[2],
    data_rules[1], data_rules[2],    data_rules[3],
};

comptime {
    assert(capability == (@as(u64, 1) << 13));
    assert(control_stream_kind == 11 and data_stream_kind == 12 and stream_version == 2);
    assert(session_prelude_bytes == 21);
    assert(have_bitmap_max_bytes == 5_504);
    assert(header_meta_min_bytes == 136);
    assert(header_meta_max_bytes == 2_006_278);
    assert(want_payload_bytes == 51 and stripe_done_payload_bytes == 36);
    assert(block_done_payload_bytes == 32 and want_end_payload_bytes == 7);
    assert(part_payload_min_bytes == 37 and part_payload_max_bytes == 66_085);
    assert(have_payload_min_bytes == 34 and have_payload_max_bytes == 8_227);
    assert(control_frame_cap == 59 and data_frame_cap == 2_006_286);
    assert(header_meta_max_bytes + 64 * (part_payload_max_bytes + 8) + 8 <= data_budget_bytes);
}

/// Explicit fail-closed error set for BPv1 framing, preludes, and payload codecs.
pub const Error = codec.CodecError || error{
    EmptyWantBitmap,
    HighBitsSet,
    InvalidHashListLength,
    InvalidHaveIndexOrder,
    InvalidStreamKind,
    InvalidStreamVersion,
    InvalidWantEndReason,
    InvalidWireId,
    UnexpectedRequestId,
    ZeroWantId,
};

/// Exact-index 11-byte bitmap carried by `Want` (bits `0..86`; bits `86..87` must be zero).
pub const WantBitmap = struct {
    bytes: [want_bitmap_bytes]u8 = @splat(0),

    /// Empty bitmap (invalid on the wire until at least one slot is set).
    pub const empty = WantBitmap{};

    /// Constructs a validated `WantBitmap`, rejecting set high bits (`>= 86`) and empty bitmaps.
    pub fn from_bytes(bytes: [want_bitmap_bytes]u8) Error!WantBitmap {
        if ((bytes[10] & 0b1100_0000) != 0) return error.HighBitsSet;
        const bitmap = WantBitmap{ .bytes = bytes };
        if (bitmap.is_empty()) return error.EmptyWantBitmap;
        assert((bitmap.bytes[10] & 0b1100_0000) == 0);
        assert(!bitmap.is_empty());
        return bitmap;
    }

    /// Sets stripe-relative `slot` (`0..86`). Returns `false` if out of range.
    pub fn set(self: *WantBitmap, slot: u32) bool {
        if (slot >= profile.w2_max_n) return false;
        const byte_idx: usize = slot / 8;
        const bit_idx: u3 = @intCast(slot % 8);
        self.bytes[byte_idx] |= (@as(u8, 1) << bit_idx);
        assert(self.contains(slot));
        assert((self.bytes[10] & 0b1100_0000) == 0);
        return true;
    }

    /// Returns whether stripe-relative `slot` is set.
    pub fn contains(self: WantBitmap, slot: u32) bool {
        if (slot >= profile.w2_max_n) return false;
        const byte_idx: usize = slot / 8;
        const bit_idx: u3 = @intCast(slot % 8);
        const present = (self.bytes[byte_idx] & (@as(u8, 1) << bit_idx)) != 0;
        assert(byte_idx < want_bitmap_bytes);
        assert(slot < profile.w2_max_n);
        return present;
    }

    /// Number of requested indices (`0..=86`).
    pub fn count(self: WantBitmap) u16 {
        var total: u16 = 0;
        for (self.bytes) |b| total += @popCount(b);
        assert(total <= 88);
        assert((self.bytes[10] & 0b1100_0000) != 0 or total <= profile.w2_max_n);
        return total;
    }

    /// Returns whether no bits are set.
    pub fn is_empty(self: WantBitmap) bool {
        for (self.bytes) |b| {
            if (b != 0) return false;
        }
        assert(self.bytes[0] == 0 and self.bytes[10] == 0);
        return true;
    }

    /// Returns whether `self` and `other` share any requested bit.
    pub fn intersects(self: WantBitmap, other: WantBitmap) bool {
        for (self.bytes, other.bytes) |a, b| {
            if ((a & b) != 0) return true;
        }
        assert((self.bytes[0] & other.bytes[0]) == 0);
        assert((self.bytes[10] & other.bytes[10]) == 0);
        return false;
    }

    /// Returns whether every set bit is strictly below `n`.
    pub fn all_below(self: WantBitmap, n: u32) bool {
        var slot: u32 = n;
        while (slot < profile.w2_max_n) : (slot += 1) {
            if (self.contains(slot)) return false;
        }
        assert(slot >= n);
        assert(slot >= profile.w2_max_n or n > profile.w2_max_n);
        return true;
    }

    /// Returns the smallest set slot `>= start_slot`, or `null` if none remain.
    pub fn next_set(self: WantBitmap, start_slot: u32) ?u32 {
        var slot = start_slot;
        while (slot < profile.w2_max_n) : (slot += 1) {
            if (self.contains(slot)) {
                assert(slot >= start_slot and slot < profile.w2_max_n);
                return slot;
            }
        }
        assert(slot >= start_slot);
        return null;
    }
};

/// Terminal reason carried by `WantEnd`.
pub const WantEndReason = enum(u8) {
    served = 0,
    unknown_block = 1,
    retired = 2,

    pub fn from_u8(value: u8) Error!WantEndReason {
        return switch (value) {
            0 => blk: {
                assert(@intFromEnum(WantEndReason.served) == 0);
                break :blk .served;
            },
            1 => blk: {
                assert(@intFromEnum(WantEndReason.unknown_block) == 1);
                break :blk .unknown_block;
            },
            2 => blk: {
                assert(@intFromEnum(WantEndReason.retired) == 2);
                break :blk .retired;
            },
            else => error.InvalidWantEndReason,
        };
    }
};

/// Push and relay flags of a `Have` announcement (relay is valid only beside push).
pub const HaveFlags = enum(u8) {
    plain = 0,
    push = have_flag_push,
    relay = have_flag_push | have_flag_relay,

    pub fn is_push(self: HaveFlags) bool {
        const res = self == .push or self == .relay;
        assert(res == ((@intFromEnum(self) & have_flag_push) != 0));
        assert(!self.is_relay() or res);
        return res;
    }

    pub fn is_relay(self: HaveFlags) bool {
        const res = self == .relay;
        assert(res == ((@intFromEnum(self) & have_flag_relay) != 0));
        assert(!res or (@intFromEnum(self) & have_flag_push) != 0);
        return res;
    }

    pub fn bits(self: HaveFlags) u8 {
        const out = @intFromEnum(self);
        assert((out & ~@as(u8, have_flag_push | have_flag_relay)) == 0);
        assert(out != have_flag_relay);
        return out;
    }

    pub fn from_bits(raw: u8) ?HaveFlags {
        const out: ?HaveFlags = switch (raw) {
            0 => .plain,
            have_flag_push => .push,
            have_flag_push | have_flag_relay => .relay,
            else => null,
        };
        assert(out == null or out.?.bits() == raw);
        assert(raw != have_flag_relay or out == null);
        return out;
    }
};

/// Wire encoding form for a `Have` index set (`list` vs `bitmap`).
pub const HaveForm = union(enum) {
    list,
    bitmap: u16,

    /// Picks the smaller encoding for `count` indices of a block with `total_parts` parts.
    /// A tie keeps `.list`.
    pub fn smaller(total_parts: u32, count: usize) HaveForm {
        const bitmap_len = (total_parts +| 7) / 8;
        if (bitmap_len >= 1 and bitmap_len <= have_bitmap_max_bytes) {
            const list_bytes = (HaveForm{ .list = {} }).indices_len(count);
            if (bitmap_len < list_bytes) {
                const len: u16 = @intCast(bitmap_len);
                assert(len >= 1 and len <= have_bitmap_max_bytes);
                return .{ .bitmap = len };
            }
        }
        assert(total_parts == 0 or bitmap_len >= 1);
        return .list;
    }

    /// Payload bytes that `count` indices occupy in this form (excluding the flags byte).
    pub fn indices_len(self: HaveForm, count: usize) usize {
        const len = switch (self) {
            .list => count *| 2 +| 2,
            .bitmap => |b| @as(usize, b),
        };
        assert(self != .list or len >= 2);
        assert(self == .list or len == self.bitmap);
        return len;
    }

    /// Returns whether this form fits a block of `total_parts` parts (bitmaps must be exact).
    pub fn fits(self: HaveForm, total_parts: u32) bool {
        const expected = (total_parts +| 7) / 8;
        const ok = switch (self) {
            .list => true,
            .bitmap => |len| @as(u32, len) == expected,
        };
        assert(self != .list or ok);
        assert(!ok or self == .list or @as(u32, self.bitmap) == expected);
        return ok;
    }
};

/// Zero-copy view over a packed sequence of 32-byte hashes (no copies, no alignment requirement).
pub const HashListView = struct {
    bytes: []const u8 = &.{},

    /// Wraps a slice of `[32]u8` hashes as a zero-copy `HashListView`.
    pub fn from_hashes(hashes: []const [32]u8) HashListView {
        const raw = std.mem.sliceAsBytes(hashes);
        assert(raw.len == hashes.len * 32);
        assert((raw.len % 32) == 0);
        return .{ .bytes = raw };
    }

    /// Number of 32-byte hashes in this view.
    pub fn count(self: HashListView) usize {
        assert((self.bytes.len % 32) == 0);
        const n = self.bytes.len / 32;
        assert(n * 32 == self.bytes.len);
        return n;
    }

    /// Returns the `idx`-th 32-byte hash, or `null` if out of bounds.
    pub fn at(self: HashListView, idx: usize) ?[32]u8 {
        assert((self.bytes.len % 32) == 0);
        if (idx >= self.bytes.len / 32) return null;
        const off = idx * 32;
        assert(off + 32 <= self.bytes.len);
        return self.bytes[off..][0..32].*;
    }
};

/// Zero-copy wire view of `CoinbaseBinding` (avoids cyclic dependency on `bp_commitment.zig`).
pub const CoinbaseBindingView = struct {
    coinbase: []const u8,
    txid_siblings: HashListView = .{},
    auth_siblings: HashListView = .{},
    light_client_root: [32]u8,
};

/// Zero-copy wire view of `HeaderMeta` (`message_type = 1`, Data stream).
pub const HeaderMetaView = struct {
    header: []const u8,
    binding: CoinbaseBindingView,
    coding: profile.Coding,
    part_root: [32]u8,
    proposer_node: [32]u8,
};

/// `Want` request (`message_type = 4`, Control stream, exact 51 bytes).
pub const Want = struct {
    want_id: u32,
    block_id: [32]u8,
    stripe: u32,
    requested: WantBitmap,
};

/// `StripeDone` announcement (`message_type = 5`, Control stream, exact 36 bytes).
pub const StripeDone = struct {
    block_id: [32]u8,
    stripe: u32,
};

/// `BlockDone` announcement (`message_type = 6`, Control stream, exact 32 bytes).
pub const BlockDone = struct {
    block_id: [32]u8,
};

/// 36-byte prefix read from a `Part` payload before parsing proof or payload bytes.
pub const PartPrefix = struct {
    block_id: [32]u8,
    index: u32,
};

/// Zero-copy wire view of `Part` (`message_type = 8`, Data stream).
pub const PartView = struct {
    block_id: [32]u8,
    index: u32,
    siblings: HashListView = .{},
    payload: []const u8,
};

/// Bounded O(1)-space ascending cursor over a validated `HaveView`.
pub const HaveCursor = struct {
    form: HaveForm,
    raw_indices: []const u8,
    pos: u32 = 0,
    bit: u8 = 0,

    /// Yields the next wire part index in strictly ascending order, or `null` when exhausted.
    pub fn next(self: *HaveCursor) ?u32 {
        switch (self.form) {
            .list => {
                if (@as(usize, self.pos) + 2 > self.raw_indices.len) return null;
                const val = std.mem.readInt(u16, self.raw_indices[self.pos..][0..2], .little);
                self.pos += 2;
                assert(self.pos <= self.raw_indices.len);
                return val;
            },
            .bitmap => {
                while (self.pos < self.raw_indices.len) {
                    const byte = self.raw_indices[self.pos];
                    const shifted: u8 = if (self.bit < 8) byte >> @intCast(self.bit) else 0;
                    if (shifted != 0) {
                        const tz: u8 = @ctz(shifted);
                        const slot: u32 = self.pos * 8 + @as(u32, self.bit) + @as(u32, tz);
                        const next_bit: u16 = @as(u16, self.bit) + @as(u16, tz) + 1;
                        if (next_bit >= 8) {
                            self.pos += 1;
                            self.bit = 0;
                        } else {
                            self.bit = @intCast(next_bit);
                        }
                        assert(slot < self.raw_indices.len * 8);
                        return slot;
                    }
                    self.pos += 1;
                    self.bit = 0;
                }
                assert(self.pos == self.raw_indices.len);
                return null;
            },
        }
    }
};

/// Zero-copy wire view of `Have` (`message_type = 9`, Data stream) supporting list and bitmap.
pub const HaveView = struct {
    block_id: [32]u8,
    flags: HaveFlags,
    form: HaveForm,
    count: u16,
    raw_indices: []const u8,

    /// Returns a bounded O(1)-space ascending cursor over all announced part indices.
    pub fn cursor(self: HaveView) HaveCursor {
        assert(self.count >= 1 and self.count <= profile.w2_max_have_indices);
        assert(self.raw_indices.len > 0);
        return .{ .form = self.form, .raw_indices = self.raw_indices };
    }

    /// Returns whether `index` is announced in this `HaveView` (O(1) bitmap, O(log n) list).
    pub fn contains(self: HaveView, index: u32) bool {
        assert(self.count >= 1 and self.count <= profile.w2_max_have_indices);
        switch (self.form) {
            .list => {
                if (index > std.math.maxInt(u16)) return false;
                var lo: usize = 0;
                var hi: usize = self.count;
                while (lo < hi) {
                    const mid = lo + (hi - lo) / 2;
                    const v = std.mem.readInt(u16, self.raw_indices[mid * 2 ..][0..2], .little);
                    if (v == index) return true;
                    if (v < index) lo = mid + 1 else hi = mid;
                }
                assert(lo == hi);
                return false;
            },
            .bitmap => {
                const byte_idx: usize = index / 8;
                if (byte_idx >= self.raw_indices.len) return false;
                const bit_idx: u3 = @intCast(index % 8);
                assert(byte_idx < self.raw_indices.len);
                return (self.raw_indices[byte_idx] & (@as(u8, 1) << bit_idx)) != 0;
            },
        }
    }
};

/// Caller input for encoding a `Have` message from a strictly increasing `[]const u32` slice.
pub const HaveEncode = struct {
    block_id: [32]u8,
    flags: HaveFlags = .plain,
    form: HaveForm = .list,
    indices: []const u32,
};

/// `WantEnd` terminal response (`message_type = 11`, Data stream, exact 7 bytes).
pub const WantEnd = struct {
    want_id: u32,
    sent: u16,
    reason: WantEndReason,
};

/// Multi-stream persistent session prelude (`13`-byte `StreamPrelude` + `8`-byte LE `wire_id`).
pub const SessionPrelude = struct {
    stream_kind: u16,
    stream_version: u16 = stream_version,
    max_frame_bytes: u32,
    wire_id: u64,
};

/// Decoded Control stream (kind 11) message.
pub const ControlMessage = union(enum) {
    want: Want,
    stripe_done: StripeDone,
    block_done: BlockDone,
};

/// Decoded Data stream (kind 12) message.
pub const DataMessage = union(enum) {
    header_meta: HeaderMetaView,
    part: PartView,
    have: HaveView,
    want_end: WantEnd,
};

/// Decoded message across either BPv1 stream.
pub const Message = union(enum) {
    header_meta: HeaderMetaView,
    want: Want,
    stripe_done: StripeDone,
    block_done: BlockDone,
    part: PartView,
    have: HaveView,
    want_end: WantEnd,
};

pub const DecodedControlFrame = struct { message: ControlMessage, consumed: u32 };
pub const DecodedDataFrame = struct { message: DataMessage, consumed: u32 };
pub const DecodedFrame = struct { message: Message, consumed: u32 };

/// Returns whether negotiated capabilities include `ZAKURA_CAP_BPV1` (`1 << 13`).
pub fn capabilities_include_bpv1(accepted_capabilities: u64) bool {
    const enabled = (accepted_capabilities & capability) == capability;
    assert(!enabled or accepted_capabilities != 0);
    assert(capability == (@as(u64, 1) << 13));
    return enabled;
}

/// Returns the declared stream frame cap for Control (11) or Data (12) stream kind.
pub fn stream_frame_cap(kind: u16) Error!u32 {
    return switch (kind) {
        control_stream_kind => blk: {
            assert(control_frame_cap == 59);
            break :blk control_frame_cap;
        },
        data_stream_kind => blk: {
            assert(data_frame_cap == 2_006_286);
            break :blk data_frame_cap;
        },
        else => error.InvalidStreamKind,
    };
}

/// Exact `Part` frame payload length for `index` under `coding`, or `null` if out of layout.
pub fn part_payload_len(coding: profile.Coding, index: u32) ?u32 {
    const wl = coding.wire_len(index) orelse return null;
    const depth = coding.tree_depth();
    const sib_bytes = std.math.mul(u32, 32, depth) catch return null;
    const prefix = std.math.add(u32, part_payload_min_bytes, sib_bytes) catch return null;
    const total = std.math.add(u32, prefix, wl) catch return null;
    assert(total >= part_payload_min_bytes);
    assert(total >= wl);
    return total;
}

/// Reads only the 36-byte `(block_id, index)` prefix of a `Part` payload (zero-copy).
pub fn read_part_prefix(payload: []const u8) Error!PartPrefix {
    var reader = codec.BoundedReader.init(payload);
    const block_id = try reader.read_array(32);
    const index = try reader.read_u32();
    assert(payload.len >= part_prefix_bytes);
    assert(reader.remaining() + part_prefix_bytes == payload.len);
    return .{ .block_id = block_id, .index = index };
}

/// Encodes a 21-byte BPv1 multi-stream `SessionPrelude` (`StreamPrelude || u64le(wire_id)`).
pub fn encode_session_prelude(buffer: []u8, prelude: SessionPrelude) Error![]const u8 {
    const cap = try stream_frame_cap(prelude.stream_kind);
    if (prelude.stream_version != stream_version) return error.InvalidStreamVersion;
    if (prelude.wire_id == 0) return error.InvalidWireId;
    if (!codec.frame_cap_carries_payload(prelude.max_frame_bytes) or
        prelude.max_frame_bytes > cap)
    {
        return error.OutOfRange;
    }
    if (buffer.len < session_prelude_bytes) return error.BufferTooSmall;

    const base = codec.StreamPrelude{
        .stream_kind = prelude.stream_kind,
        .stream_version = prelude.stream_version,
        .request_id = null,
        .max_frame_bytes = prelude.max_frame_bytes,
    };
    const head = try codec.encode_stream_prelude(buffer[0..codec.stream_prelude_min_bytes], &base);
    assert(head.len == codec.stream_prelude_min_bytes);
    std.mem.writeInt(u64, buffer[13..21], prelude.wire_id, .little);
    assert(session_prelude_bytes == 21);
    return buffer[0..session_prelude_bytes];
}

/// Decodes and validates a 21-byte BPv1 multi-stream `SessionPrelude`.
pub fn decode_session_prelude(bytes: []const u8) Error!SessionPrelude {
    if (bytes.len < session_prelude_bytes) return error.Truncated;
    if (bytes.len > session_prelude_bytes) return error.TrailingBytes;
    const base = try codec.decode_stream_prelude(bytes[0..codec.stream_prelude_min_bytes]);
    if (base.request_id != null) return error.UnexpectedRequestId;
    _ = try stream_frame_cap(base.stream_kind);
    if (base.stream_version != stream_version) return error.InvalidStreamVersion;
    if (!codec.frame_cap_carries_payload(base.max_frame_bytes)) return error.OutOfRange;
    const wire_id = std.mem.readInt(u64, bytes[13..21], .little);
    if (wire_id == 0) return error.InvalidWireId;
    assert(wire_id != 0);
    assert(base.stream_version == stream_version);
    return .{
        .stream_kind = base.stream_kind,
        .stream_version = base.stream_version,
        .max_frame_bytes = base.max_frame_bytes,
        .wire_id = wire_id,
    };
}

/// Encodes `HeaderMeta` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_header_meta_frame(
    buffer: []u8,
    msg: *const HeaderMetaView,
    frame_cap: u32,
) Error![]const u8 {
    const p = try encode_header_meta_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_header_meta, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + p.len);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `Want` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_want_frame(buffer: []u8, msg: Want, frame_cap: u32) Error![]const u8 {
    const p = try encode_want_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_want, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + want_payload_bytes);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `StripeDone` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_stripe_done_frame(buffer: []u8, msg: StripeDone, frame_cap: u32) Error![]const u8 {
    const p = try encode_stripe_done_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_stripe_done, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + stripe_done_payload_bytes);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `BlockDone` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_block_done_frame(buffer: []u8, msg: BlockDone, frame_cap: u32) Error![]const u8 {
    const p = try encode_block_done_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_block_done, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + block_done_payload_bytes);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `Part` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_part_frame(buffer: []u8, msg: *const PartView, frame_cap: u32) Error![]const u8 {
    const p = try encode_part_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_part, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + p.len);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `Have` from a `[]const u32` index slice into a complete `v2_codec` frame.
pub fn encode_have_frame(buffer: []u8, msg: HaveEncode, frame_cap: u32) Error![]const u8 {
    const p = try encode_have_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_have, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + p.len);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes `WantEnd` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_want_end_frame(buffer: []u8, msg: WantEnd, frame_cap: u32) Error![]const u8 {
    const p = try encode_want_end_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, msg_want_end, frame_cap, p);
    assert(out.len == codec.frame_header_bytes + want_end_payload_bytes);
    assert(out.len <= frame_cap);
    return out;
}

/// Encodes any `Message` payload (without 8-byte frame header) into `buffer`.
pub fn encode_payload(buffer: []u8, msg: *const Message) Error![]const u8 {
    const out = switch (msg.*) {
        .header_meta => |*m| try encode_header_meta_payload(buffer, m),
        .want => |m| try encode_want_payload(buffer, m),
        .stripe_done => |m| try encode_stripe_done_payload(buffer, m),
        .block_done => |m| try encode_block_done_payload(buffer, m),
        .part => |*m| try encode_part_payload(buffer, m),
        .have => |m| try encode_have_view_payload(buffer, m),
        .want_end => |m| try encode_want_end_payload(buffer, m),
    };
    const tag = message_tag(msg.*);
    const rule = codec.MessageRule.find(&all_rules, tag) orelse unreachable;
    assert(rule.payload.contains(out.len));
    assert(out.len <= buffer.len);
    return out;
}

/// Encodes any `Message` into a complete `v2_codec` frame under `frame_cap`.
pub fn encode_frame(buffer: []u8, msg: *const Message, frame_cap: u32) Error![]const u8 {
    const payload = try encode_payload(try frame_payload_buf(buffer, frame_cap), msg);
    const out = try finish_frame(buffer, message_tag(msg.*), frame_cap, payload);
    assert(out.len == codec.frame_header_bytes + payload.len);
    assert(out.len <= frame_cap);
    return out;
}

/// Decodes a BPv1 payload given its frame `message_type` (zero-copy views borrow `payload`).
pub fn decode_payload(message_type: u16, payload: []const u8) Error!Message {
    const rule = codec.MessageRule.find(&all_rules, message_type) orelse {
        return error.UnknownMessageType;
    };
    if (!rule.payload.contains(payload.len)) return error.PayloadLength;
    var reader = codec.BoundedReader.init(payload);
    const msg: Message = switch (message_type) {
        msg_header_meta => .{ .header_meta = try decode_header_meta(&reader) },
        msg_want => .{ .want = try decode_want(&reader) },
        msg_stripe_done => .{ .stripe_done = try decode_stripe_done(&reader) },
        msg_block_done => .{ .block_done = try decode_block_done(&reader) },
        msg_part => .{ .part = try decode_part(&reader) },
        msg_have => .{ .have = try decode_have(&reader) },
        msg_want_end => .{ .want_end = try decode_want_end(&reader) },
        else => unreachable,
    };
    try reader.finish();
    assert(reader.remaining() == 0);
    assert(message_tag(msg) == message_type);
    return msg;
}

/// Decodes one framed Control stream (kind 11) message from a stream prefix.
pub fn decode_control_frame(bytes: []const u8, frame_cap: u32) Error!DecodedControlFrame {
    const frame = try codec.decode_frame(bytes, frame_cap);
    _ = try codec.check_frame_rules(frame, &control_rules);
    const msg = try decode_payload(frame.message_type, frame.payload);
    const ctrl: ControlMessage = switch (msg) {
        .want => |m| .{ .want = m },
        .stripe_done => |m| .{ .stripe_done = m },
        .block_done => |m| .{ .block_done = m },
        else => unreachable,
    };
    assert(frame.consumed <= frame_cap);
    assert(frame.consumed == codec.frame_header_bytes + frame.payload.len);
    return .{ .message = ctrl, .consumed = frame.consumed };
}

/// Decodes one complete Control stream frame and rejects trailing bytes.
pub fn decode_control_frame_exact(bytes: []const u8, frame_cap: u32) Error!DecodedControlFrame {
    if (bytes.len > frame_cap) return error.OversizedPayload;
    const dec = try decode_control_frame(bytes, frame_cap);
    if (dec.consumed != bytes.len) return error.TrailingBytes;
    assert(dec.consumed == bytes.len);
    assert(dec.consumed <= frame_cap);
    return dec;
}

/// Decodes one framed Data stream (kind 12) message from a stream prefix.
pub fn decode_data_frame(bytes: []const u8, frame_cap: u32) Error!DecodedDataFrame {
    const frame = try codec.decode_frame(bytes, frame_cap);
    _ = try codec.check_frame_rules(frame, &data_rules);
    const msg = try decode_payload(frame.message_type, frame.payload);
    const data_msg: DataMessage = switch (msg) {
        .header_meta => |m| .{ .header_meta = m },
        .part => |m| .{ .part = m },
        .have => |m| .{ .have = m },
        .want_end => |m| .{ .want_end = m },
        else => unreachable,
    };
    assert(frame.consumed <= frame_cap);
    assert(frame.consumed == codec.frame_header_bytes + frame.payload.len);
    return .{ .message = data_msg, .consumed = frame.consumed };
}

/// Decodes one complete Data stream frame and rejects trailing bytes.
pub fn decode_data_frame_exact(bytes: []const u8, frame_cap: u32) Error!DecodedDataFrame {
    if (bytes.len > frame_cap) return error.OversizedPayload;
    const dec = try decode_data_frame(bytes, frame_cap);
    if (dec.consumed != bytes.len) return error.TrailingBytes;
    assert(dec.consumed == bytes.len);
    assert(dec.consumed <= frame_cap);
    return dec;
}

/// Decodes any BPv1 frame from a stream prefix (without stream-kind filtering).
pub fn decode_frame(bytes: []const u8, frame_cap: u32) Error!DecodedFrame {
    const frame = try codec.decode_frame(bytes, frame_cap);
    _ = try codec.check_frame_rules(frame, &all_rules);
    const msg = try decode_payload(frame.message_type, frame.payload);
    assert(frame.consumed <= frame_cap);
    assert(message_tag(msg) == frame.message_type);
    return .{ .message = msg, .consumed = frame.consumed };
}

/// Decodes one complete BPv1 frame and rejects trailing bytes.
pub fn decode_frame_exact(bytes: []const u8, frame_cap: u32) Error!DecodedFrame {
    if (bytes.len > frame_cap) return error.OversizedPayload;
    const dec = try decode_frame(bytes, frame_cap);
    if (dec.consumed != bytes.len) return error.TrailingBytes;
    assert(dec.consumed == bytes.len);
    assert(dec.consumed <= frame_cap);
    return dec;
}

const Writer = struct {
    buf: []u8,
    pos: usize = 0,

    fn write_bytes(self: *Writer, data: []const u8) Error!void {
        if (data.len > self.buf.len - self.pos) return error.BufferTooSmall;
        const target = self.buf[self.pos .. self.pos + data.len];
        assert(!codec.slices_overlap(target, data));
        if (data.len > 0) @memcpy(target, data);
        self.pos += data.len;
        assert(self.pos <= self.buf.len);
    }

    fn write_u8(self: *Writer, v: u8) Error!void {
        if (1 > self.buf.len - self.pos) return error.BufferTooSmall;
        self.buf[self.pos] = v;
        self.pos += 1;
        assert(self.pos <= self.buf.len);
        assert(self.buf[self.pos - 1] == v);
    }

    fn write_u16(self: *Writer, v: u16) Error!void {
        if (2 > self.buf.len - self.pos) return error.BufferTooSmall;
        std.mem.writeInt(u16, self.buf[self.pos..][0..2], v, .little);
        self.pos += 2;
        assert(self.pos <= self.buf.len);
        assert(self.pos >= 2);
    }

    fn write_u32(self: *Writer, v: u32) Error!void {
        if (4 > self.buf.len - self.pos) return error.BufferTooSmall;
        std.mem.writeInt(u32, self.buf[self.pos..][0..4], v, .little);
        self.pos += 4;
        assert(self.pos <= self.buf.len);
        assert(self.pos >= 4);
    }

    fn write_hash_list(self: *Writer, list: HashListView, max_count: u32) Error!void {
        if ((list.bytes.len % 32) != 0) return error.InvalidHashListLength;
        const n = list.bytes.len / 32;
        if (n > max_count) return error.CountOutOfRange;
        assert(max_count < 0xfd);
        try self.write_u8(@intCast(n));
        try self.write_bytes(list.bytes);
        assert(n <= max_count);
    }
};

fn message_tag(msg: Message) u16 {
    const tag: u16 = switch (msg) {
        .header_meta => msg_header_meta,
        .want => msg_want,
        .stripe_done => msg_stripe_done,
        .block_done => msg_block_done,
        .part => msg_part,
        .have => msg_have,
        .want_end => msg_want_end,
    };
    assert(codec.MessageRule.find(&all_rules, tag) != null);
    assert(tag >= msg_header_meta and tag <= msg_want_end);
    return tag;
}

fn frame_payload_buf(buffer: []u8, frame_cap: u32) Error![]u8 {
    if (frame_cap < codec.frame_header_bytes) return error.OversizedPayload;
    if (buffer.len < codec.frame_header_bytes) return error.BufferTooSmall;
    assert(buffer.len >= codec.frame_header_bytes);
    assert(frame_cap >= codec.frame_header_bytes);
    return buffer[codec.frame_header_bytes..];
}

fn finish_frame(buffer: []u8, tag: u16, frame_cap: u32, payload: []const u8) Error![]const u8 {
    const max_payload = frame_cap - codec.frame_header_bytes;
    if (payload.len > max_payload) return error.OversizedPayload;
    const payload_len: u32 = @intCast(payload.len);
    const total: u32 = codec.frame_header_bytes + payload_len;
    std.mem.writeInt(u16, buffer[0..2], tag, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    assert(total <= frame_cap);
    assert(total <= buffer.len);
    return buffer[0..total];
}

fn encode_header_meta_payload(buffer: []u8, msg: *const HeaderMetaView) Error![]const u8 {
    if (msg.header.len == 0 or msg.header.len > profile.w2_max_header_bytes) {
        return error.OutOfRange;
    }
    if (msg.binding.coinbase.len == 0 or
        msg.binding.coinbase.len > profile.w2_max_coinbase_bytes)
    {
        return error.OutOfRange;
    }
    var w = Writer{ .buf = buffer };
    try w.write_u16(@intCast(msg.header.len));
    try w.write_bytes(msg.header);
    try w.write_u32(@intCast(msg.binding.coinbase.len));
    try w.write_bytes(msg.binding.coinbase);
    try w.write_hash_list(msg.binding.txid_siblings, profile.w2_max_commitment_path_depth);
    try w.write_hash_list(msg.binding.auth_siblings, profile.w2_max_commitment_path_depth);
    try w.write_bytes(&msg.binding.light_client_root);
    const coding_raw = msg.coding.to_bytes();
    try w.write_bytes(&coding_raw);
    try w.write_bytes(&msg.part_root);
    try w.write_bytes(&msg.proposer_node);
    assert(w.pos >= header_meta_min_bytes);
    assert(w.pos <= header_meta_max_bytes);
    return w.buf[0..w.pos];
}

fn encode_want_payload(buffer: []u8, msg: Want) Error![]const u8 {
    if (msg.want_id == 0) return error.ZeroWantId;
    _ = try WantBitmap.from_bytes(msg.requested.bytes);
    var w = Writer{ .buf = buffer };
    try w.write_u32(msg.want_id);
    try w.write_bytes(&msg.block_id);
    try w.write_u32(msg.stripe);
    try w.write_bytes(&msg.requested.bytes);
    assert(w.pos == want_payload_bytes);
    assert(msg.want_id != 0);
    return w.buf[0..w.pos];
}

fn encode_stripe_done_payload(buffer: []u8, msg: StripeDone) Error![]const u8 {
    var w = Writer{ .buf = buffer };
    try w.write_bytes(&msg.block_id);
    try w.write_u32(msg.stripe);
    assert(w.pos == stripe_done_payload_bytes);
    assert(w.pos <= buffer.len);
    return w.buf[0..w.pos];
}

fn encode_block_done_payload(buffer: []u8, msg: BlockDone) Error![]const u8 {
    var w = Writer{ .buf = buffer };
    try w.write_bytes(&msg.block_id);
    assert(w.pos == block_done_payload_bytes);
    assert(w.pos <= buffer.len);
    return w.buf[0..w.pos];
}

fn encode_part_payload(buffer: []u8, msg: *const PartView) Error![]const u8 {
    if (msg.payload.len > profile.w2_s_max) return error.OutOfRange;
    var w = Writer{ .buf = buffer };
    try w.write_bytes(&msg.block_id);
    try w.write_u32(msg.index);
    try w.write_hash_list(msg.siblings, profile.w2_max_proof_depth);
    try w.write_bytes(msg.payload);
    assert(w.pos >= part_payload_min_bytes);
    assert(w.pos <= part_payload_max_bytes);
    return w.buf[0..w.pos];
}

fn encode_have_payload(buffer: []u8, msg: HaveEncode) Error![]const u8 {
    if (msg.indices.len == 0 or msg.indices.len > profile.w2_max_have_indices) {
        return error.CountOutOfRange;
    }
    for (msg.indices[1..], 0..) |cur, i| {
        if (cur <= msg.indices[i]) return error.InvalidHaveIndexOrder;
    }
    const last = msg.indices[msg.indices.len - 1];
    var w = Writer{ .buf = buffer };
    try w.write_bytes(&msg.block_id);
    switch (msg.form) {
        .list => {
            if (last > std.math.maxInt(u16)) return error.OutOfRange;
            try w.write_u8(msg.flags.bits());
            try w.write_u16(@intCast(msg.indices.len));
            for (msg.indices) |idx| try w.write_u16(@intCast(idx));
        },
        .bitmap => |len| {
            if (len == 0 or len > have_bitmap_max_bytes) return error.OutOfRange;
            if (last >= @as(u32, len) * 8) return error.OutOfRange;
            try w.write_u8(msg.flags.bits() | have_flag_bitmap);
            if (len > w.buf.len - w.pos) return error.BufferTooSmall;
            const bm = w.buf[w.pos .. w.pos + len];
            @memset(bm, 0);
            for (msg.indices) |idx| {
                bm[idx / 8] |= (@as(u8, 1) << @intCast(idx % 8));
            }
            w.pos += len;
        },
    }
    assert(w.pos >= have_payload_min_bytes);
    assert(w.pos <= have_payload_max_bytes);
    return w.buf[0..w.pos];
}

fn encode_have_view_payload(buffer: []u8, msg: HaveView) Error![]const u8 {
    if (msg.count == 0 or msg.count > profile.w2_max_have_indices) return error.CountOutOfRange;
    var w = Writer{ .buf = buffer };
    try w.write_bytes(&msg.block_id);
    switch (msg.form) {
        .list => {
            if (msg.raw_indices.len != @as(usize, msg.count) * 2) return error.PayloadLength;
            var prev: u16 = 0;
            for (0..msg.count) |i| {
                const cur = std.mem.readInt(u16, msg.raw_indices[i * 2 ..][0..2], .little);
                if (i > 0 and cur <= prev) return error.InvalidHaveIndexOrder;
                prev = cur;
            }
            try w.write_u8(msg.flags.bits());
            try w.write_u16(msg.count);
            try w.write_bytes(msg.raw_indices);
        },
        .bitmap => |len| {
            if (len == 0 or len > have_bitmap_max_bytes) return error.OutOfRange;
            if (msg.raw_indices.len != len) return error.PayloadLength;
            var total_bits: u32 = 0;
            for (msg.raw_indices) |b| total_bits += @popCount(b);
            if (total_bits != msg.count) return error.CountOutOfRange;
            try w.write_u8(msg.flags.bits() | have_flag_bitmap);
            try w.write_bytes(msg.raw_indices);
        },
    }
    assert(w.pos >= have_payload_min_bytes);
    assert(w.pos <= have_payload_max_bytes);
    return w.buf[0..w.pos];
}

fn encode_want_end_payload(buffer: []u8, msg: WantEnd) Error![]const u8 {
    if (msg.want_id == 0) return error.ZeroWantId;
    var w = Writer{ .buf = buffer };
    try w.write_u32(msg.want_id);
    try w.write_u16(msg.sent);
    try w.write_u8(@intFromEnum(msg.reason));
    assert(w.pos == want_end_payload_bytes);
    assert(msg.want_id != 0);
    return w.buf[0..w.pos];
}

fn read_hash_list(reader: *codec.BoundedReader, max_count: u32) Error!HashListView {
    assert(max_count < 0xfd);
    const count = try reader.read_compact_size();
    if (count > max_count) return error.CountOutOfRange;
    const byte_len: usize = @intCast(count * 32);
    const bytes = try reader.read_bytes(byte_len);
    assert(bytes.len == count * 32);
    assert(count <= max_count);
    return .{ .bytes = bytes };
}

fn decode_header_meta(reader: *codec.BoundedReader) Error!HeaderMetaView {
    const header_len = try reader.read_u16();
    if (header_len == 0 or header_len > profile.w2_max_header_bytes) return error.OutOfRange;
    const header = try reader.read_bytes(header_len);

    const cb_len = try reader.read_u32();
    if (cb_len == 0 or cb_len > profile.w2_max_coinbase_bytes) return error.OutOfRange;
    const coinbase = try reader.read_bytes(cb_len);
    const txid_siblings = try read_hash_list(reader, profile.w2_max_commitment_path_depth);
    const auth_siblings = try read_hash_list(reader, profile.w2_max_commitment_path_depth);
    const light_client_root = try reader.read_array(32);

    const coding_bytes = try reader.read_array(profile.coding_bytes);
    const part_root = try reader.read_array(32);
    const proposer_node = try reader.read_array(32);
    assert(header.len >= 1 and header.len <= profile.w2_max_header_bytes);
    assert(coinbase.len >= 1 and coinbase.len <= profile.w2_max_coinbase_bytes);
    return .{
        .header = header,
        .binding = .{
            .coinbase = coinbase,
            .txid_siblings = txid_siblings,
            .auth_siblings = auth_siblings,
            .light_client_root = light_client_root,
        },
        .coding = profile.Coding.from_bytes(coding_bytes),
        .part_root = part_root,
        .proposer_node = proposer_node,
    };
}

fn decode_want(reader: *codec.BoundedReader) Error!Want {
    const want_id = try reader.read_u32();
    if (want_id == 0) return error.ZeroWantId;
    const block_id = try reader.read_array(32);
    const stripe = try reader.read_u32();
    const bm_bytes = try reader.read_array(want_bitmap_bytes);
    const requested = try WantBitmap.from_bytes(bm_bytes);
    assert(want_id != 0);
    assert(!requested.is_empty());
    return .{ .want_id = want_id, .block_id = block_id, .stripe = stripe, .requested = requested };
}

fn decode_stripe_done(reader: *codec.BoundedReader) Error!StripeDone {
    const block_id = try reader.read_array(32);
    const stripe = try reader.read_u32();
    assert(block_id.len == 32);
    assert(reader.remaining() == 0);
    return .{ .block_id = block_id, .stripe = stripe };
}

fn decode_block_done(reader: *codec.BoundedReader) Error!BlockDone {
    const block_id = try reader.read_array(32);
    assert(block_id.len == 32);
    assert(reader.remaining() == 0);
    return .{ .block_id = block_id };
}

fn decode_part(reader: *codec.BoundedReader) Error!PartView {
    const block_id = try reader.read_array(32);
    const index = try reader.read_u32();
    const siblings = try read_hash_list(reader, profile.w2_max_proof_depth);
    const rem = reader.remaining();
    if (rem > profile.w2_s_max) return error.OutOfRange;
    const payload = try reader.read_bytes(rem);
    assert(payload.len <= profile.w2_s_max);
    assert(siblings.count() <= profile.w2_max_proof_depth);
    return .{ .block_id = block_id, .index = index, .siblings = siblings, .payload = payload };
}

fn decode_have(reader: *codec.BoundedReader) Error!HaveView {
    const block_id = try reader.read_array(32);
    const raw_byte = try reader.read_u8();
    const flags = HaveFlags.from_bits(raw_byte & ~have_flag_bitmap) orelse {
        return error.ReservedFlags;
    };
    if ((raw_byte & have_flag_bitmap) == 0) {
        const count = try reader.read_u16();
        if (count == 0 or count > profile.w2_max_have_indices) return error.CountOutOfRange;
        const raw_indices = try reader.read_bytes(@as(usize, count) * 2);
        var prev: u16 = 0;
        for (0..count) |i| {
            const cur = std.mem.readInt(u16, raw_indices[i * 2 ..][0..2], .little);
            if (i > 0 and cur <= prev) return error.InvalidHaveIndexOrder;
            prev = cur;
        }
        assert(count >= 1 and count <= profile.w2_max_have_indices);
        return .{
            .block_id = block_id,
            .flags = flags,
            .form = .list,
            .count = count,
            .raw_indices = raw_indices,
        };
    }
    const len = reader.remaining();
    if (len == 0 or len > have_bitmap_max_bytes) return error.OutOfRange;
    const bitmap = try reader.read_bytes(len);
    var total_bits: u32 = 0;
    for (bitmap) |b| total_bits += @popCount(b);
    if (total_bits == 0 or total_bits > profile.w2_max_have_indices) return error.CountOutOfRange;
    assert(len >= 1 and len <= have_bitmap_max_bytes);
    return .{
        .block_id = block_id,
        .flags = flags,
        .form = .{ .bitmap = @intCast(len) },
        .count = @intCast(total_bits),
        .raw_indices = bitmap,
    };
}

fn decode_want_end(reader: *codec.BoundedReader) Error!WantEnd {
    const want_id = try reader.read_u32();
    if (want_id == 0) return error.ZeroWantId;
    const sent = try reader.read_u16();
    const reason = try WantEndReason.from_u8(try reader.read_u8());
    assert(want_id != 0);
    assert(reader.remaining() == 0);
    return .{ .want_id = want_id, .sent = sent, .reason = reason };
}

test {
    _ = @import("wire_test.zig");
}
