//! Zakura P2P v2 (`p2p-v2/5`) authenticated transaction relay wire codecs, message-rule tables,
//! multi-stream session prelude codec, and deterministic `HAVE_RATE` byte-rate token buckets.
//!
//! Pure zero-heap, zero-I/O, strictly bounded protocol layer operating on caller-provided buffers.
//! External inputs are validated defensively and fail closed with explicit error sets.
//!
//! Provenance and licensing of protocol constants and wire layouts:
//! - Stream layout (kind 9 Data v1, kind 10 State v1), capability bit `1 << 11`, service ID
//!   `"tx-relay"`, message types 1..5 (`Hello`, `Have`, `GetTxs`, `Tx`, `NotFound`), `HAVE_RATE`,
//!   `MAX_SERVES = 16`, `MAX_HAVE_ENTRIES = 1024`, `MAX_TX_BYTES = 2_000_000`, `ByteBucket`
//!   refill math, and multi-stream `StreamPrelude || wire_id (u64 LE)` framing:
//!   stock Zakura (`zakura-network/src/zakura/{tx_relay/wire.rs,handler/service_session.rs,
//!   regulation/cadence.rs,transport/message_rule.rs}`, dual-licensed MIT / Apache-2.0).
//! - Legacy pre-v5 authorizing-data digest placeholder (`[0xFF; 32]`): Zcash ZIP 239 (MIT /
//!   CC-BY-SA-4.0) and local `src/chain/digest.zig`.

const std = @import("std");
const assert = std.debug.assert;
const Blake2b = std.crypto.hash.blake2.Blake2b(64);
const digest = @import("../../chain/root.zig").digest;
const v2 = @import("root.zig");

/// Control handshake capability bit negotiating Zakura `tx-relay` (`ZAKURA_CAP_TX_RELAY`).
pub const cap_tx_relay: u64 = 1 << 11;

/// Discovery service identifier advertised and sought by `tx-relay`.
pub const service_id = "tx-relay";

/// Persistent stream kind and version for `tx-relay` Data stream (`Have`, `Tx`).
pub const data_stream_kind: u16 = 9;
pub const data_stream_version: u16 = 1;

/// Persistent stream kind and version for `tx-relay` State stream (`Hello`, `GetTxs`, `NotFound`).
pub const state_stream_kind: u16 = 10;
pub const state_stream_version: u16 = 1;

/// Maximum serialized Zcash transaction size in bytes (`MAX_TX_BYTES`).
pub const max_tx_bytes: u32 = 2_000_000;

/// Maximum transaction entries carried by one `Have` message (`MAX_HAVE_ENTRIES`).
pub const max_have_entries: u32 = 1_024;

/// Maximum concurrent `GetTxs` requests served at once per session (`MAX_SERVES`).
pub const max_serves: u16 = 16;

/// Frame caps declared by stock Zakura `TX_RELAY_STREAMS`.
pub const data_frame_cap: u32 = max_tx_bytes + 4 * 1024;
pub const state_frame_cap: u32 = 4 * 1024;

/// Exact byte widths of wire fields and payloads.
pub const tx_id_bytes: u32 = 64;
pub const have_entry_bytes: u32 = tx_id_bytes + 4;
pub const hello_payload_bytes: u32 = 2 + 4;
pub const have_payload_min_bytes: u32 = 1 + have_entry_bytes;
pub const have_payload_max_bytes: u32 = 3 + max_have_entries * have_entry_bytes;
pub const tx_payload_min_bytes: u32 = tx_id_bytes + 1;
pub const tx_payload_max_bytes: u32 = tx_id_bytes + max_tx_bytes;
pub const wire_id_bytes: u32 = 8;
pub const session_prelude_bytes: u32 = v2.codec.stream_prelude_min_bytes + wire_id_bytes;

/// ZIP 239 authorizing-data digest placeholder for pre-v5 legacy transactions.
pub const legacy_auth_digest: [32]u8 = @splat(0xff);

/// BLAKE2b personalization for keyed 64-bit skip-set short IDs (Spec 06 §6.3).
pub const short_id_personalization: [16]u8 = "Zakura_TxShortId".*;

/// Frame `message_type` discriminants for `tx-relay`.
pub const msg_hello: u16 = 1;
pub const msg_have: u16 = 2;
pub const msg_get_txs: u16 = 3;
pub const msg_tx: u16 = 4;
pub const msg_not_found: u16 = 5;

/// Stock Zakura `HAVE_RATE` byte-rate parameters (provisional in stock `tx_relay/wire.rs`).
pub const have_rate_bytes_per_sec: u32 = 256_000;
pub const have_opening_allowance_bytes: u32 = 8_000 * have_entry_bytes;
pub const have_sender_allowance_bytes: u32 = 512 * 1024;
pub const have_receiver_bytes_per_sec: u64 =
    @as(u64, have_rate_bytes_per_sec) + @as(u64, have_rate_bytes_per_sec) / 8;

/// Default stream receive window used when receiver bucket depth is sized from stock defaults.
pub const default_stream_receive_window_bytes: u64 = 4 * 1024 * 1024;

/// Stock Zakura queue depths declared on `TX_RELAY_STREAMS`.
pub const data_inbound_queue_depth: u16 = 16;
pub const data_outbound_queue_depth: u16 = 4;
pub const state_inbound_queue_depth: u16 = 64;
pub const state_outbound_queue_depth: u16 = 64;

/// Message rules enforced on Data stream (kind 9, version 1).
pub const data_rules = [2]v2.MessageRule{
    .{
        .message_type = msg_have,
        .payload = v2.PayloadLen.between(have_payload_min_bytes, have_payload_max_bytes),
    },
    .{
        .message_type = msg_tx,
        .payload = v2.PayloadLen.between(tx_payload_min_bytes, tx_payload_max_bytes),
    },
};

/// Message rules enforced on State stream (kind 10, version 1).
pub const state_rules = [3]v2.MessageRule{
    .{
        .message_type = msg_hello,
        .payload = v2.PayloadLen.exact(hello_payload_bytes),
    },
    .{
        .message_type = msg_get_txs,
        .payload = v2.PayloadLen.exact(tx_id_bytes),
    },
    .{
        .message_type = msg_not_found,
        .payload = v2.PayloadLen.exact(tx_id_bytes),
    },
};

/// Complete 5-message family table for `tx-relay`.
pub const all_rules = [5]v2.MessageRule{
    state_rules[0],
    data_rules[0],
    state_rules[1],
    data_rules[1],
    state_rules[2],
};

comptime {
    assert(cap_tx_relay == 0x0800);
    assert(data_stream_kind == 9 and state_stream_kind == 10);
    assert(data_frame_cap == 2_004_096);
    assert(state_frame_cap == 4_096);
    assert(session_prelude_bytes == 21);
    assert(hello_payload_bytes == 6);
    assert(have_entry_bytes == 68);
    assert(have_payload_min_bytes == 69);
    assert(have_payload_max_bytes == 69_635);
    assert(tx_payload_min_bytes == 65);
    assert(tx_payload_max_bytes == 2_000_064);
    assert(v2.frame_header_bytes + tx_payload_max_bytes <= data_frame_cap);
    assert(v2.frame_header_bytes + have_payload_max_bytes <= data_frame_cap);
    assert(v2.frame_header_bytes + tx_id_bytes <= state_frame_cap);
    assert(have_opening_allowance_bytes == 544_000);
    assert(have_receiver_bytes_per_sec == 288_000);
}

/// Explicit fail-closed wire codec error set for `tx-relay`.
pub const Error = v2.CodecError || error{
    EmptyTxBody,
    InvalidStreamKind,
    InvalidStreamVersion,
    UndersizedFrameCap,
    UnexpectedRequestId,
    ZeroWireId,
};

/// Exact wire transaction identifier (`TxIdItem`): mined `txid` + ZIP 239/244 `auth` digest.
/// Pre-v5 transactions carry `auth == legacy_auth_digest` (`[0xFF; 32]`).
pub const TxId = struct {
    txid: [32]u8,
    auth: [32]u8,

    pub fn from_legacy(txid: [32]u8) TxId {
        const id = TxId{ .txid = txid, .auth = legacy_auth_digest };
        assert(id.is_legacy());
        assert(std.mem.eql(u8, &id.txid, &txid));
        return id;
    }

    pub fn from_digest_ids(ids: digest.Ids) TxId {
        const id = TxId{ .txid = ids.txid, .auth = ids.auth };
        assert(std.mem.eql(u8, &id.txid, &ids.txid));
        assert(std.mem.eql(u8, &id.auth, &ids.auth));
        return id;
    }

    pub fn to_digest_ids(self: TxId) digest.Ids {
        const ids = digest.Ids{ .txid = self.txid, .auth = self.auth };
        assert(std.mem.eql(u8, &ids.txid, &self.txid));
        assert(std.mem.eql(u8, &ids.auth, &self.auth));
        return ids;
    }

    pub fn is_legacy(self: TxId) bool {
        comptime assert(legacy_auth_digest.len == 32);
        const legacy = std.mem.eql(u8, &self.auth, &legacy_auth_digest);
        assert(!legacy or self.auth[0] == 0xff);
        return legacy;
    }

    pub fn eql(self: TxId, other: TxId) bool {
        comptime assert(@sizeOf(TxId) == 64);
        const same_txid = std.mem.eql(u8, &self.txid, &other.txid);
        const same_auth = std.mem.eql(u8, &self.auth, &other.auth);
        assert(!(same_txid and same_auth) or std.mem.eql(u8, &self.txid, &other.txid));
        return same_txid and same_auth;
    }

    /// Keyed 64-bit short ID for bounded skip-sets so a peer cannot force hash collisions.
    pub fn short_id(self: TxId, key: u64) u64 {
        comptime assert(tx_id_bytes == 64);
        comptime assert(short_id_personalization.len == 16);
        var key_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &key_bytes, key, .little);
        var hasher = Blake2b.init(.{
            .key = &key_bytes,
            .context = short_id_personalization,
        });
        hasher.update(&self.txid);
        hasher.update(&self.auth);
        var out: [8]u8 = undefined;
        hasher.final(&out);
        const value = std.mem.readInt(u64, &out, .little);
        assert(out.len == 8);
        return value;
    }
};

/// `Hello` message payload (State stream kind 10, exact 6 bytes).
pub const Hello = struct {
    serves: u16,
    max_tx_bytes: u32,
};

/// One entry in a `Have` announcement list (68 bytes).
pub const HaveEntry = struct {
    id: TxId,
    size: u32,
};

/// Validated zero-copy view of a `Have` payload; iterate entries with `cursor()`.
pub const HaveView = struct {
    payload: []const u8,
    count: u32,
    start_offset: u32,

    pub fn cursor(self: HaveView) HaveCursor {
        assert(self.count >= 1 and self.count <= max_have_entries);
        assert(self.start_offset + self.count * have_entry_bytes == self.payload.len);
        return .{
            .payload = self.payload,
            .offset = self.start_offset,
            .remaining = self.count,
        };
    }
};

/// Bounded O(1)-space cursor over a validated `HaveView`.
pub const HaveCursor = struct {
    payload: []const u8,
    offset: u32,
    remaining: u32,

    pub fn next(self: *HaveCursor) ?HaveEntry {
        if (self.remaining == 0) return null;
        assert(self.offset + have_entry_bytes <= self.payload.len);
        const id = TxId{
            .txid = self.payload[self.offset..][0..32].*,
            .auth = self.payload[self.offset + 32 ..][0..32].*,
        };
        const size = std.mem.readInt(u32, self.payload[self.offset + 64 ..][0..4], .little);
        self.offset += have_entry_bytes;
        self.remaining -= 1;
        assert(self.offset <= self.payload.len);
        return .{ .id = id, .size = size };
    }
};

/// Decoded `Tx` message borrowing the serialized transaction body from the frame payload.
pub const TxView = struct {
    id: TxId,
    body: []const u8,
};

/// Decoded Data stream (kind 9) message.
pub const DataMessage = union(enum) {
    have: HaveView,
    tx: TxView,
};

/// Decoded State stream (kind 10) message.
pub const StateMessage = union(enum) {
    hello: Hello,
    get_txs: TxId,
    not_found: TxId,
};

/// Multi-stream persistent session prelude (`StreamPrelude` 13 bytes + `wire_id` 8 bytes LE).
pub const SessionPrelude = struct {
    stream_kind: u16,
    stream_version: u16,
    max_frame_bytes: u32,
    wire_id: u64,
};

/// Returns whether the negotiated ALPN selects a native Zakura protocol supporting `tx-relay`.
pub fn alpn_supports_tx_relay(alpn: []const u8) bool {
    const version = v2.protocol_for_alpn(alpn) orelse return false;
    assert(version >= v2.protocol_version_min_native);
    assert(version <= v2.protocol_version_current);
    return version >= v2.protocol_version_min_native;
}

/// Returns whether negotiated control capabilities include `ZAKURA_CAP_TX_RELAY` (`1 << 11`).
pub fn capabilities_include_tx_relay(accepted_capabilities: u64) bool {
    comptime assert(cap_tx_relay == 1 << 11);
    const enabled = (accepted_capabilities & cap_tx_relay) == cap_tx_relay;
    assert(!enabled or accepted_capabilities != 0);
    return enabled;
}

/// Returns the upper-bound payload byte size of a `Have` message carrying `entries` IDs.
pub fn have_payload_bound(entries: u32) u32 {
    assert(entries <= max_have_entries);
    const bound = 3 + entries * have_entry_bytes;
    assert(bound <= have_payload_max_bytes);
    return bound;
}

/// Returns the declared stream frame cap for a valid `tx-relay` stream kind.
pub fn stream_frame_cap(stream_kind: u16) Error!u32 {
    return switch (stream_kind) {
        data_stream_kind => blk: {
            assert(data_frame_cap > v2.frame_header_bytes);
            break :blk data_frame_cap;
        },
        state_stream_kind => blk: {
            assert(state_frame_cap > v2.frame_header_bytes);
            break :blk state_frame_cap;
        },
        else => error.InvalidStreamKind,
    };
}

/// Encodes one 21-byte multi-stream `tx-relay` prelude (`StreamPrelude` + LE `wire_id`).
pub fn encode_session_prelude(buffer: []u8, prelude: SessionPrelude) Error![]const u8 {
    try validate_session_prelude(prelude);
    if (buffer.len < session_prelude_bytes) return error.BufferTooSmall;
    const base = v2.StreamPrelude{
        .stream_kind = prelude.stream_kind,
        .stream_version = prelude.stream_version,
        .request_id = null,
        .max_frame_bytes = prelude.max_frame_bytes,
    };
    const encoded_base = try v2.encode_stream_prelude(
        buffer[0..v2.codec.stream_prelude_min_bytes],
        &base,
    );
    assert(encoded_base.len == v2.codec.stream_prelude_min_bytes);
    std.mem.writeInt(
        u64,
        buffer[v2.codec.stream_prelude_min_bytes..session_prelude_bytes][0..8],
        prelude.wire_id,
        .little,
    );
    assert(std.mem.readInt(u64, buffer[13..21][0..8], .little) == prelude.wire_id);
    return buffer[0..session_prelude_bytes];
}

/// Decodes and validates one 21-byte multi-stream `tx-relay` prelude.
pub fn decode_session_prelude(bytes: []const u8) Error!SessionPrelude {
    if (bytes.len < session_prelude_bytes) return error.Truncated;
    if (bytes.len > session_prelude_bytes) return error.TrailingBytes;
    const base = try v2.decode_stream_prelude(bytes[0..v2.codec.stream_prelude_min_bytes]);
    if (base.request_id != null) return error.UnexpectedRequestId;
    const wire_id = std.mem.readInt(
        u64,
        bytes[v2.codec.stream_prelude_min_bytes..session_prelude_bytes][0..8],
        .little,
    );
    const parsed = SessionPrelude{
        .stream_kind = base.stream_kind,
        .stream_version = base.stream_version,
        .max_frame_bytes = base.max_frame_bytes,
        .wire_id = wire_id,
    };
    try validate_session_prelude(parsed);
    assert(parsed.wire_id != 0);
    assert(v2.frame_cap_carries_payload(parsed.max_frame_bytes));
    return parsed;
}

/// Validates a `SessionPrelude` against `tx-relay` stream kind, version, cap, and wire ID rules.
pub fn validate_session_prelude(prelude: SessionPrelude) Error!void {
    const expected_version: u16 = switch (prelude.stream_kind) {
        data_stream_kind => data_stream_version,
        state_stream_kind => state_stream_version,
        else => return error.InvalidStreamKind,
    };
    if (prelude.stream_version != expected_version) return error.InvalidStreamVersion;
    if (!v2.frame_cap_carries_payload(prelude.max_frame_bytes)) return error.UndersizedFrameCap;
    if (prelude.wire_id == 0) return error.ZeroWireId;
    assert(prelude.stream_kind == data_stream_kind or prelude.stream_kind == state_stream_kind);
    assert(prelude.wire_id != 0);
}

/// Encodes a `Hello` frame (State stream, 14 bytes total).
pub fn encode_hello_frame(buffer: []u8, hello: Hello, max_frame_bytes: u32) Error![]const u8 {
    var payload: [hello_payload_bytes]u8 = undefined;
    std.mem.writeInt(u16, payload[0..2], hello.serves, .little);
    std.mem.writeInt(u32, payload[2..6], hello.max_tx_bytes, .little);
    const frame = try v2.encode_frame(buffer, msg_hello, 0, &payload, max_frame_bytes);
    assert(frame.len == v2.frame_header_bytes + hello_payload_bytes);
    assert(std.mem.readInt(u16, frame[0..2], .little) == msg_hello);
    return frame;
}

/// Encodes a `Have` frame carrying `1..=1024` entries directly into `buffer` (zero scratch copy).
pub fn encode_have_frame(
    buffer: []u8,
    entries: []const HaveEntry,
    max_frame_bytes: u32,
) Error![]const u8 {
    if (entries.len == 0 or entries.len > max_have_entries) return error.CountOutOfRange;
    const count: u32 = @intCast(entries.len);
    const count_len = v2.codec.compact_size_len(count);
    const payload_len: u32 = count_len + count * have_entry_bytes;
    const max_payload = max_frame_bytes -| v2.frame_header_bytes;
    if (payload_len > max_payload) return error.OversizedPayload;
    const total: u32 = v2.frame_header_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;

    std.mem.writeInt(u16, buffer[0..2], msg_have, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    var offset: u32 = v2.frame_header_bytes;
    const written_cs = try v2.codec.write_compact_size(buffer[offset..total], count);
    assert(written_cs == count_len);
    offset += count_len;
    for (entries) |entry| {
        @memcpy(buffer[offset..][0..32], &entry.id.txid);
        @memcpy(buffer[offset + 32 ..][0..32], &entry.id.auth);
        std.mem.writeInt(u32, buffer[offset + 64 ..][0..4], entry.size, .little);
        offset += have_entry_bytes;
    }
    assert(offset == total);
    assert(payload_len >= have_payload_min_bytes and payload_len <= have_payload_max_bytes);
    return buffer[0..total];
}

/// Encodes a `GetTxs` frame (State stream, 72 bytes total).
pub fn encode_get_txs_frame(buffer: []u8, id: TxId, max_frame_bytes: u32) Error![]const u8 {
    const frame = try encode_tx_id_frame(buffer, msg_get_txs, id, max_frame_bytes);
    assert(frame.len == v2.frame_header_bytes + tx_id_bytes);
    assert(std.mem.readInt(u16, frame[0..2], .little) == msg_get_txs);
    return frame;
}

/// Encodes a `NotFound` frame (State stream, 72 bytes total).
pub fn encode_not_found_frame(buffer: []u8, id: TxId, max_frame_bytes: u32) Error![]const u8 {
    const frame = try encode_tx_id_frame(buffer, msg_not_found, id, max_frame_bytes);
    assert(frame.len == v2.frame_header_bytes + tx_id_bytes);
    assert(std.mem.readInt(u16, frame[0..2], .little) == msg_not_found);
    return frame;
}

/// Encodes a `Tx` frame (`id || body`) directly into `buffer` without intermediate allocation.
pub fn encode_tx_frame(
    buffer: []u8,
    id: TxId,
    body: []const u8,
    max_frame_bytes: u32,
) Error![]const u8 {
    if (body.len == 0) return error.EmptyTxBody;
    if (body.len > max_tx_bytes) return error.OversizedPayload;
    const payload_len: u32 = tx_id_bytes + @as(u32, @intCast(body.len));
    const max_payload = max_frame_bytes -| v2.frame_header_bytes;
    if (payload_len > max_payload) return error.OversizedPayload;
    const total: u32 = v2.frame_header_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;

    std.mem.writeInt(u16, buffer[0..2], msg_tx, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    @memcpy(buffer[v2.frame_header_bytes..][0..32], &id.txid);
    @memcpy(buffer[v2.frame_header_bytes + 32 ..][0..32], &id.auth);
    @memcpy(buffer[v2.frame_header_bytes + tx_id_bytes .. total], body);
    assert(total <= max_frame_bytes);
    assert(std.mem.readInt(u32, buffer[4..8], .little) == payload_len);
    return buffer[0..total];
}

/// Decodes and validates a Data-stream (kind 9) frame into `HaveView` or `TxView`.
pub fn decode_data_frame(frame: v2.Frame) Error!DataMessage {
    const rule = try v2.check_frame_rules(frame, &data_rules);
    assert(frame.flags == 0);
    assert(rule.message_type == msg_have or rule.message_type == msg_tx);
    return switch (frame.message_type) {
        msg_have => .{ .have = try decode_have_payload(frame.payload) },
        msg_tx => .{ .tx = try decode_tx_payload(frame.payload) },
        else => unreachable,
    };
}

/// Decodes and validates a State-stream (kind 10) frame into `Hello`, `GetTxs`, or `NotFound`.
pub fn decode_state_frame(frame: v2.Frame) Error!StateMessage {
    const rule = try v2.check_frame_rules(frame, &state_rules);
    assert(frame.flags == 0);
    assert(rule.message_type == msg_hello or
        rule.message_type == msg_get_txs or
        rule.message_type == msg_not_found);
    return switch (frame.message_type) {
        msg_hello => .{ .hello = try decode_hello_payload(frame.payload) },
        msg_get_txs => .{ .get_txs = try decode_tx_id_payload(frame.payload) },
        msg_not_found => .{ .not_found = try decode_tx_id_payload(frame.payload) },
        else => unreachable,
    };
}

/// Decodes a validated `Have` payload into caller-provided `out` slice.
pub fn decode_have_into(payload: []const u8, out: []HaveEntry) Error![]HaveEntry {
    const view = try decode_have_payload(payload);
    if (out.len < view.count) return error.BufferTooSmall;
    var cur = view.cursor();
    var written: u32 = 0;
    while (cur.next()) |entry| {
        out[written] = entry;
        written += 1;
    }
    assert(written == view.count);
    assert(cur.remaining == 0);
    return out[0..written];
}

fn encode_tx_id_frame(
    buffer: []u8,
    message_type: u16,
    id: TxId,
    max_frame_bytes: u32,
) Error![]const u8 {
    assert(message_type == msg_get_txs or message_type == msg_not_found);
    var payload: [tx_id_bytes]u8 = undefined;
    @memcpy(payload[0..32], &id.txid);
    @memcpy(payload[32..64], &id.auth);
    const frame = try v2.encode_frame(buffer, message_type, 0, &payload, max_frame_bytes);
    assert(frame.len == v2.frame_header_bytes + tx_id_bytes);
    return frame;
}

fn decode_hello_payload(payload: []const u8) Error!Hello {
    var reader = v2.BoundedReader.init(payload);
    const serves = try reader.read_u16();
    const max_tx = try reader.read_u32();
    try reader.finish();
    assert(payload.len == hello_payload_bytes);
    assert(reader.remaining() == 0);
    return .{ .serves = serves, .max_tx_bytes = max_tx };
}

fn decode_tx_id_payload(payload: []const u8) Error!TxId {
    var reader = v2.BoundedReader.init(payload);
    const txid = try reader.read_array(32);
    const auth = try reader.read_array(32);
    try reader.finish();
    assert(payload.len == tx_id_bytes);
    assert(reader.remaining() == 0);
    return .{ .txid = txid, .auth = auth };
}

fn decode_have_payload(payload: []const u8) Error!HaveView {
    var reader = v2.BoundedReader.init(payload);
    const declared = try reader.read_compact_size();
    if (declared < 1 or declared > max_have_entries) return error.CountOutOfRange;
    const count: u32 = @intCast(declared);
    const needed: u64 = @as(u64, count) * have_entry_bytes;
    if (reader.remaining() < needed) return error.CountExceedsPayload;
    if (reader.remaining() > needed) return error.TrailingBytes;
    const start_offset: u32 = @intCast(payload.len - reader.remaining());
    assert(start_offset == 1 or start_offset == 3);
    assert(start_offset + count * have_entry_bytes == payload.len);
    return .{
        .payload = payload,
        .count = count,
        .start_offset = start_offset,
    };
}

fn decode_tx_payload(payload: []const u8) Error!TxView {
    if (payload.len < tx_payload_min_bytes) return error.Truncated;
    if (payload.len > tx_payload_max_bytes) return error.OversizedPayload;
    const id = TxId{
        .txid = payload[0..32].*,
        .auth = payload[32..64].*,
    };
    const body = payload[tx_id_bytes..];
    assert(body.len >= 1 and body.len <= max_tx_bytes);
    assert(body.len + tx_id_bytes == payload.len);
    return .{ .id = id, .body = body };
}

/// Deterministic zero-drift byte-rate token bucket matching stock Zakura `ByteBucket`.
/// Tracks `last_refill_ns` in nanoseconds derived from caller `now_ms * 1_000_000` so fractional
/// millisecond earn remainders carry over without drift.
pub const ByteBucket = struct {
    depth: u64,
    bytes_per_second: u64,
    tokens: u64,
    last_refill_ns: u128,

    /// Sender-side `HAVE_RATE` bucket starting full at `opening_allowance` (`544_000` bytes).
    pub fn init_have_sender(now_ms: u64) ByteBucket {
        const b = ByteBucket{
            .depth = have_opening_allowance_bytes,
            .bytes_per_second = have_rate_bytes_per_sec,
            .tokens = have_opening_allowance_bytes,
            .last_refill_ns = @as(u128, now_ms) * std.time.ns_per_ms,
        };
        assert(b.tokens == b.depth);
        assert(b.bytes_per_second == 256_000);
        return b;
    }

    /// Receiver-side `HAVE_RATE` bucket starting at `min(opening_allowance, depth)` from
    /// `epoch_ms` and refilled to `now_ms` (rate = `1.125 * sender_rate = 288_000 B/s`).
    pub fn init_have_receiver(receive_window: u64, epoch_ms: u64, now_ms: u64) ByteBucket {
        const depth: u64 = @as(u64, have_opening_allowance_bytes) +|
            @as(u64, have_sender_allowance_bytes) +|
            receive_window;
        const start_ms = @min(epoch_ms, now_ms);
        var b = ByteBucket{
            .depth = depth,
            .bytes_per_second = have_receiver_bytes_per_sec,
            .tokens = @min(@as(u64, have_opening_allowance_bytes), depth),
            .last_refill_ns = @as(u128, start_ms) * std.time.ns_per_ms,
        };
        b.refill(now_ms);
        assert(b.tokens <= b.depth);
        assert(b.bytes_per_second == 288_000);
        return b;
    }

    /// Refills earned bytes up to `depth`, advancing `last_refill_ns` only by time spent earning.
    pub fn refill(self: *ByteBucket, now_ms: u64) void {
        assert(self.tokens <= self.depth);
        const now_ns: u128 = @as(u128, now_ms) * std.time.ns_per_ms;
        if (now_ns <= self.last_refill_ns) return;
        const elapsed_ns: u128 = now_ns - self.last_refill_ns;
        const rate: u128 = self.bytes_per_second;
        const earned: u128 = (elapsed_ns *| rate) / std.time.ns_per_s;
        if (earned == 0) return;

        const room: u128 = self.depth - self.tokens;
        if (earned >= room) {
            self.tokens = self.depth;
            self.last_refill_ns = now_ns;
            assert(self.tokens == self.depth);
            return;
        }
        self.tokens += @intCast(earned);
        const took_ns: u128 = (earned * std.time.ns_per_s + rate - 1) / rate;
        self.last_refill_ns += @min(took_ns, elapsed_ns);
        assert(self.tokens <= self.depth);
    }

    /// Pays `bytes` at `now_ms` if available; returns `false` on insufficient tokens.
    pub fn try_pay(self: *ByteBucket, bytes: u64, now_ms: u64) bool {
        self.refill(now_ms);
        assert(self.tokens <= self.depth);
        if (self.tokens < bytes) return false;
        self.tokens -= bytes;
        assert(self.tokens <= self.depth);
        return true;
    }

    /// Returns the millisecond timestamp when `bytes` will be payable, or `null` if > `depth`.
    pub fn ready_at_ms(self: *ByteBucket, bytes: u64, now_ms: u64) ?u64 {
        self.refill(now_ms);
        assert(self.tokens <= self.depth);
        if (bytes > self.depth) return null;
        if (self.bytes_per_second == 0 and bytes > self.tokens) return null;
        if (bytes <= self.tokens) return now_ms;
        const missing: u128 = bytes - self.tokens;
        const rate: u128 = self.bytes_per_second;
        const wait_ns: u128 = (missing * std.time.ns_per_s + rate - 1) / rate;
        const ready_ns: u128 = self.last_refill_ns +| wait_ns;
        const ready_ms: u128 = (ready_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        const clamped: u64 = @intCast(@min(ready_ms, std.math.maxInt(u64)));
        assert(clamped >= now_ms);
        return clamped;
    }
};

// ---------------------------------------------------------------------------
// Tests & Known-Answer Vectors
// ---------------------------------------------------------------------------

const testing = std.testing;

test "v2_relay_wire: known-answer session prelude and wire message round-trips" {
    var buf: [256]u8 = undefined;
    const prelude = SessionPrelude{
        .stream_kind = data_stream_kind,
        .stream_version = data_stream_version,
        .max_frame_bytes = data_frame_cap,
        .wire_id = 0x0102_0304_0506_0708,
    };
    const encoded_pre = try encode_session_prelude(&buf, prelude);
    try testing.expectEqual(@as(usize, 21), encoded_pre.len);
    const expected_pre = [21]u8{
        'Z',  'K',  'S',  'T',
        0x09, 0x00, 0x01, 0x00,
        0x00, 0x80, 0x94, 0x1e,
        0x00, 0x08, 0x07, 0x06,
        0x05, 0x04, 0x03, 0x02,
        0x01,
    };
    try testing.expectEqualSlices(u8, &expected_pre, encoded_pre);
    try testing.expectEqual(prelude, try decode_session_prelude(encoded_pre));

    const hello_bytes = try encode_hello_frame(
        &buf,
        .{ .serves = 16, .max_tx_bytes = max_tx_bytes },
        state_frame_cap,
    );
    const expected_hello = [14]u8{
        0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x80, 0x84, 0x1e, 0x00,
    };
    try testing.expectEqualSlices(u8, &expected_hello, hello_bytes);
    const hello_frame = try v2.decode_frame_exact(hello_bytes, state_frame_cap);
    const hello_msg = try decode_state_frame(hello_frame);
    try testing.expectEqual(Hello{ .serves = 16, .max_tx_bytes = max_tx_bytes }, hello_msg.hello);
}

test "v2_relay_wire: Have, GetTxs, Tx, and NotFound codecs and ZIP 239 legacy placeholder" {
    var buf: [512]u8 = undefined;
    const legacy_id = TxId.from_legacy(@splat(0x11));
    const witnessed_id = TxId{ .txid = @splat(0x22), .auth = @splat(0x33) };
    try testing.expect(legacy_id.is_legacy());
    try testing.expect(!witnessed_id.is_legacy());

    const entries = [_]HaveEntry{
        .{ .id = legacy_id, .size = 300 },
        .{ .id = witnessed_id, .size = 1_500 },
    };
    const have_bytes = try encode_have_frame(&buf, &entries, data_frame_cap);
    try testing.expectEqual(@as(usize, 8 + 1 + 2 * 68), have_bytes.len);
    const have_frame = try v2.decode_frame_exact(have_bytes, data_frame_cap);
    const have_msg = try decode_data_frame(have_frame);
    var out_entries: [4]HaveEntry = undefined;
    const decoded_entries = try decode_have_into(have_msg.have.payload, &out_entries);
    try testing.expectEqual(@as(usize, 2), decoded_entries.len);
    try testing.expect(decoded_entries[0].id.eql(legacy_id));
    try testing.expectEqual(@as(u32, 300), decoded_entries[0].size);
    try testing.expect(decoded_entries[1].id.eql(witnessed_id));
    try testing.expectEqual(@as(u32, 1_500), decoded_entries[1].size);

    const get_bytes = try encode_get_txs_frame(&buf, witnessed_id, state_frame_cap);
    const get_msg = try decode_state_frame(try v2.decode_frame_exact(get_bytes, state_frame_cap));
    try testing.expect(get_msg.get_txs.eql(witnessed_id));

    const nf_bytes = try encode_not_found_frame(&buf, legacy_id, state_frame_cap);
    const nf_msg = try decode_state_frame(try v2.decode_frame_exact(nf_bytes, state_frame_cap));
    try testing.expect(nf_msg.not_found.eql(legacy_id));

    const body = [_]u8{ 0x05, 0x00, 0x00, 0x80, 0xab };
    const tx_bytes = try encode_tx_frame(&buf, witnessed_id, &body, data_frame_cap);
    const tx_msg = try decode_data_frame(try v2.decode_frame_exact(tx_bytes, data_frame_cap));
    try testing.expect(tx_msg.tx.id.eql(witnessed_id));
    try testing.expectEqualSlices(u8, &body, tx_msg.tx.body);
}

test "v2_relay_wire: negative validation rejects malformed preludes, counts, flags, and streams" {
    var buf: [256]u8 = undefined;
    try testing.expectError(error.ZeroWireId, encode_session_prelude(&buf, .{
        .stream_kind = data_stream_kind,
        .stream_version = data_stream_version,
        .max_frame_bytes = data_frame_cap,
        .wire_id = 0,
    }));
    try testing.expectError(error.InvalidStreamKind, encode_session_prelude(&buf, .{
        .stream_kind = 5,
        .stream_version = 1,
        .max_frame_bytes = data_frame_cap,
        .wire_id = 1,
    }));
    try testing.expectError(error.InvalidStreamVersion, encode_session_prelude(&buf, .{
        .stream_kind = state_stream_kind,
        .stream_version = 2,
        .max_frame_bytes = state_frame_cap,
        .wire_id = 1,
    }));
    try testing.expectError(error.UndersizedFrameCap, encode_session_prelude(&buf, .{
        .stream_kind = state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = 8,
        .wire_id = 1,
    }));
    // Zero-count Have padded to min length (matches stock `wire_tests.rs` violation).
    var zero_have: [have_payload_min_bytes]u8 = @splat(0);
    const bad_have_frame = v2.Frame{
        .message_type = msg_have,
        .flags = 0,
        .payload = &zero_have,
        .consumed = 8 + have_payload_min_bytes,
    };
    try testing.expectError(error.CountOutOfRange, decode_data_frame(bad_have_frame));
    // Cross-stream message rejection (Hello on Data stream, Have on State stream).
    const hello_on_data = v2.Frame{
        .message_type = msg_hello,
        .flags = 0,
        .payload = zero_have[0..hello_payload_bytes],
        .consumed = 14,
    };
    try testing.expectError(error.UnknownMessageType, decode_data_frame(hello_on_data));
    // Non-zero flags rejected.
    const flagged_hello = v2.Frame{
        .message_type = msg_hello,
        .flags = 1,
        .payload = zero_have[0..hello_payload_bytes],
        .consumed = 14,
    };
    try testing.expectError(error.ReservedFlags, decode_state_frame(flagged_hello));
}

test "v2_relay_wire: ByteBucket sender and receiver rate math matches stock HAVE_RATE" {
    var sender = ByteBucket.init_have_sender(1_000);
    try testing.expect(sender.try_pay(have_opening_allowance_bytes, 1_000));
    try testing.expectEqual(@as(u64, 0), sender.tokens);
    try testing.expect(!sender.try_pay(1, 1_000));
    // Wait 500ms -> earns 128_000 bytes at 256_000 B/s.
    try testing.expectEqual(@as(?u64, 1_500), sender.ready_at_ms(128_000, 1_000));
    try testing.expect(sender.try_pay(128_000, 1_500));
    try testing.expectEqual(@as(u64, 0), sender.tokens);

    var recv = ByteBucket.init_have_receiver(default_stream_receive_window_bytes, 1_000, 1_000);
    try testing.expectEqual(@as(u64, have_opening_allowance_bytes), recv.tokens);
    try testing.expect(recv.try_pay(have_opening_allowance_bytes, 1_000));
    try testing.expect(!recv.try_pay(1, 1_000));
    // Receiver refills 1/8 faster (288_000 B/s).
    try testing.expect(recv.try_pay(288_000, 2_000));
    try testing.expect(!recv.try_pay(1, 2_000));
    const over_depth = have_opening_allowance_bytes + 1;
    try testing.expectEqual(@as(?u64, null), sender.ready_at_ms(over_depth, 2_000));
}

test "v2_relay_wire: TxId.short_id uses Zakura_TxShortId BLAKE2b personalization" {
    const id = TxId{ .txid = @splat(0x42), .auth = @splat(0x7e) };
    const key: u64 = 0x0102_0304_0506_0708;
    var key_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &key_bytes, key, .little);

    var personalized = Blake2b.init(.{
        .key = &key_bytes,
        .context = "Zakura_TxShortId".*,
    });
    personalized.update(&id.txid);
    personalized.update(&id.auth);
    var expected_out: [8]u8 = undefined;
    personalized.final(&expected_out);
    const expected = std.mem.readInt(u64, &expected_out, .little);

    var unpersonalized = Blake2b.init(.{ .key = &key_bytes });
    unpersonalized.update(&id.txid);
    unpersonalized.update(&id.auth);
    var plain_out: [8]u8 = undefined;
    unpersonalized.final(&plain_out);
    const plain = std.mem.readInt(u64, &plain_out, .little);

    try testing.expectEqual(expected, id.short_id(key));
    try testing.expect(expected != plain);
    try testing.expect(id.short_id(key) != id.short_id(key ^ 1));
}
