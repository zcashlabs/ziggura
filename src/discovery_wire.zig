//! Zakura P2P v2 Stream 4, Version 2 native discovery frame and service-summary wire codec.
//!
//! Provenance & License:
//! Protocol stream kind/version/capability, message discriminators, payload bounds, and summary
//! schemas are derived from the public Zakura P2P v2 discovery specification in
//! `zakura-network/src/zakura/discovery/{protocol,wire,service}.rs` (MIT / Apache-2.0, Zcash /
//! Zakura contributors). Reimplemented from scratch in TigerStyle Zig with zero heap allocation,
//! zero recursion, and zero network or cryptographic session state.
//!
//! Frame layout on Stream 4, Version 2:
//! Each message travels inside one `v2_codec` raw frame (`message_type: u16 LE`, `flags: u16 LE`
//! which must be `0`, `payload_len: u32 LE`). Stream 4 carries the message discriminator only in
//! the frame header (no redundant payload tag byte).
//!
//! Signed node records carried in `HELLO` and `PEERS` are represented as raw `[]const u8` wire
//! slices (`u32 LE body_len || body || [64]u8 signature`). Structural bounds and author uniqueness
//! are checked via `discovery_record.parse`; cryptographic verification and policy live in higher
//! layers.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("v2_codec.zig");
const record_mod = @import("discovery_record.zig");

/// Stream kind, stream version, and hello capability bit for native v2 discovery.
pub const stream_kind: u16 = 4;
pub const stream_version: u16 = 2;
pub const capability: u64 = 1 << 9;

/// Stream-4 v2 frame `message_type` discriminators (carried only in frame header).
pub const msg_hello: u16 = 1;
pub const msg_get_peers: u16 = 2;
pub const msg_peers: u16 = 3;
pub const msg_get_services: u16 = 4;
pub const msg_services: u16 = 5;

/// Wire byte sizes and list bounds matching Zakura `discovery/wire.rs` and `protocol.rs`.
pub const node_id_bytes: u32 = 32;
pub const signature_bytes: u32 = 64;
pub const record_body_min_bytes: u32 = 35 + 60;
pub const record_body_max_bytes: u32 = 1_637 + 7_896;
pub const record_min_bytes: u32 = 4 + record_body_min_bytes + signature_bytes;
pub const record_max_bytes: u32 = 4 + record_body_max_bytes + signature_bytes;

pub const max_service_id_bytes: u32 = 32;
pub const service_id_min_bytes: u32 = 2 + 1;
pub const service_id_max_bytes: u32 = 2 + max_service_id_bytes;

pub const max_get_peers_wanted_services: u16 = 8;
pub const max_excluded_node_ids: u16 = 256;
pub const max_records_per_response: u16 = 32;
pub const max_get_services_wanted: u16 = 32;
pub const max_summaries_per_response: u16 = 8;
pub const max_summary_bytes: u16 = 256;

/// Payload byte bounds per message family.
pub const get_peers_min_bytes: u32 = 2 + 2 + 2;
pub const get_peers_max_bytes: u32 = 2 +
    2 + @as(u32, max_get_peers_wanted_services) * service_id_max_bytes +
    2 + @as(u32, max_excluded_node_ids) * node_id_bytes;
pub const peers_min_bytes: u32 = 2;
pub const peers_max_bytes: u32 = 2 + @as(u32, max_records_per_response) * record_max_bytes;
pub const served_peers_max_bytes: u32 = 2 + 12 * 5_630;
pub const get_services_min_bytes: u32 = 2;
pub const get_services_max_bytes: u32 =
    2 + @as(u32, max_get_services_wanted) * service_id_max_bytes;
pub const services_fixed_bytes: u32 = node_id_bytes + 8 + 2;
pub const summary_envelope_min_bytes: u32 = service_id_min_bytes + 2 + 2;
pub const summary_envelope_max_bytes: u32 =
    service_id_max_bytes + 2 + 2 + @as(u32, max_summary_bytes);
pub const services_max_bytes: u32 =
    services_fixed_bytes + @as(u32, max_summaries_per_response) * summary_envelope_max_bytes;

/// Maximum framed byte length on Stream 4, Version 2 (`8 + PEERS_MAX_BYTES`).
pub const max_frame_bytes: u32 = codec.frame_header_bytes + peers_max_bytes;

/// Canonical Zakura service identifiers advertised in discovery records and summaries.
pub const service_id_discovery = "zakura.discovery.v1";
pub const service_id_header_sync = "zakura.header_sync.v2";
pub const service_id_header_sync_retired = "zakura.header_sync.v1";
pub const service_id_block_sync = "zakura.block_sync.v1";
pub const service_id_service_discovery = "zakura.service_discovery.v1";

/// Registered service summary tags (unknown tags stay opaque and length-bounded).
pub const summary_tag_header_sync_retired: u16 = 1;
pub const summary_tag_discovery_v1: u16 = 2;
pub const summary_tag_block_sync_v1: u16 = 3;
pub const summary_tag_header_sync: u16 = 4;

/// Encoded byte sizes and bounds for known service summaries.
pub const header_sync_summary_min_bytes: u16 = 4 + 32 + 1 + 1 + 2 + 2 + 2 + 2;
pub const header_sync_summary_max_bytes: u16 = header_sync_summary_min_bytes + 4;
pub const discovery_summary_bytes: u16 = 2 + 2 + 1;
pub const block_sync_summary_bytes: u16 = 4 + 4 + 32 + 2 + 4 + 4;
pub const max_block_sync_blocks_per_response: u32 = 128;
pub const max_block_sync_response_bytes: u32 = 32 * 1024 * 1024;

/// Message rule table matching Zakura's `discovery::wire::RULES`.
pub const rules = [_]codec.MessageRule{
    .{
        .message_type = msg_hello,
        .payload = codec.PayloadLen.between(record_min_bytes, record_max_bytes),
    },
    .{
        .message_type = msg_get_peers,
        .payload = codec.PayloadLen.between(get_peers_min_bytes, get_peers_max_bytes),
    },
    .{
        .message_type = msg_peers,
        .payload = codec.PayloadLen.between(peers_min_bytes, peers_max_bytes),
    },
    .{
        .message_type = msg_get_services,
        .payload = codec.PayloadLen.between(get_services_min_bytes, get_services_max_bytes),
    },
    .{
        .message_type = msg_services,
        .payload = codec.PayloadLen.between(services_fixed_bytes, services_max_bytes),
    },
};

comptime {
    assert(stream_kind == 4);
    assert(stream_version == 2);
    assert(capability == (@as(u64, 1) << 9));
    assert(record_body_min_bytes == 95);
    assert(record_body_max_bytes == 9_533);
    assert(record_min_bytes == 163);
    assert(record_max_bytes == 9_601);
    assert(record_max_bytes == record_mod.max_record_bytes);
    assert(get_peers_min_bytes == 6);
    assert(get_peers_max_bytes == 8_470);
    assert(peers_min_bytes == 2);
    assert(peers_max_bytes == 307_234);
    assert(served_peers_max_bytes == 67_562);
    assert(2 + 7 * record_max_bytes <= served_peers_max_bytes);
    assert(get_services_min_bytes == 2);
    assert(get_services_max_bytes == 1_090);
    assert(services_fixed_bytes == 42);
    assert(summary_envelope_min_bytes == 7);
    assert(summary_envelope_max_bytes == 294);
    assert(services_max_bytes == 2_394);
    assert(max_frame_bytes == 307_242);
    assert(header_sync_summary_min_bytes == 46);
    assert(header_sync_summary_max_bytes == 50);
    assert(discovery_summary_bytes == 5);
    assert(block_sync_summary_bytes == 50);
}

/// Explicit fail-closed error set for Stream 4 v2 framing, records, and service summaries.
pub const Error = codec.CodecError || error{
    DuplicateAuthor,
    DuplicateService,
    InvalidRecord,
    InvalidServiceId,
    InvalidSummary,
    InvalidSummaryTagService,
    LimitOutOfRange,
    UnsortedExcludedNodeIds,
    WrongStreamKind,
    WrongStreamVersion,
};

/// Discriminator enum for Stream 4, Version 2 discovery messages.
pub const MessageType = enum(u16) {
    hello = msg_hello,
    get_peers = msg_get_peers,
    peers = msg_peers,
    get_services = msg_get_services,
    services = msg_services,
};

/// `GET_PEERS` request payload. `wanted_services` are unique; `exclude_node_ids` are strictly
/// ascending.
pub const GetPeers = struct {
    limit: u16,
    wanted_services: []const []const u8 = &.{},
    exclude_node_ids: []const [node_id_bytes]u8 = &.{},
};

/// `GET_SERVICES` request payload. `wanted_services` are unique (empty requests all services).
pub const GetServices = struct {
    wanted_services: []const []const u8 = &.{},
};

/// Encoded service summary envelope inside `SERVICES`.
pub const SummaryEnvelope = struct {
    service_id: []const u8,
    summary_tag: u16,
    summary_bytes: []const u8,
};

/// `SERVICES` response payload. `summaries` carry unique `service_id` entries.
pub const Services = struct {
    node_id: [node_id_bytes]u8,
    expires_at_unix_secs: u64,
    summaries: []const SummaryEnvelope = &.{},
};

/// Decoded Stream 4 v2 discovery message.
///
/// `.hello` and `.peers` borrow raw signed-record wire slices (`u32 body_len || body || sig`)
/// directly from input bytes; variable-length lists borrow from caller-owned `DecodeStorage`.
pub const Message = union(MessageType) {
    hello: []const u8,
    get_peers: GetPeers,
    peers: []const []const u8,
    get_services: GetServices,
    services: Services,
};

/// Caller-owned backing arrays for decoded variable-length lists.
///
/// Keeps decoded `Message` values free of self-referential pointers: callers allocate and hold
/// `DecodeStorage` at a fixed address for as long as the decoded `Message` is in use.
pub const DecodeStorage = struct {
    wanted_services: [max_get_services_wanted][]const u8 = undefined,
    exclude_node_ids: [max_excluded_node_ids][node_id_bytes]u8 = undefined,
    records: [max_records_per_response][]const u8 = undefined,
    summaries: [max_summaries_per_response]SummaryEnvelope = undefined,
};

/// Framed decode result pairing the decoded message with exact bytes consumed.
pub const DecodedFrame = struct {
    message: Message,
    consumed: u32,
};

/// Typed payload for `zakura.header_sync.v2` (tag 4) and retired `zakura.header_sync.v1` (tag 1).
pub const HeaderSyncSummary = struct {
    best_height: u32,
    best_hash: [32]u8,
    finalized_height: ?u32,
    serving_headers: bool,
    inbound_slots_free: u16,
    inbound_slots_max: u16,
    outbound_slots_free: u16,
    outbound_slots_max: u16,
};

/// Typed payload for `zakura.discovery.v1` (tag 2).
pub const DiscoverySummary = struct {
    peer_exchange_slots_free: u16,
    max_records_per_response: u16,
    expected_disconnect_after_exchange: bool,
};

/// Typed payload for `zakura.block_sync.v1` (tag 3).
pub const BlockSyncSummary = struct {
    servable_low: u32,
    servable_high: u32,
    tip_hash: [32]u8,
    free_slots: u16,
    max_blocks_per_response: u32,
    max_response_bytes: u32,
};

/// Encodes a Stream 4, Version 2 `StreamPrelude` into `buffer`.
pub fn encode_stream_prelude(
    buffer: []u8,
    request_id: ?u64,
    stream_frame_cap: u32,
) Error![]const u8 {
    if (!codec.frame_cap_carries_payload(stream_frame_cap)) return error.OutOfRange;
    if (stream_frame_cap > max_frame_bytes) return error.OutOfRange;
    const prelude = codec.StreamPrelude{
        .stream_kind = stream_kind,
        .stream_version = stream_version,
        .request_id = request_id,
        .max_frame_bytes = stream_frame_cap,
    };
    const encoded = try codec.encode_stream_prelude(buffer, &prelude);
    assert(encoded.len == codec.stream_prelude_min_bytes or
        encoded.len == codec.stream_prelude_max_bytes);
    assert(stream_frame_cap <= max_frame_bytes);
    return encoded;
}

/// Decodes and validates a Stream 4, Version 2 `StreamPrelude`.
pub fn decode_stream_prelude(bytes: []const u8) Error!codec.StreamPrelude {
    const prelude = try codec.decode_stream_prelude(bytes);
    if (prelude.stream_kind != stream_kind) return error.WrongStreamKind;
    if (prelude.stream_version != stream_version) return error.WrongStreamVersion;
    if (!codec.frame_cap_carries_payload(prelude.max_frame_bytes)) return error.OutOfRange;
    assert(prelude.stream_kind == stream_kind);
    assert(prelude.stream_version == stream_version);
    return prelude;
}

/// Returns the maximum `PEERS` payload bytes accepted for a `GetPeers` query with `limit`.
pub fn peers_cap_bytes(limit: u16) Error!u32 {
    try check_limit(limit);
    const total: u32 = peers_min_bytes + @as(u32, limit) * record_max_bytes;
    assert(total >= peers_min_bytes);
    assert(total <= peers_max_bytes);
    return total;
}

/// Returns the outgoing `PEERS` payload budget for `limit`, capped at `served_peers_max_bytes`.
pub fn served_peers_cap_bytes(limit: u16) Error!u32 {
    const accepted = try peers_cap_bytes(limit);
    const capped = @min(accepted, served_peers_max_bytes);
    assert(capped <= accepted);
    assert(capped <= served_peers_max_bytes);
    return capped;
}

/// Returns the maximum `SERVICES` payload bytes allowed for a `GetServices` query of `wanted_len`.
pub fn services_cap_bytes(wanted_len: usize) u32 {
    const count: u32 = if (wanted_len == 0)
        max_summaries_per_response
    else
        @intCast(@min(wanted_len, max_summaries_per_response));
    const total = services_fixed_bytes + count * summary_envelope_max_bytes;
    assert(count >= 1 and count <= max_summaries_per_response);
    assert(total <= services_max_bytes);
    return total;
}

/// Returns the longest prefix of raw records whose `PEERS` payload (`2 + sum(len)`) fits `cap`.
pub fn records_within_cap(records: []const []const u8, cap_bytes: u32) []const []const u8 {
    var total: u64 = peers_min_bytes;
    var count: usize = 0;
    for (records) |raw| {
        if (count >= max_records_per_response) break;
        const next = total +| raw.len;
        if (next > cap_bytes) break;
        total = next;
        count += 1;
    }
    assert(count <= records.len);
    assert(count <= max_records_per_response);
    return records[0..count];
}

/// Encodes `message` into a Stream 4 v2 payload (without the 8-byte frame header).
pub fn encode_payload(buffer: []u8, message: *const Message) Error![]const u8 {
    var writer = BoundedWriter{ .buf = buffer };
    switch (message.*) {
        .hello => |raw| try write_raw_record(&writer, raw),
        .get_peers => |query| try encode_get_peers(&writer, &query),
        .peers => |records| try encode_peers(&writer, records),
        .get_services => |query| try encode_get_services(&writer, &query),
        .services => |services| try encode_services(&writer, &services),
    }

    const encoded = writer.written();
    const rule = codec.MessageRule.find(&rules, @intFromEnum(message.*)) orelse unreachable;
    if (!rule.payload.contains(encoded.len)) return error.PayloadLength;
    assert(encoded.len >= rule.payload.min);
    assert(encoded.len <= rule.payload.max);
    return encoded;
}

/// Encodes `message` into a complete Stream 4 v2 frame under `frame_cap`.
pub fn encode_frame(
    buffer: []u8,
    message: *const Message,
    frame_cap: u32,
) Error![]const u8 {
    if (frame_cap < codec.frame_header_bytes) return error.OversizedPayload;
    if (buffer.len < codec.frame_header_bytes) return error.BufferTooSmall;
    const payload = try encode_payload(buffer[codec.frame_header_bytes..], message);
    const payload_len: u32 = @intCast(payload.len);
    const max_payload = frame_cap - codec.frame_header_bytes;
    if (payload_len > max_payload) return error.OversizedPayload;

    const total: u32 = codec.frame_header_bytes + payload_len;
    const tag: u16 = @intFromEnum(message.*);
    std.mem.writeInt(u16, buffer[0..2], tag, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    assert(total <= frame_cap);
    assert(total <= buffer.len);
    return buffer[0..total];
}

/// Decodes a Stream 4 v2 payload given its frame `message_type`, storing lists in `storage`.
pub fn decode_payload(
    message_type: u16,
    payload: []const u8,
    storage: *DecodeStorage,
) Error!Message {
    const rule = codec.MessageRule.find(&rules, message_type) orelse {
        return error.UnknownMessageType;
    };
    if (!rule.payload.contains(payload.len)) return error.PayloadLength;

    var reader = codec.BoundedReader.init(payload);
    const message: Message = switch (message_type) {
        msg_hello => .{ .hello = try decode_hello(&reader) },
        msg_get_peers => .{ .get_peers = try decode_get_peers(&reader, storage) },
        msg_peers => .{ .peers = try decode_peers(&reader, storage) },
        msg_get_services => .{ .get_services = try decode_get_services(&reader, storage) },
        msg_services => .{ .services = try decode_services(&reader, storage) },
        else => unreachable,
    };
    try reader.finish();
    assert(reader.remaining() == 0);
    assert(@intFromEnum(message) == message_type);
    return message;
}

/// Decodes one framed Stream 4 v2 message from a stream prefix under `frame_cap`.
pub fn decode_frame(
    bytes: []const u8,
    frame_cap: u32,
    storage: *DecodeStorage,
) Error!DecodedFrame {
    const frame = try codec.decode_frame(bytes, frame_cap);
    _ = try codec.check_frame_rules(frame, &rules);
    const message = try decode_payload(frame.message_type, frame.payload, storage);
    assert(@intFromEnum(message) == frame.message_type);
    assert(frame.consumed == codec.frame_header_bytes + frame.payload.len);
    return DecodedFrame{
        .message = message,
        .consumed = frame.consumed,
    };
}

/// Decodes one complete framed Stream 4 v2 message and rejects any trailing bytes.
pub fn decode_frame_exact(
    bytes: []const u8,
    frame_cap: u32,
    storage: *DecodeStorage,
) Error!DecodedFrame {
    if (bytes.len > frame_cap) return error.OversizedPayload;
    const decoded = try decode_frame(bytes, frame_cap, storage);
    if (decoded.consumed != bytes.len) return error.TrailingBytes;
    assert(decoded.consumed == bytes.len);
    assert(decoded.consumed <= frame_cap);
    return decoded;
}

/// Returns the canonical service ID bound to a known summary tag, or `null` for unknown tags.
pub fn summary_tag_service(summary_tag: u16) ?[]const u8 {
    const service: ?[]const u8 = switch (summary_tag) {
        summary_tag_header_sync_retired => service_id_header_sync_retired,
        summary_tag_discovery_v1 => service_id_discovery,
        summary_tag_block_sync_v1 => service_id_block_sync,
        summary_tag_header_sync => service_id_header_sync,
        else => null,
    };
    if (service) |id| {
        assert(id.len >= 1 and id.len <= max_service_id_bytes);
        assert(record_mod.valid_service(id));
    }
    return service;
}

/// Validates a `SummaryEnvelope`: valid service ID, length cap, tag/service match, and known
/// summary payload syntax. Unknown tags remain opaque within `max_summary_bytes`.
pub fn validate_summary_envelope(envelope: SummaryEnvelope) Error!void {
    if (envelope.service_id.len == 0 or envelope.service_id.len > max_service_id_bytes) {
        return error.InvalidServiceId;
    }
    if (!record_mod.valid_service(envelope.service_id)) return error.InvalidServiceId;
    if (envelope.summary_bytes.len > max_summary_bytes) return error.OversizedPayload;

    if (summary_tag_service(envelope.summary_tag)) |expected| {
        if (!std.mem.eql(u8, expected, envelope.service_id)) {
            return error.InvalidSummaryTagService;
        }
    }
    switch (envelope.summary_tag) {
        summary_tag_header_sync_retired, summary_tag_header_sync => {
            _ = decode_header_sync_summary(envelope.summary_bytes) catch {
                return error.InvalidSummary;
            };
        },
        summary_tag_discovery_v1 => {
            _ = decode_discovery_summary(envelope.summary_bytes) catch {
                return error.InvalidSummary;
            };
        },
        summary_tag_block_sync_v1 => {
            _ = decode_block_sync_summary(envelope.summary_bytes) catch {
                return error.InvalidSummary;
            };
        },
        else => {},
    }
    assert(envelope.summary_bytes.len <= max_summary_bytes);
    assert(record_mod.valid_service(envelope.service_id));
}

/// Encodes a `HeaderSyncSummary` (46 bytes without finalized height, 50 bytes with it).
pub fn encode_header_sync_summary(
    buffer: []u8,
    summary: HeaderSyncSummary,
) Error![]const u8 {
    var writer = BoundedWriter{ .buf = buffer };
    try writer.write_height(summary.best_height);
    try writer.write_bytes(&summary.best_hash);
    if (summary.finalized_height) |height| {
        try writer.write_u8(1);
        try writer.write_height(height);
    } else {
        try writer.write_u8(0);
    }
    try writer.write_bool(summary.serving_headers);
    try writer.write_u16(summary.inbound_slots_free);
    try writer.write_u16(summary.inbound_slots_max);
    try writer.write_u16(summary.outbound_slots_free);
    try writer.write_u16(summary.outbound_slots_max);

    const encoded = writer.written();
    assert(encoded.len == header_sync_summary_min_bytes or
        encoded.len == header_sync_summary_max_bytes);
    assert(encoded.len <= max_summary_bytes);
    return encoded;
}

/// Decodes a `HeaderSyncSummary`, rejecting invalid heights, invalid bools, and trailing bytes.
pub fn decode_header_sync_summary(bytes: []const u8) Error!HeaderSyncSummary {
    if (bytes.len > max_summary_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(bytes);
    const best_height = try reader.read_height();
    const best_hash = try reader.read_array(32);
    const has_finalized = try reader.read_bool();
    const finalized_height: ?u32 = if (has_finalized) try reader.read_height() else null;
    const serving_headers = try reader.read_bool();
    const inbound_slots_free = try reader.read_u16();
    const inbound_slots_max = try reader.read_u16();
    const outbound_slots_free = try reader.read_u16();
    const outbound_slots_max = try reader.read_u16();
    try reader.finish();

    assert(best_height <= codec.height_max);
    assert(reader.remaining() == 0);
    return HeaderSyncSummary{
        .best_height = best_height,
        .best_hash = best_hash,
        .finalized_height = finalized_height,
        .serving_headers = serving_headers,
        .inbound_slots_free = inbound_slots_free,
        .inbound_slots_max = inbound_slots_max,
        .outbound_slots_free = outbound_slots_free,
        .outbound_slots_max = outbound_slots_max,
    };
}

/// Encodes a `DiscoverySummary` (exact 5 bytes).
pub fn encode_discovery_summary(
    buffer: []u8,
    summary: DiscoverySummary,
) Error![]const u8 {
    var writer = BoundedWriter{ .buf = buffer };
    try writer.write_u16(summary.peer_exchange_slots_free);
    try writer.write_u16(summary.max_records_per_response);
    try writer.write_bool(summary.expected_disconnect_after_exchange);

    const encoded = writer.written();
    assert(encoded.len == discovery_summary_bytes);
    assert(encoded.len <= max_summary_bytes);
    return encoded;
}

/// Decodes a `DiscoverySummary`, rejecting invalid booleans and trailing bytes.
pub fn decode_discovery_summary(bytes: []const u8) Error!DiscoverySummary {
    if (bytes.len > max_summary_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(bytes);
    const peer_exchange_slots_free = try reader.read_u16();
    const max_records = try reader.read_u16();
    const expected_disconnect = try reader.read_bool();
    try reader.finish();

    assert(bytes.len == discovery_summary_bytes);
    assert(reader.remaining() == 0);
    return DiscoverySummary{
        .peer_exchange_slots_free = peer_exchange_slots_free,
        .max_records_per_response = max_records,
        .expected_disconnect_after_exchange = expected_disconnect,
    };
}

/// Encodes a `BlockSyncSummary` (exact 50 bytes) after checking height and response bounds.
pub fn encode_block_sync_summary(
    buffer: []u8,
    summary: BlockSyncSummary,
) Error![]const u8 {
    try validate_block_sync_summary(summary);
    var writer = BoundedWriter{ .buf = buffer };
    try writer.write_height(summary.servable_low);
    try writer.write_height(summary.servable_high);
    try writer.write_bytes(&summary.tip_hash);
    try writer.write_u16(summary.free_slots);
    try writer.write_u32(summary.max_blocks_per_response);
    try writer.write_u32(summary.max_response_bytes);

    const encoded = writer.written();
    assert(encoded.len == block_sync_summary_bytes);
    assert(encoded.len <= max_summary_bytes);
    return encoded;
}

/// Decodes a `BlockSyncSummary`, rejecting invalid heights, ranges, limits, and trailing bytes.
pub fn decode_block_sync_summary(bytes: []const u8) Error!BlockSyncSummary {
    if (bytes.len > max_summary_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(bytes);
    const servable_low = try reader.read_height();
    const servable_high = try reader.read_height();
    const tip_hash = try reader.read_array(32);
    const free_slots = try reader.read_u16();
    const max_blocks = try reader.read_u32();
    const max_bytes = try reader.read_u32();
    try reader.finish();

    const summary = BlockSyncSummary{
        .servable_low = servable_low,
        .servable_high = servable_high,
        .tip_hash = tip_hash,
        .free_slots = free_slots,
        .max_blocks_per_response = max_blocks,
        .max_response_bytes = max_bytes,
    };
    try validate_block_sync_summary(summary);
    assert(bytes.len == block_sync_summary_bytes);
    assert(summary.servable_low <= summary.servable_high);
    return summary;
}

/// Encodes a `HeaderSyncSummary` into `buffer` and wraps it as a current v2 `SummaryEnvelope`.
pub fn make_header_sync_envelope(
    buffer: []u8,
    summary: HeaderSyncSummary,
) Error!SummaryEnvelope {
    const encoded = try encode_header_sync_summary(buffer, summary);
    const envelope = SummaryEnvelope{
        .service_id = service_id_header_sync,
        .summary_tag = summary_tag_header_sync,
        .summary_bytes = encoded,
    };
    assert(envelope.summary_bytes.len <= header_sync_summary_max_bytes);
    assert(envelope.summary_tag == summary_tag_header_sync);
    return envelope;
}

/// Encodes a `DiscoverySummary` into `buffer` and wraps it as a `SummaryEnvelope`.
pub fn make_discovery_envelope(
    buffer: []u8,
    summary: DiscoverySummary,
) Error!SummaryEnvelope {
    const encoded = try encode_discovery_summary(buffer, summary);
    const envelope = SummaryEnvelope{
        .service_id = service_id_discovery,
        .summary_tag = summary_tag_discovery_v1,
        .summary_bytes = encoded,
    };
    assert(envelope.summary_bytes.len == discovery_summary_bytes);
    assert(envelope.summary_tag == summary_tag_discovery_v1);
    return envelope;
}

/// Encodes a `BlockSyncSummary` into `buffer` and wraps it as a `SummaryEnvelope`.
pub fn make_block_sync_envelope(
    buffer: []u8,
    summary: BlockSyncSummary,
) Error!SummaryEnvelope {
    const encoded = try encode_block_sync_summary(buffer, summary);
    const envelope = SummaryEnvelope{
        .service_id = service_id_block_sync,
        .summary_tag = summary_tag_block_sync_v1,
        .summary_bytes = encoded,
    };
    assert(envelope.summary_bytes.len == block_sync_summary_bytes);
    assert(envelope.summary_tag == summary_tag_block_sync_v1);
    return envelope;
}

const BoundedWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn remaining(self: BoundedWriter) usize {
        assert(self.pos <= self.buf.len);
        const rem = self.buf.len - self.pos;
        assert(rem + self.pos == self.buf.len);
        return rem;
    }

    fn written(self: BoundedWriter) []const u8 {
        assert(self.pos <= self.buf.len);
        const out = self.buf[0..self.pos];
        assert(out.len == self.pos);
        return out;
    }

    fn write_bytes(self: *BoundedWriter, data: []const u8) Error!void {
        if (data.len > self.remaining()) return error.BufferTooSmall;
        const target = self.buf[self.pos .. self.pos + data.len];
        assert(!codec.slices_overlap(target, data));
        if (data.len > 0) @memcpy(target, data);
        self.pos += data.len;
        assert(self.pos <= self.buf.len);
    }

    fn write_u8(self: *BoundedWriter, value: u8) Error!void {
        if (1 > self.remaining()) return error.BufferTooSmall;
        self.buf[self.pos] = value;
        self.pos += 1;
        assert(self.pos <= self.buf.len);
        assert(self.buf[self.pos - 1] == value);
    }

    fn write_bool(self: *BoundedWriter, value: bool) Error!void {
        const byte: u8 = if (value) 1 else 0;
        try self.write_u8(byte);
        assert(byte == 0 or byte == 1);
        assert(self.pos <= self.buf.len);
    }

    fn write_u16(self: *BoundedWriter, value: u16) Error!void {
        if (2 > self.remaining()) return error.BufferTooSmall;
        std.mem.writeInt(u16, self.buf[self.pos .. self.pos + 2][0..2], value, .little);
        self.pos += 2;
        assert(self.pos <= self.buf.len);
        assert(self.pos >= 2);
    }

    fn write_u32(self: *BoundedWriter, value: u32) Error!void {
        if (4 > self.remaining()) return error.BufferTooSmall;
        std.mem.writeInt(u32, self.buf[self.pos .. self.pos + 4][0..4], value, .little);
        self.pos += 4;
        assert(self.pos <= self.buf.len);
        assert(self.pos >= 4);
    }

    fn write_u64(self: *BoundedWriter, value: u64) Error!void {
        if (8 > self.remaining()) return error.BufferTooSmall;
        std.mem.writeInt(u64, self.buf[self.pos .. self.pos + 8][0..8], value, .little);
        self.pos += 8;
        assert(self.pos <= self.buf.len);
        assert(self.pos >= 8);
    }

    fn write_height(self: *BoundedWriter, height: u32) Error!void {
        if (height > codec.height_max) return error.HeightOutOfRange;
        try self.write_u32(height);
        assert(height <= codec.height_max);
        assert(self.pos <= self.buf.len);
    }
};

fn validate_block_sync_summary(summary: BlockSyncSummary) Error!void {
    if (summary.servable_low > codec.height_max or summary.servable_high > codec.height_max) {
        return error.HeightOutOfRange;
    }
    if (summary.servable_low > summary.servable_high) return error.OutOfRange;
    if (summary.max_blocks_per_response == 0 or
        summary.max_blocks_per_response > max_block_sync_blocks_per_response)
    {
        return error.OutOfRange;
    }
    if (summary.max_response_bytes == 0 or
        summary.max_response_bytes > max_block_sync_response_bytes)
    {
        return error.OutOfRange;
    }
    assert(summary.servable_low <= summary.servable_high);
    assert(summary.max_blocks_per_response <= max_block_sync_blocks_per_response);
}

fn check_limit(limit: u16) Error!void {
    if (limit == 0 or limit > max_records_per_response) return error.LimitOutOfRange;
    assert(limit >= 1);
    assert(limit <= max_records_per_response);
}

fn check_unique_services(services: []const []const u8) Error!void {
    assert(services.len <= max_get_services_wanted);
    for (services, 0..) |service, i| {
        for (services[0..i]) |earlier| {
            if (std.mem.eql(u8, earlier, service)) return error.DuplicateService;
        }
    }
    assert(services.len <= max_get_services_wanted);
}

fn check_sorted_unique_node_ids(node_ids: []const [node_id_bytes]u8) Error!void {
    assert(node_ids.len <= max_excluded_node_ids);
    if (node_ids.len < 2) return;
    for (node_ids[1..], 0..) |cur, i| {
        if (std.mem.order(u8, &node_ids[i], &cur) != .lt) {
            return error.UnsortedExcludedNodeIds;
        }
    }
    assert(std.mem.order(u8, &node_ids[0], &node_ids[node_ids.len - 1]) == .lt);
}

fn parse_raw_record_node_id(raw: []const u8) Error![node_id_bytes]u8 {
    if (raw.len < record_min_bytes or raw.len > record_max_bytes) {
        return error.InvalidRecord;
    }
    const body_len = std.mem.readInt(u32, raw[0..4], .little);
    if (body_len < record_body_min_bytes or body_len > record_body_max_bytes) {
        return error.InvalidRecord;
    }
    const expected_len: usize = 4 + @as(usize, body_len) + signature_bytes;
    if (raw.len != expected_len) return error.InvalidRecord;

    const parsed = record_mod.parse(raw) catch return error.InvalidRecord;
    assert(raw.len >= record_min_bytes);
    assert(raw.len <= record_max_bytes);
    return parsed.node_id;
}

fn write_raw_record(writer: *BoundedWriter, raw: []const u8) Error!void {
    _ = try parse_raw_record_node_id(raw);
    try writer.write_bytes(raw);
    assert(raw.len >= record_min_bytes);
    assert(raw.len <= record_max_bytes);
}

fn read_raw_record(reader: *codec.BoundedReader) Error![]const u8 {
    const start = reader.unread;
    const body_len = try reader.read_u32();
    if (body_len < record_body_min_bytes or body_len > record_body_max_bytes) {
        return error.InvalidRecord;
    }
    const after_len: usize = @as(usize, body_len) + signature_bytes;
    _ = try reader.read_bytes(after_len);
    const total: usize = 4 + after_len;
    assert(total >= record_min_bytes);
    assert(total <= record_max_bytes);
    return start[0..total];
}

fn write_service_id(writer: *BoundedWriter, service_id: []const u8) Error!void {
    if (service_id.len == 0 or service_id.len > max_service_id_bytes) {
        return error.InvalidServiceId;
    }
    if (!record_mod.valid_service(service_id)) return error.InvalidServiceId;
    try writer.write_u16(@intCast(service_id.len));
    try writer.write_bytes(service_id);
    assert(service_id.len >= 1 and service_id.len <= max_service_id_bytes);
    assert(writer.pos <= writer.buf.len);
}

fn read_service_id(reader: *codec.BoundedReader) Error![]const u8 {
    const len = try reader.read_u16();
    if (len == 0 or len > max_service_id_bytes) return error.InvalidServiceId;
    const bytes = try reader.read_bytes(len);
    if (!record_mod.valid_service(bytes)) return error.InvalidServiceId;
    assert(bytes.len >= 1 and bytes.len <= max_service_id_bytes);
    assert(record_mod.valid_service(bytes));
    return bytes;
}

fn read_count(reader: *codec.BoundedReader, max: u16, min_item_bytes: u32) Error!u16 {
    assert(min_item_bytes >= 1);
    const count = try reader.read_u16();
    if (count > max) return error.CountOutOfRange;
    const needed: usize = @as(usize, count) * @as(usize, min_item_bytes);
    if (needed > reader.remaining()) return error.CountExceedsPayload;
    assert(count <= max);
    return count;
}

fn write_wanted_services(
    writer: *BoundedWriter,
    services: []const []const u8,
    max: u16,
) Error!void {
    if (services.len > max) return error.CountOutOfRange;
    try check_unique_services(services);
    try writer.write_u16(@intCast(services.len));
    for (services) |service_id| {
        try write_service_id(writer, service_id);
    }
    assert(services.len <= max);
    assert(writer.pos <= writer.buf.len);
}

fn read_wanted_services(
    reader: *codec.BoundedReader,
    max: u16,
    out: *[max_get_services_wanted][]const u8,
) Error![]const []const u8 {
    assert(max <= max_get_services_wanted);
    const count = try read_count(reader, max, service_id_min_bytes);
    for (0..count) |i| {
        out[i] = try read_service_id(reader);
    }
    const slice = out[0..count];
    try check_unique_services(slice);
    assert(slice.len == count);
    return slice;
}

fn encode_get_peers(writer: *BoundedWriter, query: *const GetPeers) Error!void {
    try check_limit(query.limit);
    if (query.exclude_node_ids.len > max_excluded_node_ids) return error.CountOutOfRange;
    try check_sorted_unique_node_ids(query.exclude_node_ids);

    try writer.write_u16(query.limit);
    try write_wanted_services(writer, query.wanted_services, max_get_peers_wanted_services);
    try writer.write_u16(@intCast(query.exclude_node_ids.len));
    for (query.exclude_node_ids) |node_id| {
        try writer.write_bytes(&node_id);
    }
    assert(query.limit >= 1 and query.limit <= max_records_per_response);
    assert(writer.pos >= get_peers_min_bytes);
}

fn encode_peers(writer: *BoundedWriter, records: []const []const u8) Error!void {
    if (records.len > max_records_per_response) return error.CountOutOfRange;
    var authors: [max_records_per_response][node_id_bytes]u8 = undefined;

    try writer.write_u16(@intCast(records.len));
    for (records, 0..) |raw, i| {
        const author = try parse_raw_record_node_id(raw);
        for (authors[0..i]) |earlier| {
            if (std.mem.eql(u8, &earlier, &author)) return error.DuplicateAuthor;
        }
        authors[i] = author;
        try writer.write_bytes(raw);
    }
    assert(records.len <= max_records_per_response);
    assert(writer.pos >= peers_min_bytes);
}

fn encode_get_services(writer: *BoundedWriter, query: *const GetServices) Error!void {
    try write_wanted_services(writer, query.wanted_services, max_get_services_wanted);
    assert(writer.pos >= get_services_min_bytes);
    assert(writer.pos <= get_services_max_bytes);
}

fn encode_services(writer: *BoundedWriter, services: *const Services) Error!void {
    if (services.summaries.len > max_summaries_per_response) return error.CountOutOfRange;
    for (services.summaries, 0..) |envelope, i| {
        try validate_summary_envelope(envelope);
        for (services.summaries[0..i]) |earlier| {
            if (std.mem.eql(u8, earlier.service_id, envelope.service_id)) {
                return error.DuplicateService;
            }
        }
    }

    try writer.write_bytes(&services.node_id);
    try writer.write_u64(services.expires_at_unix_secs);
    try writer.write_u16(@intCast(services.summaries.len));
    for (services.summaries) |envelope| {
        try write_service_id(writer, envelope.service_id);
        try writer.write_u16(envelope.summary_tag);
        try writer.write_u16(@intCast(envelope.summary_bytes.len));
        try writer.write_bytes(envelope.summary_bytes);
    }
    assert(writer.pos >= services_fixed_bytes);
    assert(writer.pos <= services_max_bytes);
}

fn decode_hello(reader: *codec.BoundedReader) Error![]const u8 {
    const raw = try read_raw_record(reader);
    _ = try parse_raw_record_node_id(raw);
    assert(raw.len >= record_min_bytes);
    assert(raw.len <= record_max_bytes);
    return raw;
}

fn decode_get_peers(reader: *codec.BoundedReader, storage: *DecodeStorage) Error!GetPeers {
    const limit = try reader.read_u16();
    try check_limit(limit);
    const wanted = try read_wanted_services(
        reader,
        max_get_peers_wanted_services,
        &storage.wanted_services,
    );
    const exclude_count = try read_count(reader, max_excluded_node_ids, node_id_bytes);
    for (0..exclude_count) |i| {
        storage.exclude_node_ids[i] = try reader.read_array(node_id_bytes);
    }
    const excluded = storage.exclude_node_ids[0..exclude_count];
    try check_sorted_unique_node_ids(excluded);

    assert(wanted.len <= max_get_peers_wanted_services);
    assert(excluded.len <= max_excluded_node_ids);
    return GetPeers{
        .limit = limit,
        .wanted_services = wanted,
        .exclude_node_ids = excluded,
    };
}

fn decode_peers(reader: *codec.BoundedReader, storage: *DecodeStorage) Error![]const []const u8 {
    const count = try read_count(reader, max_records_per_response, record_min_bytes);
    var authors: [max_records_per_response][node_id_bytes]u8 = undefined;

    for (0..count) |i| {
        const raw = try read_raw_record(reader);
        const author = try parse_raw_record_node_id(raw);
        for (authors[0..i]) |earlier| {
            if (std.mem.eql(u8, &earlier, &author)) return error.DuplicateAuthor;
        }
        authors[i] = author;
        storage.records[i] = raw;
    }
    const records = storage.records[0..count];
    assert(records.len == count);
    assert(records.len <= max_records_per_response);
    return records;
}

fn decode_get_services(reader: *codec.BoundedReader, storage: *DecodeStorage) Error!GetServices {
    const wanted = try read_wanted_services(
        reader,
        max_get_services_wanted,
        &storage.wanted_services,
    );
    assert(wanted.len <= max_get_services_wanted);
    assert(wanted.len <= storage.wanted_services.len);
    return GetServices{ .wanted_services = wanted };
}

fn decode_services(reader: *codec.BoundedReader, storage: *DecodeStorage) Error!Services {
    const node_id = try reader.read_array(node_id_bytes);
    const expires_at = try reader.read_u64();
    const count = try read_count(reader, max_summaries_per_response, summary_envelope_min_bytes);

    for (0..count) |i| {
        const service_id = try read_service_id(reader);
        const summary_tag = try reader.read_u16();
        const summary_len = try reader.read_u16();
        if (summary_len > max_summary_bytes) return error.OversizedPayload;
        const summary_bytes = try reader.read_bytes(summary_len);
        const envelope = SummaryEnvelope{
            .service_id = service_id,
            .summary_tag = summary_tag,
            .summary_bytes = summary_bytes,
        };
        try validate_summary_envelope(envelope);
        for (storage.summaries[0..i]) |earlier| {
            if (std.mem.eql(u8, earlier.service_id, envelope.service_id)) {
                return error.DuplicateService;
            }
        }
        storage.summaries[i] = envelope;
    }
    const summaries = storage.summaries[0..count];
    assert(summaries.len == count);
    assert(summaries.len <= max_summaries_per_response);
    return Services{
        .node_id = node_id,
        .expires_at_unix_secs = expires_at,
        .summaries = summaries,
    };
}

test {
    _ = @import("discovery_wire_test.zig");
}
