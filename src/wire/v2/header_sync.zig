//! Zakura P2P v2 Stream 5, Version 9 header-sync wire codec.
//!
//! Supports both Mainnet/Testnet (1,487-byte headers) and Regtest (177-byte headers) layouts
//! for `Status`, `SubscribeHeaders`, `Headers`, and `HeadersOutcome` with zero heap allocation.

const std = @import("std");
const assert = std.debug.assert;
const crypto = @import("../../crypto/root.zig");
const rules = @import("../../chain/root.zig").rules;
const codec = @import("codec.zig");

/// Stream kind, stream version, and capability bit for header sync v9.
pub const stream_kind: u16 = 5;
pub const stream_version: u16 = 9;
pub const capability: u64 = 1 << 10;

/// Frame `message_type` values for Stream 5, Version 9.
pub const msg_status: u16 = 1;
pub const msg_subscribe_headers: u16 = 2;
pub const msg_headers: u16 = 3;
pub const msg_headers_outcome: u16 = 4;

/// Fixed serialized block header sizes by network profile.
pub const header_prefix_bytes: u32 = 140;
pub const common_solution_bytes: u32 = 1_344;
pub const regtest_solution_bytes: u32 = 36;
pub const common_header_bytes: u32 = 1_487;
pub const regtest_header_bytes: u32 = 177;

/// Canonical depth-32 empty Orchard / Ironwood note commitment tree root (Spec 04 §4.1).
pub const empty_orchard_root: [32]u8 = .{
    0xae, 0x29, 0x35, 0xf1, 0xdf, 0xd8, 0xa2, 0x4a,
    0xed, 0x7c, 0x70, 0xdf, 0x7d, 0xe3, 0xa6, 0x68,
    0xeb, 0x7a, 0x49, 0xb1, 0x31, 0x98, 0x80, 0xdd,
    0xe2, 0xbb, 0xd9, 0x03, 0x1a, 0xe5, 0xd8, 0x2f,
};
pub const empty_ironwood_root: [32]u8 = empty_orchard_root;

/// Protocol bounds for Stream 5, Version 9.
pub const max_message_bytes: u32 = 2 * 1024 * 1024;
pub const frame_cap: u32 = max_message_bytes + codec.frame_header_bytes;
pub const default_range: u32 = 1_000;
pub const max_range: u32 = 4_000;
pub const max_push_credit_headers: u32 = 4_000;
pub const max_push_credit_bytes: u32 = 8 * 1024 * 1024;
pub const max_subscriptions: u16 = 1;
pub const max_locator_hashes: u32 = 13;
pub const known_tree_aux_schema_mask: u32 = 1;
pub const body_size_bytes: u32 = 4;
pub const tree_aux_v1_bytes: u32 = 4 + 32 + 32 + 32 + 8 + 8 + 8 + 32;

pub const status_payload_bytes: u32 = 122;
pub const subscribe_min_bytes: u32 = 107;
pub const subscribe_max_bytes: u32 = subscribe_min_bytes + max_locator_hashes * 32;
pub const headers_fixed_bytes: u32 = 82;
pub const outcome_payload_bytes: u32 = 41;

/// Auxiliary tree-state schema selector carried in `SubscribeHeaders` and `Headers`.
pub const AuxSchema = enum(u8) {
    none = 0,
    v1 = 1,

    pub fn from_u8(value: u8) codec.CodecError!AuxSchema {
        return switch (value) {
            0 => .none,
            1 => .v1,
            else => error.OutOfRange,
        };
    }

    pub fn mask_bit(self: AuxSchema) u32 {
        return switch (self) {
            .none => 0,
            .v1 => 1,
        };
    }
};

/// Returns encoded byte size of one parallel `Headers` entry under `header_bytes` and `schema`.
pub fn entry_bytes(header_bytes: u32, schema: AuxSchema) u32 {
    assert(header_bytes == common_header_bytes or header_bytes == regtest_header_bytes);
    const aux: u32 = switch (schema) {
        .none => 0,
        .v1 => tree_aux_v1_bytes,
    };
    const total = header_bytes + body_size_bytes + aux;
    assert(total > header_bytes);
    return total;
}

/// Returns the byte length of a one-header `Headers` page under `header_bytes` and `schema`.
pub fn smallest_page(header_bytes: u32, schema: AuxSchema) u32 {
    const total = headers_fixed_bytes + entry_bytes(header_bytes, schema);
    assert(total > headers_fixed_bytes);
    assert(total <= max_message_bytes);
    return total;
}

/// Returns the largest legal `Headers` page under `header_bytes` across supported schemas.
pub fn largest_page(header_bytes: u32) u32 {
    const plain = largest_page_under(header_bytes, .none);
    const with_aux = largest_page_under(header_bytes, .v1);
    const max_len = @max(plain, with_aux);
    assert(max_len <= max_message_bytes);
    assert(max_len >= smallest_page(header_bytes, .none));
    return max_len;
}

fn largest_page_under(header_bytes: u32, schema: AuxSchema) u32 {
    const entry = entry_bytes(header_bytes, schema);
    const fitting = @divFloor(max_message_bytes - headers_fixed_bytes, entry);
    const count = @min(fitting, max_range);
    const total = headers_fixed_bytes + count * entry;
    assert(count >= 1);
    assert(total <= max_message_bytes);
    return total;
}

/// Message rules for Mainnet/Testnet (1,487-byte headers).
pub const common_rules = rules_for(common_header_bytes);

/// Message rules for Regtest (177-byte headers).
pub const regtest_rules = rules_for(regtest_header_bytes);

fn rules_for(comptime header_bytes: u32) [4]codec.MessageRule {
    return .{
        .{ .message_type = msg_status, .payload = codec.PayloadLen.exact(status_payload_bytes) },
        .{
            .message_type = msg_subscribe_headers,
            .payload = codec.PayloadLen.between(subscribe_min_bytes, subscribe_max_bytes),
        },
        .{
            .message_type = msg_headers,
            .payload = codec.PayloadLen.between(
                smallest_page(header_bytes, .none),
                largest_page(header_bytes),
            ),
        },
        .{
            .message_type = msg_headers_outcome,
            .payload = codec.PayloadLen.exact(outcome_payload_bytes),
        },
    };
}

comptime {
    assert(header_prefix_bytes + 3 + common_solution_bytes == common_header_bytes);
    assert(header_prefix_bytes + 1 + regtest_solution_bytes == regtest_header_bytes);
    assert(is_canonical_pallas_fp(&empty_orchard_root));
    assert(tree_aux_v1_bytes == 156);
    assert(status_payload_bytes == 4 + 32 + 4 + 32 + 32 + 4 + 4 + 2 + 4 + 4);
    assert(subscribe_min_bytes == 1 + 8 + 4 + 32 + 52 + 1 + 4 + 4 + 1);
    assert(subscribe_max_bytes == 523);
    assert(headers_fixed_bytes == 8 + 32 + 4 + 32 + 4 + 1 + 1);
    assert(outcome_payload_bytes == 8 + 32 + 1);
    assert(smallest_page(common_header_bytes, .none) == 1_573);
    assert(smallest_page(common_header_bytes, .v1) == 1_729);
    assert(largest_page(common_header_bytes) == 2_096_713);
    assert(smallest_page(regtest_header_bytes, .none) == 263);
    assert(largest_page(regtest_header_bytes) == 1_348_082);
}

/// Stream 5, Version 9 `Status` frontier and serving caps advertisement (122 bytes).
pub const Status = struct {
    work_anchor_height: u32,
    work_anchor_hash: [32]u8,
    selected_tip_height: u32,
    selected_tip_hash: [32]u8,
    suffix_cumulative_work: [32]u8,
    oldest_retained_height: u32,
    max_headers_per_response: u32,
    max_subscriptions: u16,
    max_message_bytes: u32,
    tree_aux_schema_mask: u32,
};

/// `SubscribeHeaders` operation discriminator.
pub const Operation = enum(u8) {
    open = 0,
    grant = 1,
    close = 2,

    pub fn from_u8(value: u8) codec.CodecError!Operation {
        return switch (value) {
            0 => .open,
            1 => .grant,
            2 => .close,
            else => error.OutOfRange,
        };
    }
};

/// Subscription cursor carrying height, hash, and cumulative consumed credit.
pub const Cursor = struct {
    height: u32,
    hash: [32]u8,
    headers: u64,
    bytes: u64,
};

/// `SubscribeHeaders` update (`locator_hashes` borrows payload bytes on decode).
pub const SubscribeHeaders = struct {
    operation: Operation,
    subscription_id: u64,
    update_sequence: u32,
    initial_target_tip_hash: [32]u8,
    acknowledged: Cursor,
    locator_hashes: []const [32]u8,
    added_credit_headers: u32,
    added_credit_bytes: u32,
    tree_aux_schema: AuxSchema,
};

/// Immutable 156-byte schema-1 auxiliary tree record.
pub const TreeAuxRecordV1 = struct {
    height: u32,
    sapling_root: [32]u8,
    orchard_root: [32]u8,
    ironwood_root: [32]u8,
    sapling_tx_count: u64,
    orchard_tx_count: u64,
    ironwood_tx_count: u64,
    auth_data_root: [32]u8,
};

/// Input view used to encode a `Headers` page without heap allocation.
pub const HeadersInput = struct {
    subscription_id: u64,
    initial_target_tip_hash: [32]u8,
    common_ancestor_height: u32,
    common_ancestor_hash: [32]u8,
    reaches_initial_target: bool,
    tree_aux_schema: AuxSchema,
    headers_bytes: []const u8,
    body_sizes: []const u32,
    tree_aux_records: []const TreeAuxRecordV1,
};

/// Zero-copy validated view of a decoded `Headers` page borrowing payload sections.
pub const HeadersPage = struct {
    subscription_id: u64,
    initial_target_tip_hash: [32]u8,
    common_ancestor_height: u32,
    common_ancestor_hash: [32]u8,
    count: u32,
    reaches_initial_target: bool,
    tree_aux_schema: AuxSchema,
    header_bytes: u32,
    headers_section: []const u8,
    body_sizes_section: []const u8,
    tree_aux_section: []const u8,

    pub fn header_at(self: HeadersPage, index: u32) []const u8 {
        assert(index < self.count);
        const start = index * self.header_bytes;
        const slice = self.headers_section[start .. start + self.header_bytes];
        assert(slice.len == self.header_bytes);
        return slice;
    }

    pub fn body_size_at(self: HeadersPage, index: u32) u32 {
        assert(index < self.count);
        const start = index * body_size_bytes;
        const raw = self.body_sizes_section[start .. start + 4][0..4];
        const size = std.mem.readInt(u32, raw, .little);
        assert(size <= codec.max_block_bytes);
        return size;
    }

    pub fn tree_aux_at(self: HeadersPage, index: u32) ?TreeAuxRecordV1 {
        assert(index < self.count);
        if (self.tree_aux_schema == .none) return null;
        const start = index * tree_aux_v1_bytes;
        const slice = self.tree_aux_section[start .. start + tree_aux_v1_bytes];
        assert(slice.len == tree_aux_v1_bytes);
        return read_tree_aux_unchecked(slice[0..tree_aux_v1_bytes]);
    }
};

/// Terminal outcome code for `HeadersOutcome`.
pub const OutcomeCode = enum(u8) {
    target_not_retained = 1,
    no_locator_intersection = 2,
    history_pruned = 3,
    target_not_selected = 5,
    subscription_superseded = 6,
    subscription_closed = 7,

    pub fn from_u8(value: u8) codec.CodecError!OutcomeCode {
        return switch (value) {
            1 => .target_not_retained,
            2 => .no_locator_intersection,
            3 => .history_pruned,
            5 => .target_not_selected,
            6 => .subscription_superseded,
            7 => .subscription_closed,
            else => error.OutOfRange,
        };
    }
};

/// Terminal `HeadersOutcome` payload (41 bytes).
pub const HeadersOutcome = struct {
    subscription_id: u64,
    initial_target_tip_hash: [32]u8,
    outcome: OutcomeCode,
};

/// Tagged union of decoded Stream 5, Version 9 messages.
pub const Message = union(enum) {
    status: Status,
    subscribe_headers: SubscribeHeaders,
    headers: HeadersPage,
    headers_outcome: HeadersOutcome,
};

/// Framed decode result for Stream 5, Version 9.
pub const DecodedFrame = struct {
    message: Message,
    consumed: u32,
};

/// Encodes a Stream 5 `Status` frame (8-byte header + 122-byte payload).
pub fn encode_status_frame(
    buffer: []u8,
    status: *const Status,
    header_bytes: u32,
) codec.CodecError![]const u8 {
    try validate_status(status, header_bytes);
    const total: u32 = codec.frame_header_bytes + status_payload_bytes;
    if (buffer.len < total) return error.BufferTooSmall;

    const p = buffer[codec.frame_header_bytes..total];
    std.mem.writeInt(u32, p[0..4], status.work_anchor_height, .little);
    @memcpy(p[4..36], &status.work_anchor_hash);
    std.mem.writeInt(u32, p[36..40], status.selected_tip_height, .little);
    @memcpy(p[40..72], &status.selected_tip_hash);
    @memcpy(p[72..104], &status.suffix_cumulative_work);
    std.mem.writeInt(u32, p[104..108], status.oldest_retained_height, .little);
    std.mem.writeInt(u32, p[108..112], status.max_headers_per_response, .little);
    std.mem.writeInt(u16, p[112..114], status.max_subscriptions, .little);
    std.mem.writeInt(u32, p[114..118], status.max_message_bytes, .little);
    std.mem.writeInt(u32, p[118..122], status.tree_aux_schema_mask, .little);
    assert(p.len == status_payload_bytes);
    assert(total == codec.frame_header_bytes + status_payload_bytes);
    return write_header(buffer, msg_status, status_payload_bytes);
}

/// Encodes a Stream 5 `SubscribeHeaders` frame under `header_bytes`.
pub fn encode_subscribe_frame(
    buffer: []u8,
    update: *const SubscribeHeaders,
    header_bytes: u32,
) codec.CodecError![]const u8 {
    try validate_subscribe(update, header_bytes);
    const loc_count: u32 = @intCast(update.locator_hashes.len);
    const payload_len: u32 = subscribe_min_bytes + loc_count * 32;
    const total: u32 = codec.frame_header_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;

    const p = buffer[codec.frame_header_bytes..total];
    p[0] = @intFromEnum(update.operation);
    std.mem.writeInt(u64, p[1..9], update.subscription_id, .little);
    std.mem.writeInt(u32, p[9..13], update.update_sequence, .little);
    @memcpy(p[13..45], &update.initial_target_tip_hash);
    std.mem.writeInt(u32, p[45..49], update.acknowledged.height, .little);
    @memcpy(p[49..81], &update.acknowledged.hash);
    std.mem.writeInt(u64, p[81..89], update.acknowledged.headers, .little);
    std.mem.writeInt(u64, p[89..97], update.acknowledged.bytes, .little);

    p[97] = @intCast(loc_count);
    const loc_end: u32 = 98 + loc_count * 32;
    if (loc_count > 0) {
        const loc_src = std.mem.sliceAsBytes(update.locator_hashes);
        assert(!codec.slices_overlap(p[98..loc_end], loc_src));
        @memcpy(p[98..loc_end], loc_src);
    }
    std.mem.writeInt(u32, p[loc_end .. loc_end + 4][0..4], update.added_credit_headers, .little);
    std.mem.writeInt(u32, p[loc_end + 4 .. loc_end + 8][0..4], update.added_credit_bytes, .little);
    p[loc_end + 8] = @intFromEnum(update.tree_aux_schema);
    assert(loc_end + 9 == payload_len);
    return write_header(buffer, msg_subscribe_headers, payload_len);
}

/// Encodes a Stream 5 `Headers` page frame from `input` under `header_bytes`.
pub fn encode_headers_frame(
    buffer: []u8,
    input: *const HeadersInput,
    header_bytes: u32,
) codec.CodecError![]const u8 {
    const count = try validate_headers_input(input, header_bytes);
    const entry_len = entry_bytes(header_bytes, input.tree_aux_schema);
    const payload_len: u32 = headers_fixed_bytes + count * entry_len;
    if (payload_len > largest_page(header_bytes)) return error.PayloadLength;
    const total: u32 = codec.frame_header_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;

    const p = buffer[codec.frame_header_bytes..total];
    std.mem.writeInt(u64, p[0..8], input.subscription_id, .little);
    @memcpy(p[8..40], &input.initial_target_tip_hash);
    std.mem.writeInt(u32, p[40..44], input.common_ancestor_height, .little);
    @memcpy(p[44..76], &input.common_ancestor_hash);
    std.mem.writeInt(u32, p[76..80], count, .little);
    p[80] = if (input.reaches_initial_target) 1 else 0;
    p[81] = @intFromEnum(input.tree_aux_schema);

    var off: u32 = headers_fixed_bytes;
    const hdr_len: u32 = count * header_bytes;
    assert(!codec.slices_overlap(p[off .. off + hdr_len], input.headers_bytes));
    @memcpy(p[off .. off + hdr_len], input.headers_bytes);
    off += hdr_len;

    for (input.body_sizes) |sz| {
        std.mem.writeInt(u32, p[off .. off + 4][0..4], sz, .little);
        off += 4;
    }
    if (input.tree_aux_schema == .v1) {
        for (input.tree_aux_records) |rec| {
            write_tree_aux(p[off .. off + tree_aux_v1_bytes][0..tree_aux_v1_bytes], &rec);
            off += tree_aux_v1_bytes;
        }
    }
    assert(off == payload_len);
    return write_header(buffer, msg_headers, payload_len);
}

/// Encodes a Stream 5 `HeadersOutcome` frame (8-byte header + 41-byte payload).
pub fn encode_outcome_frame(
    buffer: []u8,
    outcome: *const HeadersOutcome,
) codec.CodecError![]const u8 {
    if (outcome.subscription_id == 0) return error.OutOfRange;
    const total: u32 = codec.frame_header_bytes + outcome_payload_bytes;
    if (buffer.len < total) return error.BufferTooSmall;

    const p = buffer[codec.frame_header_bytes..total];
    std.mem.writeInt(u64, p[0..8], outcome.subscription_id, .little);
    @memcpy(p[8..40], &outcome.initial_target_tip_hash);
    p[40] = @intFromEnum(outcome.outcome);
    assert(p.len == outcome_payload_bytes);
    return write_header(buffer, msg_headers_outcome, outcome_payload_bytes);
}

/// Decodes one Stream 5, Version 9 frame under `header_bytes` (`1487` or `177`).
pub fn decode_frame(
    bytes: []const u8,
    header_bytes: u32,
    max_frame_bytes: u32,
) codec.CodecError!DecodedFrame {
    assert(header_bytes == common_header_bytes or header_bytes == regtest_header_bytes);
    const frame = try codec.decode_frame(bytes, max_frame_bytes);
    const active_rules: []const codec.MessageRule = if (header_bytes == regtest_header_bytes)
        &regtest_rules
    else
        &common_rules;
    _ = try codec.check_frame_rules(frame, active_rules);

    var reader = codec.BoundedReader.init(frame.payload);
    const message: Message = switch (frame.message_type) {
        msg_status => .{ .status = try decode_status(&reader, header_bytes) },
        msg_subscribe_headers => .{
            .subscribe_headers = try decode_subscribe(&reader, header_bytes),
        },
        msg_headers => .{ .headers = try decode_headers(&reader, header_bytes) },
        msg_headers_outcome => .{ .headers_outcome = try decode_outcome(&reader) },
        else => unreachable,
    };
    try reader.finish();
    assert(reader.remaining() == 0);
    return DecodedFrame{ .message = message, .consumed = frame.consumed };
}

fn write_header(buffer: []u8, message_type: u16, payload_len: u32) []const u8 {
    const total = codec.frame_header_bytes + payload_len;
    assert(buffer.len >= total);
    std.mem.writeInt(u16, buffer[0..2], message_type, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    assert(std.mem.readInt(u32, buffer[4..8], .little) == payload_len);
    return buffer[0..total];
}

fn validate_status(status: *const Status, header_bytes: u32) codec.CodecError!void {
    if (status.work_anchor_height > codec.height_max) return error.HeightOutOfRange;
    if (status.selected_tip_height > codec.height_max) return error.HeightOutOfRange;
    if (status.oldest_retained_height > codec.height_max) return error.HeightOutOfRange;
    if (status.work_anchor_height > status.selected_tip_height) return error.OutOfRange;
    if (status.oldest_retained_height > status.selected_tip_height) return error.OutOfRange;
    if (status.max_headers_per_response == 0 or status.max_headers_per_response > max_range) {
        return error.OutOfRange;
    }
    if (status.max_subscriptions != max_subscriptions) return error.OutOfRange;
    if ((status.tree_aux_schema_mask & ~known_tree_aux_schema_mask) != 0) return error.OutOfRange;

    const has_v1 = (status.tree_aux_schema_mask & AuxSchema.v1.mask_bit()) != 0;
    const largest_schema: AuxSchema = if (has_v1) .v1 else .none;
    const min_msg = smallest_page(header_bytes, largest_schema);
    if (status.max_message_bytes < min_msg or status.max_message_bytes > max_message_bytes) {
        return error.OutOfRange;
    }
    assert(status.max_subscriptions == 1);
    assert(status.max_message_bytes <= max_message_bytes);
}

fn validate_subscribe(update: *const SubscribeHeaders, header_bytes: u32) codec.CodecError!void {
    if (update.subscription_id == 0) return error.OutOfRange;
    if (update.acknowledged.height > codec.height_max) return error.HeightOutOfRange;
    if (update.locator_hashes.len > max_locator_hashes) return error.CountOutOfRange;
    if (update.added_credit_headers > max_push_credit_headers) return error.OutOfRange;
    if (update.added_credit_bytes > max_push_credit_bytes) return error.OutOfRange;

    switch (update.operation) {
        .open => try validate_open(update, header_bytes),
        .grant => {
            if (update.update_sequence == 0) return error.OutOfRange;
            if (update.locator_hashes.len != 0) return error.OutOfRange;
            if (update.added_credit_headers == 0 and
                update.added_credit_bytes < smallest_page(header_bytes, .none))
            {
                return error.OutOfRange;
            }
        },
        .close => {
            if (update.update_sequence == 0) return error.OutOfRange;
            if (update.locator_hashes.len != 0) return error.OutOfRange;
            if (update.added_credit_headers != 0 or update.added_credit_bytes != 0) {
                return error.OutOfRange;
            }
        },
    }
    assert(update.subscription_id != 0);
    assert(update.locator_hashes.len <= max_locator_hashes);
}

fn validate_open(update: *const SubscribeHeaders, header_bytes: u32) codec.CodecError!void {
    assert(update.operation == .open);
    if (update.update_sequence != 0) return error.OutOfRange;
    if (update.locator_hashes.len == 0) return error.CountOutOfRange;
    for (update.locator_hashes, 0..) |hash, i| {
        for (update.locator_hashes[0..i]) |prev| {
            if (std.mem.eql(u8, &hash, &prev)) return error.OutOfRange;
        }
    }
    if (!std.mem.eql(u8, &update.acknowledged.hash, &update.locator_hashes[0])) {
        return error.OutOfRange;
    }
    if (update.acknowledged.headers != 0 or update.acknowledged.bytes != 0) return error.OutOfRange;
    if (update.added_credit_headers == 0) return error.OutOfRange;
    if (update.added_credit_bytes < smallest_page(header_bytes, update.tree_aux_schema)) {
        return error.OutOfRange;
    }
    assert(update.locator_hashes.len >= 1);
}

fn validate_headers_input(input: *const HeadersInput, header_bytes: u32) codec.CodecError!u32 {
    if (input.subscription_id == 0) return error.OutOfRange;
    if (input.common_ancestor_height > codec.height_max) return error.HeightOutOfRange;
    const count_usize = input.body_sizes.len;
    if (count_usize == 0 or count_usize > max_range) return error.OutOfRange;
    const count: u32 = @intCast(count_usize);
    try check_page_heights(input.common_ancestor_height, count);
    if (input.headers_bytes.len != count * header_bytes) return error.PayloadLength;

    for (input.body_sizes) |sz| {
        if (sz > codec.max_block_bytes) return error.OutOfRange;
    }
    const expected_aux: usize = if (input.tree_aux_schema == .v1) count else 0;
    if (input.tree_aux_records.len != expected_aux) return error.OutOfRange;
    for (input.tree_aux_records) |rec| {
        if (rec.height > codec.height_max) return error.HeightOutOfRange;
    }
    assert(count >= 1);
    assert(count <= max_range);
    return count;
}

fn check_page_heights(parent_height: u32, count: u32) codec.CodecError!void {
    if (count == 0 or count > max_range) return error.OutOfRange;
    const last = std.math.add(u32, parent_height, count) catch return error.HeightOutOfRange;
    if (last > codec.height_max) return error.HeightOutOfRange;
    assert(count >= 1);
    assert(last <= codec.height_max);
}

fn decode_status(reader: *codec.BoundedReader, header_bytes: u32) codec.CodecError!Status {
    const status = Status{
        .work_anchor_height = try reader.read_height(),
        .work_anchor_hash = try reader.read_array(32),
        .selected_tip_height = try reader.read_height(),
        .selected_tip_hash = try reader.read_array(32),
        .suffix_cumulative_work = try reader.read_array(32),
        .oldest_retained_height = try reader.read_height(),
        .max_headers_per_response = try reader.read_u32(),
        .max_subscriptions = try reader.read_u16(),
        .max_message_bytes = try reader.read_u32(),
        .tree_aux_schema_mask = try reader.read_u32(),
    };
    try validate_status(&status, header_bytes);
    assert(reader.remaining() == 0);
    assert(status.max_subscriptions == 1);
    return status;
}

fn decode_subscribe(
    reader: *codec.BoundedReader,
    header_bytes: u32,
) codec.CodecError!SubscribeHeaders {
    const operation = try Operation.from_u8(try reader.read_u8());
    const subscription_id = try reader.read_u64();
    const update_sequence = try reader.read_u32();
    const initial_target_tip_hash = try reader.read_array(32);
    const acknowledged = Cursor{
        .height = try reader.read_height(),
        .hash = try reader.read_array(32),
        .headers = try reader.read_u64(),
        .bytes = try reader.read_u64(),
    };
    const count_u64 = try reader.read_compact_size();
    if (count_u64 > max_locator_hashes) return error.CountOutOfRange;
    const loc_count: u32 = @intCast(count_u64);
    const loc_raw = try reader.read_bytes(loc_count * 32);
    const locator_hashes = std.mem.bytesAsSlice([32]u8, loc_raw);
    const added_credit_headers = try reader.read_u32();
    const added_credit_bytes = try reader.read_u32();
    const tree_aux_schema = try AuxSchema.from_u8(try reader.read_u8());

    const update = SubscribeHeaders{
        .operation = operation,
        .subscription_id = subscription_id,
        .update_sequence = update_sequence,
        .initial_target_tip_hash = initial_target_tip_hash,
        .acknowledged = acknowledged,
        .locator_hashes = locator_hashes,
        .added_credit_headers = added_credit_headers,
        .added_credit_bytes = added_credit_bytes,
        .tree_aux_schema = tree_aux_schema,
    };
    try validate_subscribe(&update, header_bytes);
    assert(locator_hashes.len == loc_count);
    assert(reader.remaining() == 0);
    return update;
}

/// Validates all schema-1 `TreeAuxRecordV1` entries in `page` against `network`'s exact
/// NU5 / NU6.3 activation schedule (Spec 04 §4.1 `HSYNC_CLOSE_6`).
pub fn validate_tree_aux_for_network(
    page: *const HeadersPage,
    network: rules.Network,
) codec.CodecError!void {
    assert(page.count >= 1);
    assert(page.count <= max_range);
    if (page.tree_aux_schema == .none) return;
    for (0..page.count) |i| {
        const expected_h = page.common_ancestor_height + 1 + @as(u32, @intCast(i));
        const off = i * tree_aux_v1_bytes;
        const raw = page.tree_aux_section[off .. off + tree_aux_v1_bytes][0..tree_aux_v1_bytes];
        const h = std.mem.readInt(u32, raw[0..4], .little);
        if (h != expected_h) return error.OutOfRange;
        const ep = rules.epoch(network, expected_h);
        try check_tree_aux_defaults(raw, ep.at_least(.nu5), ep.at_least(.nu6_3));
    }
}

/// Returns whether `bytes` is a canonical little-endian Jubjub base field element (`< q_J`).
pub fn is_canonical_jubjub_fq(bytes: *const [32]u8) bool {
    const val = std.mem.readInt(u256, bytes, .little);
    comptime assert(crypto.jubjub.fq_modulus > 0);
    assert(bytes.len == 32);
    return val < crypto.jubjub.fq_modulus;
}

/// Returns whether `bytes` is a canonical little-endian Pallas base field element (`< q_P`).
pub fn is_canonical_pallas_fp(bytes: *const [32]u8) bool {
    const val = std.mem.readInt(u256, bytes, .little);
    comptime assert(crypto.pallas.fp_modulus > 0);
    assert(bytes.len == 32);
    return val < crypto.pallas.fp_modulus;
}

fn validate_wire_header(raw: []const u8, header_bytes: u32) codec.CodecError!void {
    assert(raw.len == header_bytes);
    assert(header_bytes == common_header_bytes or header_bytes == regtest_header_bytes);
    const version = std.mem.readInt(u32, raw[0..4], .little);
    if ((version & 0x8000_0000) != 0 or version < 4) return error.OutOfRange;
    var sol_reader = codec.BoundedReader.init(raw[header_prefix_bytes..]);
    const sol_len = try sol_reader.read_compact_size();
    const expected_sol: u64 = if (header_bytes == regtest_header_bytes)
        regtest_solution_bytes
    else
        common_solution_bytes;
    if (sol_len != expected_sol or sol_reader.remaining() != expected_sol) {
        return error.OutOfRange;
    }
}

fn check_tree_aux_defaults(
    raw: *const [tree_aux_v1_bytes]u8,
    nu5_active: bool,
    nu6_3_active: bool,
) codec.CodecError!void {
    assert(raw.len == tree_aux_v1_bytes);
    assert(!nu6_3_active or nu5_active);
    const zero_hash = [_]u8{0} ** 32;
    if (!nu5_active) {
        if (!std.mem.eql(u8, raw[36..68], &empty_orchard_root)) return error.OutOfRange;
        if (std.mem.readInt(u64, raw[108..116], .little) != 0) return error.OutOfRange;
        if (!std.mem.eql(u8, raw[124..156], &zero_hash)) return error.OutOfRange;
    }
    if (!nu6_3_active) {
        if (!std.mem.eql(u8, raw[68..100], &empty_ironwood_root)) return error.OutOfRange;
        if (std.mem.readInt(u64, raw[116..124], .little) != 0) return error.OutOfRange;
    }
}

fn validate_tree_aux_decode(
    raw: *const [tree_aux_v1_bytes]u8,
    expected_height: u32,
    header_bytes: u32,
) codec.CodecError!void {
    assert(expected_height <= codec.height_max);
    assert(header_bytes == common_header_bytes or header_bytes == regtest_header_bytes);
    const h = std.mem.readInt(u32, raw[0..4], .little);
    if (h > codec.height_max) return error.HeightOutOfRange;
    if (h != expected_height) return error.OutOfRange;
    if (!is_canonical_jubjub_fq(raw[4..36])) return error.OutOfRange;
    if (!is_canonical_pallas_fp(raw[36..68])) return error.OutOfRange;
    if (!is_canonical_pallas_fp(raw[68..100])) return error.OutOfRange;

    const nu5_active = if (header_bytes == regtest_header_bytes)
        false
    else
        rules.epoch(.mainnet, h).at_least(.nu5) or rules.epoch(.testnet, h).at_least(.nu5);
    const nu6_3_active = if (header_bytes == regtest_header_bytes)
        false
    else
        rules.epoch(.mainnet, h).at_least(.nu6_3) or rules.epoch(.testnet, h).at_least(.nu6_3);
    try check_tree_aux_defaults(raw, nu5_active, nu6_3_active);
}

fn decode_headers(reader: *codec.BoundedReader, header_bytes: u32) codec.CodecError!HeadersPage {
    const subscription_id = try reader.read_u64();
    if (subscription_id == 0) return error.OutOfRange;
    const initial_target_tip_hash = try reader.read_array(32);
    const common_ancestor_height = try reader.read_height();
    const common_ancestor_hash = try reader.read_array(32);
    const count = try reader.read_u32();
    const reaches_initial_target = try reader.read_bool();
    const tree_aux_schema = try AuxSchema.from_u8(try reader.read_u8());

    try check_page_heights(common_ancestor_height, count);
    const sections = reader.take_remaining();
    const expected_bytes: u64 = @as(u64, count) * entry_bytes(header_bytes, tree_aux_schema);
    if (sections.len != expected_bytes) return error.PayloadLength;

    const hdr_end = count * header_bytes;
    const sizes_end = hdr_end + count * body_size_bytes;
    const headers_section = sections[0..hdr_end];
    const body_sizes_section = sections[hdr_end..sizes_end];
    const tree_aux_section = sections[sizes_end..];

    for (0..count) |i| {
        const hdr_off = i * header_bytes;
        try validate_wire_header(headers_section[hdr_off .. hdr_off + header_bytes], header_bytes);
        const sz = std.mem.readInt(u32, body_sizes_section[i * 4 .. i * 4 + 4][0..4], .little);
        if (sz > codec.max_block_bytes) return error.OutOfRange;
    }
    if (tree_aux_schema == .v1) {
        for (0..count) |i| {
            const off = i * tree_aux_v1_bytes;
            const rec = tree_aux_section[off .. off + tree_aux_v1_bytes][0..tree_aux_v1_bytes];
            const expected_h = common_ancestor_height + 1 + @as(u32, @intCast(i));
            try validate_tree_aux_decode(rec, expected_h, header_bytes);
        }
    }
    assert(headers_section.len == count * header_bytes);
    assert(body_sizes_section.len == count * body_size_bytes);
    return HeadersPage{
        .subscription_id = subscription_id,
        .initial_target_tip_hash = initial_target_tip_hash,
        .common_ancestor_height = common_ancestor_height,
        .common_ancestor_hash = common_ancestor_hash,
        .count = count,
        .reaches_initial_target = reaches_initial_target,
        .tree_aux_schema = tree_aux_schema,
        .header_bytes = header_bytes,
        .headers_section = headers_section,
        .body_sizes_section = body_sizes_section,
        .tree_aux_section = tree_aux_section,
    };
}

fn decode_outcome(reader: *codec.BoundedReader) codec.CodecError!HeadersOutcome {
    const subscription_id = try reader.read_u64();
    if (subscription_id == 0) return error.OutOfRange;
    const initial_target_tip_hash = try reader.read_array(32);
    const outcome = try OutcomeCode.from_u8(try reader.read_u8());
    assert(subscription_id != 0);
    assert(reader.remaining() == 0);
    return HeadersOutcome{
        .subscription_id = subscription_id,
        .initial_target_tip_hash = initial_target_tip_hash,
        .outcome = outcome,
    };
}

fn write_tree_aux(target: *[tree_aux_v1_bytes]u8, rec: *const TreeAuxRecordV1) void {
    assert(rec.height <= codec.height_max);
    std.mem.writeInt(u32, target[0..4], rec.height, .little);
    @memcpy(target[4..36], &rec.sapling_root);
    @memcpy(target[36..68], &rec.orchard_root);
    @memcpy(target[68..100], &rec.ironwood_root);
    std.mem.writeInt(u64, target[100..108], rec.sapling_tx_count, .little);
    std.mem.writeInt(u64, target[108..116], rec.orchard_tx_count, .little);
    std.mem.writeInt(u64, target[116..124], rec.ironwood_tx_count, .little);
    @memcpy(target[124..156], &rec.auth_data_root);
    assert(std.mem.readInt(u32, target[0..4], .little) == rec.height);
}

fn read_tree_aux_unchecked(bytes: *const [tree_aux_v1_bytes]u8) TreeAuxRecordV1 {
    const height = std.mem.readInt(u32, bytes[0..4], .little);
    assert(height <= codec.height_max);
    assert(bytes.len == 156);
    return TreeAuxRecordV1{
        .height = height,
        .sapling_root = bytes[4..36].*,
        .orchard_root = bytes[36..68].*,
        .ironwood_root = bytes[68..100].*,
        .sapling_tx_count = std.mem.readInt(u64, bytes[100..108], .little),
        .orchard_tx_count = std.mem.readInt(u64, bytes[108..116], .little),
        .ironwood_tx_count = std.mem.readInt(u64, bytes[116..124], .little),
        .auth_data_root = bytes[124..156].*,
    };
}

const testing = std.testing;

test "header sync status, subscribe open/grant/close, and outcome round-trips" {
    var buf: [1024]u8 = undefined;
    const status = Status{
        .work_anchor_height = 100,
        .work_anchor_hash = [_]u8{0x11} ** 32,
        .selected_tip_height = 500,
        .selected_tip_hash = [_]u8{0x22} ** 32,
        .suffix_cumulative_work = [_]u8{0x33} ** 32,
        .oldest_retained_height = 50,
        .max_headers_per_response = default_range,
        .max_subscriptions = max_subscriptions,
        .max_message_bytes = max_message_bytes,
        .tree_aux_schema_mask = known_tree_aux_schema_mask,
    };
    const st_frame = try encode_status_frame(&buf, &status, common_header_bytes);
    try testing.expectEqual(@as(usize, 8 + 122), st_frame.len);
    const st_dec = try decode_frame(st_frame, common_header_bytes, frame_cap);
    try testing.expectEqualDeep(status, st_dec.message.status);

    // Open subscription with 2 unique locators.
    const locators = [_][32]u8{ [_]u8{0xaa} ** 32, [_]u8{0xbb} ** 32 };
    const open = SubscribeHeaders{
        .operation = .open,
        .subscription_id = 7,
        .update_sequence = 0,
        .initial_target_tip_hash = [_]u8{0x22} ** 32,
        .acknowledged = .{ .height = 100, .hash = locators[0], .headers = 0, .bytes = 0 },
        .locator_hashes = &locators,
        .added_credit_headers = 10,
        .added_credit_bytes = smallest_page(common_header_bytes, .v1),
        .tree_aux_schema = .v1,
    };
    const open_frame = try encode_subscribe_frame(&buf, &open, common_header_bytes);
    try testing.expectEqual(@as(usize, 8 + 107 + 64), open_frame.len);
    const open_dec = try decode_frame(open_frame, common_header_bytes, frame_cap);
    const dec_sub = open_dec.message.subscribe_headers;
    try testing.expectEqual(open.subscription_id, dec_sub.subscription_id);
    try testing.expectEqualSlices([32]u8, &locators, dec_sub.locator_hashes);

    // Grant update.
    const ack_cursor = Cursor{
        .height = 110,
        .hash = [_]u8{0xcc} ** 32,
        .headers = 10,
        .bytes = 20_000,
    };
    const grant = SubscribeHeaders{
        .operation = .grant,
        .subscription_id = 7,
        .update_sequence = 1,
        .initial_target_tip_hash = [_]u8{0x22} ** 32,
        .acknowledged = ack_cursor,
        .locator_hashes = &.{},
        .added_credit_headers = 10,
        .added_credit_bytes = 20_000,
        .tree_aux_schema = .none,
    };
    const grant_frame = try encode_subscribe_frame(&buf, &grant, common_header_bytes);
    try testing.expectEqual(@as(usize, 8 + 107), grant_frame.len);
    _ = try decode_frame(grant_frame, common_header_bytes, frame_cap);
}

test "header sync known-answer outcome round-trip" {
    var buf: [64]u8 = undefined;
    const outcome = HeadersOutcome{
        .subscription_id = 7,
        .initial_target_tip_hash = [_]u8{0x22} ** 32,
        .outcome = .subscription_closed,
    };
    const out_frame = try encode_outcome_frame(&buf, &outcome);
    try testing.expectEqual(@as(usize, 49), out_frame.len);
    try testing.expectEqual(@as(u8, 7), out_frame[48]);
    const out_dec = try decode_frame(out_frame, common_header_bytes, frame_cap);
    try testing.expectEqualDeep(outcome, out_dec.message.headers_outcome);
}

test "header sync headers page with real mainnet headers and schema-1 tree aux records" {
    const h0 = @embedFile("../../testdata/mainnet/main-0.bin")[0..common_header_bytes];
    const h1 = @embedFile("../../testdata/mainnet/main-1.bin")[0..common_header_bytes];
    var headers_concat: [2 * common_header_bytes]u8 = undefined;
    @memcpy(headers_concat[0..common_header_bytes], h0);
    @memcpy(headers_concat[common_header_bytes..], h1);

    const sizes = [_]u32{ 1_692, 1_617 };
    const aux = [_]TreeAuxRecordV1{
        .{
            .height = 1,
            .sapling_root = [_]u8{0x01} ** 32,
            .orchard_root = empty_orchard_root,
            .ironwood_root = empty_ironwood_root,
            .sapling_tx_count = 0,
            .orchard_tx_count = 0,
            .ironwood_tx_count = 0,
            .auth_data_root = [_]u8{0x00} ** 32,
        },
        .{
            .height = 2,
            .sapling_root = [_]u8{0x04} ** 32,
            .orchard_root = empty_orchard_root,
            .ironwood_root = empty_ironwood_root,
            .sapling_tx_count = 1,
            .orchard_tx_count = 0,
            .ironwood_tx_count = 0,
            .auth_data_root = [_]u8{0x00} ** 32,
        },
    };

    const input = HeadersInput{
        .subscription_id = 99,
        .initial_target_tip_hash = [_]u8{0xee} ** 32,
        .common_ancestor_height = 0,
        .common_ancestor_hash = [_]u8{0x00} ** 32,
        .reaches_initial_target = true,
        .tree_aux_schema = .v1,
        .headers_bytes = &headers_concat,
        .body_sizes = &sizes,
        .tree_aux_records = &aux,
    };

    var buf: [4096]u8 = undefined;
    const frame_bytes = try encode_headers_frame(&buf, &input, common_header_bytes);
    const expected_payload: usize = headers_fixed_bytes + 2 * entry_bytes(common_header_bytes, .v1);
    try testing.expectEqual(8 + expected_payload, frame_bytes.len);

    const decoded = try decode_frame(frame_bytes, common_header_bytes, frame_cap);
    const page = decoded.message.headers;
    try testing.expectEqual(@as(u32, 2), page.count);
    try testing.expectEqualSlices(u8, h0, page.header_at(0));
    try testing.expectEqualSlices(u8, h1, page.header_at(1));
    try testing.expectEqual(@as(u32, 1_692), page.body_size_at(0));
    try testing.expectEqual(@as(u32, 1_617), page.body_size_at(1));
    try testing.expectEqualDeep(aux[0], page.tree_aux_at(0).?);
    try testing.expectEqualDeep(aux[1], page.tree_aux_at(1).?);
}

test "header sync rejects invalid outcomes, duplicate locators, and bad credits" {
    var buf: [512]u8 = undefined;

    // Outcome code 4 is unassigned in v9 and zero subscription_id is illegal.
    const valid_out = try encode_outcome_frame(&buf, &HeadersOutcome{
        .subscription_id = 1,
        .initial_target_tip_hash = [_]u8{0x11} ** 32,
        .outcome = .target_not_retained,
    });
    var bad_out = valid_out[0..49].*;
    bad_out[48] = 4;
    try testing.expectError(
        error.OutOfRange,
        decode_frame(&bad_out, common_header_bytes, frame_cap),
    );
    bad_out[48] = 1;
    std.mem.writeInt(u64, bad_out[8..16], 0, .little);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(&bad_out, common_header_bytes, frame_cap),
    );

    // Duplicate locator hashes in Open and nonzero credit in Close fail closed.
    const dup_locators = [_][32]u8{ [_]u8{0xaa} ** 32, [_]u8{0xaa} ** 32 };
    const dup_open = SubscribeHeaders{
        .operation = .open,
        .subscription_id = 1,
        .update_sequence = 0,
        .initial_target_tip_hash = [_]u8{0xbb} ** 32,
        .acknowledged = .{ .height = 0, .hash = dup_locators[0], .headers = 0, .bytes = 0 },
        .locator_hashes = &dup_locators,
        .added_credit_headers = 1,
        .added_credit_bytes = smallest_page(common_header_bytes, .none),
        .tree_aux_schema = .none,
    };
    try testing.expectError(
        error.OutOfRange,
        encode_subscribe_frame(&buf, &dup_open, common_header_bytes),
    );

    const bad_close = SubscribeHeaders{
        .operation = .close,
        .subscription_id = 1,
        .update_sequence = 2,
        .initial_target_tip_hash = [_]u8{0xbb} ** 32,
        .acknowledged = .{ .height = 5, .hash = [_]u8{0xcc} ** 32, .headers = 5, .bytes = 10_000 },
        .locator_hashes = &.{},
        .added_credit_headers = 1,
        .added_credit_bytes = 0,
        .tree_aux_schema = .none,
    };
    try testing.expectError(
        error.OutOfRange,
        encode_subscribe_frame(&buf, &bad_close, common_header_bytes),
    );
}

test "header sync rejects malformed payload lengths, bad status caps, and body-size overflow" {
    var buf: [4096]u8 = undefined;

    // Status with max_message_bytes below one-header page fails closed.
    const bad_status = Status{
        .work_anchor_height = 0,
        .work_anchor_hash = [_]u8{0} ** 32,
        .selected_tip_height = 10,
        .selected_tip_hash = [_]u8{1} ** 32,
        .suffix_cumulative_work = [_]u8{2} ** 32,
        .oldest_retained_height = 0,
        .max_headers_per_response = 10,
        .max_subscriptions = 1,
        .max_message_bytes = smallest_page(regtest_header_bytes, .none) - 1,
        .tree_aux_schema_mask = 0,
    };
    try testing.expectError(
        error.OutOfRange,
        encode_status_frame(&buf, &bad_status, regtest_header_bytes),
    );

    // Status frame with wrong payload length (121 bytes instead of 122) fails PayloadLength.
    const short_status = [_]u8{0} ** (status_payload_bytes - 1);
    const bad_len_frame = try codec.encode_frame(&buf, msg_status, 0, &short_status, frame_cap);
    try testing.expectError(
        error.PayloadLength,
        decode_frame(bad_len_frame, common_header_bytes, frame_cap),
    );

    // Headers page with body_size > 2,000,000 or mismatched section count fails closed.
    var one_reg = [_]u8{0x44} ** regtest_header_bytes;
    std.mem.writeInt(u32, one_reg[0..4], 4, .little);
    one_reg[header_prefix_bytes] = regtest_solution_bytes;
    const valid_sizes = [_]u32{codec.max_block_bytes};
    const valid_page = try encode_headers_frame(&buf, &HeadersInput{
        .subscription_id = 3,
        .initial_target_tip_hash = [_]u8{0x11} ** 32,
        .common_ancestor_height = 1,
        .common_ancestor_hash = [_]u8{0x22} ** 32,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = &one_reg,
        .body_sizes = &valid_sizes,
        .tree_aux_records = &.{},
    }, regtest_header_bytes);
    var mut_page: [512]u8 = undefined;
    @memcpy(mut_page[0..valid_page.len], valid_page);
    const hint_off = codec.frame_header_bytes + headers_fixed_bytes + regtest_header_bytes;
    const bad_hint = codec.max_block_bytes + 1;
    std.mem.writeInt(u32, mut_page[hint_off .. hint_off + 4][0..4], bad_hint, .little);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(mut_page[0..valid_page.len], regtest_header_bytes, frame_cap),
    );

    // Claiming count=2 when only 1 entry's bytes exist fails PayloadLength.
    std.mem.writeInt(u32, mut_page[hint_off .. hint_off + 4][0..4], 100, .little);
    std.mem.writeInt(u32, mut_page[codec.frame_header_bytes + 76 ..][0..4], 2, .little);
    try testing.expectError(
        error.PayloadLength,
        decode_frame(mut_page[0..valid_page.len], regtest_header_bytes, frame_cap),
    );
}

test "header sync S1 rejects bad version, solution size, aux roots, and pre-NU5/NU6.3" {
    var buf: [4096]u8 = undefined;
    var hdr = [_]u8{0} ** regtest_header_bytes;
    std.mem.writeInt(u32, hdr[0..4], 4, .little);
    hdr[header_prefix_bytes] = regtest_solution_bytes;
    const sizes = [_]u32{200};
    var aux = [_]TreeAuxRecordV1{.{
        .height = 11,
        .sapling_root = [_]u8{0x01} ** 32,
        .orchard_root = empty_orchard_root,
        .ironwood_root = empty_ironwood_root,
        .sapling_tx_count = 0,
        .orchard_tx_count = 0,
        .ironwood_tx_count = 0,
        .auth_data_root = [_]u8{0} ** 32,
    }};
    const base_in = HeadersInput{
        .subscription_id = 5,
        .initial_target_tip_hash = [_]u8{0xaa} ** 32,
        .common_ancestor_height = 10,
        .common_ancestor_hash = [_]u8{0xbb} ** 32,
        .reaches_initial_target = false,
        .tree_aux_schema = .v1,
        .headers_bytes = &hdr,
        .body_sizes = &sizes,
        .tree_aux_records = &aux,
    };
    const ok_f = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    _ = try decode_frame(ok_f, regtest_header_bytes, frame_cap);

    // Header version < 4 and bit 31 set must fail decode.
    std.mem.writeInt(u32, hdr[0..4], 3, .little);
    const bad_v3 = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_v3, regtest_header_bytes, frame_cap),
    );
    std.mem.writeInt(u32, hdr[0..4], 0x8000_0004, .little);
    const bad_v31 = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_v31, regtest_header_bytes, frame_cap),
    );

    // Wrong Equihash solution CompactSize must fail decode.
    std.mem.writeInt(u32, hdr[0..4], 4, .little);
    hdr[header_prefix_bytes] = 35;
    const bad_sol = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_sol, regtest_header_bytes, frame_cap),
    );
    hdr[header_prefix_bytes] = regtest_solution_bytes;

    // Record height mismatch must fail decode.
    aux[0].height = 10;
    const bad_h = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_h, regtest_header_bytes, frame_cap),
    );
    aux[0].height = 11;

    // Non-canonical Jubjub sapling_root (== fq_modulus) must fail decode.
    std.mem.writeInt(u256, &aux[0].sapling_root, crypto.jubjub.fq_modulus, .little);
    const bad_sap = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_sap, regtest_header_bytes, frame_cap),
    );
    aux[0].sapling_root = [_]u8{0x01} ** 32;

    // Non-canonical Pallas orchard_root (== fp_modulus) must fail decode.
    std.mem.writeInt(u256, &aux[0].orchard_root, crypto.pallas.fp_modulus, .little);
    const bad_orc_nc = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_orc_nc, regtest_header_bytes, frame_cap),
    );
    aux[0].orchard_root = empty_orchard_root;

    // Pre-NU5 non-empty orchard_root, nonzero orchard_tx_count, or nonzero auth_data_root fail.
    aux[0].orchard_root = [_]u8{0x02} ** 32;
    const bad_pre_orc = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_pre_orc, regtest_header_bytes, frame_cap),
    );
    aux[0].orchard_root = empty_orchard_root;
    aux[0].orchard_tx_count = 1;
    const bad_pre_ocnt = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_pre_ocnt, regtest_header_bytes, frame_cap),
    );
    aux[0].orchard_tx_count = 0;
    aux[0].auth_data_root = [_]u8{0x09} ** 32;
    const bad_pre_auth = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_pre_auth, regtest_header_bytes, frame_cap),
    );
    aux[0].auth_data_root = [_]u8{0} ** 32;

    // Pre-NU6.3 non-empty ironwood_root or nonzero ironwood_tx_count fail.
    aux[0].ironwood_root = [_]u8{0x03} ** 32;
    const bad_pre_iw = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_pre_iw, regtest_header_bytes, frame_cap),
    );
    aux[0].ironwood_root = empty_ironwood_root;
    aux[0].ironwood_tx_count = 1;
    const bad_pre_iwcnt = try encode_headers_frame(&buf, &base_in, regtest_header_bytes);
    try testing.expectError(
        error.OutOfRange,
        decode_frame(bad_pre_iwcnt, regtest_header_bytes, frame_cap),
    );

    // Post-NU5 on Mainnet (1_687_104) passes decode and Mainnet check, but fails Testnet check!
    var main_hdr = [_]u8{0} ** common_header_bytes;
    std.mem.writeInt(u32, main_hdr[0..4], 4, .little);
    main_hdr[header_prefix_bytes] = 0xfd;
    std.mem.writeInt(
        u16,
        main_hdr[header_prefix_bytes + 1 ..][0..2],
        common_solution_bytes,
        .little,
    );
    const nu5_aux = [_]TreeAuxRecordV1{.{
        .height = 1_687_104,
        .sapling_root = [_]u8{0x01} ** 32,
        .orchard_root = [_]u8{0x02} ** 32,
        .ironwood_root = empty_ironwood_root,
        .sapling_tx_count = 1,
        .orchard_tx_count = 2,
        .ironwood_tx_count = 0,
        .auth_data_root = [_]u8{0x07} ** 32,
    }};
    const nu5_f = try encode_headers_frame(&buf, &.{
        .subscription_id = 6,
        .initial_target_tip_hash = [_]u8{0xcc} ** 32,
        .common_ancestor_height = 1_687_103,
        .common_ancestor_hash = [_]u8{0xdd} ** 32,
        .reaches_initial_target = false,
        .tree_aux_schema = .v1,
        .headers_bytes = &main_hdr,
        .body_sizes = &sizes,
        .tree_aux_records = &nu5_aux,
    }, common_header_bytes);
    const nu5_dec = try decode_frame(nu5_f, common_header_bytes, frame_cap);
    try validate_tree_aux_for_network(&nu5_dec.message.headers, .mainnet);
    try testing.expectError(
        error.OutOfRange,
        validate_tree_aux_for_network(&nu5_dec.message.headers, .testnet),
    );
}
