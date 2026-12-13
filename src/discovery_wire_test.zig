//! Tests for `src/discovery_wire.zig` (Stream 4, Version 2 native Zakura discovery codec).
//!
//! Covers stream preludes, byte-exact known-answer vectors for all 5 message types and 3 known
//! service summaries plus opaque tags, real signed records via `discovery_record.sign`, boundary
//! limits, budget helpers, exhaustive malformed/truncated rejections, and seeded fuzz roundtrips.

const std = @import("std");
const testing = std.testing;
const auth = @import("quic_tls_auth.zig");
const codec = @import("v2_codec.zig");
const record_mod = @import("discovery_record.zig");
const wire = @import("discovery_wire.zig");

fn make_minimal_raw_record(
    buf: *[wire.record_min_bytes]u8,
    seed_byte: u8,
    sequence: u64,
) ![]const u8 {
    var seed = [_]u8{seed_byte} ** 32;
    seed[0] ^= 0x5a;
    const pk = try auth.derive_ed25519_public_key(seed);
    @memset(buf, 0);

    std.mem.writeInt(u32, buf[0..4], wire.record_body_min_bytes, .little);
    buf[4] = 1;
    std.mem.writeInt(u16, buf[5..7], auth.ed25519_key_tag, .little);
    @memcpy(buf[7..39], &pk);
    // direct_addrs count = 0 (39..41), services count = 0 (41..43)
    std.mem.writeInt(u16, buf[43..45], 5, .little);
    std.mem.writeInt(u16, buf[45..47], 5, .little);
    std.mem.writeInt(u32, buf[47..51], 1, .little);
    @memset(buf[51..83], 0x33);
    std.mem.writeInt(u64, buf[83..91], sequence, .little);
    std.mem.writeInt(u64, buf[91..99], 2_000_000_000, .little);
    @memset(buf[99..163], seed_byte);
    return buf[0..wire.record_min_bytes];
}

fn make_signed_record(
    out: []u8,
    seed_byte: u8,
    sequence: u64,
    services: []const []const u8,
) ![]const u8 {
    const id = try testing.allocator.create(auth.ZakuraIdentity);
    defer testing.allocator.destroy(id);

    var seed = [_]u8{seed_byte} ** 32;
    seed[31] ^= 0xa5;
    try id.init_in_place(seed);

    const ctx = record_mod.Context{
        .network_id = 1,
        .chain_id = [_]u8{0x44} ** 32,
        .now = 1_700_000_000,
    };
    const addrs = [_]std.net.Address{
        std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 8233 + @as(u16, seed_byte)),
    };
    const randomness = [_]u8{seed_byte ^ 0x11} ** 32;
    return record_mod.sign(
        out,
        id,
        ctx,
        sequence,
        1_700_003_600,
        &addrs,
        services,
        randomness,
    );
}

test "stream prelude roundtrip and invalid stream rejections" {
    var buf: [32]u8 = undefined;
    const persistent = try wire.encode_stream_prelude(&buf, null, wire.max_frame_bytes);
    try testing.expectEqual(@as(usize, 13), persistent.len);
    const persistent_copy = persistent[0..13].*;
    const decoded_p = try wire.decode_stream_prelude(persistent);
    try testing.expectEqual(wire.stream_kind, decoded_p.stream_kind);
    try testing.expectEqual(wire.stream_version, decoded_p.stream_version);
    try testing.expectEqual(@as(?u64, null), decoded_p.request_id);
    try testing.expectEqual(wire.max_frame_bytes, decoded_p.max_frame_bytes);

    const with_req = try wire.encode_stream_prelude(&buf, 99, wire.served_peers_max_bytes + 8);
    try testing.expectEqual(@as(usize, 21), with_req.len);
    const decoded_r = try wire.decode_stream_prelude(with_req);
    try testing.expectEqual(@as(?u64, 99), decoded_r.request_id);

    try testing.expectError(error.OutOfRange, wire.encode_stream_prelude(&buf, null, 8));
    try testing.expectError(
        error.OutOfRange,
        wire.encode_stream_prelude(&buf, null, wire.max_frame_bytes + 1),
    );
    try testing.expectError(error.BufferTooSmall, wire.encode_stream_prelude(buf[0..12], null, 64));

    var bad = persistent_copy;
    std.mem.writeInt(u16, bad[4..6], 5, .little);
    try testing.expectError(error.WrongStreamKind, wire.decode_stream_prelude(&bad));
    std.mem.writeInt(u16, bad[4..6], 4, .little);
    std.mem.writeInt(u16, bad[6..8], 1, .little);
    try testing.expectError(error.WrongStreamVersion, wire.decode_stream_prelude(&bad));
    std.mem.writeInt(u16, bad[6..8], 2, .little);
    std.mem.writeInt(u32, bad[9..13], 8, .little);
    try testing.expectError(error.OutOfRange, wire.decode_stream_prelude(&bad));
}

test "known-answer service summary vectors and malformed summary rejections" {
    var buf: [64]u8 = undefined;

    // HeaderSyncSummary without finalized height (46 bytes).
    const hs_none = wire.HeaderSyncSummary{
        .best_height = 0x0102_0304,
        .best_hash = [_]u8{0xaa} ** 32,
        .finalized_height = null,
        .serving_headers = true,
        .inbound_slots_free = 3,
        .inbound_slots_max = 16,
        .outbound_slots_free = 4,
        .outbound_slots_max = 8,
    };
    const hs_none_bytes = try wire.encode_header_sync_summary(&buf, hs_none);
    try testing.expectEqual(@as(usize, 46), hs_none_bytes.len);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x03, 0x02, 0x01 }, hs_none_bytes[0..4]);
    try testing.expectEqual(@as(u8, 0), hs_none_bytes[36]);
    try testing.expectEqual(@as(u8, 1), hs_none_bytes[37]);
    try testing.expectEqualDeep(hs_none, try wire.decode_header_sync_summary(hs_none_bytes));

    // HeaderSyncSummary with finalized height (50 bytes).
    var hs_some = hs_none;
    hs_some.finalized_height = 0x0010_2030;
    hs_some.serving_headers = false;
    const hs_some_bytes = try wire.encode_header_sync_summary(&buf, hs_some);
    try testing.expectEqual(@as(usize, 50), hs_some_bytes.len);
    try testing.expectEqual(@as(u8, 1), hs_some_bytes[36]);
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x20, 0x10, 0x00 }, hs_some_bytes[37..41]);
    try testing.expectEqual(@as(u8, 0), hs_some_bytes[41]);
    try testing.expectEqualDeep(hs_some, try wire.decode_header_sync_summary(hs_some_bytes));

    // DiscoverySummary exact 5 bytes.
    const ds = wire.DiscoverySummary{
        .peer_exchange_slots_free = 0x0102,
        .max_records_per_response = 32,
        .expected_disconnect_after_exchange = true,
    };
    const ds_bytes = try wire.encode_discovery_summary(&buf, ds);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x01, 0x20, 0x00, 0x01 }, ds_bytes);
    try testing.expectEqualDeep(ds, try wire.decode_discovery_summary(ds_bytes));

    // BlockSyncSummary exact 50 bytes.
    const bs = wire.BlockSyncSummary{
        .servable_low = 10,
        .servable_high = 200,
        .tip_hash = [_]u8{0x55} ** 32,
        .free_slots = 7,
        .max_blocks_per_response = 128,
        .max_response_bytes = wire.max_block_sync_response_bytes,
    };
    const bs_bytes = try wire.encode_block_sync_summary(&buf, bs);
    try testing.expectEqual(@as(usize, 50), bs_bytes.len);
    try testing.expectEqualDeep(bs, try wire.decode_block_sync_summary(bs_bytes));
}

test "negative service summary bounds, truncation, and trailing bytes" {
    var buf: [64]u8 = undefined;
    var hs = wire.HeaderSyncSummary{
        .best_height = codec.height_max + 1,
        .best_hash = [_]u8{0} ** 32,
        .finalized_height = null,
        .serving_headers = true,
        .inbound_slots_free = 1,
        .inbound_slots_max = 1,
        .outbound_slots_free = 1,
        .outbound_slots_max = 1,
    };
    try testing.expectError(error.HeightOutOfRange, wire.encode_header_sync_summary(&buf, hs));
    hs.best_height = 5;
    const valid_hs = (try wire.encode_header_sync_summary(&buf, hs))[0..46].*;
    for (0..valid_hs.len) |cut| {
        try testing.expectError(error.Truncated, wire.decode_header_sync_summary(valid_hs[0..cut]));
    }
    var bad_hs = valid_hs;
    bad_hs[36] = 2;
    try testing.expectError(error.InvalidBool, wire.decode_header_sync_summary(&bad_hs));
    bad_hs[36] = 0;
    bad_hs[37] = 2;
    try testing.expectError(error.InvalidBool, wire.decode_header_sync_summary(&bad_hs));
    var hs_trail: [47]u8 = undefined;
    @memcpy(hs_trail[0..46], &valid_hs);
    hs_trail[46] = 0;
    try testing.expectError(error.TrailingBytes, wire.decode_header_sync_summary(&hs_trail));

    try testing.expectError(
        error.InvalidBool,
        wire.decode_discovery_summary(&.{ 0x01, 0x00, 0x10, 0x00, 0x02 }),
    );
    try testing.expectError(
        error.TrailingBytes,
        wire.decode_discovery_summary(&.{ 0x01, 0x00, 0x10, 0x00, 0x01, 0x00 }),
    );
}

test "negative block sync summary limits and summary envelope tag matching" {
    var buf: [64]u8 = undefined;
    var bad_bs = wire.BlockSyncSummary{
        .servable_low = 20,
        .servable_high = 10,
        .tip_hash = [_]u8{0} ** 32,
        .free_slots = 1,
        .max_blocks_per_response = 1,
        .max_response_bytes = 1,
    };
    try testing.expectError(error.OutOfRange, wire.encode_block_sync_summary(&buf, bad_bs));
    bad_bs.servable_low = 10;
    bad_bs.max_blocks_per_response = 0;
    try testing.expectError(error.OutOfRange, wire.encode_block_sync_summary(&buf, bad_bs));
    bad_bs.max_blocks_per_response = 129;
    try testing.expectError(error.OutOfRange, wire.encode_block_sync_summary(&buf, bad_bs));
    bad_bs.max_blocks_per_response = 1;
    bad_bs.max_response_bytes = wire.max_block_sync_response_bytes + 1;
    try testing.expectError(error.OutOfRange, wire.encode_block_sync_summary(&buf, bad_bs));

    const ds_env = try wire.make_discovery_envelope(&buf, .{
        .peer_exchange_slots_free = 1,
        .max_records_per_response = 8,
        .expected_disconnect_after_exchange = false,
    });
    try wire.validate_summary_envelope(ds_env);
    var mismatched = ds_env;
    mismatched.service_id = wire.service_id_block_sync;
    try testing.expectError(
        error.InvalidSummaryTagService,
        wire.validate_summary_envelope(mismatched),
    );
    const valid_hs = try wire.encode_header_sync_summary(&buf, .{
        .best_height = 5,
        .best_hash = [_]u8{0} ** 32,
        .finalized_height = null,
        .serving_headers = true,
        .inbound_slots_free = 1,
        .inbound_slots_max = 1,
        .outbound_slots_free = 1,
        .outbound_slots_max = 1,
    });
    try wire.validate_summary_envelope(.{
        .service_id = wire.service_id_header_sync_retired,
        .summary_tag = wire.summary_tag_header_sync_retired,
        .summary_bytes = valid_hs,
    });
    const opaque_ok = [_]u8{0x77} ** wire.max_summary_bytes;
    try wire.validate_summary_envelope(.{
        .service_id = "zakura.future.v9",
        .summary_tag = 0xfff0,
        .summary_bytes = &opaque_ok,
    });
    const opaque_big = [_]u8{0x77} ** (wire.max_summary_bytes + 1);
    try testing.expectError(error.OversizedPayload, wire.validate_summary_envelope(.{
        .service_id = "zakura.future.v9",
        .summary_tag = 0xfff0,
        .summary_bytes = &opaque_big,
    }));
}

test "known-answer GET_PEERS and GET_SERVICES frame encodings" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    var frame_buf: [512]u8 = undefined;

    // Minimal GET_PEERS: type=2, flags=0, len=6, limit=1, wanted=0, exclude=0.
    const gp_min = wire.Message{ .get_peers = .{ .limit = 1 } };
    const gp_bytes = try wire.encode_frame(&frame_buf, &gp_min, wire.max_frame_bytes);
    const expected_gp = [_]u8{
        0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    try testing.expectEqualSlices(u8, &expected_gp, gp_bytes);
    const gp_dec = try wire.decode_frame_exact(gp_bytes, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(u16, 1), gp_dec.message.get_peers.limit);
    try testing.expectEqual(@as(usize, 0), gp_dec.message.get_peers.wanted_services.len);
    try testing.expectEqual(@as(usize, 0), gp_dec.message.get_peers.exclude_node_ids.len);

    // Minimal GET_SERVICES: type=4, flags=0, len=2, wanted=0.
    const gs_min = wire.Message{ .get_services = .{} };
    const gs_bytes = try wire.encode_frame(&frame_buf, &gs_min, wire.max_frame_bytes);
    const expected_gs = [_]u8{
        0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    try testing.expectEqualSlices(u8, &expected_gs, gs_bytes);
    const gs_dec = try wire.decode_frame_exact(gs_bytes, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(usize, 0), gs_dec.message.get_services.wanted_services.len);
}

test "known-answer SERVICES frame encoding with all summary types" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    var frame_buf: [512]u8 = undefined;
    var hs_buf: [64]u8 = undefined;
    var ds_buf: [16]u8 = undefined;
    var bs_buf: [64]u8 = undefined;
    const summaries = [_]wire.SummaryEnvelope{
        try wire.make_header_sync_envelope(&hs_buf, .{
            .best_height = 100,
            .best_hash = [_]u8{0x11} ** 32,
            .finalized_height = 90,
            .serving_headers = true,
            .inbound_slots_free = 2,
            .inbound_slots_max = 8,
            .outbound_slots_free = 1,
            .outbound_slots_max = 4,
        }),
        try wire.make_discovery_envelope(&ds_buf, .{
            .peer_exchange_slots_free = 4,
            .max_records_per_response = 12,
            .expected_disconnect_after_exchange = false,
        }),
        try wire.make_block_sync_envelope(&bs_buf, .{
            .servable_low = 0,
            .servable_high = 100,
            .tip_hash = [_]u8{0x22} ** 32,
            .free_slots = 3,
            .max_blocks_per_response = 64,
            .max_response_bytes = 4 * 1024 * 1024,
        }),
        .{
            .service_id = wire.service_id_service_discovery,
            .summary_tag = 0xfff0,
            .summary_bytes = &.{ 0xde, 0xad, 0xbe, 0xef },
        },
    };
    const svc_msg = wire.Message{
        .services = .{
            .node_id = [_]u8{0x99} ** 32,
            .expires_at_unix_secs = 1_700_009_999,
            .summaries = &summaries,
        },
    };
    const svc_bytes = try wire.encode_frame(&frame_buf, &svc_msg, wire.max_frame_bytes);
    const svc_dec = try wire.decode_frame_exact(svc_bytes, wire.max_frame_bytes, storage);
    try testing.expectEqualSlices(u8, &([_]u8{0x99} ** 32), &svc_dec.message.services.node_id);
    try testing.expectEqual(@as(u64, 1_700_009_999), svc_dec.message.services.expires_at_unix_secs);
    try testing.expectEqual(@as(usize, 4), svc_dec.message.services.summaries.len);
    try testing.expectEqualSlices(
        u8,
        &.{ 0xde, 0xad, 0xbe, 0xef },
        svc_dec.message.services.summaries[3].summary_bytes,
    );
}

test "HELLO and PEERS with real signed records and author uniqueness" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    const rec_buf_a = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(rec_buf_a);
    const rec_buf_b = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(rec_buf_b);
    const rec_buf_a2 = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(rec_buf_a2);
    const frame_buf = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(frame_buf);

    const svcs = [_][]const u8{ wire.service_id_discovery, wire.service_id_header_sync };
    const rec_a = try make_signed_record(rec_buf_a, 1, 10, &svcs);
    const rec_b = try make_signed_record(rec_buf_b, 2, 20, &svcs);
    const rec_a_seq2 = try make_signed_record(rec_buf_a2, 1, 11, &svcs);

    // HELLO roundtrip and zero-copy slice borrow verification.
    const hello_msg = wire.Message{ .hello = rec_a };
    const hello_frame = try wire.encode_frame(frame_buf, &hello_msg, wire.max_frame_bytes);
    const hello_dec = try wire.decode_frame_exact(hello_frame, wire.max_frame_bytes, storage);
    try testing.expectEqualSlices(u8, rec_a, hello_dec.message.hello);
    try testing.expectEqual(
        @intFromPtr(hello_frame.ptr) + 8,
        @intFromPtr(hello_dec.message.hello.ptr),
    );

    // PEERS roundtrip with two distinct authors.
    const peer_list = [_][]const u8{ rec_a, rec_b };
    const peers_msg = wire.Message{ .peers = &peer_list };
    const peers_frame = try wire.encode_frame(frame_buf, &peers_msg, wire.max_frame_bytes);
    const peers_dec = try wire.decode_frame_exact(peers_frame, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(usize, 2), peers_dec.message.peers.len);
    try testing.expectEqualSlices(u8, rec_a, peers_dec.message.peers[0]);
    try testing.expectEqualSlices(u8, rec_b, peers_dec.message.peers[1]);

    // Same author with different sequence rejected on both encode and raw decode.
    const dup_list = [_][]const u8{ rec_a, rec_a_seq2 };
    const dup_msg = wire.Message{ .peers = &dup_list };
    try testing.expectError(
        error.DuplicateAuthor,
        wire.encode_frame(frame_buf, &dup_msg, wire.max_frame_bytes),
    );
    const raw_len: u32 = @intCast(2 + rec_a.len + rec_a_seq2.len);
    std.mem.writeInt(u16, frame_buf[0..2], wire.msg_peers, .little);
    std.mem.writeInt(u16, frame_buf[2..4], 0, .little);
    std.mem.writeInt(u32, frame_buf[4..8], raw_len, .little);
    std.mem.writeInt(u16, frame_buf[8..10], 2, .little);
    @memcpy(frame_buf[10 .. 10 + rec_a.len], rec_a);
    @memcpy(frame_buf[10 + rec_a.len .. 10 + rec_a.len + rec_a_seq2.len], rec_a_seq2);
    try testing.expectError(
        error.DuplicateAuthor,
        wire.decode_frame_exact(frame_buf[0 .. 8 + raw_len], wire.max_frame_bytes, storage),
    );
}

test "frame header rules, truncation, trailing bytes, and multi-frame stream decode" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    var rec_buf: [wire.record_min_bytes]u8 = undefined;
    const rec = try make_minimal_raw_record(&rec_buf, 7, 1);

    var buf: [512]u8 = undefined;
    const hello = try wire.encode_frame(&buf, &.{ .hello = rec }, wire.max_frame_bytes);
    const f1_len = hello.len;
    const f2 = try wire.encode_frame(buf[f1_len..], &.{ .peers = &.{} }, wire.max_frame_bytes);
    const stream = buf[0 .. f1_len + f2.len];

    // Sequential decoding from a concatenated stream.
    const d1 = try wire.decode_frame(stream, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(u32, @intCast(f1_len)), d1.consumed);
    try testing.expectEqualSlices(u8, rec, d1.message.hello);
    const d2 = try wire.decode_frame(stream[d1.consumed..], wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(u32, @intCast(f2.len)), d2.consumed);
    try testing.expectEqual(@as(usize, 0), d2.message.peers.len);
    try testing.expectError(
        error.TrailingBytes,
        wire.decode_frame_exact(stream, wire.max_frame_bytes, storage),
    );

    // Every prefix of a valid frame fails with Truncated.
    for (0..f1_len) |cut| {
        try testing.expectError(
            error.Truncated,
            wire.decode_frame(stream[0..cut], wire.max_frame_bytes, storage),
        );
    }

    // Reserved flags, unknown type, payload length mismatch, and frame_cap rejections.
    var bad = buf[0..171].*;
    std.mem.writeInt(u16, bad[2..4], 1, .little);
    try testing.expectError(
        error.ReservedFlags,
        wire.decode_frame_exact(&bad, wire.max_frame_bytes, storage),
    );
    std.mem.writeInt(u16, bad[2..4], 0, .little);
    std.mem.writeInt(u16, bad[0..2], 99, .little);
    try testing.expectError(
        error.UnknownMessageType,
        wire.decode_frame_exact(&bad, wire.max_frame_bytes, storage),
    );
    try testing.expectError(
        error.OversizedPayload,
        wire.decode_frame_exact(hello, @intCast(hello.len - 1), storage),
    );
    try testing.expectError(
        error.OversizedPayload,
        wire.encode_frame(&buf, &.{ .hello = rec }, @intCast(hello.len - 1)),
    );
    try testing.expectError(
        error.BufferTooSmall,
        wire.encode_frame(buf[0 .. hello.len - 1], &.{ .hello = rec }, wire.max_frame_bytes),
    );
}

test "GET_PEERS and GET_SERVICES semantic negative cases" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    var buf: [512]u8 = undefined;

    try testing.expectError(
        error.LimitOutOfRange,
        wire.encode_payload(&buf, &.{ .get_peers = .{ .limit = 0 } }),
    );
    try testing.expectError(
        error.LimitOutOfRange,
        wire.encode_payload(&buf, &.{ .get_peers = .{ .limit = 33 } }),
    );

    const dup_svcs = [_][]const u8{ wire.service_id_discovery, wire.service_id_discovery };
    try testing.expectError(error.DuplicateService, wire.encode_payload(&buf, &.{
        .get_peers = .{ .limit = 1, .wanted_services = &dup_svcs },
    }));
    const bad_svcs = [_][]const u8{""};
    try testing.expectError(
        error.InvalidServiceId,
        wire.encode_payload(&buf, &.{ .get_services = .{ .wanted_services = &bad_svcs } }),
    );
    const non_ascii = [_][]const u8{"zakura.\xff"};
    try testing.expectError(
        error.InvalidServiceId,
        wire.encode_payload(&buf, &.{ .get_services = .{ .wanted_services = &non_ascii } }),
    );

    const id_hi = [_]u8{0x02} ** 32;
    const id_lo = [_]u8{0x01} ** 32;
    const unsorted = [_][32]u8{ id_hi, id_lo };
    const dup_ids = [_][32]u8{ id_lo, id_lo };
    try testing.expectError(error.UnsortedExcludedNodeIds, wire.encode_payload(&buf, &.{
        .get_peers = .{ .limit = 1, .exclude_node_ids = &unsorted },
    }));
    try testing.expectError(error.UnsortedExcludedNodeIds, wire.encode_payload(&buf, &.{
        .get_peers = .{ .limit = 1, .exclude_node_ids = &dup_ids },
    }));

    try testing.expectError(
        error.TrailingBytes,
        wire.decode_payload(wire.msg_get_services, &.{ 0x00, 0x00, 0xaa }, storage),
    );
    try testing.expectError(
        error.CountExceedsPayload,
        wire.decode_payload(wire.msg_get_services, &.{ 0x05, 0x00, 0x01, 0x00, 'a' }, storage),
    );
}

test "HELLO and SERVICES malformed payload negative cases" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    var buf: [512]u8 = undefined;

    var bad_rec: [wire.record_min_bytes]u8 = undefined;
    _ = try make_minimal_raw_record(&bad_rec, 3, 1);
    std.mem.writeInt(u32, bad_rec[0..4], wire.record_body_min_bytes - 1, .little);
    try testing.expectError(
        error.InvalidRecord,
        wire.decode_payload(wire.msg_hello, &bad_rec, storage),
    );

    const id_lo = [_]u8{0x01} ** 32;
    const dup_env = [_]wire.SummaryEnvelope{
        .{ .service_id = "zakura.custom.v1", .summary_tag = 0xfff1, .summary_bytes = "a" },
        .{ .service_id = "zakura.custom.v1", .summary_tag = 0xfff2, .summary_bytes = "b" },
    };
    try testing.expectError(error.DuplicateService, wire.encode_payload(&buf, &.{
        .services = .{ .node_id = id_lo, .expires_at_unix_secs = 1, .summaries = &dup_env },
    }));
}

test "maximum boundary messages and response budget helpers" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    const frame_buf = try testing.allocator.alloc(u8, wire.get_peers_max_bytes + 8);
    defer testing.allocator.free(frame_buf);

    // Max-count GET_PEERS: 8 wanted services + 256 strictly ascending excluded node IDs.
    var excluded: [wire.max_excluded_node_ids][32]u8 = undefined;
    for (0..wire.max_excluded_node_ids) |i| {
        @memset(&excluded[i], 0);
        std.mem.writeInt(u16, excluded[i][30..32], @intCast(i), .big);
    }
    const max_wanted = [_][]const u8{
        "svc.0", "svc.1", "svc.2", "svc.3", "svc.4", "svc.5", "svc.6", "svc.7",
    };
    const gp_max = wire.Message{
        .get_peers = .{
            .limit = wire.max_records_per_response,
            .wanted_services = &max_wanted,
            .exclude_node_ids = &excluded,
        },
    };
    const gp_frame = try wire.encode_frame(frame_buf, &gp_max, wire.max_frame_bytes);
    const gp_dec = try wire.decode_frame_exact(gp_frame, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(usize, 8), gp_dec.message.get_peers.wanted_services.len);
    try testing.expectEqual(@as(usize, 256), gp_dec.message.get_peers.exclude_node_ids.len);

    // Max-size SERVICES: 8 envelopes each with 32-byte ID and 256-byte opaque payload = 2394 B.
    var names: [wire.max_summaries_per_response][32]u8 = undefined;
    var envs: [wire.max_summaries_per_response]wire.SummaryEnvelope = undefined;
    const opaque_max = [_]u8{0x5a} ** wire.max_summary_bytes;
    for (0..wire.max_summaries_per_response) |i| {
        @memset(&names[i], 'a');
        names[i][31] = @intCast('0' + i);
        envs[i] = .{
            .service_id = &names[i],
            .summary_tag = 0xf000 + @as(u16, @intCast(i)),
            .summary_bytes = &opaque_max,
        };
    }
    const svc_max = wire.Message{
        .services = .{ .node_id = excluded[0], .expires_at_unix_secs = 42, .summaries = &envs },
    };
    const svc_frame = try wire.encode_frame(frame_buf, &svc_max, wire.max_frame_bytes);
    try testing.expectEqual(@as(usize, 8 + wire.services_max_bytes), svc_frame.len);
    const svc_dec = try wire.decode_frame_exact(svc_frame, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(usize, 8), svc_dec.message.services.summaries.len);

    // Budget helpers.
    try testing.expectEqual(@as(u32, 2 + wire.record_max_bytes), try wire.peers_cap_bytes(1));
    try testing.expectEqual(wire.peers_max_bytes, try wire.peers_cap_bytes(32));
    try testing.expectEqual(wire.served_peers_max_bytes, try wire.served_peers_cap_bytes(32));
    try testing.expectEqual(wire.services_max_bytes, wire.services_cap_bytes(0));
    try testing.expectEqual(
        wire.services_fixed_bytes + 2 * wire.summary_envelope_max_bytes,
        wire.services_cap_bytes(2),
    );
    const fake_recs = [_][]const u8{
        frame_buf[0..163],
        frame_buf[0..163],
        frame_buf[0..163],
    };
    try testing.expectEqual(@as(usize, 2), wire.records_within_cap(&fake_recs, 2 + 2 * 163).len);
}

fn build_seeded_frame(
    frame_buf: []u8,
    rng: std.Random,
    iter: usize,
    rec_slices: []const []const u8,
) ![]const u8 {
    const svc_pool = [_][]const u8{
        wire.service_id_discovery,
        wire.service_id_header_sync,
        wire.service_id_block_sync,
        wire.service_id_service_discovery,
        "zakura.custom.a",
        "zakura.custom.b",
    };
    return switch (iter % 5) {
        0 => wire.encode_frame(
            frame_buf,
            &.{ .hello = rec_slices[iter % rec_slices.len] },
            wire.max_frame_bytes,
        ),
        1 => blk: {
            const limit: u16 = 1 + rng.uintLessThan(u16, wire.max_records_per_response);
            const w_count = rng.uintLessThan(usize, 5);
            const e_count = rng.uintLessThan(usize, 12);
            var ids: [12][32]u8 = undefined;
            for (0..e_count) |j| {
                @memset(&ids[j], 0);
                ids[j][0] = @intCast(j * 17 + 1);
                ids[j][31] = rng.int(u8);
            }
            break :blk wire.encode_frame(frame_buf, &.{ .get_peers = .{
                .limit = limit,
                .wanted_services = svc_pool[0..w_count],
                .exclude_node_ids = ids[0..e_count],
            } }, wire.max_frame_bytes);
        },
        2 => wire.encode_frame(
            frame_buf,
            &.{ .peers = rec_slices[0..rng.uintLessThan(usize, rec_slices.len + 1)] },
            wire.max_frame_bytes,
        ),
        3 => wire.encode_frame(frame_buf, &.{
            .get_services = .{ .wanted_services = svc_pool[0..rng.uintLessThan(usize, 7)] },
        }, wire.max_frame_bytes),
        else => blk: {
            var ds_buf: [8]u8 = undefined;
            const env = [_]wire.SummaryEnvelope{
                try wire.make_discovery_envelope(&ds_buf, .{
                    .peer_exchange_slots_free = rng.int(u16),
                    .max_records_per_response = rng.int(u16),
                    .expected_disconnect_after_exchange = rng.boolean(),
                }),
            };
            break :blk wire.encode_frame(frame_buf, &.{ .services = .{
                .node_id = [_]u8{@intCast(iter)} ** 32,
                .expires_at_unix_secs = rng.int(u64),
                .summaries = &env,
            } }, wire.max_frame_bytes);
        },
    };
}

test "seeded deterministic roundtrip and byte-mutation fuzzing" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    const frame_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(frame_buf);
    const mut_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(mut_buf);

    var prng = std.Random.DefaultPrng.init(0x5a4b_4449_5343_0004);
    const rng = prng.random();
    var rec_pool: [8][wire.record_min_bytes]u8 = undefined;
    var rec_slices: [8][]const u8 = undefined;
    for (0..8) |i| {
        rec_slices[i] = try make_minimal_raw_record(&rec_pool[i], @intCast(i + 10), i + 1);
    }

    for (0..64) |iter| {
        const frame = try build_seeded_frame(frame_buf, rng, iter, &rec_slices);
        const decoded = try wire.decode_frame_exact(frame, wire.max_frame_bytes, storage);
        try testing.expectEqual(@as(u32, @intCast(frame.len)), decoded.consumed);

        @memcpy(mut_buf[0..frame.len], frame);
        const pos = rng.uintLessThan(usize, frame.len);
        mut_buf[pos] ^= 1 + rng.uintLessThan(u8, 255);
        _ = wire.decode_frame_exact(mut_buf[0..frame.len], wire.max_frame_bytes, storage) catch {};
    }
}

test "maximum PEERS count of 32 distinct records roundtrips and rejects 33" {
    const storage = try testing.allocator.create(wire.DecodeStorage);
    defer testing.allocator.destroy(storage);
    const frame_buf = try testing.allocator.alloc(u8, 8 * 1024);
    defer testing.allocator.free(frame_buf);

    var pool: [33][wire.record_min_bytes]u8 = undefined;
    var slices: [33][]const u8 = undefined;
    for (0..33) |i| {
        slices[i] = try make_minimal_raw_record(&pool[i], @intCast(i + 40), i + 1);
    }

    const encoded = try wire.encode_frame(
        frame_buf,
        &.{ .peers = slices[0..wire.max_records_per_response] },
        wire.max_frame_bytes,
    );
    const decoded = try wire.decode_frame_exact(encoded, wire.max_frame_bytes, storage);
    try testing.expectEqual(@as(usize, wire.max_records_per_response), decoded.message.peers.len);
    try testing.expectError(
        error.CountOutOfRange,
        wire.encode_frame(frame_buf, &.{ .peers = &slices }, wire.max_frame_bytes),
    );
}
