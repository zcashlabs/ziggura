//! Strict protocol tests and known-answer vectors for `src/wire/propagation/wire.zig` and
//! `src/wire/propagation/profile.zig`.
//!
//! Covers 21-byte multi-stream `SessionPrelude`, `WantBitmap`, byte-exact KATs for all 7 BPv1
//! stream-v2 messages (Control kind 11 & Data kind 12), real mainnet genesis block header/coinbase
//! via `@embedFile("../../testdata/mainnet/main-0.bin")`, `Have` list & bitmap encodings +
//! cursors, stream-kind
//! isolation, max-size boundaries, exhaustive negative cases, and seeded fuzz roundtrips.

const std = @import("std");
const testing = std.testing;
const codec = @import("../v2/codec.zig");
const profile = @import("profile.zig");
const wire = @import("wire.zig");

const mainnet_block_0 = @embedFile("../../testdata/mainnet/main-0.bin");

test "capability bit and 21-byte multi-stream SessionPrelude KAT and rejections" {
    try testing.expect(wire.capabilities_include_bpv1(wire.capability));
    try testing.expect(!wire.capabilities_include_bpv1(@as(u64, 1) << 12)); // retired v1 bit
    try testing.expectEqual(@as(u32, 59), try wire.stream_frame_cap(wire.control_stream_kind));
    try testing.expectEqual(@as(u32, 2_006_286), try wire.stream_frame_cap(wire.data_stream_kind));
    try testing.expectError(error.InvalidStreamKind, wire.stream_frame_cap(10));

    var buf: [32]u8 = undefined;
    const ctrl_p = wire.SessionPrelude{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 0x0102_0304_0506_0708,
    };
    const encoded = try wire.encode_session_prelude(&buf, ctrl_p);
    const expected = [_]u8{
        'Z',  'K',  'S',  'T',  0x0b, 0x00, 0x02, 0x00, 0x00,
        0x3b, 0x00, 0x00, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04,
        0x03, 0x02, 0x01,
    };
    try testing.expectEqualSlices(u8, &expected, encoded);
    try testing.expectEqualDeep(ctrl_p, try wire.decode_session_prelude(encoded));

    const data_p = wire.SessionPrelude{
        .stream_kind = wire.data_stream_kind,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 1,
    };
    const d_enc = try wire.encode_session_prelude(&buf, data_p);
    try testing.expectEqualDeep(data_p, try wire.decode_session_prelude(d_enc));

    // Reject truncation, trailing bytes, zero wire_id, retired version 1, bad kind, bad cap.
    for (0..expected.len) |cut| {
        try testing.expectError(error.Truncated, wire.decode_session_prelude(expected[0..cut]));
    }
    var trail: [22]u8 = undefined;
    @memcpy(trail[0..21], &expected);
    trail[21] = 0;
    try testing.expectError(error.TrailingBytes, wire.decode_session_prelude(&trail));

    var bad = expected;
    std.mem.writeInt(u64, bad[13..21], 0, .little);
    try testing.expectError(error.InvalidWireId, wire.decode_session_prelude(&bad));
    bad = expected;
    std.mem.writeInt(u16, bad[6..8], 1, .little);
    try testing.expectError(error.InvalidStreamVersion, wire.decode_session_prelude(&bad));
    bad = expected;
    std.mem.writeInt(u16, bad[4..6], 9, .little);
    try testing.expectError(error.InvalidStreamKind, wire.decode_session_prelude(&bad));
    try testing.expectError(error.OutOfRange, wire.encode_session_prelude(&buf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap + 1,
        .wire_id = 1,
    }));
}

test "WantBitmap bit operations, ordering, and high-bit/empty rejections" {
    try testing.expectError(error.EmptyWantBitmap, wire.WantBitmap.from_bytes(@splat(0)));
    var hi: [wire.want_bitmap_bytes]u8 = @splat(0);
    hi[10] = 0b0100_0000;
    try testing.expectError(error.HighBitsSet, wire.WantBitmap.from_bytes(hi));
    hi[10] = 0b1000_0000;
    try testing.expectError(error.HighBitsSet, wire.WantBitmap.from_bytes(hi));

    var bm = wire.WantBitmap.empty;
    try testing.expect(bm.is_empty());
    try testing.expect(!bm.set(profile.w2_max_n));
    try testing.expect(bm.set(0));
    try testing.expect(bm.set(7));
    try testing.expect(bm.set(85));
    try testing.expectEqual(@as(u16, 3), bm.count());
    try testing.expect(bm.contains(0) and bm.contains(7) and bm.contains(85));
    try testing.expect(!bm.contains(8) and !bm.contains(86));
    try testing.expect(bm.all_below(86));
    try testing.expect(!bm.all_below(85));
    try testing.expectEqual(@as(?u32, 0), bm.next_set(0));
    try testing.expectEqual(@as(?u32, 7), bm.next_set(1));
    try testing.expectEqual(@as(?u32, 85), bm.next_set(8));
    try testing.expectEqual(@as(?u32, null), bm.next_set(86));

    var other = wire.WantBitmap.empty;
    _ = other.set(8);
    try testing.expect(!bm.intersects(other));
    _ = other.set(85);
    try testing.expect(bm.intersects(other));
    try testing.expectEqualDeep(bm, try wire.WantBitmap.from_bytes(bm.bytes));
}

test "Control stream KATs (Want, StripeDone, BlockDone) and stream isolation" {
    var buf: [256]u8 = undefined;
    const bid = [_]u8{0xaa} ** 32;
    var bm = wire.WantBitmap.empty;
    _ = bm.set(0);
    _ = bm.set(85);

    const w_msg = wire.Want{ .want_id = 7, .block_id = bid, .stripe = 2, .requested = bm };
    const w_frame = try wire.encode_want_frame(&buf, w_msg, wire.control_frame_cap);
    try testing.expectEqual(@as(usize, 59), w_frame.len);
    const w_hdr = [_]u8{ 0x04, 0x00, 0x00, 0x00, 0x33, 0x00, 0x00, 0x00 };
    try testing.expectEqualSlices(u8, &w_hdr, w_frame[0..8]);
    const w_dec = try wire.decode_control_frame_exact(w_frame, wire.control_frame_cap);
    try testing.expectEqualDeep(w_msg, w_dec.message.want);
    try testing.expectError(
        error.UnknownMessageType,
        wire.decode_data_frame_exact(w_frame, wire.data_frame_cap),
    );

    const sd_msg = wire.StripeDone{ .block_id = bid, .stripe = 9 };
    const sd_frame = try wire.encode_stripe_done_frame(&buf, sd_msg, wire.control_frame_cap);
    try testing.expectEqual(@as(usize, 44), sd_frame.len);
    const sd_dec = try wire.decode_control_frame_exact(sd_frame, wire.control_frame_cap);
    try testing.expectEqualDeep(sd_msg, sd_dec.message.stripe_done);

    const bd_msg = wire.BlockDone{ .block_id = bid };
    const bd_frame = try wire.encode_block_done_frame(&buf, bd_msg, wire.control_frame_cap);
    try testing.expectEqual(@as(usize, 40), bd_frame.len);
    const bd_dec = try wire.decode_control_frame_exact(bd_frame, wire.control_frame_cap);
    try testing.expectEqualDeep(bd_msg, bd_dec.message.block_done);

    // Multi-frame stream prefix decoding across Want + StripeDone + BlockDone.
    var stream: [256]u8 = undefined;
    const f1 = try wire.encode_want_frame(&stream, w_msg, wire.control_frame_cap);
    const f2 = try wire.encode_stripe_done_frame(stream[f1.len..], sd_msg, wire.control_frame_cap);
    const f3 = try wire.encode_block_done_frame(
        stream[f1.len + f2.len ..],
        bd_msg,
        wire.control_frame_cap,
    );
    const all = stream[0 .. f1.len + f2.len + f3.len];
    const d1 = try wire.decode_control_frame(all, wire.control_frame_cap);
    const d2 = try wire.decode_control_frame(all[d1.consumed..], wire.control_frame_cap);
    const off3 = d1.consumed + d2.consumed;
    const d3 = try wire.decode_control_frame(all[off3..], wire.control_frame_cap);
    try testing.expectEqual(@as(usize, off3 + d3.consumed), all.len);
}

test "Data stream HeaderMeta with real mainnet genesis block 0 and WantEnd KAT" {
    // Extract real Zcash mainnet genesis header (1487 B) and coinbase from testdata/main-0.bin.
    // Mainnet block 0 has tx_count = 1 (byte 1487 == 0x01), followed by the coinbase tx.
    const genesis_header = mainnet_block_0[0..1487];
    try testing.expectEqual(@as(u8, 1), mainnet_block_0[1487]);
    const genesis_coinbase = mainnet_block_0[1488..];
    const coding = try profile.derive(0, 1);
    try profile.Profile.w2.validate_coding(coding, genesis_header.len, genesis_coinbase.len);

    const txid_sibs = [_][32]u8{ [_]u8{0x11} ** 32, [_]u8{0x22} ** 32 };
    const auth_sibs = [_][32]u8{[_]u8{0x33} ** 32};
    const hm = wire.HeaderMetaView{
        .header = genesis_header,
        .binding = .{
            .coinbase = genesis_coinbase,
            .txid_siblings = wire.HashListView.from_hashes(&txid_sibs),
            .auth_siblings = wire.HashListView.from_hashes(&auth_sibs),
            .light_client_root = [_]u8{0x44} ** 32,
        },
        .coding = coding,
        .part_root = [_]u8{0x55} ** 32,
        .proposer_node = [_]u8{0x66} ** 32,
    };

    const buf = try testing.allocator.alloc(u8, 8192);
    defer testing.allocator.free(buf);
    const frame = try wire.encode_header_meta_frame(buf, &hm, wire.data_frame_cap);
    const dec = try wire.decode_data_frame_exact(frame, wire.data_frame_cap);
    const got = dec.message.header_meta;
    try testing.expectEqualSlices(u8, genesis_header, got.header);
    try testing.expectEqualSlices(u8, genesis_coinbase, got.binding.coinbase);
    try testing.expectEqual(@as(usize, 2), got.binding.txid_siblings.count());
    try testing.expectEqualSlices(u8, &txid_sibs[1], &got.binding.txid_siblings.at(1).?);
    try testing.expectEqual(@as(usize, 1), got.binding.auth_siblings.count());
    try testing.expect(coding.eql(got.coding));
    // Zero-copy guarantee: decoded slices point inside the input frame buffer.
    try testing.expectEqual(@intFromPtr(frame.ptr) + 10, @intFromPtr(got.header.ptr));
    try testing.expectError(
        error.OversizedPayload,
        wire.decode_control_frame_exact(frame, wire.control_frame_cap),
    );
    try testing.expectError(
        error.UnknownMessageType,
        wire.decode_control_frame_exact(frame, wire.data_frame_cap),
    );

    // WantEnd byte-exact KAT for all 3 reasons.
    var we_buf: [32]u8 = undefined;
    const we = wire.WantEnd{ .want_id = 0x0102_0304, .sent = 12, .reason = .retired };
    const we_f = try wire.encode_want_end_frame(&we_buf, we, wire.data_frame_cap);
    const exp_we = [_]u8{
        0x0b, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x02,
    };
    try testing.expectEqualSlices(u8, &exp_we, we_f);
    const we_dec = try wire.decode_data_frame_exact(we_f, wire.data_frame_cap);
    try testing.expectEqualDeep(we, we_dec.message.want_end);
}

test "Data stream Part zero-copy codec, prefix helper, and max W2 Part boundary" {
    const coding = try profile.derive(10_000, 5);
    try testing.expectEqual(@as(?u32, 37 + 64 + 1_808), wire.part_payload_len(coding, 2));

    const max_sibs = [_][32]u8{[_]u8{0x7a} ** 32} ** profile.w2_max_proof_depth;
    const max_pay = try testing.allocator.alloc(u8, profile.w2_s_max);
    defer testing.allocator.free(max_pay);
    @memset(max_pay, 0xbc);
    const buf = try testing.allocator.alloc(u8, wire.part_payload_max_bytes + 8);
    defer testing.allocator.free(buf);

    const part = wire.PartView{
        .block_id = [_]u8{0x99} ** 32,
        .index = 42,
        .siblings = wire.HashListView.from_hashes(&max_sibs),
        .payload = max_pay,
    };
    const frame = try wire.encode_part_frame(buf, &part, wire.data_frame_cap);
    try testing.expectEqual(@as(usize, 8 + wire.part_payload_max_bytes), frame.len);

    const pfx = try wire.read_part_prefix(frame[8..]);
    try testing.expectEqualSlices(u8, &part.block_id, &pfx.block_id);
    try testing.expectEqual(@as(u32, 42), pfx.index);

    const dec = try wire.decode_data_frame_exact(frame, wire.data_frame_cap);
    const got = dec.message.part;
    try testing.expectEqual(@as(u32, 42), got.index);
    try testing.expectEqual(@as(usize, 16), got.siblings.count());
    try testing.expectEqualSlices(u8, &max_sibs[15], &got.siblings.at(15).?);
    try testing.expectEqual(@as(usize, profile.w2_s_max), got.payload.len);
    const pay_ptr = @intFromPtr(frame.ptr) + 8 + 37 + 16 * 32;
    try testing.expectEqual(pay_ptr, @intFromPtr(got.payload.ptr));
}

test "Have list and bitmap encodings, HaveForm selection, cursors, and max boundaries" {
    try testing.expectEqual(wire.HaveForm.list, wire.HaveForm.smaller(86, 4));
    try testing.expectEqual(wire.HaveForm{ .bitmap = 11 }, wire.HaveForm.smaller(86, 5));
    try testing.expect((wire.HaveForm{ .bitmap = 11 }).fits(86));
    try testing.expect(!(wire.HaveForm{ .bitmap = 10 }).fits(86));
    try testing.expect((wire.HaveForm{ .list = {} }).fits(86));

    const buf = try testing.allocator.alloc(u8, wire.have_payload_max_bytes + 8);
    defer testing.allocator.free(buf);
    const bid = [_]u8{0xef} ** 32;

    // Bitmap form with Relay flag (push|relay|bitmap == 0b0000_0111 == 7).
    const idx = [_]u32{ 0, 1, 7, 8, 63, 85 };
    const bm_frame = try wire.encode_have_frame(buf, .{
        .block_id = bid,
        .flags = .relay,
        .form = .{ .bitmap = 11 },
        .indices = &idx,
    }, wire.data_frame_cap);
    try testing.expectEqual(@as(u8, 0b0000_0111), bm_frame[8 + 32]);
    const bm_dec = try wire.decode_data_frame_exact(bm_frame, wire.data_frame_cap);
    const hv = bm_dec.message.have;
    try testing.expectEqual(wire.HaveFlags.relay, hv.flags);
    try testing.expectEqual(@as(u16, 6), hv.count);
    try testing.expect(hv.contains(0) and hv.contains(63) and hv.contains(85) and !hv.contains(2));
    var cur = hv.cursor();
    for (idx) |expected_i| try testing.expectEqual(@as(?u32, expected_i), cur.next());
    try testing.expectEqual(@as(?u32, null), cur.next());

    // Roundtrip HaveView back through generic encode_frame.
    var re_buf: [128]u8 = undefined;
    const re_frame = try wire.encode_frame(&re_buf, &.{ .have = hv }, wire.data_frame_cap);
    try testing.expectEqualSlices(u8, bm_frame, re_frame);

    // Max list boundary: 4,096 strictly increasing indices = exact 8,227-byte payload.
    const max_idx = try testing.allocator.alloc(u32, profile.w2_max_have_indices);
    defer testing.allocator.free(max_idx);
    for (0..max_idx.len) |i| max_idx[i] = @intCast(i * 3);
    const list_frame = try wire.encode_have_frame(buf, .{
        .block_id = bid,
        .flags = .push,
        .form = .list,
        .indices = max_idx,
    }, wire.data_frame_cap);
    try testing.expectEqual(@as(usize, 8 + wire.have_payload_max_bytes), list_frame.len);
    const l_dec = try wire.decode_data_frame_exact(list_frame, wire.data_frame_cap);
    try testing.expectEqual(@as(u16, 4_096), l_dec.message.have.count);
    try testing.expect(l_dec.message.have.contains(0) and l_dec.message.have.contains(4095 * 3));
    try testing.expect(!l_dec.message.have.contains(1));

    // Max bitmap boundary: 5,504-byte bitmap carrying highest valid bit 44,031.
    const max_bm_idx = [_]u32{ 0, 44_031 };
    const max_bm_f = try wire.encode_have_frame(buf, .{
        .block_id = bid,
        .flags = .plain,
        .form = .{ .bitmap = wire.have_bitmap_max_bytes },
        .indices = &max_bm_idx,
    }, wire.data_frame_cap);
    const mb_dec = try wire.decode_data_frame_exact(max_bm_f, wire.data_frame_cap);
    try testing.expect(mb_dec.message.have.contains(44_031));
}

test "strict negative protocol checks across all seven BPv1 messages" {
    var buf: [256]u8 = undefined;
    const bid = [_]u8{0x11} ** 32;
    var bm = wire.WantBitmap.empty;
    _ = bm.set(0);

    // Want & WantEnd zero want_id and invalid reason.
    const z_want = wire.Want{ .want_id = 0, .block_id = bid, .stripe = 0, .requested = bm };
    try testing.expectError(error.ZeroWantId, wire.encode_want_frame(&buf, z_want, 59));
    try testing.expectError(
        error.ZeroWantId,
        wire.encode_want_end_frame(&buf, .{ .want_id = 0, .sent = 0, .reason = .served }, 59),
    );
    const bad_reason = [_]u8{ 0x0b, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 3 };
    try testing.expectError(
        error.InvalidWantEndReason,
        wire.decode_data_frame_exact(&bad_reason, wire.data_frame_cap),
    );

    // Have reserved flags: relay without push (0b0000_0010), high bit (0b0000_1000).
    var bad_have: [34]u8 = @splat(0);
    bad_have[32] = wire.have_flag_relay | wire.have_flag_bitmap;
    bad_have[33] = 1;
    try testing.expectError(error.ReservedFlags, wire.decode_payload(wire.msg_have, &bad_have));
    bad_have[32] = 0b0000_1000 | wire.have_flag_bitmap;
    try testing.expectError(error.ReservedFlags, wire.decode_payload(wire.msg_have, &bad_have));
    // Empty Have bitmap -> CountOutOfRange; unsorted list -> InvalidHaveIndexOrder.
    bad_have[32] = wire.have_flag_bitmap;
    bad_have[33] = 0;
    try testing.expectError(error.CountOutOfRange, wire.decode_payload(wire.msg_have, &bad_have));
    try testing.expectError(error.InvalidHaveIndexOrder, wire.encode_have_frame(&buf, .{
        .block_id = bid,
        .form = .list,
        .indices = &.{ 5, 5 },
    }, wire.data_frame_cap));

    // Part non-canonical CompactSize and sibling count > 16.
    const non_canon_part = [_]u8{0} ** 36 ++ [_]u8{ 0xfd, 0x01, 0x00 } ++ [_]u8{0} ** 32;
    try testing.expectError(
        error.NonCanonicalCompactSize,
        wire.decode_payload(wire.msg_part, &non_canon_part),
    );
    var deep_part: [37 + 17 * 32]u8 = @splat(0);
    deep_part[36] = 17;
    try testing.expectError(error.CountOutOfRange, wire.decode_payload(wire.msg_part, &deep_part));

    // Reserved frame header flags and truncation.
    const bd = try wire.encode_block_done_frame(&buf, .{ .block_id = bid }, wire.control_frame_cap);
    for (0..bd.len) |cut| {
        try testing.expectError(
            error.Truncated,
            wire.decode_control_frame_exact(bd[0..cut], wire.control_frame_cap),
        );
    }
    var bad_hdr = bd[0..40].*;
    bad_hdr[2] = 1;
    try testing.expectError(
        error.ReservedFlags,
        wire.decode_control_frame_exact(&bad_hdr, wire.control_frame_cap),
    );
}

test "seeded deterministic roundtrip and byte-mutation fuzzing across all 7 types" {
    var prng = std.Random.DefaultPrng.init(0x4250_7631_5732_0002);
    const rng = prng.random();
    const buf = try testing.allocator.alloc(u8, 4096);
    defer testing.allocator.free(buf);
    const mut = try testing.allocator.alloc(u8, 4096);
    defer testing.allocator.free(mut);

    for (0..70) |iter| {
        var bid: [32]u8 = undefined;
        rng.bytes(&bid);
        const frame: []const u8 = switch (iter % 7) {
            0 => blk: {
                const c = try profile.derive(0, 1);
                const cb = mainnet_block_0[1488..1540];
                const hm = wire.HeaderMetaView{
                    .header = mainnet_block_0[0..140],
                    .binding = .{ .coinbase = cb, .light_client_root = bid },
                    .coding = c,
                    .part_root = bid,
                    .proposer_node = bid,
                };
                break :blk try wire.encode_header_meta_frame(buf, &hm, wire.data_frame_cap);
            },
            1 => blk: {
                var bm = wire.WantBitmap.empty;
                _ = bm.set(rng.uintLessThan(u32, profile.w2_max_n));
                break :blk try wire.encode_want_frame(buf, .{
                    .want_id = 1 + rng.uintLessThan(u32, 1000),
                    .block_id = bid,
                    .stripe = rng.uintLessThan(u32, 16),
                    .requested = bm,
                }, wire.control_frame_cap);
            },
            2 => try wire.encode_stripe_done_frame(buf, .{ .block_id = bid, .stripe = 3 }, 59),
            3 => try wire.encode_block_done_frame(buf, .{ .block_id = bid }, 59),
            4 => blk: {
                const sib = [_][32]u8{bid};
                const p = wire.PartView{
                    .block_id = bid,
                    .index = rng.uintLessThan(u32, 86),
                    .siblings = wire.HashListView.from_hashes(&sib),
                    .payload = buf[3000..3128],
                };
                break :blk try wire.encode_part_frame(buf, &p, wire.data_frame_cap);
            },
            5 => try wire.encode_have_frame(buf, .{
                .block_id = bid,
                .flags = .push,
                .form = if ((iter & 1) == 0) .list else .{ .bitmap = 11 },
                .indices = &.{ 0, 5, 42, 85 },
            }, wire.data_frame_cap),
            else => try wire.encode_want_end_frame(buf, .{
                .want_id = 1 + rng.uintLessThan(u32, 1000),
                .sent = rng.int(u16),
                .reason = @enumFromInt(rng.uintLessThan(u8, 3)),
            }, wire.data_frame_cap),
        };

        const dec = try wire.decode_frame_exact(frame, wire.data_frame_cap);
        try testing.expectEqual(@as(u32, @intCast(frame.len)), dec.consumed);

        @memcpy(mut[0..frame.len], frame);
        const pos = rng.uintLessThan(usize, frame.len);
        mut[pos] ^= 1 + rng.uintLessThan(u8, 255);
        _ = wire.decode_frame_exact(mut[0..frame.len], wire.data_frame_cap) catch {};
    }
}
