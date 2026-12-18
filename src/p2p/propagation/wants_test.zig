//! Deterministic unit, wire-roundtrip, boundary, deadline, and seeded trace tests for
//! `src/p2p/propagation/wants.zig`.

const std = @import("std");
const testing = std.testing;
const profile = @import("../../wire/root.zig").propagation.profile;
const wire = @import("../../wire/root.zig").propagation.wire;
const wants = @import("wants.zig");

fn bitmap_from_slots(slots: []const u32) wire.WantBitmap {
    var bm = wire.WantBitmap.empty;
    for (slots) |slot| {
        const ok = bm.set(slot);
        std.debug.assert(ok);
    }
    return bm;
}

fn block_id_byte(tag: u8) [32]u8 {
    return @splat(tag);
}

fn wire_roundtrip_want(msg: wire.Want) !wire.Want {
    var buf: [wire.control_frame_cap]u8 = undefined;
    const frame = try wire.encode_want_frame(&buf, msg, wire.control_frame_cap);
    const decoded = try wire.decode_control_frame_exact(frame, wire.control_frame_cap);
    return decoded.message.want;
}

fn wire_roundtrip_want_end(msg: wire.WantEnd) !wire.WantEnd {
    var buf: [32]u8 = undefined;
    const frame = try wire.encode_want_end_frame(&buf, msg, wire.data_frame_cap);
    const decoded = try wire.decode_data_frame_exact(frame, wire.data_frame_cap);
    return decoded.message.want_end;
}

test "wire roundtrip client reserve -> server serve -> client attribute & finish" {
    const coding = try profile.derive(1_200_000, 12);
    try testing.expect(coding.stripes >= 1 and coding.n == profile.w2_max_n);

    var client: wants.Client = undefined;
    client.init();
    var server: wants.Server = undefined;
    server.init();

    const bid = block_id_byte(0xA1);
    const req_bm = bitmap_from_slots(&.{ 0, 5, 64, 85 });
    const want_msg = try client.reserve(bid, coding, 0, req_bm, 1_000);
    try testing.expectEqual(@as(u32, 1), want_msg.want_id);
    try testing.expectEqual(@as(u32, 1), client.pending());

    const wire_want = try wire_roundtrip_want(want_msg);
    try server.admit(wire_want, coding, false);
    try testing.expectEqual(@as(u32, 1), server.pending());

    const req = server.front().?;
    var yielded: [4]u32 = undefined;
    var y_len: usize = 0;
    while (req.next()) |slot| {
        yielded[y_len] = slot;
        y_len += 1;
        if (slot != 5) {
            req.sent_one();
            const idx = coding.wire_index(req.want.stripe, slot).?;
            try client.attribute(bid, idx, false);
        }
    }
    try testing.expectEqualSlices(u32, &.{ 0, 5, 64, 85 }, yielded[0..y_len]);
    try testing.expectEqual(@as(?u32, null), req.next());

    const wire_end = try wire_roundtrip_want_end(req.end());
    try testing.expectEqual(@as(u32, 1), wire_end.want_id);
    try testing.expectEqual(@as(u16, 3), wire_end.sent);
    try testing.expectEqual(wire.WantEndReason.served, wire_end.reason);

    // Still live on server until WantEnd is written and popped.
    try testing.expectError(error.DuplicateWantId, server.admit(wire_want, coding, false));
    server.pop();
    try testing.expectEqual(@as(u32, 0), server.pending());
    try testing.expectEqual(@as(?*wants.Request, null), server.front());

    try client.finish(wire_end);
    try testing.expectEqual(@as(u32, 0), client.pending());
    try testing.expectEqual(@as(?u64, null), client.next_deadline_ms());
}

test "server unknown_block and retired commitments enforce reservations until pop" {
    const coding = try profile.Profile.tiny.derive_coding(96, 2);
    var server: wants.Server = undefined;
    server.init();

    const w1 = wire.Want{
        .want_id = 10,
        .block_id = block_id_byte(0x10),
        .stripe = 99,
        .requested = bitmap_from_slots(&.{ 0, 85 }),
    };
    try server.admit(w1, null, false);
    const w2 = wire.Want{
        .want_id = 11,
        .block_id = block_id_byte(0x20),
        .stripe = 77,
        .requested = bitmap_from_slots(&.{ 1, 2 }),
    };
    try server.admit(w2, null, true);
    const w3 = wire.Want{
        .want_id = 12,
        .block_id = block_id_byte(0x30),
        .stripe = 50,
        .requested = bitmap_from_slots(&.{80}),
    };
    try server.admit(w3, coding, true);
    try testing.expectEqual(@as(u32, 3), server.pending());

    // Duplicate id and overlapping bits still rejected while unwritten ends remain live.
    try testing.expectError(error.DuplicateWantId, server.admit(w1, null, false));
    const overlap_w1 = wire.Want{
        .want_id = 13,
        .block_id = block_id_byte(0x10),
        .stripe = 99,
        .requested = bitmap_from_slots(&.{85}),
    };
    try testing.expectError(error.OverlappingWant, server.admit(overlap_w1, null, false));

    const expected_reasons = [_]wire.WantEndReason{ .unknown_block, .retired, .retired };
    const expected_ids = [_]u32{ 10, 11, 12 };
    for (expected_ids, expected_reasons) |id, reason| {
        const req = server.front().?;
        try testing.expectEqual(@as(?u32, null), req.next());
        const end = try wire_roundtrip_want_end(req.end());
        try testing.expectEqual(id, end.want_id);
        try testing.expectEqual(@as(u16, 0), end.sent);
        try testing.expectEqual(reason, end.reason);
        server.pop();
    }
    try testing.expectEqual(@as(u32, 0), server.pending());
    try server.admit(overlap_w1, null, false);
    try testing.expectEqual(@as(u32, 1), server.pending());
}

test "server validation rejects malformed want and out-of-range geometry" {
    const coding = try profile.Profile.tiny.derive_coding(64, 2);
    const empty_coding = try profile.Profile.tiny.derive_coding(0, 1);
    var server: wants.Server = undefined;
    server.init();

    const base = wire.Want{
        .want_id = 1,
        .block_id = block_id_byte(0x01),
        .stripe = 0,
        .requested = bitmap_from_slots(&.{0}),
    };
    var zero_id = base;
    zero_id.want_id = 0;
    try testing.expectError(error.ZeroWantId, server.admit(zero_id, coding, false));

    var empty_bm = base;
    empty_bm.requested = wire.WantBitmap.empty;
    try testing.expectError(error.EmptyWantBitmap, server.admit(empty_bm, coding, false));

    var high_bm = base;
    high_bm.requested.bytes[10] = 0b0100_0000;
    try testing.expectError(error.HighBitsSet, server.admit(high_bm, coding, false));

    try testing.expectError(error.StripeOutOfRange, server.admit(base, empty_coding, false));
    var bad_stripe = base;
    bad_stripe.stripe = coding.stripes;
    try testing.expectError(error.StripeOutOfRange, server.admit(bad_stripe, coding, false));

    var bad_slot = base;
    bad_slot.requested = bitmap_from_slots(&.{coding.n});
    try testing.expectError(error.SlotOutOfRange, server.admit(bad_slot, coding, false));

    var bogus_coding = coding;
    bogus_coding.n = profile.w2_max_n + 1;
    try testing.expectError(error.InvalidCoding, server.admit(base, bogus_coding, false));
    try testing.expectEqual(@as(u32, 0), server.pending());
}

test "server ring-buffer holds 128 live wants across wraparound" {
    const coding = try profile.Profile.tiny.derive_coding(64, 2);
    var server: wants.Server = undefined;
    server.init();

    var i: u32 = 0;
    while (i < wants.max_server_wants) : (i += 1) {
        const w = wire.Want{
            .want_id = i + 1,
            .block_id = block_id_byte(@intCast(i)),
            .stripe = 0,
            .requested = bitmap_from_slots(&.{0}),
        };
        try server.admit(w, coding, false);
    }
    try testing.expectEqual(wants.max_server_wants, server.pending());
    const extra = wire.Want{
        .want_id = 999,
        .block_id = block_id_byte(0xFE),
        .stripe = 0,
        .requested = bitmap_from_slots(&.{0}),
    };
    try testing.expectError(error.TooManyWants, server.admit(extra, coding, false));

    var popped: u32 = 0;
    while (popped < 64) : (popped += 1) {
        try testing.expectEqual(popped + 1, server.front().?.want.want_id);
        server.pop();
    }
    var added: u32 = 0;
    while (added < 64) : (added += 1) {
        const w = wire.Want{
            .want_id = 200 + added,
            .block_id = block_id_byte(@intCast(added)),
            .stripe = 0,
            .requested = bitmap_from_slots(&.{1}),
        };
        try server.admit(w, coding, false);
    }
    try testing.expectEqual(wants.max_server_wants, server.pending());
    try testing.expectError(error.TooManyWants, server.admit(extra, coding, false));
    try testing.expectEqual(@as(u32, 65), server.front().?.want.want_id);
}

test "client attribution: push precedence over live want and duplicate/unwanted errors" {
    const coding = try profile.Profile.tiny.derive_coding(96, 3);
    var client: wants.Client = undefined;
    client.init();
    const bid = block_id_byte(0x55);

    // Pushed part without any live Want succeeds; non-pushed fails.
    try client.attribute(bid, 0, true);
    try testing.expectError(error.UnwantedPart, client.attribute(bid, 0, false));

    // Overlap: Want requests slots {1, 2, 3}. Slots 1 & 3 arrive with pushed=true,
    // slot 2 arrives with pushed=false => attributed count is 1 (push never spends Want).
    const w1 = try client.reserve(bid, coding, 0, bitmap_from_slots(&.{ 1, 2, 3 }), 500);
    try client.attribute(bid, coding.wire_index(0, 1).?, true);
    try client.attribute(bid, coding.wire_index(0, 2).?, false);
    try client.attribute(bid, coding.wire_index(0, 3).?, true);

    // Duplicate non-pushed delivery of slot 2 fails without corrupting state.
    const idx2 = coding.wire_index(0, 2).?;
    const idx0 = coding.wire_index(0, 0).?;
    try testing.expectError(error.DuplicatePart, client.attribute(bid, idx2, false));
    // Unrequested slot 0 and out-of-range index fail when not pushed.
    try testing.expectError(error.UnwantedPart, client.attribute(bid, idx0, false));
    try testing.expectError(error.UnwantedPart, client.attribute(bid, 9_999, false));

    // WantEnd with sent=0 (< attributed=1) or sent=4 (> popcount=3) fails atomically.
    try testing.expectError(error.InvalidWantEndCount, client.finish(.{
        .want_id = w1.want_id,
        .sent = 0,
        .reason = .served,
    }));
    try testing.expectError(error.InvalidWantEndCount, client.finish(.{
        .want_id = w1.want_id,
        .sent = 4,
        .reason = .served,
    }));
    try testing.expectEqual(@as(u32, 1), client.pending());

    // WantEnd with sent=1 (== attributed) succeeds.
    try client.finish(.{ .want_id = w1.want_id, .sent = 1, .reason = .served });
    try testing.expectEqual(@as(u32, 0), client.pending());
    try testing.expectError(error.UnknownWantId, client.finish(.{
        .want_id = w1.want_id,
        .sent = 1,
        .reason = .served,
    }));

    // Mirror overlap: slot 4 arrives pushed (attributed=0), sender reports sent=1 => valid!
    const w2 = try client.reserve(bid, coding, 0, bitmap_from_slots(&.{ 4, 5 }), 600);
    try client.attribute(bid, coding.wire_index(0, 4).?, true);
    try client.finish(.{ .want_id = w2.want_id, .sent = 1, .reason = .served });
    try testing.expectEqual(@as(u32, 0), client.pending());
}

test "client capacity 64, validation, want_id monotonicity and u32 wraparound" {
    const coding_a = try profile.Profile.tiny.derive_coding(64, 2);
    const coding_b = try profile.Profile.tiny.derive_coding(128, 3);
    var client: wants.Client = undefined;
    client.init();

    const bid = block_id_byte(0x77);
    const bm0 = bitmap_from_slots(&.{0});

    // Rejections do not burn want_id.
    try testing.expectError(
        error.EmptyWantBitmap,
        client.reserve(bid, coding_a, 0, wire.WantBitmap.empty, 10),
    );
    var bad_high = bm0;
    bad_high.bytes[10] = 0b1000_0000;
    try testing.expectError(error.HighBitsSet, client.reserve(bid, coding_a, 0, bad_high, 10));
    try testing.expectError(
        error.StripeOutOfRange,
        client.reserve(bid, coding_a, coding_a.stripes, bm0, 10),
    );
    const oob_bm = bitmap_from_slots(&.{coding_a.n});
    try testing.expectError(error.SlotOutOfRange, client.reserve(bid, coding_a, 0, oob_bm, 10));

    const first = try client.reserve(bid, coding_a, 0, bm0, 10);
    try testing.expectEqual(@as(u32, 1), first.want_id);
    try testing.expectError(error.OverlappingWant, client.reserve(bid, coding_a, 0, bm0, 10));
    const bm1 = bitmap_from_slots(&.{1});
    try testing.expectError(error.CodingMismatch, client.reserve(bid, coding_b, 0, bm1, 10));

    // Fill remaining 63 slots on distinct blocks.
    var i: u32 = 1;
    while (i < wants.max_client_wants) : (i += 1) {
        const w = try client.reserve(block_id_byte(@intCast(i + 1)), coding_a, 0, bm0, 10);
        try testing.expectEqual(i + 1, w.want_id);
    }
    try testing.expectEqual(wants.max_client_wants, client.pending());
    const extra_bid = block_id_byte(0xEE);
    try testing.expectError(error.TooManyWants, client.reserve(extra_bid, coding_a, 0, bm0, 10));

    // Finish id 2..64, keep id 1 live, force u32 wraparound: maxInt -> skip 0 -> skip live 1 -> 2.
    var id: u32 = 2;
    while (id <= wants.max_client_wants) : (id += 1) {
        try client.finish(.{ .want_id = id, .sent = 0, .reason = .served });
    }
    try testing.expectEqual(@as(u32, 1), client.pending());
    client.next_want_id = std.math.maxInt(u32);
    const wrap1 = try client.reserve(block_id_byte(0xAA), coding_a, 0, bm0, 20);
    const wrap2 = try client.reserve(block_id_byte(0xAB), coding_a, 0, bm0, 20);
    try testing.expectEqual(std.math.maxInt(u32), wrap1.want_id);
    try testing.expectEqual(@as(u32, 2), wrap2.want_id);
    try testing.expectError(
        error.UnknownWantId,
        client.finish(.{ .want_id = 0, .sent = 0, .reason = .served }),
    );
}

test "client exact hard deadlines and outstanding byte accounting" {
    const small_w2 = try profile.derive(4_096, 2);
    try testing.expectEqual(@as(u32, 4_096), small_w2.part_bytes);
    const big_w2 = try profile.derive(1_800_000, 10);
    try testing.expectEqual(@as(u32, 28_160), big_w2.part_bytes);

    var client: wants.Client = undefined;
    client.init();
    try testing.expectEqual(@as(?u64, null), client.next_deadline_ms());
    try testing.expect(!client.expired(0));
    try testing.expect(!client.expired(std.math.maxInt(u64)));

    // 1 part of 4096 B => ceil(4_096_000 / 100_000) = 41 ms => 1000 + 8041 = 9041.
    const w1 = try client.reserve(
        block_id_byte(0x01),
        small_w2,
        0,
        bitmap_from_slots(&.{0}),
        1_000,
    );
    try testing.expectEqual(@as(?u64, 9_041), client.next_deadline_ms());
    try testing.expect(!client.expired(9_040));
    try testing.expect(client.expired(9_041));

    // Second 4096 B want while w1 still unreceived => total 8192 B => ceil(81.92) = 82 ms => 9582.
    const w2 = try client.reserve(
        block_id_byte(0x01),
        small_w2,
        0,
        bitmap_from_slots(&.{1}),
        1_500,
    );
    try testing.expectEqual(@as(?u64, 9_041), client.next_deadline_ms());
    try client.finish(.{ .want_id = w1.want_id, .sent = 0, .reason = .served });
    try testing.expectEqual(@as(?u64, 9_582), client.next_deadline_ms());
    try testing.expect(!client.expired(9_581));
    try testing.expect(client.expired(9_582));
    try client.finish(.{ .want_id = w2.want_id, .sent = 0, .reason = .served });

    // Attributing a part reduces outstanding_bytes for subsequent reservations.
    const w3 = try client.reserve(
        block_id_byte(0x02),
        big_w2,
        0,
        bitmap_from_slots(&.{ 0, 1 }),
        10_000,
    );
    // 2 * 28_160 = 56_320 B => ceil(56_320_000 / 100_000) = 564 ms => 18_564.
    try testing.expectEqual(@as(?u64, 18_564), client.next_deadline_ms());
    try client.attribute(block_id_byte(0x02), big_w2.wire_index(0, 0).?, false);
    // Remaining 28_160 B on w3 + 28_160 B on w4 = 56_320 B => 10_001 + 8_564 = 18_565.
    const w4 = try client.reserve(
        block_id_byte(0x02),
        big_w2,
        0,
        bitmap_from_slots(&.{2}),
        10_001,
    );
    try client.finish(.{ .want_id = w3.want_id, .sent = 1, .reason = .served });
    try testing.expectEqual(@as(?u64, 18_565), client.next_deadline_ms());
    try testing.expect(!client.expired(18_564));
    try testing.expect(client.expired(18_565));
    try client.finish(.{ .want_id = w4.want_id, .sent = 0, .reason = .served });
    try testing.expect(!client.expired(std.math.maxInt(u64)));
}

test "seeded deterministic client-server trace with partial sends and overlaps" {
    const codings = [_]profile.Coding{
        try profile.Profile.tiny.derive_coding(80, 2),
        try profile.Profile.tiny.derive_coding(240, 4),
        try profile.derive(300_000, 8),
    };
    var prng = std.Random.DefaultPrng.init(0x5A4B_B901_2026_0001);
    const rng = prng.random();

    var client: wants.Client = undefined;
    client.init();
    var server: wants.Server = undefined;
    server.init();

    var now_ms: u64 = 10_000;
    var step: u32 = 0;
    while (step < 180) : (step += 1) {
        now_ms += rng.intRangeAtMost(u64, 1, 50);
        const do_reserve = server.pending() == 0 or
            (client.pending() < 16 and rng.uintLessThan(u8, 3) != 0);
        if (do_reserve) {
            const b_idx = rng.uintLessThan(usize, codings.len);
            const coding = codings[b_idx];
            const bid = block_id_byte(@intCast(0x40 + b_idx));
            const stripe = rng.uintLessThan(u32, coding.stripes);
            var bm = wire.WantBitmap.empty;
            const pick_count = rng.intRangeAtMost(u32, 1, @min(coding.n, 6));
            var p: u32 = 0;
            while (p < pick_count) : (p += 1) {
                _ = bm.set(rng.uintLessThan(u32, coding.n));
            }
            if (client.reserve(bid, coding, stripe, bm, now_ms)) |w| {
                const wire_w = try wire_roundtrip_want(w);
                const mode = rng.uintLessThan(u8, 6);
                const srv_coding: ?profile.Coding = if (mode == 0) null else coding;
                const retired = mode == 1;
                try server.admit(wire_w, srv_coding, retired);
            } else |err| {
                try testing.expect(err == error.OverlappingWant or err == error.TooManyWants);
            }
        } else {
            const req = server.front().?;
            const b_idx: usize = req.want.block_id[0] - 0x40;
            const coding = codings[b_idx];
            while (req.next()) |slot| {
                const roll = rng.uintLessThan(u8, 4);
                const idx = coding.wire_index(req.want.stripe, slot).?;
                if (roll == 0) continue; // server skipped (not held / send-once)
                req.sent_one();
                try client.attribute(req.want.block_id, idx, roll == 3);
            }
            const wire_end = try wire_roundtrip_want_end(req.end());
            server.pop();
            try client.finish(wire_end);
        }
        try testing.expectEqual(server.pending(), client.pending());
    }

    while (server.front()) |req| {
        const wire_end = try wire_roundtrip_want_end(req.end());
        server.pop();
        try client.finish(wire_end);
    }
    try testing.expectEqual(@as(u32, 0), server.pending());
    try testing.expectEqual(@as(u32, 0), client.pending());
    try testing.expectEqual(@as(?u64, null), client.next_deadline_ms());
}

test "client enforces PULL_WINDOW = 64 total outstanding requested parts and 32s+ stall duration" {
    const coding = try profile.derive(1_200_000, 12); // k=64, n=86
    try testing.expectEqual(@as(u32, 86), coding.n);
    var client: wants.Client = undefined;
    client.init();
    const bid = block_id_byte(0xC1);

    // Single Want requesting 65 parts (> PULL_WINDOW=64) must fail closed.
    var bm65 = wire.WantBitmap.empty;
    for (0..65) |s| _ = bm65.set(@intCast(s));
    try testing.expectError(error.TooManyWants, client.reserve(bid, coding, 0, bm65, 1_000));
    try testing.expectEqual(@as(u32, 0), client.outstanding_parts());

    // Two disjoint Wants totaling 64 parts (40 + 24) succeed; a 3rd requesting 1 part fails.
    var bm40 = wire.WantBitmap.empty;
    for (0..40) |s| _ = bm40.set(@intCast(s));
    var bm24 = wire.WantBitmap.empty;
    for (40..64) |s| _ = bm24.set(@intCast(s));
    const w1 = try client.reserve(bid, coding, 0, bm40, 1_000);
    const w2 = try client.reserve(bid, coding, 0, bm24, 1_010);
    try testing.expectEqual(@as(u32, 2), client.pending());
    try testing.expectEqual(@as(u32, 64), client.outstanding_parts());
    try testing.expect(client.stall_duration_ms() >= 32_000);
    try testing.expectError(
        error.TooManyWants,
        client.reserve(bid, coding, 0, bitmap_from_slots(&.{64}), 1_020),
    );

    // Attributing 1 non-pushed part frees 1 part in PULL_WINDOW; pushed part does NOT.
    try client.attribute(bid, 0, true);
    try testing.expectEqual(@as(u32, 64), client.outstanding_parts());
    try client.attribute(bid, 0, false);
    try testing.expectEqual(@as(u32, 63), client.outstanding_parts());
    const w3 = try client.reserve(bid, coding, 0, bitmap_from_slots(&.{64}), 1_030);
    try testing.expectEqual(@as(u32, 64), client.outstanding_parts());

    try client.finish(.{ .want_id = w1.want_id, .sent = 1, .reason = .served });
    try client.finish(.{ .want_id = w2.want_id, .sent = 0, .reason = .served });
    try client.finish(.{ .want_id = w3.want_id, .sent = 0, .reason = .served });
    try testing.expectEqual(@as(u32, 0), client.outstanding_parts());
}
