//! Deterministic focused tests for `bp_peer.zig` and its composition with `bp_wants.zig` and
//! `bp_seeds.zig` using production APIs, bounded masks, multi-peer views, rotation, and clocks.
//!
//! Provenance & Licenses:
//! - Send-once / receive-once masks, proposer vs relay push/relay bounds (`bpv1-close-20`),
//!   push-before-Want attribution (`bpv1-13`, `bpv1-69`), propagation-depth view ring (`16`),
//!   and drop/fallback bounds follow stock Zakura (`docs/specs/bpv1.md` §3/§5/§7,
//!   MIT/Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const block_mod = @import("block.zig");
const mesh = @import("mesh.zig");
const peer = @import("peer.zig");
const profile = @import("../../wire/root.zig").propagation.profile;
const seeds = @import("seeds.zig");
const wants = @import("wants.zig");
const wire = @import("../../wire/root.zig").propagation.wire;

const Block = block_mod.Block;
const Mask = mesh.Mask;

fn make_hash(tag: u8) [32]u8 {
    var h = [_]u8{0} ** 32;
    h[0] = tag;
    h[31] = tag ^ 0xa5;
    assert(h[0] == tag);
    assert(h[31] == (tag ^ 0xa5));
    return h;
}

fn alloc_block(coding: profile.Coding) !*Block {
    const b = try testing.allocator.create(Block);
    b.init();
    const parts = &b.parts;
    parts.coding = coding;
    assert(b.phase == .idle);
    assert(parts.coding.n == coding.n);
    return b;
}

fn decode_have(
    buf: []u8,
    block_id: [32]u8,
    flags: wire.HaveFlags,
    form: wire.HaveForm,
    indices: []const u32,
) !wire.HaveView {
    assert(indices.len > 0);
    const frame = try wire.encode_have_frame(buf, .{
        .block_id = block_id,
        .flags = flags,
        .form = form,
        .indices = indices,
    }, wire.data_frame_cap);
    const dec = try wire.decode_data_frame_exact(frame, wire.data_frame_cap);
    assert(dec.consumed == frame.len);
    return dec.message.have;
}

fn mask_to_bitmap(m: Mask, limit: u32) wire.WantBitmap {
    var bm = wire.WantBitmap.empty;
    var rest = m;
    var count: u32 = 0;
    while (rest != 0 and count < limit) : (count += 1) {
        const idx: u32 = @ctz(rest);
        rest &= rest - 1;
        const ok = bm.set(idx);
        assert(ok);
    }
    assert(bm.count() == count);
    return bm;
}

fn bitmap_to_mask(bm: wire.WantBitmap) Mask {
    var out: Mask = 0;
    var slot: u32 = 0;
    while (bm.next_set(slot)) |idx| {
        out |= mesh.mask(idx);
        slot = idx + 1;
    }
    assert(@popCount(out) == bm.count());
    assert((out & ~mesh.all(profile.w2_max_n)) == 0);
    return out;
}

test "bp_peer View enforces knows, have bounds/forms, validate, done, and drop limits" {
    // body=5000 -> S=4096, k=2, n=3, parity=1, depth=2, wire_len=[4096, 904, 4096].
    const coding = try profile.derive(5_000, 2);
    const blk = try alloc_block(coding);
    defer testing.allocator.destroy(blk);
    const empty_blk = try alloc_block(try profile.derive(0, 1));
    defer testing.allocator.destroy(empty_blk);

    const bid = make_hash(1);
    var frame_buf: [256]u8 = undefined;
    var sibs: [2][32]u8 = @splat(@splat(0x11));
    var pay_trim: [904]u8 = @splat(0x22);
    var pay_full: [4096]u8 = @splat(0x33);

    var v = peer.View{ .id = bid };
    try testing.expect(!v.knows());

    // Pre-metadata calls fail closed with UnknownBlock.
    const h0 = try decode_have(&frame_buf, bid, .plain, .list, &.{0});
    try testing.expectError(error.UnknownBlock, v.have(h0, blk, false));
    try testing.expectError(error.UnknownBlock, v.drop(1, 0));
    const p1 = wire.PartView{
        .block_id = bid,
        .index = 1,
        .siblings = wire.HashListView.from_hashes(&sibs),
        .payload = &pay_trim,
    };
    try testing.expectError(error.UnknownBlock, v.validate(&p1, blk));

    // After header_received, view knows the block; non-proposer rejects relay and >parity pushes.
    v.header_received = true;
    try testing.expect(v.knows());
    const h_relay = try decode_have(&frame_buf, bid, .relay, .list, &.{0});
    try testing.expectError(error.UnauthorizedRelay, v.have(h_relay, blk, false));
    try testing.expectEqual(@as(Mask, 0), v.announces);

    // Bitmap with wrong length (2 bytes instead of ceil(3/8)=1) fails InvalidHave.
    const bad_bm = try decode_have(&frame_buf, bid, .plain, .{ .bitmap = 2 }, &.{0});
    try testing.expectError(error.InvalidHave, v.have(bad_bm, blk, false));
    // Index >= coding.n (3) fails InvalidHave.
    const oob_have = try decode_have(&frame_buf, bid, .plain, .list, &.{3});
    try testing.expectError(error.InvalidHave, v.have(oob_have, blk, false));

    // Non-proposer push up to parity (1) succeeds; second push fails TooManyPushes atomically;
    // repeat index fails RepeatHave; plain announce beyond parity succeeds.
    const push0 = try decode_have(&frame_buf, bid, .push, .{ .bitmap = 1 }, &.{0});
    try v.have(push0, blk, false);
    try testing.expectEqual(mesh.mask(0), v.pushes);
    try testing.expectEqual(@as(Mask, 0), v.relays);
    try testing.expect((v.may_send() & mesh.mask(0)) == 0);

    try testing.expectError(error.RepeatHave, v.have(push0, blk, false));
    const push1 = try decode_have(&frame_buf, bid, .push, .list, &.{1});
    try testing.expectError(error.TooManyPushes, v.have(push1, blk, false));
    try testing.expectEqual(mesh.mask(0), v.announces);

    const plain1 = try decode_have(&frame_buf, bid, .plain, .list, &.{1});
    try v.have(plain1, blk, false);
    try testing.expectEqual(mesh.mask(0) | mesh.mask(1), v.announces);

    // validate checks exact wire_len (trimmed vs full), exact tree_depth, and receive-once.
    var bad_len = p1;
    bad_len.payload = &pay_full;
    try testing.expectError(error.InvalidPart, v.validate(&bad_len, blk));
    var bad_depth = p1;
    bad_depth.siblings = wire.HashListView.from_hashes(sibs[0..1]);
    try testing.expectError(error.InvalidPart, v.validate(&bad_depth, blk));

    const bit1 = try v.validate(&p1, blk);
    try testing.expectEqual(mesh.mask(1), bit1);
    v.received |= bit1;
    try testing.expectError(error.RepeatPart, v.validate(&p1, blk));

    // StripeDone rejects stripe != 0 and empty-body stripe 0; silences may_send on valid done.
    try testing.expectError(error.InvalidStripe, v.done(1, blk));
    try testing.expectError(error.InvalidStripe, v.done(0, empty_blk));
    try v.done(0, blk);
    try testing.expectEqual(@as(Mask, 0), v.may_send());
    try testing.expectError(error.RepeatDone, v.done(0, blk));
    try v.done(null, blk);
    try testing.expectError(error.RepeatDone, v.done(null, blk));

    // Drop accounting enforces independent max_parts ceilings and fails closed on overflow.
    var vd = peer.View{ .id = bid, .header_sent = true };
    try vd.drop(mesh.max_parts, 0);
    try testing.expectEqual(@as(Mask, 0), vd.may_send());
    try testing.expectError(error.DropLimit, vd.drop(1, 0));
    try vd.drop(0, mesh.max_parts);
    try testing.expectError(error.DropLimit, vd.drop(0, 1));
}

test "bp_peer Views ring evicts oldest past propagation_depth and isolates peer views" {
    var a: peer.Views = undefined;
    var b: peer.Views = undefined;
    a.clear();
    b.clear();

    // Fill all 16 propagation_depth slots in peer A.
    for (0..wire.propagation_depth) |i| {
        const id = make_hash(@intCast(i + 1));
        const v = a.ensure(id);
        v.header_received = true;
        try testing.expectEqual(v, a.ensure(id));
    }
    try testing.expectEqual(wire.propagation_depth, a.count);
    try testing.expect(b.find(make_hash(1)) == null);

    // 17th distinct hash evicts slot 0 (tag 1) while retaining tags 2..17.
    const v17 = a.ensure(make_hash(17));
    v17.header_sent = true;
    try testing.expectEqual(wire.propagation_depth, a.count);
    try testing.expect(a.find(make_hash(1)) == null);
    try testing.expect(a.find(make_hash(2)) != null);
    try testing.expect(a.find(make_hash(17)) != null);

    // Peer B state for tag 17 stays isolated from peer A.
    const vb = b.ensure(make_hash(17));
    try testing.expect(!vb.knows());
    try testing.expect(a.find(make_hash(17)).?.knows());
}

test "bp_seeds plans compose cleanly with multi-peer bp_peer Views across 1..5 peers and rotation" {
    const coding = try profile.derive(2_000_000, 100); // k=64, n=86, parity=22
    const blk = try alloc_block(coding);
    defer testing.allocator.destroy(blk);

    const peer_ids = [_][32]u8{
        make_hash(0x10),
        make_hash(0x20),
        make_hash(0x30),
        make_hash(0x40),
        make_hash(0x50),
    };
    var frame_buf: [512]u8 = undefined;
    var rel_buf: [seeds.max_parts]u32 = undefined;
    var cov_buf: [seeds.max_parts]u32 = undefined;

    // Test m = 1, 2, 3, 4, 5 peers: proposer pushes (relay + cover) always pass View.have,
    // non-proposer forwarding of received view.relays as .push always fits within parity.
    for ([_]usize{ 1, 2, 3, 4, 5 }) |m| {
        var bid = make_hash(@intCast(m));
        bid[0] = @intCast(m); // exercises deterministic rotation
        const plan = try seeds.Plan.build(coding, bid, peer_ids[0..m]);
        var rx_views: [5]peer.View = undefined;
        var union_relays: Mask = 0;
        var union_seeds: Mask = 0;

        for (0..m) |p| {
            const pi: u32 = @intCast(p);
            rx_views[p] = .{ .id = bid, .header_received = true };
            const rel = plan.collect_indices(pi, .relay, &rel_buf);
            if (rel.len > 0) {
                const form = wire.HaveForm.smaller(coding.n, rel.len);
                const msg = try decode_have(&frame_buf, bid, .relay, form, rel);
                // Non-proposer must reject relay flags; proposer must accept them.
                try testing.expectError(error.UnauthorizedRelay, rx_views[p].have(msg, blk, false));
                try rx_views[p].have(msg, blk, true);
            }
            const cov = plan.collect_indices(pi, .cover, &cov_buf);
            if (cov.len > 0) {
                const form = wire.HaveForm.smaller(coding.n, cov.len);
                const msg = try decode_have(&frame_buf, bid, .push, form, cov);
                try rx_views[p].have(msg, blk, true);
            }
            // Relay masks across peers are disjoint and strictly <= parity.
            try testing.expectEqual(@as(Mask, 0), union_relays & rx_views[p].relays);
            try testing.expect(@popCount(rx_views[p].relays) <= coding.n - coding.k);
            union_relays |= rx_views[p].relays;
            union_seeds |= rx_views[p].pushes;

            // Relay peer forwards its received relays to a downstream peer as push-only: legal.
            if (rel.len > 0) {
                var downstream = peer.View{ .id = bid, .header_received = true };
                const fwd = try decode_have(
                    &frame_buf,
                    bid,
                    .push,
                    wire.HaveForm.smaller(coding.n, rel.len),
                    rel,
                );
                try downstream.have(fwd, blk, false);
                try testing.expectEqual(rx_views[p].relays, downstream.pushes);
            }
        }
        // Every non-padding part of the 2MB block is seeded across the peer views.
        try testing.expectEqual(mesh.all(coding.n), union_seeds);
        // On m=1, proposer relay cap overflow (23rd relay) still fails closed on View.have.
        if (m == 1) {
            var over = peer.View{ .id = bid, .header_received = true };
            var rel23: [23]u32 = undefined;
            for (&rel23, 0..) |*slot, i| slot.* = @intCast(i);
            const bad = try decode_have(&frame_buf, bid, .relay, .{ .bitmap = 11 }, &rel23);
            try testing.expectError(error.TooManyPushes, over.have(bad, blk, true));
        }
    }

    // Verify block_id rotation shifts which peer view receives relay bit 0 across 5 blocks.
    var saw_bit0: [5]bool = @splat(false);
    for (0..5) |r| {
        var bid = [_]u8{0} ** 32;
        bid[0] = @intCast(r);
        const plan = try seeds.Plan.build(coding, bid, &peer_ids);
        for (0..5) |p| {
            const rel = plan.collect_indices(@intCast(p), .relay, &rel_buf);
            var v = peer.View{ .id = bid, .header_received = true };
            const msg = try decode_have(&frame_buf, bid, .relay, .{ .bitmap = 11 }, rel);
            try v.have(msg, blk, true);
            if ((v.relays & mesh.mask(0)) != 0) saw_bit0[p] = true;
        }
    }
    for (saw_bit0) |seen| try testing.expect(seen);
}

test "bp_peer + bp_wants + bp_seeds: push precedence, send-once, clock timeout, fallback" {
    // body=40_000 -> S=4096, k=10, n=14, parity=4, depth=4.
    const coding = try profile.derive(40_000, 4);
    const blk = try alloc_block(coding);
    defer testing.allocator.destroy(blk);

    const bid = make_hash(0x77);
    const peer_ids = [_][32]u8{ make_hash(1), make_hash(2), make_hash(3) };
    const plan = try seeds.Plan.build(coding, bid, &peer_ids);

    var frame_buf: [256]u8 = undefined;
    var idx_buf: [seeds.max_parts]u32 = undefined;
    var sibs: [4][32]u8 = @splat(@splat(0x44));
    var pay_full: [4096]u8 = @splat(0x55);

    // Peer 0 acts as proposer pushing its planned seeds; Peer 1 is a relay announcing plain Haves.
    var v_prop = peer.View{ .id = bid, .header_received = true };
    const p0_rel = plan.collect_indices(0, .relay, &idx_buf);
    if (p0_rel.len > 0) {
        const msg = try decode_have(
            &frame_buf,
            bid,
            .relay,
            wire.HaveForm.smaller(coding.n, p0_rel.len),
            p0_rel,
        );
        try v_prop.have(msg, blk, true);
    }
    const p0_cov = plan.collect_indices(0, .cover, &idx_buf);
    if (p0_cov.len > 0) {
        const msg = try decode_have(
            &frame_buf,
            bid,
            .push,
            wire.HaveForm.smaller(coding.n, p0_cov.len),
            p0_cov,
        );
        try v_prop.have(msg, blk, true);
    }

    var v_relay = peer.View{ .id = bid, .header_received = true };
    // Relay peer pushes 2 indices (within parity=4) and plain-announces remaining parts.
    const push_set = [_]u32{ 0, 1 };
    const plain_set = [_]u32{ 2, 3, 4, 5, 6, 7 };
    try v_relay.have(try decode_have(&frame_buf, bid, .push, .list, &push_set), blk, false);
    try v_relay.have(
        try decode_have(&frame_buf, bid, .plain, wire.HaveForm.smaller(coding.n, 6), &plain_set),
        blk,
        false,
    );

    // Requester pulls unpushed announced indices from v_relay at deterministic time t0 = 10_000 ms.
    var client = wants.Client{};
    var server = wants.Server{};
    client.init();
    server.init();
    var sender_view = peer.View{ .id = bid, .header_sent = true };
    // Sender already received part 3 from requester, so sender_view.may_send() must skip slot 3.
    sender_view.received |= mesh.mask(3);

    const t0: u64 = 10_000;
    const pullable = v_relay.announces & ~v_relay.pushes;
    const req_bm = mask_to_bitmap(pullable, 4); // slots {2, 3, 4, 5}
    v_relay.requested |= bitmap_to_mask(req_bm);
    const want_msg = try client.reserve(bid, coding, 0, req_bm, t0);
    try server.admit(want_msg, coding, false);

    // Pushed part 0 arrives on v_relay: push-before-Want attribution must succeed without spending
    // the live Want, and receiving it updates v_relay.received.
    const part0 = wire.PartView{
        .block_id = bid,
        .index = 0,
        .siblings = wire.HashListView.from_hashes(&sibs),
        .payload = &pay_full,
    };
    const bit0 = try v_relay.validate(&part0, blk);
    try client.attribute(bid, 0, (v_relay.pushes & bit0) != 0);
    v_relay.received |= bit0;

    // Server serves the Want while respecting sender_view.may_send() (skips slot 3 -> sends 2,4,5).
    const req = server.front().?;
    var served_mask: Mask = 0;
    while (req.next()) |slot| {
        if ((sender_view.may_send() & mesh.mask(slot)) == 0) continue;
        const wlen = coding.wire_len(slot).?;
        const pview = wire.PartView{
            .block_id = bid,
            .index = slot,
            .siblings = wire.HashListView.from_hashes(&sibs),
            .payload = pay_full[0..wlen],
        };
        const bit = try v_relay.validate(&pview, blk);
        try client.attribute(bid, slot, (v_relay.pushes & bit) != 0);
        v_relay.received |= bit;
        sender_view.sent |= bit;
        req.sent_one();
        served_mask |= bit;
    }
    try testing.expectEqual(mesh.mask(2) | mesh.mask(4) | mesh.mask(5), served_mask);
    try testing.expect((sender_view.may_send() & served_mask) == 0);
    const end_msg = req.end();
    try testing.expectEqual(@as(u16, 3), end_msg.sent);
    try client.finish(end_msg);
    server.pop();
    try testing.expectEqual(@as(u32, 0), client.pending());

    // Deterministic deadline expiry + fallback path: reserve slots {6, 7} and let peer stall.
    const stall_bm = mask_to_bitmap(mesh.mask(6) | mesh.mask(7), 2);
    const stall_want = try client.reserve(bid, coding, 0, stall_bm, t0 + 500);
    const deadline = client.next_deadline_ms().?;
    try testing.expect(!client.expired(deadline - 1));
    try testing.expect(client.expired(deadline));

    // On timeout/fallback, drop the view (silencing sends) and retire subsequent server wants.
    try v_relay.drop(0, 1);
    try testing.expectEqual(@as(Mask, 0), v_relay.may_send());
    try server.admit(stall_want, null, true);
    const ret_req = server.front().?;
    try testing.expect(ret_req.next() == null);
    const ret_end = ret_req.end();
    try testing.expectEqual(wire.WantEndReason.retired, ret_end.reason);
    try testing.expectEqual(@as(u16, 0), ret_end.sent);
    try client.finish(ret_end);
    server.pop();

    // After proposer sends BlockDone, view allows repair pulls over all n and silences sends.
    try v_prop.done(null, blk);
    try testing.expectEqual(@as(Mask, 0), v_prop.may_send());
    const repair_missing = mesh.all(coding.n) & ~(v_prop.received | v_relay.received);
    try testing.expect(repair_missing != 0);
}

test "bp_peer Views enforces shared 344-unit dropped allowance and top <= height+32 retired" {
    var views: peer.Views = undefined;
    views.clear();
    try testing.expectEqual(@as(u32, 344), views.dropped_parts_allowance);
    try testing.expectEqual(@as(u32, 344), views.dropped_indices_allowance);

    const b1 = make_hash(0x81);
    const b2 = make_hash(0x82);
    const b_unknown = make_hash(0x83);

    // Data for a block whose metadata never crossed fails with UnknownBlock.
    try testing.expectError(error.UnknownBlock, views.charge_dropped(b_unknown, 1, 0));

    // Shared 344-unit allowance across multiple dropped blocks.
    views.mark_dropped(b1);
    views.mark_dropped(b2);
    try views.charge_dropped(b1, 200, 180);
    try views.charge_dropped(b2, 144, 164);
    try testing.expectEqual(@as(u32, 0), views.dropped_indices_allowance);
    try testing.expectEqual(@as(u32, 0), views.dropped_parts_allowance);
    try testing.expectError(error.DropLimit, views.charge_dropped(b1, 1, 0));
    try testing.expectError(error.DropLimit, views.charge_dropped(b2, 0, 1));

    // Height advance refills +86 per height up to cap 344 (monotonic: lower height ignored).
    views.advance_top(10);
    try testing.expectEqual(@as(u32, 344), views.dropped_parts_allowance);
    try testing.expectEqual(@as(u32, 344), views.dropped_indices_allowance);
    try views.charge_dropped(b1, 300, 300);
    views.advance_top(9); // non-monotonic ignored
    try testing.expectEqual(@as(u32, 44), views.dropped_parts_allowance);
    views.advance_top(11); // +1 height => +86 => 130
    try testing.expectEqual(@as(u32, 130), views.dropped_parts_allowance);
    try testing.expectEqual(@as(u32, 130), views.dropped_indices_allowance);

    // Retired counters: track remaining parts/indices from View while top <= height + 32.
    const r_crossed = make_hash(0x91);
    const r_unseen = make_hash(0x92);
    const vr = views.ensure(r_crossed);
    vr.header_received = true;
    vr.announces = mesh.mask(0) | mesh.mask(1);
    vr.received = mesh.mask(0);
    views.retire(r_crossed, 11, 10);
    views.retire(r_unseen, 11, 4);

    // r_crossed has 10 - 1 = 9 parts, 10 - 2 = 8 indices remaining; r_unseen has 4 & 4.
    try testing.expect(try views.charge_retired(r_crossed, 8, 9));
    try testing.expectError(error.DropLimit, views.charge_retired(r_crossed, 1, 0));
    try testing.expectError(error.DropLimit, views.charge_retired(r_crossed, 0, 1));
    try testing.expect(try views.charge_retired(r_unseen, 4, 4));
    try testing.expectError(error.DropLimit, views.charge_retired(r_unseen, 0, 1));

    // At top = 11 + 32 = 43, retired records are still kept.
    views.advance_top(43);
    try testing.expect(views.find_retired(r_crossed) != null);
    try testing.expect(views.find_retired(r_unseen) != null);

    // At top = 44 (> 11 + 32), retired records expire: r_crossed becomes dropped, r_unseen unknown.
    views.advance_top(44);
    try testing.expect(views.find_retired(r_crossed) == null);
    try testing.expect(views.find_retired(r_unseen) == null);
    try testing.expect(views.is_dropped(r_crossed));
    try testing.expect(!views.is_dropped(r_unseen));
    try views.charge_dropped(r_crossed, 1, 1);
    try testing.expectError(error.UnknownBlock, views.charge_dropped(r_unseen, 1, 0));
}
