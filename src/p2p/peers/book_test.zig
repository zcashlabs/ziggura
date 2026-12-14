//! Deterministic unit and adversarial state-machine tests for `src/p2p/peers/book.zig`.
//!
//! Exercises trust isolation (learned untrusted inactive by default), dual node-id/endpoint
//! deduplication, eviction protection for seeds and proven peers, fair round-robin scheduling,
//! monotonic lease fencing against stale callbacks, fail-closed remote-key mismatch handling,
//! deterministic seeded exponential backoff, canonical warm-start persistence across clock
//! resets, IPv4/IPv6 loopback vs unicast policy, and multi-seed adversarial simulation.
//! Zero sockets, zero real file I/O, zero OS entropy.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const pb = @import("book.zig");
const seed_rng = @import("../../common/root.zig").seed;

fn make_id(tag: u8) pb.NodeId {
    assert(tag != 0);
    var id: pb.NodeId = @splat(0);
    id[0] = tag;
    id[15] = tag ^ 0x5a;
    id[31] = ~tag;
    assert(!pb.addr.is_zero_node_id(id));
    return id;
}

fn assert_book_invariants(comptime cap: u16, book: *const pb.Book(cap)) void {
    assert(book.initialized);
    assert(book.count_val <= cap);
    assert(book.active_leases <= book.config.max_active_leases);
    assert(book.dial_cursor < cap);
    assert(book.next_lease_id >= 1);

    var occupied_n: u16 = 0;
    var active_n: u16 = 0;
    for (&book.entries, 0..) |*e, i| {
        if (!e.occupied) continue;
        occupied_n += 1;
        assert(!pb.addr.is_zero_node_id(e.node_id));
        if (book.config.self_node_id) |own| assert(!pb.addr.node_id_eql_ct(e.node_id, own));
        e.endpoint.validate(book.config.scope) catch unreachable;
        pb.codec.validate_trust_invariants(
            e.origin,
            e.trust,
            e.quarantined,
            e.success_count,
        ) catch unreachable;
        assert(e.fail_streak <= pb.max_fail_streak);
        assert((e.state == .idle) == (e.lease_id == 0));
        if (e.state != .idle) {
            active_n += 1;
            assert(e.lease_id < book.next_lease_id);
        }
        if (e.state != .connected) assert(!e.proven_in_lease);
        for (book.entries[0..i]) |*p| {
            if (!p.occupied) continue;
            assert(!std.mem.eql(u8, &p.node_id, &e.node_id));
            assert(!p.endpoint.eql(e.endpoint));
            if (p.state != .idle and e.state != .idle) assert(p.lease_id != e.lease_id);
        }
    }
    assert(occupied_n == book.count_val);
    assert(active_n == book.active_leases);
}

test "config validation fails closed on invalid bounds and zero self id" {
    var book: pb.PeerBook = undefined;
    try testing.expectError(error.InvalidNodeId, book.init(.{
        .self_node_id = pb.addr.zero_node_id,
    }));
    try testing.expectError(error.InvalidConfig, book.init(.{ .max_active_leases = 0 }));
    try testing.expectError(error.InvalidConfig, book.init(.{
        .max_active_leases = pb.default_capacity + 1,
    }));
    try testing.expectError(error.InvalidConfig, book.init(.{ .base_backoff_ms = 0 }));
    try testing.expectError(error.InvalidConfig, book.init(.{
        .base_backoff_ms = 5_000,
        .max_backoff_ms = 4_000,
    }));
    try testing.expectError(error.InvalidConfig, book.init(.{
        .max_backoff_ms = 60_000,
        .key_mismatch_backoff_ms = 30_000,
    }));
    try testing.expectError(error.InvalidConfig, book.init(.{ .dial_timeout_ms = 0 }));
    try testing.expectError(error.InvalidConfig, book.init(.{ .jitter_pct = 51 }));

    try book.init(.{ .self_node_id = make_id(0x01) });
    assert_book_invariants(pb.default_capacity, &book);
}

test "trust tiers: untrusted learned peers stay inactive by default, seeds and proven dial" {
    var book: pb.PeerBook = undefined;
    try book.init(.{ .seed = 101 });

    // Learned peers are tracked & deduped, but NOT dialable by default.
    const learned_id = make_id(0x10);
    const learned_ep = pb.Endpoint.loopback_v4(41_010);
    try testing.expectEqual(
        pb.LearnOutcome.inserted,
        try book.learn_peer(learned_id, learned_ep, 1_000),
    );
    try testing.expectEqual(@as(u16, 1), book.count());
    try testing.expectEqual(@as(u16, 0), book.dialable_count());
    try testing.expect((try book.select_next_dial(1_000)) == null);
    try testing.expect(book.next_dial_at_ms() == null);

    // Configured seed IS dialable immediately and upgrades to proven on verified success.
    const seed_id = make_id(0x11);
    const seed_ep = pb.Endpoint.loopback_v4(41_011);
    try book.add_seed(seed_id, seed_ep, 1_000);
    try testing.expectEqual(@as(u16, 1), book.dialable_count());

    const lease = (try book.select_next_dial(1_000)).?;
    try testing.expectEqual(seed_id, lease.node_id);
    try testing.expectEqual(pb.Origin.seed, lease.origin);
    try testing.expectEqual(pb.Trust.seed, lease.trust);
    try book.on_connected(lease.lease_id, seed_id, 1_100);
    try book.on_success(lease.lease_id, 1_200);

    const view = book.lookup_by_node_id(seed_id).?;
    try testing.expectEqual(pb.Origin.seed, view.origin);
    try testing.expectEqual(pb.Trust.proven, view.trust);
    try testing.expectEqual(@as(u32, 1), view.success_count);

    // Explicitly upgrading learned peer to seed makes it dialable.
    try book.add_seed(learned_id, learned_ep, 1_300);
    try testing.expectEqual(@as(u16, 2), book.dialable_count());
    const lease2 = (try book.select_next_dial(1_300)).?;
    try testing.expectEqual(learned_id, lease2.node_id);
    assert_book_invariants(pb.default_capacity, &book);

    // Opt-in allow_untrusted_dial activates learned peers, still preferring trusted first.
    var opt_book: pb.PeerBook = undefined;
    try opt_book.init(.{ .seed = 102, .allow_untrusted_dial = true });
    _ = try opt_book.learn_peer(make_id(0x20), pb.Endpoint.loopback_v4(41_020), 100);
    try opt_book.add_seed(make_id(0x21), pb.Endpoint.loopback_v4(41_021), 100);
    const first = (try opt_book.select_next_dial(100)).?;
    try testing.expectEqual(make_id(0x21), first.node_id);
    const second = (try opt_book.select_next_dial(100)).?;
    try testing.expectEqual(make_id(0x20), second.node_id);
    try testing.expectEqual(pb.Trust.untrusted, second.trust);
    assert_book_invariants(pb.default_capacity, &opt_book);
}

test "deduplication and anti-hijack across node ids, endpoints, self id, and v4/v6 scopes" {
    const own_id = make_id(0x01);
    var book: pb.PeerBook = undefined;
    try book.init(.{ .self_node_id = own_id, .scope = .loopback_only });

    const id_a = make_id(0x31);
    const id_b = make_id(0x32);
    const ep_a = pb.Endpoint.loopback_v4(42_001);
    const ep_b = pb.Endpoint.loopback_v6(42_002);

    try testing.expectError(error.SelfNodeId, book.add_seed(own_id, ep_a, 100));
    try testing.expectError(error.InvalidNodeId, book.learn_peer(pb.addr.zero_node_id, ep_a, 100));
    try testing.expectError(
        error.NonLoopbackDisallowed,
        book.add_seed(id_a, pb.Endpoint.init_v4(.{ 198, 51, 100, 9 }, 8233), 100),
    );
    try testing.expectError(
        error.NonCanonicalAddress,
        book.add_seed(id_a, pb.Endpoint.init_v6(.{
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
        }, 42_001), 100),
    );

    try book.add_seed(id_a, ep_a, 100);
    // Exact duplicate learn is idempotent and never downgrades seed.
    try testing.expectEqual(pb.LearnOutcome.already_known, try book.learn_peer(id_a, ep_a, 200));
    try testing.expectEqual(pb.Origin.seed, book.lookup_by_node_id(id_a).?.origin);

    // Untrusted learn cannot hijack existing node_id to a new endpoint or hijack its endpoint.
    try testing.expectError(error.IdentityConflict, book.learn_peer(id_a, ep_b, 200));
    try testing.expectError(error.EndpointConflict, book.learn_peer(id_b, ep_a, 200));

    // Seed move while busy fails closed; when idle, updates endpoint and resets trust to .seed.
    const l = (try book.select_next_dial(200)).?;
    try book.on_connected(l.lease_id, id_a, 210);
    try book.on_success(l.lease_id, 220);
    try testing.expectError(error.PeerBusy, book.add_seed(id_a, ep_b, 230));
    try testing.expectError(error.PeerBusy, book.remove_peer(id_a));
    try book.on_disconnected(l.lease_id, .clean, 6_000);
    try book.add_seed(id_a, ep_b, 6_100);
    try testing.expect(book.lookup_by_endpoint(ep_a) == null);
    try testing.expectEqual(pb.Trust.seed, book.lookup_by_endpoint(ep_b).?.trust);

    // Future any_unicast scope accepts both public IPv4 and IPv6 unicast endpoints.
    var pub_book: pb.PeerBook = undefined;
    try pub_book.init(.{ .scope = .any_unicast, .network = .mainnet });
    try pub_book.add_seed(id_a, pb.Endpoint.init_v4(.{ 203, 0, 113, 5 }, 8233), 100);
    try pub_book.add_seed(id_b, pb.Endpoint.init_v6(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    }, 8233), 100);
    try testing.expectEqual(@as(u16, 2), pub_book.count());
    assert_book_invariants(pb.default_capacity, &book);
    assert_book_invariants(pb.default_capacity, &pub_book);
}

test "eviction protects seeds, proven peers, and active leases under untrusted flood" {
    var book: pb.Book(4) = undefined;
    try book.init(.{ .seed = 202, .max_active_leases = 4, .allow_untrusted_dial = true });

    const seed_id = make_id(0x41);
    const proven_id = make_id(0x42);
    const fail_untrusted = make_id(0x43);
    const fresh_untrusted = make_id(0x44);

    try book.add_seed(seed_id, pb.Endpoint.loopback_v4(43_001), 100);
    _ = try book.learn_peer(proven_id, pb.Endpoint.loopback_v4(43_002), 100);
    _ = try book.learn_peer(fail_untrusted, pb.Endpoint.loopback_v4(43_003), 100);
    _ = try book.learn_peer(fresh_untrusted, pb.Endpoint.loopback_v4(43_004), 100);

    // Dial all 4; prove proven_id, fail fail_untrusted, keep seed_id & fresh_untrusted clean.
    var leases: [4]pb.DialLease = undefined;
    for (0..4) |i| leases[i] = (try book.select_next_dial(100)).?;
    for (leases) |l| {
        if (std.mem.eql(u8, &l.node_id, &proven_id)) {
            try book.on_connected(l.lease_id, proven_id, 150);
            try book.on_success(l.lease_id, 200);
            try book.on_disconnected(l.lease_id, .clean, 6_000);
        } else if (std.mem.eql(u8, &l.node_id, &fail_untrusted)) {
            try book.on_disconnected(l.lease_id, .transport, 200);
        } else {
            try book.on_disconnected(l.lease_id, .clean, 200);
        }
    }

    // New learned peer evicts the failed untrusted slot, never touching seed or proven peer.
    const newcomer = make_id(0x45);
    try testing.expectEqual(
        pb.LearnOutcome.inserted,
        try book.learn_peer(newcomer, pb.Endpoint.loopback_v4(43_005), 7_000),
    );
    try testing.expect(book.lookup_by_node_id(fail_untrusted) == null);
    try testing.expect(book.lookup_by_node_id(seed_id) != null);
    try testing.expect(book.lookup_by_node_id(proven_id) != null);

    // Another learned peer cannot evict fresh (unfailed) untrusted or proven/seed peers.
    const flood_id = make_id(0x46);
    _ = try book.learn_peer(flood_id, pb.Endpoint.loopback_v4(43_006), 7_100);
    try testing.expect(book.lookup_by_node_id(fresh_untrusted) == null);
    try testing.expectError(
        error.BookFull,
        book.learn_peer(make_id(0x47), pb.Endpoint.loopback_v4(43_007), 7_200),
    );

    // Operator add_seed CAN evict idle untrusted slots, but NEVER proven peers or other seeds.
    try book.add_seed(make_id(0x48), pb.Endpoint.loopback_v4(43_008), 7_300);
    try book.add_seed(make_id(0x49), pb.Endpoint.loopback_v4(43_009), 7_400);
    try testing.expect(book.lookup_by_node_id(proven_id) != null);
    try testing.expect(book.lookup_by_node_id(seed_id) != null);
    // Book now holds 3 seeds + 1 proven peer: completely protected against eviction.
    try testing.expectError(
        error.BookFull,
        book.add_seed(make_id(0x4a), pb.Endpoint.loopback_v4(43_010), 7_500),
    );
    assert_book_invariants(4, &book);
}

test "fair round-robin dial scheduling, lease cap, dial timeout expiry, and next_dial_at_ms" {
    var book: pb.Book(8) = undefined;
    try book.init(.{
        .seed = 303,
        .max_active_leases = 2,
        .base_backoff_ms = 1_000,
        .clean_reconnect_ms = 500,
        .dial_timeout_ms = 5_000,
        .jitter_pct = 0,
    });

    const ids = [_]pb.NodeId{ make_id(0x51), make_id(0x52), make_id(0x53), make_id(0x54) };
    for (ids, 0..) |id, i| {
        try book.add_seed(id, pb.Endpoint.loopback_v4(@intCast(44_000 + i)), 1_000);
    }

    // Round 1: slots 0 & 1 leased; 3rd call blocked by max_active_leases = 2.
    const l0 = (try book.select_next_dial(1_000)).?;
    const l1 = (try book.select_next_dial(1_000)).?;
    try testing.expectEqual(ids[0], l0.node_id);
    try testing.expectEqual(ids[1], l1.node_id);
    try testing.expect((try book.select_next_dial(1_000)) == null);
    // Next wakeup when full is the earliest dialing timeout (1_000 + 5_000 = 6_000).
    try testing.expectEqual(@as(?u64, 6_000), book.next_dial_at_ms());

    // Prove & cleanly disconnect l0 and l1; next fair dials MUST pick slots 2 & 3 first.
    try book.on_connected(l0.lease_id, ids[0], 1_100);
    try book.on_success(l0.lease_id, 1_200);
    try book.on_disconnected(l0.lease_id, .clean, 1_300);
    try book.on_connected(l1.lease_id, ids[1], 1_100);
    try book.on_success(l1.lease_id, 1_200);
    try book.on_disconnected(l1.lease_id, .clean, 1_300);

    const l2 = (try book.select_next_dial(2_000)).?;
    const l3 = (try book.select_next_dial(2_000)).?;
    try testing.expectEqual(ids[2], l2.node_id);
    try testing.expectEqual(ids[3], l3.node_id);

    // Let l2 & l3 wedge past dial_timeout_ms (2_000 + 5_000 = 7_000); select_next_dial expires
    // them automatically and rotates back fairly to ids[0] & ids[1].
    const l4 = (try book.select_next_dial(7_000)).?;
    const l5 = (try book.select_next_dial(7_000)).?;
    try testing.expectEqual(@as(u64, 2), book.stats().leases_expired);
    try testing.expectEqual(ids[0], l4.node_id);
    try testing.expectEqual(ids[1], l5.node_id);
    assert_book_invariants(8, &book);
}

test "stale disconnect fencing blocks double disconnect, expired lease, and out-of-phase calls" {
    var book: pb.PeerBook = undefined;
    try book.init(.{
        .seed = 404,
        .base_backoff_ms = 1_000,
        .dial_timeout_ms = 2_000,
        .jitter_pct = 0,
    });
    const id = make_id(0x61);
    try book.add_seed(id, pb.Endpoint.loopback_v4(45_001), 1_000);

    // Zero lease id always fenced.
    try testing.expectError(error.StaleLease, book.on_disconnected(0, .clean, 1_000));
    try testing.expectError(error.StaleLease, book.on_connected(0, id, 1_000));
    try testing.expectError(error.StaleLease, book.on_success(0, 1_000));

    // Out-of-phase on_success while still dialing rejected fail-closed.
    const l1 = (try book.select_next_dial(1_000)).?;
    try testing.expectError(error.InvalidLeaseState, book.on_success(l1.lease_id, 1_100));

    // Expire l1 at t=3_000 (backoff = 1_000 -> ready at 4_000), issue fresh l2 at t=4_000.
    try testing.expectEqual(@as(u16, 1), book.expire_leases(3_000));
    const l2 = (try book.select_next_dial(4_000)).?;
    try testing.expect(l2.lease_id > l1.lease_id);
    try book.on_connected(l2.lease_id, id, 4_100);

    // Duplicate on_connected on l2 rejected without corrupting state.
    try testing.expectError(error.InvalidLeaseState, book.on_connected(l2.lease_id, id, 4_150));

    // Stale callbacks referencing expired l1 are fenced and leave active l2 untouched!
    try testing.expectError(error.StaleLease, book.on_disconnected(l1.lease_id, .timeout, 4_200));
    try testing.expectError(error.StaleLease, book.on_connected(l1.lease_id, id, 4_200));
    try testing.expectError(error.StaleLease, book.on_success(l1.lease_id, 4_200));
    try testing.expectEqual(@as(u16, 1), book.active_count());
    try testing.expectEqual(l2.lease_id, book.lookup_by_node_id(id).?.lease_id);

    // Clean disconnect on l2 followed by duplicate disconnect on l2 is fenced.
    try book.on_success(l2.lease_id, 4_300);
    try book.on_disconnected(l2.lease_id, .clean, 4_400);
    try testing.expectError(error.StaleLease, book.on_disconnected(l2.lease_id, .transport, 4_500));
    try testing.expectEqual(@as(u16, 0), book.lookup_by_node_id(id).?.fail_streak);
    assert_book_invariants(pb.default_capacity, &book);
}

test "unexpected remote key fails closed on both on_connected and on_disconnected" {
    var book: pb.PeerBook = undefined;
    try book.init(.{
        .seed = 505,
        .allow_untrusted_dial = true,
        .key_mismatch_backoff_ms = 300_000,
    });

    const seed_id = make_id(0x71);
    const learned_id = make_id(0x72);
    const imposter_id = make_id(0x7f);
    try book.add_seed(seed_id, pb.Endpoint.loopback_v4(46_001), 1_000);
    _ = try book.learn_peer(learned_id, pb.Endpoint.loopback_v4(46_002), 1_000);

    // First prove learned_id, then simulate later MITM key mismatch on re-dial.
    const l_seed = (try book.select_next_dial(1_000)).?;
    const l_learn = (try book.select_next_dial(1_000)).?;
    try book.on_connected(l_learn.lease_id, learned_id, 1_100);
    try book.on_success(l_learn.lease_id, 1_200);
    try book.on_disconnected(l_learn.lease_id, .clean, 1_300);

    // Seed receives wrong remote key during on_connected -> fail closed + quarantine.
    try testing.expectError(
        error.UnexpectedRemoteKey,
        book.on_connected(l_seed.lease_id, imposter_id, 2_000),
    );
    const sv = book.lookup_by_node_id(seed_id).?;
    try testing.expectEqual(pb.SlotState.idle, sv.state);
    try testing.expect(sv.quarantined);
    try testing.expectEqual(pb.Trust.seed, sv.trust);
    try testing.expectEqual(@as(u32, 1), sv.key_mismatch_count);
    try testing.expectEqual(@as(u64, 302_000), sv.next_attempt_ms);

    // Proven learned peer hits key_mismatch reported via on_disconnected -> demoted & quarantined.
    const l_learn2 = (try book.select_next_dial(5_000)).?;
    try testing.expectEqual(learned_id, l_learn2.node_id);
    try book.on_disconnected(l_learn2.lease_id, .key_mismatch, 5_100);
    const lv = book.lookup_by_node_id(learned_id).?;
    try testing.expect(lv.quarantined);
    try testing.expectEqual(pb.Trust.untrusted, lv.trust);
    try testing.expectEqual(@as(u32, 1), lv.key_mismatch_count);
    // Learned peer will NOT be dialed again even after quarantine backoff expires.
    try testing.expect((try book.select_next_dial(400_000)).?.node_id[0] == seed_id[0]);
    try testing.expect((try book.select_next_dial(400_000)) == null);

    // Explicit clear_quarantine unblocks a quarantined seed immediately when idle.
    const l_seed2 = book.lookup_by_node_id(seed_id).?.lease_id;
    try book.on_disconnected(l_seed2, .key_mismatch, 400_100);
    try book.clear_quarantine(seed_id, 400_200);
    try testing.expect(!book.lookup_by_node_id(seed_id).?.quarantined);
    try testing.expectEqual(seed_id, (try book.select_next_dial(400_200)).?.node_id);
    assert_book_invariants(pb.default_capacity, &book);

    // When allow_quarantined_seed_retry is false, quarantined seed stays paused past backoff.
    var strict: pb.PeerBook = undefined;
    try strict.init(.{
        .seed = 506,
        .allow_quarantined_seed_retry = false,
        .key_mismatch_backoff_ms = 300_000,
    });
    try strict.add_seed(seed_id, pb.Endpoint.loopback_v4(46_010), 1_000);
    const ls = (try strict.select_next_dial(1_000)).?;
    try testing.expectError(
        error.UnexpectedRemoteKey,
        strict.on_connected(ls.lease_id, imposter_id, 1_100),
    );
    try testing.expect((try strict.select_next_dial(1_000_000)) == null);
    try strict.clear_quarantine(seed_id, 1_000_000);
    try testing.expectEqual(seed_id, (try strict.select_next_dial(1_000_000)).?.node_id);
    assert_book_invariants(pb.default_capacity, &strict);
}

test "deterministic seeded backoff, rapid-flap penalty, stable reset, and streak cap" {
    var b1: pb.PeerBook = undefined;
    var b2: pb.PeerBook = undefined;
    var b3: pb.PeerBook = undefined;
    const cfg_a = pb.Config{
        .seed = 0xdead_beef_0001,
        .base_backoff_ms = 1_000,
        .max_backoff_ms = 16_000,
        .jitter_pct = 25,
    };
    var cfg_b = cfg_a;
    cfg_b.seed = 0xdead_beef_0002;
    try b1.init(cfg_a);
    try b2.init(cfg_a);
    try b3.init(cfg_b);

    const id = make_id(0x81);
    const ep = pb.Endpoint.loopback_v4(47_001);
    try b1.add_seed(id, ep, 0);
    try b2.add_seed(id, ep, 0);
    try b3.add_seed(id, ep, 0);

    var t: u64 = 0;
    var saw_diff_seed = false;
    for (0..80) |_| {
        const l1 = (try b1.select_next_dial(t)).?;
        const l2 = (try b2.select_next_dial(t)).?;
        const l3 = (try b3.select_next_dial(t)).?;
        try b1.on_disconnected(l1.lease_id, .transport, t);
        try b2.on_disconnected(l2.lease_id, .transport, t);
        try b3.on_disconnected(l3.lease_id, .transport, t);
        const n1 = b1.lookup_by_node_id(id).?.next_attempt_ms;
        const n2 = b2.lookup_by_node_id(id).?.next_attempt_ms;
        const n3 = b3.lookup_by_node_id(id).?.next_attempt_ms;
        try testing.expectEqual(n1, n2);
        try testing.expect(n1 - t >= cfg_a.base_backoff_ms);
        try testing.expect(n1 - t <= cfg_a.max_backoff_ms);
        if (n1 != n3) saw_diff_seed = true;
        t = @max(n1, n3);
    }
    try testing.expect(saw_diff_seed);
    try testing.expectEqual(pb.max_fail_streak, b1.lookup_by_node_id(id).?.fail_streak);

    // Rapid clean flap (connected < min_stable_session_ms, not proven) still backs off;
    // proven clean disconnect resets fail_streak to 0.
    const lf = (try b1.select_next_dial(t)).?;
    try b1.on_connected(lf.lease_id, id, t + 10);
    try b1.on_disconnected(lf.lease_id, .clean, t + 20);
    try testing.expectEqual(pb.max_fail_streak, b1.lookup_by_node_id(id).?.fail_streak);

    t = b1.lookup_by_node_id(id).?.next_attempt_ms;
    const lp = (try b1.select_next_dial(t)).?;
    try b1.on_connected(lp.lease_id, id, t + 10);
    try b1.on_success(lp.lease_id, t + 20);
    try b1.on_disconnected(lp.lease_id, .clean, t + 30);
    try testing.expectEqual(@as(u16, 0), b1.lookup_by_node_id(id).?.fail_streak);
    assert_book_invariants(pb.default_capacity, &b1);
}

test "canonical persistence round-trip, clock-reset warm start, and atomic error handling" {
    // Two books with identical entries inserted in opposite orders MUST encode identically.
    var book_a: pb.PeerBook = undefined;
    var book_b: pb.PeerBook = undefined;
    try book_a.init(.{ .network = .regtest, .scope = .loopback_only, .jitter_pct = 0 });
    try book_b.init(.{ .network = .regtest, .scope = .loopback_only, .jitter_pct = 0 });

    const id1 = make_id(0x91);
    const id2 = make_id(0x92);
    const ep1 = pb.Endpoint.loopback_v4(48_001);
    const ep2 = pb.Endpoint.loopback_v6(48_002);

    try book_a.add_seed(id1, ep1, 10_000);
    _ = try book_a.learn_peer(id2, ep2, 10_000);
    _ = try book_b.learn_peer(id2, ep2, 10_000);
    try book_b.add_seed(id1, ep1, 10_000);

    // Put id1 in active backoff (next_attempt = 5_001_000) before saving at 5_000_000.
    const la = (try book_a.select_next_dial(5_000_000)).?;
    try book_a.on_disconnected(la.lease_id, .transport, 5_000_000);
    const lb = (try book_b.select_next_dial(5_000_000)).?;
    try book_b.on_disconnected(lb.lease_id, .transport, 5_000_000);

    var buf_a: [pb.PeerBook.snapshot_max_bytes]u8 = undefined;
    var buf_b: [pb.PeerBook.snapshot_max_bytes]u8 = undefined;
    const snap_a = try book_a.encode_snapshot(&buf_a, 5_000_000);
    const snap_b = try book_b.encode_snapshot(&buf_b, 5_000_000);
    try testing.expectEqualSlices(u8, snap_a, snap_b);

    // Warm start with fresh monotonic clock (now_ms = 200 << saved_at_ms = 5_000_000):
    // remaining 1_000 ms backoff is preserved cleanly as 1_200 ms, never locked for 5_000 s.
    var warm: pb.PeerBook = undefined;
    try warm.init(.{ .network = .regtest, .scope = .loopback_only, .jitter_pct = 0 });
    try testing.expectEqual(@as(u16, 2), try warm.restore_snapshot(snap_a, 200));
    try testing.expectEqual(@as(u16, 0), warm.active_count());
    try testing.expectEqual(@as(u64, 1_200), warm.lookup_by_node_id(id1).?.next_attempt_ms);
    try testing.expect((try warm.select_next_dial(1_199)) == null);
    try testing.expectEqual(id1, (try warm.select_next_dial(1_200)).?.node_id);

    // Corrupt snapshot fails atomically without mutating live warm book state!
    const pre_restore_lease = warm.lookup_by_node_id(id1).?.lease_id;
    var corrupt: [pb.PeerBook.snapshot_max_bytes]u8 = undefined;
    @memcpy(corrupt[0..snap_a.len], snap_a);
    corrupt[snap_a.len - 1] ^= 0x80;
    try testing.expectError(
        error.IntegrityCheckFailed,
        warm.restore_snapshot(corrupt[0..snap_a.len], 2_000),
    );
    try testing.expectEqual(@as(u16, 2), warm.count());
    try testing.expectEqual(@as(u16, 1), warm.active_count());

    // Valid restore clears active leases and fences pre-restore lease IDs permanently.
    _ = try warm.restore_snapshot(snap_a, 2_000);
    try testing.expectEqual(@as(u16, 0), warm.active_count());
    try testing.expectError(
        error.StaleLease,
        warm.on_disconnected(pre_restore_lease, .clean, 2_000),
    );

    // Proven learned peers survive warm start and dial even when allow_untrusted_dial=false.
    var learned_book: pb.PeerBook = undefined;
    try learned_book.init(.{ .allow_untrusted_dial = true, .jitter_pct = 0 });
    _ = try learned_book.learn_peer(id1, ep1, 100);
    _ = try learned_book.learn_peer(id2, ep2, 100);
    const lp = (try learned_book.select_next_dial(100)).?;
    try learned_book.on_connected(lp.lease_id, id1, 150);
    try learned_book.on_success(lp.lease_id, 200);
    try learned_book.on_disconnected(lp.lease_id, .clean, 300);
    const snap_p = try learned_book.encode_snapshot(&buf_a, 2_000);

    var default_warm: pb.PeerBook = undefined;
    try default_warm.init(.{ .allow_untrusted_dial = false, .jitter_pct = 0 });
    _ = try default_warm.restore_snapshot(snap_p, 100);
    try testing.expectEqual(@as(u16, 1), default_warm.dialable_count());
    try testing.expectEqual(id1, (try default_warm.select_next_dial(100)).?.node_id);
    try testing.expect((try default_warm.select_next_dial(100)) == null);
    assert_book_invariants(pb.default_capacity, &warm);
    assert_book_invariants(pb.default_capacity, &default_warm);
}

const SimHarness = struct {
    book: pb.Book(8),
    rng: seed_rng.Random,
    stale_ring: [16]u64,
    stale_pos: usize,
    active_ids: [3]u64,
    active_node_ids: [3]pb.NodeId,
    active_n: usize,
    now_ms: u64,
    snap_buf: [pb.Book(8).snapshot_max_bytes]u8,

    fn init_sim(self: *SimHarness, sim_seed: u64) !void {
        try self.book.init(.{
            .network = .regtest,
            .scope = .loopback_only,
            .self_node_id = make_id(0xff),
            .seed = sim_seed,
            .max_active_leases = 3,
            .allow_untrusted_dial = (sim_seed & 1) == 1,
            .base_backoff_ms = 500,
            .max_backoff_ms = 8_000,
            .key_mismatch_backoff_ms = 20_000,
            .dial_timeout_ms = 2_000,
            .jitter_pct = 25,
        });
        self.rng = .{ .state = sim_seed ^ 0xa5a5_5a5a_1234_5678 };
        self.stale_ring = @splat(0);
        self.stale_pos = 0;
        self.active_ids = @splat(0);
        self.active_node_ids = @splat(pb.addr.zero_node_id);
        self.active_n = 0;
        self.now_ms = 1_000;
        assert(self.book.count() == 0);
        assert(self.active_n == 0);
    }

    fn step_active(self: *SimHarness, op: u32) void {
        assert(op >= 5 and op <= 7);
        if (self.active_n == 0) return;
        const idx = self.rng.below(@intCast(self.active_n));
        if (op == 5) {
            const presented = if (self.rng.below(6) == 0)
                make_id(0xee) // injected MITM key mismatch
            else
                self.active_node_ids[idx];
            self.book.on_connected(self.active_ids[idx], presented, self.now_ms) catch {};
        } else if (op == 6) {
            self.book.on_success(self.active_ids[idx], self.now_ms) catch {};
        } else {
            const reason: pb.FailureReason = @enumFromInt(self.rng.below(5));
            self.book.on_disconnected(self.active_ids[idx], reason, self.now_ms) catch {};
            self.active_n -= 1;
            self.active_ids[idx] = self.active_ids[self.active_n];
            self.active_node_ids[idx] = self.active_node_ids[self.active_n];
        }
        assert(self.active_n <= self.active_ids.len);
    }

    fn step_snapshot(self: *SimHarness, step: usize) !void {
        const snap = try self.book.encode_snapshot(&self.snap_buf, self.now_ms);
        var bad_buf: [pb.Book(8).snapshot_max_bytes]u8 = undefined;
        @memcpy(bad_buf[0..snap.len], snap);
        bad_buf[self.rng.below(@intCast(snap.len))] ^= 0x04;
        try testing.expect(std.meta.isError(
            self.book.restore_snapshot(bad_buf[0..snap.len], self.now_ms),
        ));
        if (step % 50 == 49) {
            _ = try self.book.restore_snapshot(snap, 100);
            self.now_ms = 100;
            self.active_n = 0;
        }
        assert(snap.len <= self.snap_buf.len);
        assert(self.active_n <= self.active_ids.len);
    }

    fn step_once(self: *SimHarness, step: usize) !void {
        self.now_ms += self.rng.below(900);
        const op = self.rng.below(10);
        const tag: u8 = @intCast(1 + self.rng.below(12));
        const ep = if (self.rng.below(4) == 0)
            pb.Endpoint.loopback_v6(@intCast(50_000 + self.rng.below(12)))
        else
            pb.Endpoint.loopback_v4(@intCast(50_000 + self.rng.below(12)));

        switch (op) {
            0 => self.book.add_seed(make_id(tag), ep, self.now_ms) catch {},
            1, 2 => _ = self.book.learn_peer(make_id(tag), ep, self.now_ms) catch {},
            3, 4 => if (try self.book.select_next_dial(self.now_ms)) |lease| {
                self.stale_ring[self.stale_pos] = lease.lease_id;
                self.stale_pos = (self.stale_pos + 1) % self.stale_ring.len;
                if (self.active_n < self.active_ids.len) {
                    self.active_ids[self.active_n] = lease.lease_id;
                    self.active_node_ids[self.active_n] = lease.node_id;
                    self.active_n += 1;
                }
            },
            5, 6, 7 => self.step_active(op),
            8 => {
                const stale_id = self.stale_ring[self.rng.below(self.stale_ring.len)];
                if (self.rng.below(2) == 0) {
                    self.book.on_disconnected(stale_id, .timeout, self.now_ms) catch {};
                } else {
                    self.book.on_connected(stale_id, make_id(tag), self.now_ms) catch {};
                }
                _ = self.book.expire_leases(self.now_ms);
            },
            else => try self.step_snapshot(step),
        }
        assert_book_invariants(8, &self.book);
    }
};

fn run_adversarial_sim(sim_seed: u64, out_digest: *[32]u8) !pb.Stats {
    var sim: SimHarness = undefined;
    try sim.init_sim(sim_seed);
    for (0..500) |step| try sim.step_once(step);
    const final_snap = try sim.book.encode_snapshot(&sim.snap_buf, sim.now_ms);
    std.crypto.hash.blake2.Blake2b256.hash(final_snap, out_digest, .{});
    assert(sim.book.count() <= 8);
    assert(final_snap.len >= pb.codec.header_bytes + pb.codec.digest_bytes);
    return sim.book.stats();
}

test "adversarial seeded state-machine simulation preserves all invariants deterministically" {
    var total_key_mismatches: u64 = 0;
    var total_proven: u64 = 0;
    var total_expired: u64 = 0;
    var total_fenced: u64 = 0;
    for (1..7) |i| {
        const s: u64 = 0x7a6b_5349_4d00 + @as(u64, i);
        var digest_a: [32]u8 = undefined;
        var digest_b: [32]u8 = undefined;
        const stats_a = try run_adversarial_sim(s, &digest_a);
        const stats_b = try run_adversarial_sim(s, &digest_b);
        try testing.expectEqualDeep(stats_a, stats_b);
        try testing.expectEqualSlices(u8, &digest_a, &digest_b);
        try testing.expect(stats_a.dials_issued > 0);
        try testing.expect(stats_a.stale_fenced > 0);
        total_key_mismatches += stats_a.key_mismatches;
        total_proven += stats_a.dials_proven;
        total_expired += stats_a.leases_expired;
        total_fenced += stats_a.stale_fenced;
    }
    try testing.expect(total_key_mismatches > 0);
    try testing.expect(total_proven > 0);
    try testing.expect(total_expired > 0);
    try testing.expect(total_fenced > 0);
}
