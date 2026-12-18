//! Tests for `discovery_local.zig`: loopback record verification, `v2_link` context alignment,
//! persistence across rapid restarts/port changes, renewal/no-op cadence, corruption & overflow.

const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const testing = std.testing;
const discovery_book = @import("book.zig");
const dr = @import("../../wire/root.zig").discovery.record;
const identity_store = @import("../../daemon/root.zig").identity_store;
const local = @import("local.zig");
const rules = @import("../../chain/root.zig").rules;
const tls = @import("../../quic/root.zig").tls;
const v2_hs = @import("../../wire/root.zig").v2.handshake;
const codec = @import("../../common/root.zig").codec;

const base_now: u64 = 1_800_000_000;

fn make_identity(seed: [32]u8) !*tls.ZakuraIdentity {
    const id = try testing.allocator.create(tls.ZakuraIdentity);
    errdefer testing.allocator.destroy(id);
    try id.init_in_place(seed);
    assert(id.credential_spki[0] == 0x30);
    assert(id.node_id.len == 32);
    return id;
}

fn free_identity(id: *tls.ZakuraIdentity) void {
    assert(id.node_id.len == 32);
    id.wipe();
    assert(std.mem.eql(u8, &id.ed25519_seed, &([_]u8{0} ** 32)));
    testing.allocator.destroy(id);
}

fn make_book() !*local.Book {
    const book = try testing.allocator.create(local.Book);
    assert(@sizeOf(local.Book) > 0);
    assert(local.Book.max_capacity == 64);
    return book;
}

fn write_raw_seq_file(dir: std.fs.Dir, node_id: [32]u8, raw: []const u8) !void {
    assert(node_id.len == 32);
    assert(raw.len <= local.seq_file_bytes);
    var path_buf: [96]u8 = undefined;
    const path = local.sequence_filename(node_id, &path_buf);
    const file = try dir.createFileZ(path, .{ .truncate = true, .mode = 0o600 });
    defer file.close();
    try file.writeAll(raw);
    try file.sync();
}

test "loopback record verifies across networks and leaves identity file intact" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var prng = std.Random.DefaultPrng.init(0x10ca1_0001);
    const rng = prng.random();

    // Create a real identity_store key file in the same journal dir and snapshot its bytes.
    const binding = identity_store.Binding{ .network = .regtest, .journal_id = @splat(0x42) };
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try identity_store.open(tmp.dir, binding, rng, &seed);
    var key_name_buf: [64]u8 = undefined;
    const key_name = try std.fmt.bufPrintZ(
        &key_name_buf,
        ".ziggura-node-{x}.key",
        .{&binding.journal_id},
    );
    var key_before: [92]u8 = undefined;
    {
        const kf = try tmp.dir.openFileZ(key_name, .{});
        defer kf.close();
        try testing.expectEqual(@as(usize, 92), try kf.readAll(&key_before));
    }

    const id = try make_identity(seed);
    defer free_identity(id);
    const book = try make_book();
    defer testing.allocator.destroy(book);

    const cases = [_]struct { net: rules.Network, wire_id: u8, chain: [32]u8 }{
        .{ .net = .mainnet, .wire_id = 1, .chain = v2_hs.genesis_hash_mainnet },
        .{ .net = .testnet, .wire_id = 2, .chain = v2_hs.genesis_hash_testnet },
        .{ .net = .regtest, .wire_id = 3, .chain = v2_hs.genesis_hash_regtest },
    };
    for (cases, 0..) |tc, idx| {
        var sub = testing.tmpDir(.{ .iterate = true });
        defer sub.cleanup();
        const target_dir = if (tc.net == .regtest) tmp.dir else sub.dir;
        var pub_state = local.Local{};
        const port: u16 = @intCast(18233 + idx);
        try pub_state.init(book, id, .{
            .dir = target_dir,
            .network = tc.net,
            .port = port,
        }, base_now, rng);

        try testing.expectEqual(discovery_book.AddressScope.loopback_only, book.config.scope);
        const entry = book.local_record().?;
        const expected_ctx = dr.Context{
            .network_id = tc.wire_id,
            .chain_id = tc.chain,
            .now = base_now,
            .protocol_min = 5,
            .protocol_max = 5,
        };
        const verified = try dr.verify(entry.raw(), expected_ctx);
        try testing.expectEqualSlices(u8, &id.node_id, &verified.node_id);
        try testing.expectEqual(@as(u8, 1), verified.addr_count);
        try testing.expect(verified.addrs[0].eql(std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port)));
        try testing.expectEqual(@as(u8, 5), verified.service_count);
        try testing.expect(verified.has_service(dr.service_discovery));
        try testing.expect(verified.has_service(dr.service_header_sync));
        try testing.expect(verified.has_service(dr.service_block_sync));
        try testing.expect(verified.has_service(dr.service_service_discovery));
        try testing.expect(verified.has_service("tx-relay"));
        const svc_slice = verified.service_slice();
        for (1..svc_slice.len) |si| {
            const ord = std.mem.order(u8, svc_slice[si - 1], svc_slice[si]);
            try testing.expectEqual(std.math.Order.lt, ord);
        }
        try testing.expectEqual(base_now, verified.sequence);
        try testing.expectEqual(base_now + local.default_record_ttl_secs, verified.expires);

        // Local record is never returned as a dial candidate by book.select.
        var selected: [4][]const u8 = undefined;
        const res = try book.select(.{ .requester = @splat(0xaa), .now = base_now }, &selected);
        try testing.expectEqual(@as(u16, 0), res.count);
    }

    // Existing identity file is completely untouched and sequence file leaks no secret key bytes.
    var key_after: [92]u8 = undefined;
    {
        const kf = try tmp.dir.openFileZ(key_name, .{});
        defer kf.close();
        try testing.expectEqual(@as(usize, 92), try kf.readAll(&key_after));
    }
    try testing.expectEqualSlices(u8, &key_before, &key_after);

    var seq_name_buf: [96]u8 = undefined;
    const seq_name = local.sequence_filename(id.node_id, &seq_name_buf);
    var seq_bytes: [local.seq_file_bytes]u8 = undefined;
    {
        const sf = try tmp.dir.openFileZ(seq_name, .{});
        defer sf.close();
        try testing.expectEqual(local.seq_file_bytes, try sf.readAll(&seq_bytes));
    }
    try testing.expect(std.mem.indexOf(u8, &seq_bytes, &seed) == null);
    try testing.expect(std.mem.indexOf(u8, &seq_bytes, id.mldsa_keypair.secret_key[0..32]) == null);
}

test "independent reopen same identity new port stays monotonic across restarts" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var prng = std.Random.DefaultPrng.init(0x10ca1_0002);
    const rng = prng.random();
    const id_a = try make_identity(@splat(0x21));
    defer free_identity(id_a);
    const id_b = try make_identity(@splat(0x22));
    defer free_identity(id_b);

    const book1 = try make_book();
    defer testing.allocator.destroy(book1);
    const book2 = try make_book();
    defer testing.allocator.destroy(book2);
    const book3 = try make_book();
    defer testing.allocator.destroy(book3);
    const peer_book = try make_book();
    defer testing.allocator.destroy(peer_book);

    // Run 1: fresh start on port 18233.
    var run1 = local.Local{};
    try run1.init(
        book1,
        id_a,
        .{ .dir = tmp.dir, .network = .regtest, .port = 18233 },
        base_now,
        rng,
    );
    try testing.expectEqual(base_now, run1.last_sequence);

    // Run 2: independent reopen at the exact same wall-clock second with new port 19001.
    var run2 = local.Local{};
    try run2.init(
        book2,
        id_a,
        .{ .dir = tmp.dir, .network = .regtest, .port = 19001 },
        base_now,
        rng,
    );
    try testing.expectEqual(base_now + 1, run2.last_sequence);
    const r2 = try dr.verify(book2.local_record().?.raw(), run2.context(base_now));
    try testing.expect(r2.addrs[0].eql(std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 19001)));

    // Run 3: independent reopen after backward wall-clock jump still strictly increases sequence.
    var run3 = local.Local{};
    try run3.init(
        book3,
        id_a,
        .{ .dir = tmp.dir, .network = .regtest, .port = 19002 },
        base_now - 50_000,
        rng,
    );
    try testing.expectEqual(base_now + 2, run3.last_sequence);

    // A separate peer's loopback book accepts run1 -> updates to run2 -> ignores stale run1.
    peer_book.init(.{
        .local_node_id = id_b.node_id,
        .disclosure_key = @splat(0x77),
        .scope = .loopback_only,
    });
    const ctx = local.context_for(.regtest, base_now);
    const raw1 = book1.local_record().?.raw();
    const raw2 = book2.local_record().?.raw();
    const peer_ip = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18233);
    try testing.expectEqual(
        discovery_book.IngestOutcome.added,
        try peer_book.ingest_hello(raw1, id_a.node_id, peer_ip, ctx),
    );
    try testing.expectEqual(
        discovery_book.IngestOutcome.updated,
        try peer_book.ingest_hello(raw2, id_a.node_id, peer_ip, ctx),
    );
    try testing.expectEqual(
        discovery_book.IngestOutcome.ignored_older,
        try peer_book.ingest_hello(raw1, id_a.node_id, peer_ip, ctx),
    );
    try testing.expectEqual(@as(u16, 19001), peer_book.get(id_a.node_id).?.addrs[0].getPort());

    // Distinct identity in the same directory uses its own sequence file independently.
    var run_b = local.Local{};
    try run_b.init(
        book1,
        id_b,
        .{ .dir = tmp.dir, .network = .regtest, .port = 19100 },
        base_now,
        rng,
    );
    try testing.expectEqual(base_now, run_b.last_sequence);
}

test "expiry renewal triggers at lead boundary, is a no-op while fresh, and persists sequence" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var prng = std.Random.DefaultPrng.init(0x10ca1_0003);
    const rng = prng.random();
    const id = try make_identity(@splat(0x31));
    defer free_identity(id);
    const other = try make_identity(@splat(0x32));
    defer free_identity(other);
    const book = try make_book();
    defer testing.allocator.destroy(book);

    var state = local.Local{};
    try testing.expectError(error.NotInitialized, state.renew(book, id, base_now, rng));

    try state.init(book, id, .{
        .dir = tmp.dir,
        .network = .regtest,
        .port = 18233,
        .record_ttl_secs = 3_600,
        .refresh_lead_secs = 600,
    }, base_now, rng);
    try testing.expectEqual(base_now + 3_000, state.next_renew_at());

    // Strict no-op before renewal boundary (including 1 second before lead window).
    const before_raw = try testing.allocator.dupe(u8, book.local_record().?.raw());
    defer testing.allocator.free(before_raw);
    try testing.expect(!try state.renew(book, id, base_now, rng));
    try testing.expect(!try state.renew(book, id, base_now + 2_999, rng));
    try testing.expectEqual(base_now, state.last_sequence);
    try testing.expectEqualSlices(u8, before_raw, book.local_record().?.raw());

    // Wrong identity or wrong book scope fails closed.
    try testing.expectError(
        error.IdentityMismatch,
        state.renew(book, other, base_now + 3_000, rng),
    );
    book.config.scope = .public_only;
    try testing.expectError(error.BookMismatch, state.renew(book, id, base_now + 3_000, rng));
    book.config.scope = .loopback_only;

    // Exact boundary triggers renewal, persists new sequence, and updates book via ingest_local.
    const t_renew = base_now + 3_000;
    try testing.expect(try state.renew(book, id, t_renew, rng));
    try testing.expectEqual(t_renew, state.last_sequence);
    try testing.expectEqual(t_renew + 3_600, state.expires);
    const renewed = try dr.verify(book.local_record().?.raw(), state.context(t_renew));
    try testing.expectEqual(t_renew, renewed.sequence);
    try testing.expect(!try state.renew(book, id, t_renew + 1, rng));

    // Past full expiry also renews cleanly and survives a fresh reopen monotonically.
    const t_expired = state.expires + 500;
    try testing.expect(try state.renew(book, id, t_expired, rng));
    try testing.expectEqual(t_expired, state.last_sequence);

    var reopened = local.Local{};
    try reopened.init(
        book,
        id,
        .{ .dir = tmp.dir, .network = .regtest, .port = 18233 },
        t_expired,
        rng,
    );
    try testing.expectEqual(t_expired + 1, reopened.last_sequence);
}

test "fails closed on sequence file corruption, symlink, permissions, mismatch, and overflow" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var prng = std.Random.DefaultPrng.init(0x10ca1_0004);
    const rng = prng.random();
    const id = try make_identity(@splat(0x41));
    defer free_identity(id);
    const book = try make_book();
    defer testing.allocator.destroy(book);

    var state = local.Local{};
    const cfg = local.Config{ .dir = tmp.dir, .network = .regtest, .port = 18233 };

    // Invalid config and clock overflow fail closed before writing anything.
    try testing.expectError(
        error.InvalidPort,
        state.init(book, id, .{ .dir = tmp.dir, .network = .regtest, .port = 0 }, base_now, rng),
    );
    try testing.expectError(
        error.InvalidConfig,
        state.init(book, id, .{
            .dir = tmp.dir,
            .network = .regtest,
            .port = 18233,
            .record_ttl_secs = 600,
            .refresh_lead_secs = 600,
        }, base_now, rng),
    );
    try testing.expectError(
        error.ClockOverflow,
        state.init(book, id, cfg, std.math.maxInt(u64) - 10, rng),
    );

    // Symlink at sequence file path is rejected.
    var path_buf: [96]u8 = undefined;
    const path = local.sequence_filename(id.node_id, &path_buf);
    try tmp.dir.symLink("absent", path, .{});
    try testing.expectError(error.SequenceSymlink, state.init(book, id, cfg, base_now, rng));
    try tmp.dir.deleteFileZ(path);

    // Initialize cleanly, then test hardlink, loose permissions, checksum, truncation, binding.
    try state.init(book, id, cfg, base_now, rng);
    try p.linkat(tmp.dir.fd, path, tmp.dir.fd, "extra-link", 0);
    try testing.expectError(error.SequenceOwnership, state.init(book, id, cfg, base_now, rng));
    try tmp.dir.deleteFile("extra-link");

    {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_write });
        defer f.close();
        try f.chmod(0o640);
        try testing.expectError(
            error.SequencePermissions,
            state.init(book, id, cfg, base_now, rng),
        );
        try f.chmod(0o600);

        // Wrong network binding fails closed.
        const main_cfg = local.Config{ .dir = tmp.dir, .network = .mainnet, .port = 18233 };
        try testing.expectError(
            error.SequenceBinding,
            state.init(book, id, main_cfg, base_now, rng),
        );

        // Bit flip corrupts checksum.
        var b: [1]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try f.preadAll(&b, 44));
        b[0] ^= 0x01;
        try f.pwriteAll(&b, 44);
        try testing.expectError(error.SequenceChecksum, state.init(book, id, cfg, base_now, rng));

        // Truncation fails SequenceLength.
        try f.setEndPos(40);
        try testing.expectError(error.SequenceLength, state.init(book, id, cfg, base_now, rng));
    }

    // Sequence 0 fails SequenceBinding; maxInt(u64) fails SequenceOverflow.
    var zero_seq = local.encode_sequence_file(.regtest, id.node_id, 1);
    std.mem.writeInt(u64, zero_seq[44..52], 0, .little);
    zero_seq[52..84].* = codec.digest("ZakuraDiscSeqV01", .{zero_seq[0..52]});
    try write_raw_seq_file(tmp.dir, id.node_id, &zero_seq);
    try testing.expectError(error.SequenceBinding, state.init(book, id, cfg, base_now, rng));

    const max_seq = local.encode_sequence_file(.regtest, id.node_id, std.math.maxInt(u64));
    try write_raw_seq_file(tmp.dir, id.node_id, &max_seq);
    try testing.expectError(error.SequenceOverflow, state.init(book, id, cfg, base_now, rng));

    // Renew fails closed if on-disk sequence was removed or altered externally.
    try tmp.dir.deleteFileZ(path);
    try state.init(book, id, cfg, base_now, rng);
    try tmp.dir.deleteFileZ(path);
    try testing.expectError(
        error.SequenceStateMismatch,
        state.renew(book, id, state.next_renew_at(), rng),
    );
}
