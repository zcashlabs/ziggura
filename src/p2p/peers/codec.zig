//! Pure, bounded, canonical binary persistence codec for `PeerBook` warm-start snapshots.
//!
//! Layout (all multi-byte integers little-endian):
//! - Header (24 bytes):
//!   `magic[8]="ZAKPBOOK" | version:u16=1 | network:u8 | scope:u8 | flags:u16=0`
//!   `| count:u16 | saved_at_ms:u64`
//! - Records (`count * 96` bytes, strictly sorted by ascending `node_id`):
//!   `node_id[32] | addr_kind:u8(4|6) | ip[16] | port:u16 | origin:u8 | trust:u8 | entry_flags:u8`
//!   `| fail_streak:u16 | success_count:u32 | key_mismatch_count:u32`
//!   `| last_success_ms:u64 | last_attempt_ms:u64 | backoff_until_ms:u64 | added_ms:u64`
//! - Trailer (32 bytes):
//!   `BLAKE2b-256("ZakuraPeerBook-v1\0" || header || records)` verified in constant time.
//!
//! Zero heap allocation, zero file I/O, strict fail-closed validation on all external bytes.
//!
//! Provenance & licenses:
//! - BLAKE2b-256 integrity hashing follows IETF RFC 7693 (November 2015, IETF Trust /
//!   Simplified BSD License) via Zig standard library `std.crypto.hash.blake2.Blake2b256`.
//! - Network enum and `NodeId` semantics match `src/chain/rules.zig` and `src/quic/tls/auth.zig`
//!   (zakura-zig).

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const timing_safe = std.crypto.timing_safe;
const rules = @import("../../chain/root.zig").rules;
const addr = @import("address.zig");

/// Magic prefix identifying canonical Zakura peer-book snapshots.
pub const magic = [8]u8{ 'Z', 'A', 'K', 'P', 'B', 'O', 'O', 'K' };

/// Domain-separation prefix hashed ahead of snapshot bytes for integrity verification.
pub const integrity_domain = "ZakuraPeerBook-v1\x00";

/// Current canonical snapshot wire version.
pub const format_version: u16 = 1;

/// Fixed byte sizes for header, per-entry record, and BLAKE2b-256 trailer.
pub const header_bytes: usize = 24;
pub const record_bytes: usize = 96;
pub const digest_bytes: usize = 32;

/// Entry provenance: operator-configured seed vs dynamically learned peer.
pub const Origin = enum(u8) {
    learned = 0,
    seed = 1,
};

/// Peer trust tier separating untrusted learned entries from seeds and proven peers.
pub const Trust = enum(u8) {
    untrusted = 0,
    seed = 1,
    proven = 2,
};

/// Persisted per-entry flag bit indicating quarantine after a remote key mismatch.
pub const flag_quarantined: u8 = 1 << 0;

const addr_kind_v4: u8 = 4;
const addr_kind_v6: u8 = 6;

comptime {
    assert(magic.len == 8);
    assert(header_bytes == 8 + 2 + 1 + 1 + 2 + 2 + 8);
    assert(record_bytes == 32 + 1 + 16 + 2 + 1 + 1 + 1 + 2 + 4 + 4 + 8 + 8 + 8 + 8);
    assert(digest_bytes == Blake2b256.digest_length);
    assert(flag_quarantined == 0x01);
}

/// Explicit fail-closed error set for snapshot encoding and decoding.
pub const CodecError = addr.AddrError || error{
    BufferTooSmall,
    TruncatedSnapshot,
    TrailingBytes,
    InvalidMagic,
    UnsupportedVersion,
    InvalidHeaderFlags,
    InvalidNetwork,
    NetworkMismatch,
    InvalidScope,
    ScopeMismatch,
    TooManyEntries,
    IntegrityCheckFailed,
    InvalidAddrKind,
    NonZeroAddrPadding,
    InvalidOrigin,
    InvalidTrust,
    InvalidEntryFlags,
    InconsistentTrustState,
    NonCanonicalOrder,
    DuplicateEndpoint,
};

/// Snapshot header metadata bound into the canonical header and integrity digest.
pub const SnapshotMeta = struct {
    network: rules.Network,
    scope: addr.Scope,
    saved_at_ms: u64,
};

/// Decoded snapshot header returned alongside validated records.
pub const DecodedHeader = struct {
    saved_at_ms: u64,
    count: u16,
};

/// Canonical persisted representation of one peer-book entry (never stores live leases).
pub const Record = struct {
    node_id: addr.NodeId,
    endpoint: addr.Endpoint,
    origin: Origin,
    trust: Trust,
    quarantined: bool,
    fail_streak: u16,
    success_count: u32,
    key_mismatch_count: u32,
    last_success_ms: u64,
    last_attempt_ms: u64,
    backoff_until_ms: u64,
    added_ms: u64,
};

/// Maximum encoded byte length for a book holding at most `capacity` peer entries.
pub fn max_encoded_bytes(comptime capacity: u16) usize {
    comptime assert(capacity >= 1);
    const total = header_bytes + @as(usize, capacity) * record_bytes + digest_bytes;
    assert(total > header_bytes + digest_bytes);
    return total;
}

/// Validates cross-field invariants on `(origin, trust, quarantined, success_count)`.
pub fn validate_trust_invariants(
    origin: Origin,
    trust: Trust,
    quarantined: bool,
    success_count: u32,
) CodecError!void {
    assert(@intFromEnum(origin) <= 1);
    assert(@intFromEnum(trust) <= 2);
    switch (origin) {
        .seed => if (trust == .untrusted) return error.InconsistentTrustState,
        .learned => if (trust == .seed) return error.InconsistentTrustState,
    }
    if (trust == .proven and (success_count == 0 or quarantined)) {
        return error.InconsistentTrustState;
    }
}

/// Encodes `records` (which must be strictly sorted by ascending `node_id`) into `out`.
pub fn encode(
    out: []u8,
    meta: SnapshotMeta,
    records: []const Record,
) CodecError![]const u8 {
    if (records.len > std.math.maxInt(u16)) return error.TooManyEntries;
    const total = header_bytes + records.len * record_bytes + digest_bytes;
    if (out.len < total) return error.BufferTooSmall;
    assert(total >= header_bytes + digest_bytes);

    write_header(out[0..header_bytes], meta, @intCast(records.len));
    var prev_id: ?addr.NodeId = null;
    for (records, 0..) |*rec, i| {
        try validate_record_canonical(rec, meta.scope, null, prev_id);
        for (records[0..i]) |*prior| {
            if (prior.endpoint.eql(rec.endpoint)) return error.DuplicateEndpoint;
        }
        prev_id = rec.node_id;
        const off = header_bytes + i * record_bytes;
        write_record(out[off..][0..record_bytes], rec);
    }

    const body_len = header_bytes + records.len * record_bytes;
    const digest = compute_digest(out[0..body_len]);
    @memcpy(out[body_len..total], &digest);
    assert(out[0] == magic[0] and total == body_len + digest_bytes);
    return out[0..total];
}

/// Verifies integrity and canonical invariants of `bytes` atomically before writing `out_records`.
pub fn decode(
    bytes: []const u8,
    expect_network: rules.Network,
    expect_scope: addr.Scope,
    self_node_id: ?addr.NodeId,
    out_records: []Record,
) CodecError!DecodedHeader {
    if (bytes.len < header_bytes + digest_bytes) return error.TruncatedSnapshot;
    const hdr = try parse_header(bytes[0..header_bytes], expect_network, expect_scope);
    if (hdr.count > out_records.len) return error.TooManyEntries;

    const body_len = header_bytes + @as(usize, hdr.count) * record_bytes;
    const total = body_len + digest_bytes;
    if (bytes.len < total) return error.TruncatedSnapshot;
    if (bytes.len > total) return error.TrailingBytes;

    const expected_digest = compute_digest(bytes[0..body_len]);
    const actual_digest = bytes[body_len..total][0..digest_bytes];
    if (!timing_safe.eql([digest_bytes]u8, expected_digest, actual_digest.*)) {
        return error.IntegrityCheckFailed;
    }

    // Pass 1: validate every record before touching `out_records` (strictly atomic).
    var prev_id: ?addr.NodeId = null;
    for (0..hdr.count) |i| {
        const off = header_bytes + i * record_bytes;
        const rec = try parse_record(bytes[off..][0..record_bytes]);
        try validate_record_canonical(&rec, expect_scope, self_node_id, prev_id);
        for (0..i) |j| {
            const prev_off = header_bytes + j * record_bytes;
            const prev_rec = parse_record(bytes[prev_off..][0..record_bytes]) catch unreachable;
            if (prev_rec.endpoint.eql(rec.endpoint)) return error.DuplicateEndpoint;
        }
        prev_id = rec.node_id;
    }

    // Pass 2: all records validated; commit to `out_records`.
    for (0..hdr.count) |i| {
        const off = header_bytes + i * record_bytes;
        out_records[i] = parse_record(bytes[off..][0..record_bytes]) catch unreachable;
    }
    assert(hdr.count <= out_records.len);
    assert(total == bytes.len);
    return hdr;
}

/// Safely rebases a persisted backoff deadline across monotonic clock restarts.
pub fn rebase_backoff_ms(
    backoff_until_ms: u64,
    saved_at_ms: u64,
    now_ms: u64,
    max_remaining_ms: u64,
) u64 {
    const remaining = @min(backoff_until_ms -| saved_at_ms, max_remaining_ms);
    const rebased = now_ms +| remaining;
    assert(rebased >= now_ms);
    assert(remaining <= max_remaining_ms);
    return rebased;
}

/// Safely rebases a persisted historical timestamp (`<= saved_at_ms`) relative to `now_ms`.
pub fn rebase_past_ms(recorded_ms: u64, saved_at_ms: u64, now_ms: u64) u64 {
    if (recorded_ms == 0) return 0;
    const age = saved_at_ms -| recorded_ms;
    const rebased = now_ms -| age;
    assert(rebased <= now_ms);
    assert(age <= saved_at_ms);
    return rebased;
}

fn compute_digest(body: []const u8) [digest_bytes]u8 {
    assert(body.len >= header_bytes);
    var hasher = Blake2b256.init(.{});
    hasher.update(integrity_domain);
    hasher.update(body);
    var out: [digest_bytes]u8 = undefined;
    hasher.final(&out);
    assert(out.len == digest_bytes);
    return out;
}

fn network_to_u8(network: rules.Network) u8 {
    const tag: u8 = switch (network) {
        .mainnet => 0,
        .testnet => 1,
        .regtest => 2,
    };
    assert(tag <= 2);
    assert((tag == 0) == (network == .mainnet));
    return tag;
}

fn network_from_u8(raw: u8) CodecError!rules.Network {
    const net: rules.Network = switch (raw) {
        0 => .mainnet,
        1 => .testnet,
        2 => .regtest,
        else => return error.InvalidNetwork,
    };
    assert(network_to_u8(net) == raw);
    return net;
}

fn write_header(buf: *[header_bytes]u8, meta: SnapshotMeta, count: u16) void {
    @memcpy(buf[0..8], &magic);
    std.mem.writeInt(u16, buf[8..10], format_version, .little);
    buf[10] = network_to_u8(meta.network);
    buf[11] = @intFromEnum(meta.scope);
    std.mem.writeInt(u16, buf[12..14], 0, .little);
    std.mem.writeInt(u16, buf[14..16], count, .little);
    std.mem.writeInt(u64, buf[16..24], meta.saved_at_ms, .little);
    assert(std.mem.eql(u8, buf[0..8], &magic));
    assert(std.mem.readInt(u16, buf[14..16], .little) == count);
}

fn parse_header(
    buf: *const [header_bytes]u8,
    expect_network: rules.Network,
    expect_scope: addr.Scope,
) CodecError!DecodedHeader {
    if (!std.mem.eql(u8, buf[0..8], &magic)) return error.InvalidMagic;
    const version = std.mem.readInt(u16, buf[8..10], .little);
    if (version != format_version) return error.UnsupportedVersion;
    const net = try network_from_u8(buf[10]);
    if (net != expect_network) return error.NetworkMismatch;
    const scope: addr.Scope = switch (buf[11]) {
        0 => .loopback_only,
        1 => .any_unicast,
        else => return error.InvalidScope,
    };
    if (scope != expect_scope) return error.ScopeMismatch;
    const flags = std.mem.readInt(u16, buf[12..14], .little);
    if (flags != 0) return error.InvalidHeaderFlags;
    const count = std.mem.readInt(u16, buf[14..16], .little);
    const saved_at_ms = std.mem.readInt(u64, buf[16..24], .little);
    assert(version == format_version);
    assert(flags == 0);
    return .{ .saved_at_ms = saved_at_ms, .count = count };
}

fn write_record(buf: *[record_bytes]u8, rec: *const Record) void {
    @memcpy(buf[0..32], &rec.node_id);
    @memset(buf[33..49], 0);
    switch (rec.endpoint.ip) {
        .v4 => |octets| {
            buf[32] = addr_kind_v4;
            @memcpy(buf[33..37], &octets);
        },
        .v6 => |octets| {
            buf[32] = addr_kind_v6;
            @memcpy(buf[33..49], &octets);
        },
    }
    std.mem.writeInt(u16, buf[49..51], rec.endpoint.port, .little);
    buf[51] = @intFromEnum(rec.origin);
    buf[52] = @intFromEnum(rec.trust);
    buf[53] = if (rec.quarantined) flag_quarantined else 0;
    std.mem.writeInt(u16, buf[54..56], rec.fail_streak, .little);
    std.mem.writeInt(u32, buf[56..60], rec.success_count, .little);
    std.mem.writeInt(u32, buf[60..64], rec.key_mismatch_count, .little);
    std.mem.writeInt(u64, buf[64..72], rec.last_success_ms, .little);
    std.mem.writeInt(u64, buf[72..80], rec.last_attempt_ms, .little);
    std.mem.writeInt(u64, buf[80..88], rec.backoff_until_ms, .little);
    std.mem.writeInt(u64, buf[88..96], rec.added_ms, .little);
    assert(buf[32] == addr_kind_v4 or buf[32] == addr_kind_v6);
    assert(buf[53] <= flag_quarantined);
}

fn parse_record(buf: *const [record_bytes]u8) CodecError!Record {
    const ip: addr.IpAddr = switch (buf[32]) {
        addr_kind_v4 => blk: {
            const zero_pad: [12]u8 = @splat(0);
            if (!std.mem.eql(u8, buf[37..49], &zero_pad)) return error.NonZeroAddrPadding;
            break :blk .{ .v4 = buf[33..37].* };
        },
        addr_kind_v6 => .{ .v6 = buf[33..49].* },
        else => return error.InvalidAddrKind,
    };
    const origin: Origin = switch (buf[51]) {
        0 => .learned,
        1 => .seed,
        else => return error.InvalidOrigin,
    };
    const trust: Trust = switch (buf[52]) {
        0 => .untrusted,
        1 => .seed,
        2 => .proven,
        else => return error.InvalidTrust,
    };
    if ((buf[53] & ~flag_quarantined) != 0) return error.InvalidEntryFlags;
    const rec = Record{
        .node_id = buf[0..32].*,
        .endpoint = .{ .ip = ip, .port = std.mem.readInt(u16, buf[49..51], .little) },
        .origin = origin,
        .trust = trust,
        .quarantined = (buf[53] & flag_quarantined) != 0,
        .fail_streak = std.mem.readInt(u16, buf[54..56], .little),
        .success_count = std.mem.readInt(u32, buf[56..60], .little),
        .key_mismatch_count = std.mem.readInt(u32, buf[60..64], .little),
        .last_success_ms = std.mem.readInt(u64, buf[64..72], .little),
        .last_attempt_ms = std.mem.readInt(u64, buf[72..80], .little),
        .backoff_until_ms = std.mem.readInt(u64, buf[80..88], .little),
        .added_ms = std.mem.readInt(u64, buf[88..96], .little),
    };
    assert(@intFromEnum(rec.origin) <= 1);
    assert(@intFromEnum(rec.trust) <= 2);
    return rec;
}

fn validate_record_canonical(
    rec: *const Record,
    scope: addr.Scope,
    self_node_id: ?addr.NodeId,
    prev_id: ?addr.NodeId,
) CodecError!void {
    try addr.validate_node_id(rec.node_id, self_node_id);
    if (prev_id) |prev| {
        if (addr.node_id_order(prev, rec.node_id) != .lt) return error.NonCanonicalOrder;
    }
    try rec.endpoint.validate(scope);
    try validate_trust_invariants(rec.origin, rec.trust, rec.quarantined, rec.success_count);
    assert(!addr.is_zero_node_id(rec.node_id));
    assert(rec.endpoint.port != 0);
}

const testing = std.testing;

test "canonical codec round-trip, bit-flip integrity, truncation, and negative frames" {
    const records = [_]Record{
        .{
            .node_id = @splat(0x11),
            .endpoint = addr.Endpoint.loopback_v4(41_001),
            .origin = .seed,
            .trust = .proven,
            .quarantined = false,
            .fail_streak = 0,
            .success_count = 3,
            .key_mismatch_count = 0,
            .last_success_ms = 90_000,
            .last_attempt_ms = 89_500,
            .backoff_until_ms = 91_000,
            .added_ms = 1_000,
        },
        .{
            .node_id = @splat(0x22),
            .endpoint = addr.Endpoint.loopback_v6(41_002),
            .origin = .learned,
            .trust = .untrusted,
            .quarantined = true,
            .fail_streak = 4,
            .success_count = 0,
            .key_mismatch_count = 1,
            .last_success_ms = 0,
            .last_attempt_ms = 95_000,
            .backoff_until_ms = 395_000,
            .added_ms = 2_000,
        },
    };
    const meta = SnapshotMeta{
        .network = .regtest,
        .scope = .loopback_only,
        .saved_at_ms = 100_000,
    };
    var buf: [max_encoded_bytes(4)]u8 = undefined;
    const wire = try encode(&buf, meta, &records);
    try testing.expectEqual(header_bytes + 2 * record_bytes + digest_bytes, wire.len);

    var decoded: [4]Record = undefined;
    const hdr = try decode(wire, .regtest, .loopback_only, null, &decoded);
    try testing.expectEqual(@as(u16, 2), hdr.count);
    try testing.expectEqual(@as(u64, 100_000), hdr.saved_at_ms);
    try testing.expectEqualDeep(records[0], decoded[0]);
    try testing.expectEqualDeep(records[1], decoded[1]);

    // Every single truncation length fails closed.
    for (0..wire.len) |cut| {
        try testing.expectError(
            error.TruncatedSnapshot,
            decode(wire[0..cut], .regtest, .loopback_only, null, &decoded),
        );
    }

    // Trailing byte fails closed.
    var extended: [max_encoded_bytes(4) + 1]u8 = undefined;
    @memcpy(extended[0..wire.len], wire);
    extended[wire.len] = 0x00;
    try testing.expectError(
        error.TrailingBytes,
        decode(extended[0 .. wire.len + 1], .regtest, .loopback_only, null, &decoded),
    );

    // Every single bit-flip anywhere in the snapshot fails closed.
    var mutated: [max_encoded_bytes(4)]u8 = undefined;
    for (0..wire.len) |pos| {
        @memcpy(mutated[0..wire.len], wire);
        mutated[pos] ^= 0x01;
        const res = decode(mutated[0..wire.len], .regtest, .loopback_only, null, &decoded);
        try testing.expect(std.meta.isError(res));
    }

    // Wrong network, wrong scope, and self_node_id collision fail closed.
    try testing.expectError(
        error.NetworkMismatch,
        decode(wire, .mainnet, .loopback_only, null, &decoded),
    );
    try testing.expectError(
        error.ScopeMismatch,
        decode(wire, .regtest, .any_unicast, null, &decoded),
    );
    try testing.expectError(
        error.SelfNodeId,
        decode(wire, .regtest, .loopback_only, records[0].node_id, &decoded),
    );
}

test "codec rejects re-signed malformed records (non-canonical order, padding, bad trust)" {
    var raw: [header_bytes + 2 * record_bytes + digest_bytes]u8 = undefined;
    const meta = SnapshotMeta{ .network = .regtest, .scope = .loopback_only, .saved_at_ms = 500 };
    const r0 = Record{
        .node_id = @splat(0x20),
        .endpoint = addr.Endpoint.loopback_v4(41_010),
        .origin = .seed,
        .trust = .seed,
        .quarantined = false,
        .fail_streak = 0,
        .success_count = 0,
        .key_mismatch_count = 0,
        .last_success_ms = 0,
        .last_attempt_ms = 0,
        .backoff_until_ms = 0,
        .added_ms = 10,
    };
    const r1 = Record{
        .node_id = @splat(0x10),
        .endpoint = addr.Endpoint.loopback_v4(41_011),
        .origin = .seed,
        .trust = .seed,
        .quarantined = false,
        .fail_streak = 0,
        .success_count = 0,
        .key_mismatch_count = 0,
        .last_success_ms = 0,
        .last_attempt_ms = 0,
        .backoff_until_ms = 0,
        .added_ms = 10,
    };

    // Re-signed out-of-order records rejected as NonCanonicalOrder.
    write_header(raw[0..header_bytes], meta, 2);
    write_record(raw[header_bytes..][0..record_bytes], &r0);
    write_record(raw[header_bytes + record_bytes ..][0..record_bytes], &r1);
    const body_len = header_bytes + 2 * record_bytes;
    const d1 = compute_digest(raw[0..body_len]);
    @memcpy(raw[body_len..], &d1);
    var out: [4]Record = undefined;
    try testing.expectError(
        error.NonCanonicalOrder,
        decode(&raw, .regtest, .loopback_only, null, &out),
    );

    // Re-signed non-zero IPv4 padding rejected as NonZeroAddrPadding.
    write_record(raw[header_bytes..][0..record_bytes], &r1);
    write_record(raw[header_bytes + record_bytes ..][0..record_bytes], &r0);
    raw[header_bytes + 40] = 0x01;
    const d2 = compute_digest(raw[0..body_len]);
    @memcpy(raw[body_len..], &d2);
    try testing.expectError(
        error.NonZeroAddrPadding,
        decode(&raw, .regtest, .loopback_only, null, &out),
    );

    // Re-signed proven record with zero success_count rejected as InconsistentTrustState.
    write_record(raw[header_bytes..][0..record_bytes], &r1);
    raw[header_bytes + 52] = @intFromEnum(Trust.proven);
    const d3 = compute_digest(raw[0..body_len]);
    @memcpy(raw[body_len..], &d3);
    try testing.expectError(
        error.InconsistentTrustState,
        decode(&raw, .regtest, .loopback_only, null, &out),
    );

    // Re-signed sorted node_ids sharing one endpoint rejected as DuplicateEndpoint.
    var r0_dup = r0;
    r0_dup.endpoint = r1.endpoint;
    write_record(raw[header_bytes..][0..record_bytes], &r1);
    write_record(raw[header_bytes + record_bytes ..][0..record_bytes], &r0_dup);
    const d4 = compute_digest(raw[0..body_len]);
    @memcpy(raw[body_len..], &d4);
    try testing.expectError(
        error.DuplicateEndpoint,
        decode(&raw, .regtest, .loopback_only, null, &out),
    );

    // Rebase helper clamps future backoff and preserves relative past ages across restarts.
    try testing.expectEqual(@as(u64, 5_100), rebase_backoff_ms(105_000, 100_000, 100, 60_000));
    try testing.expectEqual(@as(u64, 60_100), rebase_backoff_ms(999_999, 100_000, 100, 60_000));
    try testing.expectEqual(@as(u64, 100), rebase_backoff_ms(50_000, 100_000, 100, 60_000));
    try testing.expectEqual(@as(u64, 900), rebase_past_ms(99_900, 100_000, 1_000));
    try testing.expectEqual(@as(u64, 0), rebase_past_ms(0, 100_000, 1_000));
}
