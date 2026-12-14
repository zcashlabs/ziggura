//! Protocol-correct, bounded legacy Zcash TCP `getaddr` and `addr` peer discovery.
//!
//! Pure sans-I/O Zig implementation reusing `src/wire/legacy.zig` (legacy TCP framing and
//! CompactSize)
//! and `src/p2p/peers/book.zig` (`Endpoint`, `IpAddr`, `Scope`, canonical address validation).
//! Zero sockets, zero heap allocation, zero recursion, zero IP auto-dial, and strict separation
//! from authenticated QUIC `p2p-v2/5` identities: unauthenticated legacy `addr` gossip NEVER
//! transfers trust, NEVER inserts/mutates `peer_book` entries, and NEVER updates QUIC node pins.
//!
//! Upstream Zakura P2P-v2 discovery assessment (verified from `../zakura`):
//! - Upstream implements native discovery on Stream 4 v2 (`ZAKURA_CAP_DISCOVERY = 1 << 9`,
//!   `ZAKURA_STREAM_DISCOVERY = 4`, `ZAKURA_DISCOVERY_STREAM_VERSION = 2`) carrying five framed
//!   messages (`Hello`, `GetPeers`, `Peers`, `GetServices`, `Services`) and cryptographically
//!   signed `ZakuraNodeRecord`s (format v3, domain `"zakura-node-record-v1"`) verified under BOTH
//!   Ed25519 and ML-DSA-65 (`0x0001` key TLV 1,952 B + `0x0002` sig TLV 3,309 B, max record
//!   9,601 B, max 32 records/response, serving cap 67,562 B).
//! - Because legacy TCP `addr` carries no `NodeId` and no signatures, this module intentionally
//!   keeps legacy TCP discovery isolated from QUIC `peer_book` pins.
//!
//! Provenance and licensing:
//! - Legacy TCP `getaddr` / `addr` wire layout (`u32 LE time + u64 LE services + [16]u8 IPv6/v4-
//!   mapped + u16 BE port = 30 B`, max 1,000 entries): Bitcoin P2P specification, ZIP 155
//!   (MIT / CC-BY-SA-4.0), and stock Zakura `zakura-network/src/protocol/external/addr/v1.rs`
//!   (dual-licensed MIT OR Apache-2.0; GHSA-xr93-pcq3-pxf8 preallocation bound).
//! - Address gossip freshness (3 h), retention age (3 d), timestamp truncation (30 m), response
//!   cap (`ceil(n/2)` & `<= 150`), and crawl intervals (`31 s`, `8 s` timeout): stock Zakura
//!   `zakura-network/src/{constants.rs,meta_addr.rs,address_book.rs}` (MIT OR Apache-2.0).
//! - Address range filters: IETF RFC 1122, 1918, 3927, 4291, 5737, 6598, 6890 (Simplified BSD).

const std = @import("std");
const assert = std.debug.assert;
const peer = @import("peer.zig");
const peer_book = @import("../peers/book.zig");
const seed_rng = @import("../../common/root.zig").seed;
const wire = @import("../../wire/root.zig").legacy;

pub const Endpoint = peer_book.Endpoint;
pub const IpAddr = peer_book.IpAddr;

/// Legacy TCP `addr` (v1) entry size in bytes: `u32 time + u64 services + [16]u8 ip + u16 port`.
pub const addr_entry_bytes: u32 = 4 + wire.net_addr_bytes;

/// Hard protocol ceiling on entries in one `addr` message (Bitcoin P2P / ZIP 155 / Zakura).
pub const max_addrs_per_message: u32 = 1_000;

/// Maximum serialized byte size of one `addr` payload (`3 B CompactSize + 1000 * 30 B`).
pub const max_addr_payload_bytes: u32 = 3 + max_addrs_per_message * addr_entry_bytes;

/// Maximum serialized byte size of one framed `addr` message (`24 B header + payload`).
pub const max_addr_frame_bytes: u32 = wire.header_bytes + max_addr_payload_bytes;

/// Maximum entries admitted from one inbound `addr` response (Zakura `PEER_ADDR_RESPONSE_LIMIT`).
pub const default_max_admit_per_message: u32 = 150;

/// Maximum entries returned in one `getaddr` response (further bounded by `ceil(eligible / 2)`).
pub const default_max_response_addrs: u32 = 150;

/// Outbound `getaddr` response disclosure fraction denominator (`ADDR_RESPONSE_LIMIT_DENOMINATOR`).
pub const response_limit_denominator: u32 = 2;

/// Timestamp truncation granularity on outbound `addr` entries (`TIMESTAMP_TRUNCATION_SECONDS`).
pub const timestamp_truncation_seconds: u32 = 30 * 60;

/// Maximum age for gossiping an entry in outbound `addr` (`MAX_PEER_ACTIVE_FOR_GOSSIP` = 3 h).
pub const max_active_gossip_age_seconds: u32 = 3 * 60 * 60;

/// Maximum age for admitting an inbound gossiped `addr` entry (`MAX_RECENT_PEER_AGE` = 3 d).
pub const max_admit_age_seconds: u32 = 3 * 24 * 60 * 60;

/// Maximum future clock skew tolerated on inbound `addr` timestamps before rejection (10 min).
pub const max_future_skew_seconds: u32 = 10 * 60;

/// Minimum interval between outbound `getaddr` crawls (`MIN_PEER_GET_ADDR_INTERVAL` = 31 s).
pub const min_getaddr_interval_ms: u64 = 31_000;

/// Timeout awaiting an `addr` reply after sending `getaddr` (`PEER_GET_ADDR_TIMEOUT` = 8 s).
pub const getaddr_timeout_ms: u64 = 8_000;

/// Default and maximum compile-time capacities for `Directory(capacity)`.
pub const default_directory_capacity: u16 = 128;
pub const max_directory_capacity: u16 = 512;

/// Legacy TCP service bit flags (Bitcoin / Zcash / Zakura `PeerServices`).
pub const service_network: u64 = wire.service_network;
pub const service_bloom: u64 = wire.service_bloom;
pub const service_network_limited: u64 = wire.service_network_limited;
pub const service_p2p_v2: u64 = 1 << 24;
pub const service_pruned: u64 = 1 << 25;
pub const service_block_push: u64 = 1 << 26;

/// Known defined legacy Zcash / Zakura service flag mask (bits 0, 2, 10, 24, 25, 26).
pub const known_service_mask: u64 =
    service_network |
    service_bloom |
    service_network_limited |
    service_p2p_v2 |
    service_pruned |
    service_block_push;

const v4_mapped_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

comptime {
    assert(addr_entry_bytes == 30);
    assert(max_addrs_per_message == 1_000);
    assert(max_addr_payload_bytes == 30_003);
    assert(max_addr_payload_bytes <= wire.payload_bytes_max);
    assert(max_addr_frame_bytes == 30_027);
    assert(max_active_gossip_age_seconds <= max_admit_age_seconds);
    assert(timestamp_truncation_seconds == 1_800);
    assert(default_directory_capacity <= max_directory_capacity);
}

/// Address reachability policy for legacy TCP peer discovery.
pub const Scope = enum(u8) {
    /// Explicit loopback-only mode (`127.0.0.0/8`, `::1`) for tests and local private daemons.
    loopback_only = 0,
    /// Any canonical unicast address (delegates directly to `peer_book.Scope.any_unicast`).
    any_unicast = 1,
    /// Publicly routable unicast only (rejects loopback, RFC 1918, link-local, CGNAT, ULA, docs).
    public_only = 2,

    /// Maps `self` to the corresponding `peer_book.Scope` base validation mode.
    pub fn to_peer_book_scope(self: Scope) peer_book.Scope {
        const mapped: peer_book.Scope = switch (self) {
            .loopback_only => .loopback_only,
            .any_unicast, .public_only => .any_unicast,
        };
        assert(@intFromEnum(self) <= 2);
        assert(@intFromEnum(mapped) <= 1);
        return mapped;
    }
};

/// Explicit fail-closed error set for legacy TCP discovery codecs and state machines.
pub const Error = wire.Error || peer_book.addr.AddrError || error{
    InvalidConfig,
    UnexpectedPayload,
    TooManyAddresses,
    NonRoutableAddress,
    TimeReversed,
};

/// Single decoded or encoded legacy TCP `addr` (v1) record.
pub const AddrEntry = struct {
    timestamp: u32,
    services: u64,
    endpoint: Endpoint,
};

/// Provenance of an entry tracked in `Directory`. Gossip never upgrades to direct trust.
pub const Source = enum(u8) {
    local_listener = 0,
    direct_outbound = 1,
    gossiped = 2,
};

/// Read-only view of one tracked legacy TCP discovery entry.
pub const EntryView = struct {
    endpoint: Endpoint,
    services: u64,
    last_seen: u32,
    source: Source,
    verified_direct: bool,
};

/// Outcome counters returned by `Directory.ingest_addr_payload`.
pub const IngestReport = struct {
    decoded: u32 = 0,
    admitted: u32 = 0,
    updated: u32 = 0,
    duplicates: u32 = 0,
    rejected_addr: u32 = 0,
    rejected_scope: u32 = 0,
    rejected_services: u32 = 0,
    rejected_ancient: u32 = 0,
    rejected_future: u32 = 0,
    clamped_future: u32 = 0,
    dropped_limit: u32 = 0,
    evicted: u32 = 0,
};

/// Zero-copy streaming cursor over a validated legacy TCP `addr` payload.
pub const AddrCursor = struct {
    payload: []const u8,
    offset: u32,
    total: u32,
    remaining: u32,

    /// Reads the next 30-byte `AddrEntry` in canonical `Endpoint` form without allocating.
    pub fn next(self: *AddrCursor) ?AddrEntry {
        assert(self.remaining <= self.total);
        assert(self.offset <= self.payload.len);
        if (self.remaining == 0) return null;
        const slice = self.payload[self.offset..][0..addr_entry_bytes];
        const ts = std.mem.readInt(u32, slice[0..4], .little);
        const services = std.mem.readInt(u64, slice[4..12], .little);
        const raw_ip = slice[12..28].*;
        const port = std.mem.readInt(u16, slice[28..30], .big);
        self.offset += addr_entry_bytes;
        self.remaining -= 1;
        assert(self.offset <= self.payload.len);
        return .{
            .timestamp = ts,
            .services = services,
            .endpoint = endpoint_from_wire_ip(raw_ip, port),
        };
    }
};

/// Converts a canonical `peer_book.Endpoint` to its 16-byte wire IP representation
/// (IPv4-mapped IPv6 `::ffff:a.b.c.d` for `.v4`, raw 16 bytes for `.v6`).
pub fn wire_ip_from_endpoint(endpoint: Endpoint) [16]u8 {
    assert(@intFromEnum(endpoint.ip) <= 1);
    const out: [16]u8 = switch (endpoint.ip) {
        .v4 => |octets| .{
            0, 0, 0,    0,    0,         0,         0,         0,
            0, 0, 0xff, 0xff, octets[0], octets[1], octets[2], octets[3],
        },
        .v6 => |octets| octets,
    };
    assert(endpoint.ip != .v4 or std.mem.eql(u8, out[0..12], &v4_mapped_prefix));
    return out;
}

/// Converts a 16-byte legacy TCP wire IP + port into a canonical `peer_book.Endpoint`
/// (unwrapping `::ffff:0:0/96` to `.v4` so IPv4 dedup is strictly canonical).
pub fn endpoint_from_wire_ip(raw_ip: [16]u8, port: u16) Endpoint {
    if (std.mem.eql(u8, raw_ip[0..12], &v4_mapped_prefix)) {
        const ep = Endpoint.init_v4(raw_ip[12..16].*, port);
        assert(@intFromEnum(ep.ip) == 0);
        assert(ep.port == port);
        return ep;
    }
    const ep = Endpoint.init_v6(raw_ip, port);
    assert(!ep.ip.is_v4_mapped());
    assert(ep.port == port);
    return ep;
}

/// Validates `endpoint` under `scope`, delegating canonical unicast checks to `peer_book.Endpoint`
/// and adding strict public-internet non-routable filtering when `scope == .public_only`.
pub fn validate_endpoint(endpoint: Endpoint, scope: Scope) Error!void {
    assert(@intFromEnum(scope) <= 2);
    try endpoint.validate(scope.to_peer_book_scope());
    if (scope == .public_only and !is_publicly_routable(endpoint.ip)) {
        return error.NonRoutableAddress;
    }
    assert(endpoint.port != 0);
}

/// Returns whether `ip` is globally routable on the public internet (excludes loopback, RFC 1918,
/// CGNAT `100.64/10`, link-local, documentation, benchmarking, ULA `fc00::/7`, `2001:db8::/32`).
pub fn is_publicly_routable(ip: IpAddr) bool {
    assert(@intFromEnum(ip) <= 1);
    const ok = switch (ip) {
        .v4 => |o| is_public_v4(o),
        .v6 => |o| is_public_v6(o),
    };
    assert(!ok or !ip.is_loopback());
    return ok;
}

fn is_public_v4(o: [4]u8) bool {
    comptime assert(@sizeOf([4]u8) == 4);
    assert(o.len == 4);
    if (o[0] == 0 or o[0] == 10 or o[0] == 127 or o[0] >= 224) return false;
    if (o[0] == 100 and (o[1] & 0xc0) == 64) return false; // 100.64.0.0/10 CGNAT (RFC 6598)
    if (o[0] == 169 and o[1] == 254) return false; // 169.254.0.0/16 link-local (RFC 3927)
    if (o[0] == 172 and (o[1] & 0xf0) == 16) return false; // 172.16.0.0/12 (RFC 1918)
    if (o[0] == 192 and o[1] == 168) return false; // 192.168.0.0/16 (RFC 1918)
    if (o[0] == 192 and o[1] == 0 and (o[2] == 0 or o[2] == 2)) return false; // RFC 6890 / 5737
    if (o[0] == 198 and (o[1] == 18 or o[1] == 19)) return false; // 198.18.0.0/15 bench
    if (o[0] == 198 and o[1] == 51 and o[2] == 100) return false; // TEST-NET-2 (RFC 5737)
    if (o[0] == 203 and o[1] == 0 and o[2] == 113) return false; // TEST-NET-3 (RFC 5737)
    return true;
}

fn is_public_v6(o: [16]u8) bool {
    comptime assert(@sizeOf([16]u8) == 16);
    assert(o.len == 16);
    if ((IpAddr{ .v6 = o }).is_loopback()) return false;
    if ((IpAddr{ .v6 = o }).is_v4_mapped()) return false;
    if (std.mem.eql(u8, &o, &([_]u8{0} ** 16))) return false; // ::
    if (o[0] == 0xff) return false; // ff00::/8 multicast
    if ((o[0] & 0xfe) == 0xfc) return false; // fc00::/7 ULA (RFC 4193)
    if (o[0] == 0xfe and (o[1] & 0xc0) == 0x80) return false; // fe80::/10 link-local
    if (o[0] == 0x20 and o[1] == 0x01 and o[2] == 0x0d and o[3] == 0xb8) return false; // RFC 3849
    if (o[0] == 0x01 and o[1] == 0x00 and std.mem.eql(u8, o[2..8], &([_]u8{0} ** 6))) return false;
    return true;
}

/// Validates a `getaddr` payload (must be strictly empty per Bitcoin/Zcash P2P).
pub fn read_getaddr_payload(payload: []const u8) Error!void {
    if (payload.len != 0) return error.UnexpectedPayload;
    assert(payload.len == 0);
    assert(max_addrs_per_message == 1_000);
}

/// Encodes a complete framed legacy TCP `"getaddr"` message (24-byte header, empty payload).
pub fn write_getaddr(out: []u8, magic: [wire.magic_bytes]u8) Error![]const u8 {
    const frame = try wire.encode(out, magic, "getaddr", &.{});
    assert(frame.len == wire.header_bytes);
    assert(std.mem.eql(u8, frame[0..4], &magic));
    return frame;
}

/// Validates an `"addr"` payload header, count ceiling (`<= 1000`), and exact byte length,
/// returning a zero-copy `AddrCursor`.
pub fn read_addr_header(payload: []const u8) Error!AddrCursor {
    const count_res = try wire.read_compact_size(payload);
    if (count_res.value > max_addrs_per_message) return error.TooManyAddresses;
    const count: u32 = @intCast(count_res.value);
    const expected_len: usize = @as(usize, count_res.consumed) +
        @as(usize, count) * @as(usize, addr_entry_bytes);
    if (payload.len < expected_len) return error.Truncated;
    if (payload.len > expected_len) return error.TrailingBytes;
    assert(expected_len <= max_addr_payload_bytes);
    assert(count <= max_addrs_per_message);
    return .{
        .payload = payload,
        .offset = count_res.consumed,
        .total = count,
        .remaining = count,
    };
}

fn write_addr_entry(dst: *[addr_entry_bytes]u8, entry: AddrEntry) void {
    const ip_bytes = wire_ip_from_endpoint(entry.endpoint);
    std.mem.writeInt(u32, dst[0..4], entry.timestamp, .little);
    std.mem.writeInt(u64, dst[4..12], entry.services, .little);
    @memcpy(dst[12..28], &ip_bytes);
    std.mem.writeInt(u16, dst[28..30], entry.endpoint.port, .big);
    assert(std.mem.readInt(u16, dst[28..30], .big) == entry.endpoint.port);
    assert(std.mem.readInt(u32, dst[0..4], .little) == entry.timestamp);
}

/// Serializes `entries` (`<= 1000`) into a legacy TCP `"addr"` payload buffer.
pub fn write_addr_payload(out: []u8, entries: []const AddrEntry) Error![]const u8 {
    if (entries.len > max_addrs_per_message) return error.TooManyAddresses;
    const count_len = try wire.write_compact_size(out, entries.len);
    const total_len: usize = @as(usize, count_len) + entries.len * @as(usize, addr_entry_bytes);
    if (out.len < total_len) return error.BufferTooSmall;
    var off: usize = count_len;
    for (entries) |entry| {
        write_addr_entry(out[off..][0..addr_entry_bytes], entry);
        off += addr_entry_bytes;
    }
    assert(off == total_len);
    assert(total_len <= max_addr_payload_bytes);
    return out[0..total_len];
}

/// Encodes a complete framed legacy TCP `"addr"` message into `out`.
pub fn encode_addr_frame(
    out: []u8,
    magic: [wire.magic_bytes]u8,
    entries: []const AddrEntry,
) Error![]const u8 {
    if (out.len < wire.header_bytes) return error.BufferTooSmall;
    const payload = try write_addr_payload(out[wire.header_bytes..], entries);
    const total = wire.header_bytes + payload.len;
    const checksum = wire.payload_checksum(payload);
    @memcpy(out[0..4], &magic);
    @memset(out[4..16], 0);
    @memcpy(out[4..8], "addr");
    std.mem.writeInt(u32, out[16..20], @intCast(payload.len), .little);
    @memcpy(out[20..24], &checksum);
    assert(total == wire.header_bytes + payload.len);
    assert(total <= max_addr_frame_bytes);
    return out[0..total];
}

/// Truncates `timestamp` downward to a `timestamp_truncation_seconds` (30-min) boundary.
pub fn truncate_timestamp(timestamp: u32) u32 {
    const truncated = timestamp - (timestamp % timestamp_truncation_seconds);
    assert(truncated <= timestamp);
    assert(truncated % timestamp_truncation_seconds == 0);
    return truncated;
}

/// Configuration for a bounded legacy TCP `Directory(capacity)`.
pub const DirectoryConfig = struct {
    scope: Scope = .loopback_only,
    required_services: u64 = service_network,
    reject_unknown_services: bool = false,
    max_admit_per_message: u32 = default_max_admit_per_message,
    max_response_addrs: u32 = default_max_response_addrs,
    max_active_gossip_age_seconds: u32 = max_active_gossip_age_seconds,
    max_admit_age_seconds: u32 = max_admit_age_seconds,
    max_future_skew_seconds: u32 = max_future_skew_seconds,
    seed: u64 = 0x7a6b_6469_7363_0001,

    /// Validates `self` fail-closed.
    pub fn validate(self: DirectoryConfig) Error!void {
        if (self.max_admit_per_message == 0 or
            self.max_admit_per_message > max_addrs_per_message)
        {
            return error.InvalidConfig;
        }
        if (self.max_response_addrs == 0 or
            self.max_response_addrs > max_addrs_per_message)
        {
            return error.InvalidConfig;
        }
        if (self.max_active_gossip_age_seconds == 0 or
            self.max_active_gossip_age_seconds > self.max_admit_age_seconds)
        {
            return error.InvalidConfig;
        }
        assert(self.max_admit_per_message <= max_addrs_per_message);
        assert(self.max_response_addrs <= max_addrs_per_message);
    }
};

/// Default-capacity legacy TCP peer discovery directory (128 slots, zero heap).
pub const DefaultDirectory = Directory(default_directory_capacity);

/// Fixed-capacity, pure, pointer-initialized legacy TCP peer address directory.
/// Strictly isolated from authenticated QUIC `peer_book` node pins.
pub fn Directory(comptime capacity: u16) type {
    comptime {
        assert(capacity >= 1 and capacity <= max_directory_capacity);
    }

    const Slot = struct {
        occupied: bool = false,
        endpoint: Endpoint = Endpoint.loopback_v4(1),
        services: u64 = 0,
        last_seen: u32 = 0,
        source: Source = .gossiped,
        verified_direct: bool = false,

        fn view(self: *const @This()) EntryView {
            assert(self.occupied);
            assert(self.endpoint.port != 0);
            return .{
                .endpoint = self.endpoint,
                .services = self.services,
                .last_seen = self.last_seen,
                .source = self.source,
                .verified_direct = self.verified_direct,
            };
        }
    };

    return struct {
        const Self = @This();
        pub const max_entries: u16 = capacity;

        slots: [capacity]Slot = [_]Slot{.{}} ** capacity,
        config: DirectoryConfig = .{},
        rng: seed_rng.Random = .{ .state = 1 },
        count_val: u16 = 0,
        rotation: u64 = 0,
        initialized: bool = false,

        /// Validates `config` and initializes `self` in-place.
        pub fn init(self: *Self, config: DirectoryConfig) Error!void {
            try config.validate();
            self.config = config;
            self.rng = .{ .state = config.seed };
            self.count_val = 0;
            self.rotation = 0;
            for (&self.slots) |*s| s.* = .{};
            self.initialized = true;
            assert(self.count_val == 0);
            assert(self.initialized);
        }

        pub fn count(self: *const Self) u16 {
            assert(self.initialized);
            assert(self.count_val <= capacity);
            return self.count_val;
        }

        pub fn lookup(self: *const Self, endpoint: Endpoint) ?EntryView {
            assert(self.initialized);
            const idx = self.find_index(endpoint) orelse return null;
            const slot = &self.slots[idx];
            assert(slot.occupied);
            return slot.view();
        }

        /// Registers our own listening endpoint (protected from gossip overwrite/eviction).
        pub fn register_local_listener(
            self: *Self,
            endpoint: Endpoint,
            services: u64,
            now_seconds: u32,
        ) Error!void {
            assert(self.initialized);
            try validate_endpoint(endpoint, self.config.scope);
            if (!self.services_allowed(services)) return error.InvalidConfig;
            try self.upsert_direct(endpoint, services, now_seconds, .local_listener);
            assert(self.lookup(endpoint) != null);
        }

        /// Records a directly observed outbound TCP peer (never downgraded by later gossip).
        pub fn record_direct_peer(
            self: *Self,
            endpoint: Endpoint,
            services: u64,
            now_seconds: u32,
        ) Error!void {
            assert(self.initialized);
            try validate_endpoint(endpoint, self.config.scope);
            if (!self.services_allowed(services)) return error.InvalidConfig;
            try self.upsert_direct(endpoint, services, now_seconds, .direct_outbound);
            assert(self.lookup(endpoint).?.verified_direct);
        }

        /// Read-only one-way export of proven/seed endpoints from a QUIC `peer_book` as
        /// gossipable entries. NEVER mutates `book` or transfers QUIC `NodeId` pins.
        pub fn import_endpoints_from_peer_book(
            self: *Self,
            book: anytype,
            services: u64,
            now_seconds: u32,
        ) u32 {
            assert(self.initialized);
            assert(self.services_allowed(services));
            var added: u32 = 0;
            for (&book.entries) |*entry| {
                if (!entry.occupied) continue;
                if (entry.quarantined) continue;
                if (entry.trust != .seed and entry.trust != .proven) continue;
                validate_endpoint(entry.endpoint, self.config.scope) catch continue;
                self.upsert_direct(entry.endpoint, services, now_seconds, .direct_outbound) catch {
                    continue;
                };
                added += 1;
            }
            assert(added <= book.entries.len);
            return added;
        }

        /// Returns whether `endpoint` matches any existing QUIC `peer_book` entry (read-only).
        pub fn conflicts_with_peer_book(book: anytype, endpoint: Endpoint) bool {
            assert(book.initialized);
            const found = book.lookup_by_endpoint(endpoint) != null;
            assert(!found or book.count() > 0);
            return found;
        }

        /// Decodes, validates, deduplicates, and ingests one inbound legacy TCP `"addr"` payload.
        /// Enforces count cap (`<= 1000`), scope/address checks, service bits, timestamp bounds,
        /// per-message admission limit, and optional caller remaining budget (`budget_cap`).
        pub fn ingest_addr_payload(
            self: *Self,
            payload: []const u8,
            now_seconds: u32,
            budget_cap: u32,
        ) Error!IngestReport {
            assert(self.initialized);
            var cursor = try read_addr_header(payload);
            var report = IngestReport{ .decoded = cursor.total };
            const limit = @min(self.config.max_admit_per_message, budget_cap);
            var touched: [capacity]bool = [_]bool{false} ** capacity;

            while (cursor.next()) |entry| {
                if (self.find_index(entry.endpoint)) |idx| {
                    if (touched[idx]) {
                        report.duplicates += 1;
                        continue;
                    }
                }
                if (report.admitted + report.updated >= limit) {
                    report.dropped_limit += 1;
                    continue;
                }
                self.ingest_one(entry, now_seconds, &touched, &report);
            }
            assert(cursor.remaining == 0);
            assert(self.count_val <= capacity);
            return report;
        }

        /// Builds a rotated, bounded, timestamp-truncated `"addr"` payload in `out` answering a
        /// `"getaddr"` request. Excludes stale entries (> 3 h) and `requester` itself.
        pub fn build_addr_response(
            self: *Self,
            now_seconds: u32,
            requester: ?Endpoint,
            out: []u8,
        ) Error!struct { payload: []const u8, count: u32 } {
            assert(self.initialized);
            var eligible: [capacity]u16 = undefined;
            const eligible_len = self.collect_gossip_eligible(now_seconds, requester, &eligible);
            self.rotate_and_shuffle(eligible[0..eligible_len]);

            const frac_cap: u32 = if (eligible_len == 0)
                0
            else
                (@as(u32, eligible_len) + response_limit_denominator - 1) /
                    response_limit_denominator;
            const send_count: u32 = @min(
                @as(u32, eligible_len),
                @min(self.config.max_response_addrs, frac_cap),
            );
            const count_len = try wire.write_compact_size(out, send_count);
            const total_len: usize = @as(usize, count_len) +
                @as(usize, send_count) * @as(usize, addr_entry_bytes);
            if (out.len < total_len) return error.BufferTooSmall;
            var off: usize = count_len;
            for (0..send_count) |i| {
                const slot = &self.slots[eligible[i]];
                assert(slot.occupied);
                const ts = if (slot.source == .local_listener) now_seconds else slot.last_seen;
                write_addr_entry(out[off..][0..addr_entry_bytes], .{
                    .timestamp = truncate_timestamp(ts),
                    .services = slot.services,
                    .endpoint = slot.endpoint,
                });
                off += addr_entry_bytes;
            }
            self.rotation +%= 1;
            assert(off == total_len);
            assert(send_count <= self.config.max_response_addrs);
            return .{ .payload = out[0..total_len], .count = send_count };
        }

        fn ingest_one(
            self: *Self,
            entry: AddrEntry,
            now_seconds: u32,
            touched: *[capacity]bool,
            report: *IngestReport,
        ) void {
            assert(self.initialized);
            validate_endpoint(entry.endpoint, self.config.scope) catch |err| {
                if (err == error.NonLoopbackDisallowed or err == error.NonRoutableAddress) {
                    report.rejected_scope += 1;
                } else {
                    report.rejected_addr += 1;
                }
                return;
            };
            if (!self.services_allowed(entry.services)) {
                report.rejected_services += 1;
                return;
            }
            const clamped_ts = self.validate_timestamp(entry.timestamp, now_seconds, report) orelse
                return;
            if (self.find_index(entry.endpoint)) |idx| {
                touched[idx] = true;
                self.merge_gossip_existing(idx, entry.services, clamped_ts, report);
                return;
            }
            const slot_idx = self.acquire_gossip_slot(clamped_ts, report) orelse {
                report.dropped_limit += 1;
                return;
            };
            self.slots[slot_idx] = .{
                .occupied = true,
                .endpoint = entry.endpoint,
                .services = entry.services,
                .last_seen = clamped_ts,
                .source = .gossiped,
                .verified_direct = false,
            };
            touched[slot_idx] = true;
            self.count_val += 1;
            report.admitted += 1;
            assert(self.count_val <= capacity);
        }

        fn validate_timestamp(
            self: *const Self,
            ts: u32,
            now_seconds: u32,
            report: *IngestReport,
        ) ?u32 {
            assert(self.initialized);
            if (ts == 0) {
                report.rejected_ancient += 1;
                return null;
            }
            if (ts > now_seconds) {
                const skew = ts - now_seconds;
                if (skew > self.config.max_future_skew_seconds) {
                    report.rejected_future += 1;
                    return null;
                }
                report.clamped_future += 1;
                assert(now_seconds <= ts);
                return now_seconds;
            }
            if (now_seconds - ts > self.config.max_admit_age_seconds) {
                report.rejected_ancient += 1;
                return null;
            }
            assert(ts <= now_seconds);
            return ts;
        }

        fn merge_gossip_existing(
            self: *Self,
            idx: u16,
            services: u64,
            ts: u32,
            report: *IngestReport,
        ) void {
            const slot = &self.slots[idx];
            assert(slot.occupied);
            // Security invariant: unauthenticated gossip never overwrites direct or local entries.
            if (slot.verified_direct) {
                report.duplicates += 1;
                return;
            }
            if (ts > slot.last_seen) {
                slot.last_seen = ts;
                slot.services = services;
                report.updated += 1;
            } else {
                report.duplicates += 1;
            }
            assert(!slot.verified_direct);
        }

        fn upsert_direct(
            self: *Self,
            endpoint: Endpoint,
            services: u64,
            now_seconds: u32,
            source: Source,
        ) Error!void {
            assert(source != .gossiped);
            if (self.find_index(endpoint)) |idx| {
                const slot = &self.slots[idx];
                slot.services = services;
                slot.last_seen = @max(slot.last_seen, now_seconds);
                if (source == .local_listener or slot.source != .local_listener) {
                    slot.source = source;
                }
                slot.verified_direct = true;
                return;
            }
            const slot_idx = self.acquire_direct_slot() orelse return error.BufferTooSmall;
            self.slots[slot_idx] = .{
                .occupied = true,
                .endpoint = endpoint,
                .services = services,
                .last_seen = now_seconds,
                .source = source,
                .verified_direct = true,
            };
            self.count_val += 1;
            assert(self.count_val <= capacity);
        }

        fn acquire_gossip_slot(self: *Self, incoming_ts: u32, report: *IngestReport) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.slots, 0..) |*s, i| {
                if (!s.occupied) return @intCast(i);
            }
            // Evict the oldest unverified gossip entry only if the incoming ad is fresher.
            var oldest_idx: ?u16 = null;
            var oldest_ts: u32 = std.math.maxInt(u32);
            for (&self.slots, 0..) |*s, i| {
                if (!s.occupied or s.verified_direct) continue;
                if (oldest_idx == null or s.last_seen < oldest_ts) {
                    oldest_idx = @intCast(i);
                    oldest_ts = s.last_seen;
                }
            }
            const victim = oldest_idx orelse return null;
            if (incoming_ts <= oldest_ts) return null;
            self.slots[victim] = .{};
            self.count_val -= 1;
            report.evicted += 1;
            assert(self.count_val < capacity);
            return victim;
        }

        fn acquire_direct_slot(self: *Self) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.slots, 0..) |*s, i| {
                if (!s.occupied) return @intCast(i);
            }
            // Direct peers may evict oldest gossiped or oldest non-local direct peer.
            var victim: ?u16 = null;
            var victim_direct = true;
            var victim_ts: u32 = std.math.maxInt(u32);
            for (&self.slots, 0..) |*s, i| {
                if (!s.occupied or s.source == .local_listener) continue;
                const better = victim == null or
                    (victim_direct and !s.verified_direct) or
                    (victim_direct == s.verified_direct and s.last_seen < victim_ts);
                if (better) {
                    victim = @intCast(i);
                    victim_direct = s.verified_direct;
                    victim_ts = s.last_seen;
                }
            }
            const idx = victim orelse return null;
            self.slots[idx] = .{};
            self.count_val -= 1;
            assert(self.count_val < capacity);
            return idx;
        }

        fn collect_gossip_eligible(
            self: *const Self,
            now_seconds: u32,
            requester: ?Endpoint,
            out: *[capacity]u16,
        ) u16 {
            assert(self.initialized);
            var n: u16 = 0;
            for (&self.slots, 0..) |*s, i| {
                if (!s.occupied) continue;
                if (requester) |req| {
                    if (s.endpoint.eql(req)) continue;
                }
                if (!self.services_allowed(s.services)) continue;
                validate_endpoint(s.endpoint, self.config.scope) catch continue;
                if (s.source != .local_listener) {
                    if (s.last_seen > now_seconds) continue;
                    if (now_seconds - s.last_seen > self.config.max_active_gossip_age_seconds) {
                        continue;
                    }
                }
                out[n] = @intCast(i);
                n += 1;
            }
            assert(n <= self.count_val);
            return n;
        }

        fn rotate_and_shuffle(self: *Self, indices: []u16) void {
            assert(indices.len <= capacity);
            if (indices.len <= 1) return;
            // Fisher-Yates deterministic shuffle seeded by `self.rng` so each response rotates.
            var i: usize = indices.len - 1;
            while (i > 0) : (i -= 1) {
                const j = self.rng.below(@intCast(i + 1));
                const tmp = indices[i];
                indices[i] = indices[j];
                indices[j] = tmp;
            }
            assert(indices.len <= capacity);
        }

        fn services_allowed(self: *const Self, services: u64) bool {
            assert(self.initialized);
            if ((services & self.config.required_services) != self.config.required_services) {
                return false;
            }
            if (self.config.reject_unknown_services and (services & ~known_service_mask) != 0) {
                return false;
            }
            assert((services & self.config.required_services) == self.config.required_services);
            return true;
        }

        fn find_index(self: *const Self, endpoint: Endpoint) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.slots, 0..) |*s, i| {
                if (s.occupied and s.endpoint.eql(endpoint)) {
                    assert(self.count_val > 0);
                    return @intCast(i);
                }
            }
            return null;
        }
    };
}

/// Configuration for per-connection legacy TCP `getaddr`/`addr` state (`PeerSession`).
pub const SessionConfig = struct {
    allow_outbound_crawl: bool = true,
    serve_getaddr: bool = true,
    max_admit_per_connection: u32 = default_max_admit_per_message,
    min_getaddr_interval_ms: u64 = min_getaddr_interval_ms,
    getaddr_timeout_ms: u64 = getaddr_timeout_ms,
};

/// Result of handling an inbound legacy TCP frame through `PeerSession.on_frame`.
pub const HandleResult = union(enum) {
    unhandled,
    ignored_repeat_getaddr,
    reply: peer.Message,
    addr_ingested: IngestReport,
};

/// Per-connection counters for legacy TCP `getaddr`/`addr` exchange.
pub const SessionStats = struct {
    getaddr_sent: u32 = 0,
    getaddr_served: u32 = 0,
    getaddr_ignored_repeat: u32 = 0,
    getaddr_timeouts: u32 = 0,
    addr_messages_received: u32 = 0,
    addr_entries_admitted: u32 = 0,
};

/// Pure per-connection legacy TCP `getaddr`/`addr` state machine (zero heap, <= 128 bytes).
pub const PeerSession = struct {
    config: SessionConfig = .{},
    last_ms: u64 = 0,
    has_clock: bool = false,
    getaddr_pending: bool = false,
    getaddr_deadline_ms: u64 = 0,
    last_getaddr_sent_ms: u64 = 0,
    has_sent_getaddr: bool = false,
    getaddr_served: bool = false,
    admitted_total: u32 = 0,
    stats: SessionStats = .{},

    pub fn init(config: SessionConfig) PeerSession {
        assert(config.getaddr_timeout_ms > 0);
        assert(config.min_getaddr_interval_ms > 0);
        return .{ .config = config };
    }

    /// Emits a `"getaddr"` request when outbound crawling is enabled and rate interval allows.
    pub fn maybe_request_getaddr(self: *PeerSession, now_ms: u64) Error!?peer.Message {
        try self.advance_clock(now_ms);
        if (!self.config.allow_outbound_crawl or self.getaddr_pending) return null;
        if (self.admitted_total >= self.config.max_admit_per_connection) return null;
        if (self.has_sent_getaddr and
            now_ms < self.last_getaddr_sent_ms +| self.config.min_getaddr_interval_ms)
        {
            return null;
        }
        self.getaddr_pending = true;
        self.has_sent_getaddr = true;
        self.last_getaddr_sent_ms = now_ms;
        self.getaddr_deadline_ms = now_ms +| self.config.getaddr_timeout_ms;
        self.stats.getaddr_sent +|= 1;
        assert(self.getaddr_pending);
        return .{ .command = "getaddr", .payload = &.{} };
    }

    /// Advances deterministic `getaddr` timeout without disconnecting non-responding peers.
    pub fn tick(self: *PeerSession, now_ms: u64) Error!bool {
        try self.advance_clock(now_ms);
        if (self.getaddr_pending and now_ms >= self.getaddr_deadline_ms) {
            self.getaddr_pending = false;
            self.stats.getaddr_timeouts +|= 1;
            assert(!self.getaddr_pending);
            return true;
        }
        assert(!self.getaddr_pending or now_ms < self.getaddr_deadline_ms);
        return false;
    }

    /// Handles `"getaddr"` and `"addr"` frames; returns `.unhandled` for all other commands.
    /// Enforces at-most-once `getaddr` reply per connection and per-connection admission budget.
    pub fn on_frame(
        self: *PeerSession,
        comptime cap: u16,
        dir: *Directory(cap),
        frame: wire.Frame,
        now_ms: u64,
        now_seconds: u32,
        requester: ?Endpoint,
        out: []u8,
    ) Error!HandleResult {
        try self.advance_clock(now_ms);
        if (std.mem.eql(u8, frame.command, "getaddr")) {
            return self.handle_getaddr(cap, dir, frame.payload, now_seconds, requester, out);
        }
        if (std.mem.eql(u8, frame.command, "addr")) {
            return self.handle_addr(cap, dir, frame.payload, now_seconds);
        }
        assert(!std.mem.eql(u8, frame.command, "getaddr"));
        return .unhandled;
    }

    fn handle_getaddr(
        self: *PeerSession,
        comptime cap: u16,
        dir: *Directory(cap),
        payload: []const u8,
        now_seconds: u32,
        requester: ?Endpoint,
        out: []u8,
    ) Error!HandleResult {
        try read_getaddr_payload(payload);
        if (!self.config.serve_getaddr or self.getaddr_served) {
            self.stats.getaddr_ignored_repeat +|= 1;
            assert(!self.config.serve_getaddr or self.getaddr_served);
            return .ignored_repeat_getaddr;
        }
        const built = try dir.build_addr_response(now_seconds, requester, out);
        self.getaddr_served = true;
        self.stats.getaddr_served +|= 1;
        assert(self.getaddr_served);
        return .{ .reply = .{ .command = "addr", .payload = built.payload } };
    }

    fn handle_addr(
        self: *PeerSession,
        comptime cap: u16,
        dir: *Directory(cap),
        payload: []const u8,
        now_seconds: u32,
    ) Error!HandleResult {
        const remaining = self.config.max_admit_per_connection -| self.admitted_total;
        const report = try dir.ingest_addr_payload(payload, now_seconds, remaining);
        self.getaddr_pending = false;
        self.stats.addr_messages_received +|= 1;
        self.admitted_total +|= report.admitted + report.updated;
        self.stats.addr_entries_admitted +|= report.admitted;
        assert(!self.getaddr_pending);
        assert(self.stats.addr_messages_received >= 1);
        return .{ .addr_ingested = report };
    }

    fn advance_clock(self: *PeerSession, now_ms: u64) Error!void {
        if (self.has_clock and now_ms < self.last_ms) return error.TimeReversed;
        self.last_ms = now_ms;
        self.has_clock = true;
        assert(self.has_clock);
        assert(self.last_ms == now_ms);
    }
};

comptime {
    assert(@sizeOf(PeerSession) <= 128);
}

test {
    _ = @import("discovery_test.zig");
}
