//! Canonical peer identity and endpoint addressing for native Zakura `p2p-v2/5`.
//!
//! Supports IPv4 and IPv6 endpoints with mandatory non-zero ports and explicit loopback-only
//! vs future unicast scope enforcement. Rejects IPv4-mapped IPv6 (`::ffff:0:0/96`) so every
//! IPv4 address has exactly one canonical representation and cannot bypass endpoint dedup.
//! Zero sockets, zero heap allocation, and zero external dependencies.
//!
//! Provenance & licenses:
//! - IPv4 special-purpose ranges (`0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `255.255.255.255`)
//!   follow IETF RFC 1122 (October 1989) and RFC 6890 (April 2013), IETF Trust / Simplified BSD.
//! - IPv6 loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), and IPv4-mapped prefix
//!   (`::ffff:0:0/96`) follow IETF RFC 4291 (February 2006), IETF Trust / Simplified BSD.
//! - 32-byte authenticated `NodeId` (`BLAKE2b-256`) matches `src/quic_tls_auth.zig` (`ID-9`,
//!   `zakura-quic` v3.0.0, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const timing_safe = std.crypto.timing_safe;

/// Authenticated 32-byte Zakura `p2p-v2/5` node identifier (`BLAKE2b-256` over `NodeKeyList`).
pub const NodeId = [32]u8;

/// All-zero sentinel rejected as an invalid node identifier.
pub const zero_node_id: NodeId = @splat(0);

/// Network reachability policy enforced on every admitted and restored endpoint.
pub const Scope = enum(u8) {
    loopback_only = 0,
    any_unicast = 1,
};

/// Address validation errors returned fail-closed on invalid external inputs.
pub const AddrError = error{
    InvalidNodeId,
    SelfNodeId,
    InvalidPort,
    InvalidAddress,
    NonCanonicalAddress,
    NonLoopbackDisallowed,
};

/// Tagged IPv4 or IPv6 network address in canonical big-endian network byte order.
pub const IpAddr = union(enum(u8)) {
    v4: [4]u8,
    v6: [16]u8,

    /// Returns whether two addresses are identical in family and bytes.
    pub fn eql(self: IpAddr, other: IpAddr) bool {
        comptime assert(@sizeOf([4]u8) == 4 and @sizeOf([16]u8) == 16);
        assert(@intFromEnum(self) <= 1 and @intFromEnum(other) <= 1);
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| std.mem.eql(u8, &a, &b),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v4 => false,
                .v6 => |b| std.mem.eql(u8, &a, &b),
            },
        };
    }

    /// Total canonical ordering across IPv4 and IPv6 addresses (v4 < v6, lexicographic bytes).
    pub fn order(self: IpAddr, other: IpAddr) std.math.Order {
        const tag_a = @intFromEnum(self);
        const tag_b = @intFromEnum(other);
        assert(tag_a <= 1 and tag_b <= 1);
        if (tag_a != tag_b) return std.math.order(tag_a, tag_b);
        return switch (self) {
            .v4 => |a| std.mem.order(u8, &a, &other.v4),
            .v6 => |a| std.mem.order(u8, &a, &other.v6),
        };
    }

    /// Returns true strictly for IPv4 `127.0.0.0/8` (RFC 1122) or IPv6 `::1` (RFC 4291).
    pub fn is_loopback(self: IpAddr) bool {
        assert(@intFromEnum(self) <= 1);
        return switch (self) {
            .v4 => |octets| octets[0] == 127,
            .v6 => |octets| is_v6_loopback(octets),
        };
    }

    /// Returns true if an IPv6 address encodes an IPv4-mapped address (`::ffff:0:0/96`).
    pub fn is_v4_mapped(self: IpAddr) bool {
        assert(@intFromEnum(self) <= 1);
        return switch (self) {
            .v4 => false,
            .v6 => |octets| is_v6_v4_mapped(octets),
        };
    }

    /// Validates that `self` is a canonical, routable unicast address permitted under `scope`.
    pub fn validate(self: IpAddr, scope: Scope) AddrError!void {
        assert(@intFromEnum(self) <= 1);
        assert(@intFromEnum(scope) <= 1);
        switch (self) {
            .v4 => |octets| {
                // Reject 0.0.0.0/8 ("this host/network"), 224.0.0.0/4 (multicast), and 240.0.0.0/4
                // (reserved + limited broadcast 255.255.255.255).
                if (octets[0] == 0 or octets[0] >= 224) return error.InvalidAddress;
            },
            .v6 => |octets| {
                if (is_v6_v4_mapped(octets)) return error.NonCanonicalAddress;
                if (is_v6_unspecified(octets)) return error.InvalidAddress;
                if (octets[0] == 0xff) return error.InvalidAddress; // ff00::/8 multicast
            },
        }
        if (scope == .loopback_only and !self.is_loopback()) {
            return error.NonLoopbackDisallowed;
        }
    }
};

/// Peer transport endpoint pairing a canonical IPv4/IPv6 address with a non-zero UDP port.
pub const Endpoint = struct {
    ip: IpAddr,
    port: u16,

    /// Constructs canonical IPv4 loopback `127.0.0.1:port`.
    pub fn loopback_v4(port: u16) Endpoint {
        const ep = Endpoint{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = port };
        assert(ep.ip.is_loopback());
        assert(ep.port == port);
        return ep;
    }

    /// Constructs canonical IPv6 loopback `[::1]:port`.
    pub fn loopback_v6(port: u16) Endpoint {
        var bytes: [16]u8 = @splat(0);
        bytes[15] = 1;
        const ep = Endpoint{ .ip = .{ .v6 = bytes }, .port = port };
        assert(ep.ip.is_loopback());
        assert(ep.port == port);
        return ep;
    }

    /// Constructs an IPv4 endpoint.
    pub fn init_v4(octets: [4]u8, port: u16) Endpoint {
        const ep = Endpoint{ .ip = .{ .v4 = octets }, .port = port };
        assert(@intFromEnum(ep.ip) == 0);
        assert(ep.port == port);
        return ep;
    }

    /// Constructs an IPv6 endpoint.
    pub fn init_v6(octets: [16]u8, port: u16) Endpoint {
        const ep = Endpoint{ .ip = .{ .v6 = octets }, .port = port };
        assert(@intFromEnum(ep.ip) == 1);
        assert(ep.port == port);
        return ep;
    }

    /// Returns whether two endpoints have identical address family, bytes, and port.
    pub fn eql(self: Endpoint, other: Endpoint) bool {
        assert(@intFromEnum(self.ip) <= 1 and @intFromEnum(other.ip) <= 1);
        return self.port == other.port and self.ip.eql(other.ip);
    }

    /// Total canonical ordering across endpoints (address first, then port).
    pub fn order(self: Endpoint, other: Endpoint) std.math.Order {
        assert(@intFromEnum(self.ip) <= 1 and @intFromEnum(other.ip) <= 1);
        const ip_ord = self.ip.order(other.ip);
        if (ip_ord != .eq) return ip_ord;
        return std.math.order(self.port, other.port);
    }

    /// Validates port and address under `scope`.
    pub fn validate(self: Endpoint, scope: Scope) AddrError!void {
        assert(@intFromEnum(scope) <= 1);
        if (self.port == 0) return error.InvalidPort;
        try self.ip.validate(scope);
        assert(self.port != 0);
    }
};

/// Returns true iff `id` is the all-zero sentinel.
pub fn is_zero_node_id(id: NodeId) bool {
    comptime assert(@sizeOf(NodeId) == 32);
    assert(zero_node_id[0] == 0 and zero_node_id[31] == 0);
    return std.mem.eql(u8, &id, &zero_node_id);
}

/// Validates that `id` is non-zero and distinct from optional `self_node_id`.
pub fn validate_node_id(id: NodeId, self_node_id: ?NodeId) AddrError!void {
    comptime assert(@sizeOf(NodeId) == 32);
    if (is_zero_node_id(id)) return error.InvalidNodeId;
    if (self_node_id) |own| {
        if (node_id_eql_ct(id, own)) return error.SelfNodeId;
    }
    assert(!is_zero_node_id(id));
}

/// Constant-time equality comparison for authenticated 32-byte `NodeId` values.
pub fn node_id_eql_ct(a: NodeId, b: NodeId) bool {
    comptime assert(@sizeOf(NodeId) == 32);
    const same = timing_safe.eql(NodeId, a, b);
    assert(same == std.mem.eql(u8, &a, &b));
    return same;
}

/// Canonical lexicographic ordering for `NodeId` values.
pub fn node_id_order(a: NodeId, b: NodeId) std.math.Order {
    comptime assert(@sizeOf(NodeId) == 32);
    const ord = std.mem.order(u8, &a, &b);
    assert((ord == .eq) == std.mem.eql(u8, &a, &b));
    return ord;
}

fn is_v6_unspecified(octets: [16]u8) bool {
    const zeros: [16]u8 = @splat(0);
    comptime assert(zeros.len == 16);
    assert(zeros[0] == 0 and zeros[15] == 0);
    return std.mem.eql(u8, &octets, &zeros);
}

fn is_v6_loopback(octets: [16]u8) bool {
    const prefix: [15]u8 = @splat(0);
    comptime assert(prefix.len + 1 == 16);
    assert(prefix[0] == 0);
    return octets[15] == 1 and std.mem.eql(u8, octets[0..15], &prefix);
}

fn is_v6_v4_mapped(octets: [16]u8) bool {
    const prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    comptime assert(prefix.len == 12);
    assert(prefix[10] == 0xff and prefix[11] == 0xff);
    return std.mem.eql(u8, octets[0..12], &prefix);
}

const testing = std.testing;

test "endpoint validation enforces loopback-only vs any-unicast and canonical v4/v6 rules" {
    try Endpoint.loopback_v4(8233).validate(.loopback_only);
    try Endpoint.init_v4(.{ 127, 0, 0, 2 }, 8233).validate(.loopback_only);
    try Endpoint.loopback_v6(8233).validate(.loopback_only);

    // Port zero rejected in every scope.
    try testing.expectError(error.InvalidPort, Endpoint.loopback_v4(0).validate(.loopback_only));
    try testing.expectError(error.InvalidPort, Endpoint.loopback_v6(0).validate(.any_unicast));

    // Non-loopback unicast rejected in loopback_only, accepted in any_unicast.
    const pub_v4 = Endpoint.init_v4(.{ 198, 51, 100, 7 }, 8233);
    const pub_v6 = Endpoint.init_v6(.{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    }, 8233);
    try testing.expectError(error.NonLoopbackDisallowed, pub_v4.validate(.loopback_only));
    try testing.expectError(error.NonLoopbackDisallowed, pub_v6.validate(.loopback_only));
    try pub_v4.validate(.any_unicast);
    try pub_v6.validate(.any_unicast);

    // IPv4-mapped IPv6 rejected everywhere so IPv4 dedup cannot be bypassed.
    const v4_mapped_loop = Endpoint.init_v6(.{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
    }, 8233);
    try testing.expectError(error.NonCanonicalAddress, v4_mapped_loop.validate(.loopback_only));
    try testing.expectError(error.NonCanonicalAddress, v4_mapped_loop.validate(.any_unicast));

    // Unspecified, multicast, and broadcast rejected in every scope.
    const zero_v4 = Endpoint.init_v4(.{ 0, 0, 0, 0 }, 8233);
    const mcast_v4 = Endpoint.init_v4(.{ 224, 0, 0, 1 }, 8233);
    const bcast_v4 = Endpoint.init_v4(.{ 255, 255, 255, 255 }, 8233);
    const zero_v6 = Endpoint.init_v6(@splat(0), 8233);
    var mcast_v6_bytes: [16]u8 = @splat(0);
    mcast_v6_bytes[0] = 0xff;
    mcast_v6_bytes[1] = 0x02;
    mcast_v6_bytes[15] = 0x01;
    const mcast_v6 = Endpoint.init_v6(mcast_v6_bytes, 8233);

    try testing.expectError(error.InvalidAddress, zero_v4.validate(.any_unicast));
    try testing.expectError(error.InvalidAddress, mcast_v4.validate(.any_unicast));
    try testing.expectError(error.InvalidAddress, bcast_v4.validate(.any_unicast));
    try testing.expectError(error.InvalidAddress, zero_v6.validate(.any_unicast));
    try testing.expectError(error.InvalidAddress, mcast_v6.validate(.any_unicast));
}

test "node id validation and canonical ordering" {
    const id_a: NodeId = @splat(0x11);
    const id_b: NodeId = @splat(0x22);
    try testing.expectError(error.InvalidNodeId, validate_node_id(zero_node_id, null));
    try testing.expectError(error.SelfNodeId, validate_node_id(id_a, id_a));
    try validate_node_id(id_a, id_b);
    try testing.expect(node_id_eql_ct(id_a, id_a));
    try testing.expect(!node_id_eql_ct(id_a, id_b));
    try testing.expectEqual(std.math.Order.lt, node_id_order(id_a, id_b));
    try testing.expectEqual(
        std.math.Order.lt,
        Endpoint.loopback_v4(8233).order(Endpoint.loopback_v6(8233)),
    );
}
