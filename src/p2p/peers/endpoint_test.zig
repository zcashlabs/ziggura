//! Known-answer, roundtrip, and negative tests for `src/p2p/peers/endpoint.zig`.

const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const testing = std.testing;

const endpoint = @import("endpoint.zig");

fn expect_roundtrip(input: []const u8, expected_canonical: []const u8) !void {
    assert(input.len > 0 and expected_canonical.len > 0);
    const addr = try endpoint.parse(input);
    var buf: [endpoint.max_formatted_len]u8 = undefined;
    const formatted = try endpoint.format(addr, &buf);
    try testing.expectEqualStrings(expected_canonical, formatted);
    const reparsed = try endpoint.parse(formatted);
    try testing.expect(addr.eql(reparsed));
    assert(formatted.len <= endpoint.max_formatted_len);
}

test "endpoint: bare decimal port maps to 127.0.0.1 and roundtrips" {
    try expect_roundtrip("1", "127.0.0.1:1");
    try expect_roundtrip("8233", "127.0.0.1:8233");
    try expect_roundtrip("65535", "127.0.0.1:65535");
    const addr = try endpoint.parse("18233");
    try testing.expect(addr.eql(net.Address.initIp4(.{ 127, 0, 0, 1 }, 18233)));
}

test "endpoint: ipv4 and ipv6 valid syntax, private, localhost, and RFC 5952 formatting" {
    try expect_roundtrip("127.0.0.1:8233", "127.0.0.1:8233");
    try expect_roundtrip("127.0.0.2:18233", "127.0.0.2:18233");
    try expect_roundtrip("10.0.0.5:8233", "10.0.0.5:8233");
    try expect_roundtrip("172.16.0.1:8233", "172.16.0.1:8233");
    try expect_roundtrip("192.168.1.42:8233", "192.168.1.42:8233");
    try expect_roundtrip("8.8.8.8:443", "8.8.8.8:443");
    try expect_roundtrip("223.255.255.254:65535", "223.255.255.254:65535");

    try expect_roundtrip("[::1]:8233", "[::1]:8233");
    try expect_roundtrip("[0:0:0:0:0:0:0:1]:8233", "[::1]:8233");
    try expect_roundtrip("[FD00:0000:0000::0001]:18233", "[fd00::1]:18233");
    try expect_roundtrip("[fe80::1]:8233", "[fe80::1]:8233");
    try expect_roundtrip("[2001:0db8:0:0:1:0:0:1]:8233", "[2001:db8::1:0:0:1]:8233");
    try expect_roundtrip("[2001:db8:0:1:1:1:1:1]:8233", "[2001:db8:0:1:1:1:1:1]:8233");
    try expect_roundtrip(
        "[feef:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535",
        "[feef:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535",
    );
}

test "endpoint: rejects DNS, scope IDs, port 0, ambiguous encodings, and bad syntax" {
    const cases = [_]struct { input: []const u8, err: endpoint.Error }{
        .{ .input = "", .err = error.Empty },
        .{ .input = "0", .err = error.InvalidPort },
        .{ .input = "08233", .err = error.AmbiguousEncoding },
        .{ .input = "65536", .err = error.InvalidPort },
        .{ .input = "+8233", .err = error.InvalidPort },
        .{ .input = " 8233", .err = error.InvalidPort },
        .{ .input = "localhost:8233", .err = error.InvalidAddress },
        .{ .input = "example.com:8233", .err = error.InvalidAddress },
        .{ .input = "127.0.0.1", .err = error.InvalidPort },
        .{ .input = "127.0.0.1:0", .err = error.InvalidPort },
        .{ .input = "127.0.0.1:08233", .err = error.AmbiguousEncoding },
        .{ .input = "127.0.0.01:8233", .err = error.AmbiguousEncoding },
        .{ .input = "0127.0.0.1:8233", .err = error.InvalidAddress },
        .{ .input = "127.1:8233", .err = error.InvalidAddress },
        .{ .input = "0x7f.0.0.1:8233", .err = error.InvalidAddress },
        .{ .input = "256.0.0.1:8233", .err = error.InvalidAddress },
        .{ .input = "::1:8233", .err = error.InvalidSyntax },
        .{ .input = "[::1]", .err = error.InvalidSyntax },
        .{ .input = "[::1]:0", .err = error.InvalidPort },
        .{ .input = "[fe80::1%eth0]:8233", .err = error.ScopeIdDisallowed },
        .{ .input = "[fe80::1%25eth0]:8233", .err = error.ScopeIdDisallowed },
        .{ .input = "[::1%1]:8233", .err = error.ScopeIdDisallowed },
        .{ .input = "[::ffff:127.0.0.1]:8233", .err = error.AmbiguousEncoding },
        .{ .input = "[::ffff:7f00:1]:8233", .err = error.V4MappedV6Disallowed },
        .{ .input = "[0:0:0:0:0:ffff:7f00:0001]:8233", .err = error.V4MappedV6Disallowed },
        .{ .input = "[1:2:3:4:5:6:7:8::]:8233", .err = error.AmbiguousEncoding },
        .{ .input = "[1::2::3]:8233", .err = error.InvalidAddress },
        .{ .input = "[:1:2]:8233", .err = error.InvalidAddress },
        .{ .input = "[1:2:]:8233", .err = error.InvalidAddress },
        .{ .input = "[12345::1]:8233", .err = error.InvalidAddress },
    };
    for (cases) |tc| try testing.expectError(tc.err, endpoint.parse(tc.input));
}

test "endpoint: rejects unspecified, multicast, broadcast, scope_id, and short format buffers" {
    const disallowed = [_][]const u8{
        "0.0.0.0:8233",
        "0.1.2.3:8233",
        "224.0.0.1:8233",
        "239.255.255.250:8233",
        "240.0.0.1:8233",
        "255.255.255.255:8233",
        "[::]:8233",
        "[0:0:0:0:0:0:0:0]:8233",
        "[ff02::1]:8233",
        "[ff00::1]:8233",
    };
    for (disallowed) |s| try testing.expectError(error.DisallowedAddress, endpoint.parse(s));

    // format() also enforces every invariant fail-closed on raw std.net.Address inputs.
    var buf: [endpoint.max_formatted_len]u8 = undefined;
    try testing.expectError(
        error.InvalidPort,
        endpoint.format(net.Address.initIp4(.{ 127, 0, 0, 1 }, 0), &buf),
    );
    try testing.expectError(
        error.DisallowedAddress,
        endpoint.format(net.Address.initIp4(.{ 0, 0, 0, 0 }, 8233), &buf),
    );
    try testing.expectError(
        error.DisallowedAddress,
        endpoint.format(net.Address.initIp4(.{ 224, 0, 0, 1 }, 8233), &buf),
    );
    try testing.expectError(
        error.DisallowedAddress,
        endpoint.format(net.Address.initIp4(.{ 255, 255, 255, 255 }, 8233), &buf),
    );
    const v4_mapped = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
    try testing.expectError(
        error.V4MappedV6Disallowed,
        endpoint.format(net.Address.initIp6(v4_mapped, 8233, 0, 0), &buf),
    );
    var lo6: [16]u8 = @splat(0);
    lo6[15] = 1;
    try testing.expectError(
        error.ScopeIdDisallowed,
        endpoint.format(net.Address.initIp6(lo6, 8233, 0, 2), &buf),
    );
    try testing.expectError(
        error.BufferTooSmall,
        endpoint.format(net.Address.initIp4(.{ 127, 0, 0, 1 }, 8233), buf[0..13]),
    );
    try testing.expectError(
        error.BufferTooSmall,
        endpoint.format(net.Address.initIp6(lo6, 8233, 0, 0), buf[0..9]),
    );
}

test "endpoint: routing and transport conversions preserve the whole peer address" {
    const targets = [_][]const u8{
        "8233", "127.0.0.2:8233", "192.0.2.7:8233", "[::1]:8233", "[2001:db8::1]:8233",
    };
    for (targets, 0..) |token, n| {
        const address = try endpoint.parse(token);
        const peer = try endpoint.to_peer(address);
        const back = try endpoint.from_peer(peer);
        try std.testing.expect(address.eql(back));
        try std.testing.expectEqual(8233, peer.port);
        for (targets[0..n]) |earlier| {
            try std.testing.expect(!peer.eql(try endpoint.to_peer(try endpoint.parse(earlier))));
        }
    }
    const Peer = @import("book.zig").Endpoint;
    try std.testing.expectError(error.InvalidPort, endpoint.from_peer(Peer.loopback_v4(0)));
    try std.testing.expectError(error.InvalidPort, endpoint.from_peer(Peer.loopback_v6(0)));
}
