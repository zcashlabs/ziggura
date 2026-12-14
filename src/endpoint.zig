//! Strict, zero-allocation CLI and socket peer endpoint parser/formatter over `std.net.Address`.
//!
//! Accepted input syntaxes:
//! - Bare canonical decimal port `"8233"` -> `127.0.0.1:8233` (backwards-compatible shorthand)
//! - Canonical dotted-quad IPv4 `"a.b.c.d:port"` (no leading zeros, hex, or shorthand)
//! - Bracketed RFC 4291 IPv6 `"[ipv6]:port"` including `"[::1]:port"` (no `%scope` or embedded v4)
//!
//! Rejects fail-closed: DNS names, whitespace, port 0, scope IDs, IPv4-mapped IPv6
//! (`::ffff:0:0/96`), unspecified (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), and
//! reserved/broadcast (`240.0.0.0/4`). Permits loopback (`127.0.0.0/8`, `::1`) and private unicast
//! (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, `fe80::/10`). Zero heap, zero sockets, no DNS.
//!
//! Provenance and licensing:
//! - IPv4 special-purpose ranges (`0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`):
//!   IETF RFC 1122 (1989) and RFC 6890 (2013), IETF Trust / Simplified BSD License.
//! - IPv6 text syntax, canonical RFC 5952 compression, loopback (`::1`), unspecified (`::`),
//!   multicast (`ff00::/8`), and IPv4-mapped prefix (`::ffff:0:0/96`): IETF RFC 4291 (2006) and
//!   RFC 5952 (2010), IETF Trust / Simplified BSD License.

const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const posix = std.posix;

/// Maximum formatted length: `"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"` (47 bytes).
pub const max_formatted_len: usize = 1 + 39 + 2 + 5;

const max_token_len: usize = 64;
const v4_mapped_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
const hex_digits = "0123456789abcdef";

comptime {
    assert(max_formatted_len == 47);
    assert(v4_mapped_prefix.len == 12);
    assert(hex_digits.len == 16);
}

/// Explicit fail-closed error set for `parse` and `format`.
pub const Error = error{
    Empty,
    InvalidSyntax,
    InvalidPort,
    InvalidAddress,
    AmbiguousEncoding,
    ScopeIdDisallowed,
    V4MappedV6Disallowed,
    DisallowedAddress,
    UnsupportedFamily,
    BufferTooSmall,
};

/// Parses a bare decimal port, `ipv4:port`, or `[ipv6]:port` into a validated `std.net.Address`.
pub fn parse(token: []const u8) Error!net.Address {
    if (token.len == 0) return error.Empty;
    if (token.len > max_token_len) return error.InvalidSyntax;

    if (token[0] == '[') return parse_bracketed_v6(token);
    if (std.mem.indexOfScalar(u8, token, ':')) |colon| {
        if (std.mem.indexOfScalarPos(u8, token, colon + 1, ':') != null) {
            return error.InvalidSyntax;
        }
        const octets = try parse_ipv4(token[0..colon]);
        const port = try parse_port(token[colon + 1 ..]);
        try validate_ipv4(octets);
        const addr = net.Address.initIp4(octets, port);
        assert(addr.any.family == posix.AF.INET);
        assert(addr.getPort() == port);
        return addr;
    }

    const port = try parse_port(token);
    const addr = net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    assert(addr.any.family == posix.AF.INET);
    assert(addr.getPort() == port);
    return addr;
}

const Peer = @import("peer_book.zig").Endpoint;

/// A peer pin includes its full IP address, family and host-order port.
pub fn to_peer(address: net.Address) Error!Peer {
    const target = switch (address.any.family) {
        posix.AF.INET => blk: {
            const octets: [4]u8 = @bitCast(address.in.sa.addr);
            try validate_ipv4(octets);
            break :blk Peer.init_v4(octets, address.in.getPort());
        },
        posix.AF.INET6 => blk: {
            if (address.in6.sa.scope_id != 0) return error.ScopeIdDisallowed;
            const octets = address.in6.sa.addr;
            try validate_ipv6(octets);
            break :blk Peer.init_v6(octets, address.in6.getPort());
        },
        else => return error.UnsupportedFamily,
    };
    if (target.port == 0) return error.InvalidPort;
    assert(target.port == address.getPort());
    assert((target.ip == .v4) == (address.any.family == posix.AF.INET));
    return target;
}

pub fn from_peer(target: Peer) Error!net.Address {
    const address = switch (target.ip) {
        .v4 => |ip| net.Address.initIp4(ip, target.port),
        .v6 => |ip| net.Address.initIp6(ip, target.port, 0, 0),
    };
    const round_trip = try to_peer(address);
    assert(round_trip.eql(target));
    assert(address.getPort() != 0);
    return address;
}

/// Formats a validated IPv4 or IPv6 `std.net.Address` canonically into `buf` (RFC 5952 for IPv6).
pub fn format(address: net.Address, buf: []u8) Error![]const u8 {
    switch (address.any.family) {
        posix.AF.INET => {
            const octets: [4]u8 = @bitCast(address.in.sa.addr);
            const port = address.in.getPort();
            if (port == 0) return error.InvalidPort;
            try validate_ipv4(octets);
            const out = try format_ipv4(octets, port, buf);
            assert(out.len >= 9 and out.len <= 21);
            return out;
        },
        posix.AF.INET6 => {
            if (address.in6.sa.scope_id != 0) return error.ScopeIdDisallowed;
            const octets = address.in6.sa.addr;
            const port = address.in6.getPort();
            if (port == 0) return error.InvalidPort;
            try validate_ipv6(octets);
            const out = try format_ipv6(octets, port, buf);
            assert(out.len >= 7 and out.len <= max_formatted_len);
            return out;
        },
        else => return error.UnsupportedFamily,
    }
}

fn parse_bracketed_v6(token: []const u8) Error!net.Address {
    assert(token.len > 0 and token[0] == '[');
    const close = std.mem.indexOfScalar(u8, token, ']') orelse return error.InvalidSyntax;
    if (close + 2 > token.len or token[close + 1] != ':') return error.InvalidSyntax;
    const host = token[1..close];
    const port = try parse_port(token[close + 2 ..]);
    const octets = try parse_ipv6(host);
    try validate_ipv6(octets);
    const addr = net.Address.initIp6(octets, port, 0, 0);
    assert(addr.any.family == posix.AF.INET6);
    assert(addr.getPort() == port);
    return addr;
}

fn parse_port(text: []const u8) Error!u16 {
    if (text.len == 0 or text.len > 5) return error.InvalidPort;
    if (text[0] == '0') return if (text.len == 1) error.InvalidPort else error.AmbiguousEncoding;
    var val: u32 = 0;
    for (text) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidPort;
        val = val * 10 + (ch - '0');
        if (val > 65_535) return error.InvalidPort;
    }
    assert(val >= 1 and val <= 65_535);
    assert(text.len >= 1 and text.len <= 5);
    return @intCast(val);
}

fn parse_ipv4(text: []const u8) Error![4]u8 {
    if (text.len < 7 or text.len > 15) return error.InvalidAddress;
    var octets: [4]u8 = undefined;
    var pos: usize = 0;
    for (0..4) |idx| {
        const end = if (idx < 3)
            std.mem.indexOfScalarPos(u8, text, pos, '.') orelse return error.InvalidAddress
        else
            text.len;
        octets[idx] = try parse_v4_octet(text[pos..end]);
        pos = end + 1;
    }
    assert(pos == text.len + 1);
    assert(octets.len == 4);
    return octets;
}

fn parse_v4_octet(part: []const u8) Error!u8 {
    if (part.len == 0 or part.len > 3) return error.InvalidAddress;
    if (part.len > 1 and part[0] == '0') return error.AmbiguousEncoding;
    var val: u16 = 0;
    for (part) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidAddress;
        val = val * 10 + (ch - '0');
        if (val > 255) return error.InvalidAddress;
    }
    assert(val <= 255);
    assert(part.len >= 1 and part.len <= 3);
    return @intCast(val);
}

fn parse_ipv6(text: []const u8) Error![16]u8 {
    if (text.len < 2 or text.len > 39) return error.InvalidAddress;
    if (std.mem.indexOfScalar(u8, text, '%') != null) return error.ScopeIdDisallowed;
    if (std.mem.indexOfScalar(u8, text, '.') != null) return error.AmbiguousEncoding;

    var head: [8]u16 = @splat(0);
    var tail: [8]u16 = @splat(0);
    var head_len: usize = 0;
    var tail_len: usize = 0;
    const split = std.mem.indexOf(u8, text, "::");
    if (split) |idx| {
        if (std.mem.indexOfPos(u8, text, idx + 2, "::") != null) return error.InvalidAddress;
        head_len = try parse_v6_side(text[0..idx], &head);
        tail_len = try parse_v6_side(text[idx + 2 ..], &tail);
        if (head_len + tail_len >= 8) return error.AmbiguousEncoding;
    } else {
        head_len = try parse_v6_side(text, &head);
        if (head_len != 8) return error.InvalidAddress;
    }

    var groups: [8]u16 = @splat(0);
    @memcpy(groups[0..head_len], head[0..head_len]);
    @memcpy(groups[8 - tail_len .. 8], tail[0..tail_len]);
    var out: [16]u8 = undefined;
    for (groups, 0..) |g, i| std.mem.writeInt(u16, out[i * 2 ..][0..2], g, .big);
    assert(head_len + tail_len <= 8);
    assert(out.len == 16);
    return out;
}

fn parse_v6_side(side: []const u8, out: *[8]u16) Error!usize {
    if (side.len == 0) return 0;
    if (side[0] == ':' or side[side.len - 1] == ':') return error.InvalidAddress;
    var count: usize = 0;
    var pos: usize = 0;
    while (pos <= side.len) {
        if (count == 8) return error.InvalidAddress;
        const end = std.mem.indexOfScalarPos(u8, side, pos, ':') orelse side.len;
        out[count] = try parse_hextet(side[pos..end]);
        count += 1;
        if (end == side.len) break;
        pos = end + 1;
    }
    assert(count >= 1 and count <= 8);
    assert(side.len > 0);
    return count;
}

fn parse_hextet(part: []const u8) Error!u16 {
    if (part.len == 0 or part.len > 4) return error.InvalidAddress;
    var val: u16 = 0;
    for (part) |ch| {
        const nibble: u16 = switch (ch) {
            '0'...'9' => ch - '0',
            'a'...'f' => 10 + (ch - 'a'),
            'A'...'F' => 10 + (ch - 'A'),
            else => return error.InvalidAddress,
        };
        val = (val << 4) | nibble;
    }
    assert(part.len >= 1 and part.len <= 4);
    assert(val <= 0xffff);
    return val;
}

fn validate_ipv4(octets: [4]u8) Error!void {
    comptime assert(@sizeOf([4]u8) == 4);
    // Reject 0.0.0.0/8 (unspecified), 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved/broadcast).
    if (octets[0] == 0 or octets[0] >= 224) return error.DisallowedAddress;
    assert(octets[0] >= 1 and octets[0] <= 223);
}

fn validate_ipv6(octets: [16]u8) Error!void {
    if (std.mem.eql(u8, octets[0..12], &v4_mapped_prefix)) return error.V4MappedV6Disallowed;
    if (std.mem.eql(u8, &octets, &([_]u8{0} ** 16))) return error.DisallowedAddress;
    if (octets[0] == 0xff) return error.DisallowedAddress;
    assert(!std.mem.eql(u8, octets[0..12], &v4_mapped_prefix));
    assert(octets[0] != 0xff);
}

fn format_ipv4(octets: [4]u8, port: u16, buf: []u8) Error![]const u8 {
    assert(port != 0);
    var pos: usize = 0;
    for (octets, 0..) |octet, i| {
        if (i > 0) try put_byte(buf, &pos, '.');
        try put_dec(buf, &pos, octet);
    }
    try put_byte(buf, &pos, ':');
    try put_dec(buf, &pos, port);
    assert(pos <= buf.len);
    return buf[0..pos];
}

fn format_ipv6(octets: [16]u8, port: u16, buf: []u8) Error![]const u8 {
    assert(port != 0);
    var groups: [8]u16 = undefined;
    for (0..8) |i| groups[i] = std.mem.readInt(u16, octets[i * 2 ..][0..2], .big);
    const run = longest_zero_run(groups);

    var pos: usize = 0;
    try put_byte(buf, &pos, '[');
    var i: usize = 0;
    while (i < 8) {
        if (run.len >= 2 and i == run.start) {
            try put_byte(buf, &pos, ':');
            try put_byte(buf, &pos, ':');
            i += run.len;
            continue;
        }
        if (i > 0 and !(run.len >= 2 and i == run.start + run.len)) {
            try put_byte(buf, &pos, ':');
        }
        try put_hex(buf, &pos, groups[i]);
        i += 1;
    }
    try put_byte(buf, &pos, ']');
    try put_byte(buf, &pos, ':');
    try put_dec(buf, &pos, port);
    assert(pos <= max_formatted_len);
    return buf[0..pos];
}

fn longest_zero_run(groups: [8]u16) struct { start: usize, len: usize } {
    var best_start: usize = 0;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < 8) {
        if (groups[i] != 0) {
            i += 1;
            continue;
        }
        const s = i;
        while (i < 8 and groups[i] == 0) : (i += 1) {}
        if (i - s > best_len) {
            best_start = s;
            best_len = i - s;
        }
    }
    assert(best_start + best_len <= 8);
    assert(best_len <= 8);
    return .{ .start = best_start, .len = best_len };
}

fn put_byte(buf: []u8, pos: *usize, byte: u8) Error!void {
    assert(pos.* <= buf.len);
    if (pos.* >= buf.len) return error.BufferTooSmall;
    buf[pos.*] = byte;
    pos.* += 1;
    assert(pos.* <= buf.len);
}

fn put_dec(buf: []u8, pos: *usize, value: u16) Error!void {
    var tmp: [5]u8 = undefined;
    var n: usize = 0;
    var v = value;
    while (n < tmp.len) {
        tmp[n] = @intCast('0' + (v % 10));
        n += 1;
        v /= 10;
        if (v == 0) break;
    }
    assert(v == 0 and n >= 1 and n <= 5);
    var k: usize = n;
    while (k > 0) {
        k -= 1;
        try put_byte(buf, pos, tmp[k]);
    }
    assert(pos.* <= buf.len);
}

fn put_hex(buf: []u8, pos: *usize, value: u16) Error!void {
    var tmp: [4]u8 = undefined;
    var n: usize = 0;
    var v = value;
    while (n < tmp.len) {
        tmp[n] = hex_digits[v & 0x0f];
        n += 1;
        v >>= 4;
        if (v == 0) break;
    }
    assert(v == 0 and n >= 1 and n <= 4);
    var k: usize = n;
    while (k > 0) {
        k -= 1;
        try put_byte(buf, pos, tmp[k]);
    }
    assert(pos.* <= buf.len);
}

test {
    _ = @import("endpoint_test.zig");
}
