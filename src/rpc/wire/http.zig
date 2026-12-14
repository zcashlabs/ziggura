//! Strict, bounded HTTP/1.1 request framing and response header codec for JSON-RPC.
//!
//! Pure memory-to-memory codec: no IO, no dynamic allocation, no recursion. Rejects request
//! smuggling vectors including bare CR/LF, obs-fold, whitespace before header colons,
//! Transfer-Encoding, duplicate Content-Length, and missing or duplicate Host on HTTP/1.1.
//!
//! Provenance:
//! - HTTP Semantics & HTTP/1.1 Message Syntax: RFC 9110 and RFC 9112 (IETF).
//! - JSON-RPC HTTP conventions (POST, Content-Type): Bitcoin Core / zcashd (MIT License).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;

pub const max_header_bytes: u32 = 8 * 1024;
pub const max_headers: u32 = 32;
pub const max_target_bytes: u32 = 256;
pub const max_host_bytes: u32 = 256;
pub const max_auth_bytes: u32 = 512;
pub const max_body_bytes: u32 = 2 * c.max_block + 65_536;
pub const max_request_bytes: u32 = max_header_bytes + max_body_bytes;
pub const response_header_reserve: u32 = 192;
pub const request_header_reserve: u32 = 384;

comptime {
    assert(max_header_bytes >= 1024);
    assert(max_body_bytes >= 2 * c.max_block);
    assert(max_request_bytes <= std.math.maxInt(u32) / 2);
    assert(response_header_reserve >= 160);
    assert(request_header_reserve >= max_host_bytes + 96);
}

pub const Version = enum(u8) {
    http_1_0,
    http_1_1,
};

pub const Method = enum(u8) {
    post,
};

pub const Status = enum(u16) {
    ok = 200,
    bad_request = 400,
    unauthorized = 401,
    forbidden = 403,
    not_found = 404,
    method_not_allowed = 405,
    payload_too_large = 413,
    unsupported_media_type = 415,
    internal_server_error = 500,
    http_version_not_supported = 505,
};

pub const Error = error{
    BadRequest,
    MethodNotAllowed,
    UnsupportedVersion,
    AmbiguousContentLength,
    UnsupportedTransferEncoding,
    MissingHost,
    DuplicateHost,
    HeaderTooLarge,
    TooManyHeaders,
    PayloadTooLarge,
    UnsupportedMediaType,
    TrailingBytes,
    NoSpace,
};

pub const Request = struct {
    method: Method,
    version: Version,
    target: []const u8,
    host: ?[]const u8,
    content_type: ?[]const u8,
    authorization: ?[]const u8,
    keep_alive: bool,
    content_length: u32,
    header_bytes: u32,
    total_bytes: u32,
    body: []const u8,
};

/// Result of incremental HTTP/1.1 framing over a caller-owned receive buffer.
/// `incomplete` holds exact remaining body bytes when known, or `0` when header end is pending.
pub const Frame = union(enum) {
    incomplete: u32,
    ready: Request,
};

const ParsedHeaders = struct {
    host: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    authorization: ?[]const u8 = null,
    content_length: ?u32 = null,
    saw_close: bool = false,
    saw_keep_alive: bool = false,
};

const RequestLine = struct {
    method: Method,
    target: []const u8,
    version: Version,
};

pub fn parse_frame(bytes: []const u8, body_limit: u32) Error!Frame {
    assert(body_limit <= max_body_bytes);
    if (bytes.len > max_request_bytes) return error.PayloadTooLarge;
    const header_scan_len: u32 = @intCast(@min(bytes.len, max_header_bytes));
    const sep_pos = find_header_end(bytes[0..header_scan_len]) orelse {
        if (bytes.len >= max_header_bytes) return error.HeaderTooLarge;
        try check_prefix_line_endings(bytes[0..header_scan_len]);
        return .{ .incomplete = 0 };
    };
    const header_bytes: u32 = sep_pos + 4;
    assert(header_bytes <= max_header_bytes);
    const head = bytes[0 .. sep_pos + 2];
    try check_strict_crlf(head);
    const first_end = find_crlf(head, 0) orelse return error.BadRequest;
    const req_line = try parse_request_line(head[0..first_end]);
    const headers = try parse_headers(head[first_end + 2 ..], body_limit);
    if (req_line.version == .http_1_1 and headers.host == null) return error.MissingHost;
    const content_length = headers.content_length orelse return error.AmbiguousContentLength;
    const total_bytes: u32 = header_bytes + content_length;
    if (bytes.len < total_bytes) {
        return .{ .incomplete = total_bytes - @as(u32, @intCast(bytes.len)) };
    }
    const keep_alive = compute_keep_alive(req_line.version, &headers);
    return .{ .ready = .{
        .method = req_line.method,
        .version = req_line.version,
        .target = req_line.target,
        .host = headers.host,
        .content_type = headers.content_type,
        .authorization = headers.authorization,
        .keep_alive = keep_alive,
        .content_length = content_length,
        .header_bytes = header_bytes,
        .total_bytes = total_bytes,
        .body = bytes[header_bytes..total_bytes],
    } };
}

pub fn parse_request_exact(bytes: []const u8, body_limit: u32) Error!Request {
    assert(body_limit <= max_body_bytes);
    const frame = try parse_frame(bytes, body_limit);
    const req = switch (frame) {
        .incomplete => return error.BadRequest,
        .ready => |r| r,
    };
    if (bytes.len != req.total_bytes) return error.TrailingBytes;
    assert(req.body.len == req.content_length);
    return req;
}

pub fn reason_phrase(status: Status) []const u8 {
    comptime assert(@intFromEnum(Status.ok) == 200);
    comptime assert(@intFromEnum(Status.bad_request) == 400);
    return switch (status) {
        .ok => "OK",
        .bad_request => "Bad Request",
        .unauthorized => "Unauthorized",
        .forbidden => "Forbidden",
        .not_found => "Not Found",
        .method_not_allowed => "Method Not Allowed",
        .payload_too_large => "Payload Too Large",
        .unsupported_media_type => "Unsupported Media Type",
        .internal_server_error => "Internal Server Error",
        .http_version_not_supported => "HTTP Version Not Supported",
    };
}

pub fn encode_headers(
    out: []u8,
    status: Status,
    content_length: u32,
    keep_alive: bool,
) Error![]const u8 {
    assert(content_length <= max_body_bytes);
    const conn: []const u8 = if (keep_alive) "keep-alive" else "close";
    const written = std.fmt.bufPrint(
        out,
        "HTTP/1.1 {d} {s}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Connection: {s}\r\n\r\n",
        .{ @intFromEnum(status), reason_phrase(status), content_length, conn },
    ) catch return error.NoSpace;
    assert(written.len <= response_header_reserve);
    return written;
}

pub fn encode_response(
    out: []u8,
    status: Status,
    body: []const u8,
    keep_alive: bool,
) Error![]const u8 {
    assert(body.len <= max_body_bytes);
    const body_len: u32 = @intCast(body.len);
    const hdr = try encode_headers(out, status, body_len, keep_alive);
    if (body.len > out.len - hdr.len) return error.NoSpace;
    @memcpy(out[hdr.len..][0..body.len], body);
    const total = hdr.len + body.len;
    assert(total <= out.len);
    return out[0..total];
}

fn compute_keep_alive(version: Version, headers: *const ParsedHeaders) bool {
    const result = if (headers.saw_close)
        false
    else if (version == .http_1_1)
        true
    else
        headers.saw_keep_alive;
    if (headers.saw_close) assert(!result);
    if (version == .http_1_1 and !headers.saw_close) assert(result);
    return result;
}

fn find_header_end(bytes: []const u8) ?u32 {
    assert(bytes.len <= max_header_bytes);
    if (bytes.len < 4) return null;
    const limit: u32 = @intCast(bytes.len - 3);
    for (0..limit) |i| {
        if (bytes[i] == '\r' and bytes[i + 1] == '\n' and
            bytes[i + 2] == '\r' and bytes[i + 3] == '\n')
        {
            const pos: u32 = @intCast(i);
            assert(pos + 4 <= bytes.len);
            return pos;
        }
    }
    return null;
}

fn check_prefix_line_endings(bytes: []const u8) Error!void {
    assert(bytes.len <= max_header_bytes);
    for (bytes, 0..) |b, i| {
        if (b == 0) return error.BadRequest;
        if (b == '\n') {
            if (i == 0 or bytes[i - 1] != '\r') return error.BadRequest;
        } else if (b == '\r') {
            if (i + 1 < bytes.len and bytes[i + 1] != '\n') return error.BadRequest;
        }
    }
    assert(bytes.len <= max_header_bytes);
}

fn check_strict_crlf(head: []const u8) Error!void {
    assert(head.len >= 2);
    assert(head.len <= max_header_bytes);
    for (head, 0..) |b, i| {
        if (b == 0) return error.BadRequest;
        if (b == '\r') {
            if (i + 1 >= head.len or head[i + 1] != '\n') return error.BadRequest;
        } else if (b == '\n') {
            if (i == 0 or head[i - 1] != '\r') return error.BadRequest;
        }
    }
}

fn find_crlf(bytes: []const u8, start: u32) ?u32 {
    assert(start <= bytes.len);
    if (bytes.len - start < 2) return null;
    const limit: u32 = @intCast(bytes.len - 1);
    var pos: u32 = start;
    for (start..limit) |_| {
        if (bytes[pos] == '\r' and bytes[pos + 1] == '\n') {
            assert(pos >= start);
            return pos;
        }
        pos += 1;
    }
    return null;
}

fn parse_request_line(line: []const u8) Error!RequestLine {
    assert(line.len <= max_header_bytes);
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return error.BadRequest;
    const rest = line[sp1 + 1 ..];
    const sp2_rel = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.BadRequest;
    const method_str = line[0..sp1];
    const target = rest[0..sp2_rel];
    const version_str = rest[sp2_rel + 1 ..];
    if (std.mem.indexOfScalar(u8, version_str, ' ') != null) return error.BadRequest;
    const method = try parse_method(method_str);
    try validate_target(target);
    const version = try parse_http_version(version_str);
    assert(target.len >= 1);
    return .{ .method = method, .target = target, .version = version };
}

fn parse_method(token: []const u8) Error!Method {
    if (token.len == 0 or token.len > 16) return error.BadRequest;
    for (token) |b| {
        if (!is_tchar(b)) return error.BadRequest;
    }
    if (std.mem.eql(u8, token, "POST")) {
        assert(token.len == 4);
        assert(token[0] == 'P');
        return .post;
    }
    return error.MethodNotAllowed;
}

fn validate_target(target: []const u8) Error!void {
    if (target.len == 0 or target.len > max_target_bytes) return error.BadRequest;
    if (target[0] != '/') return error.BadRequest;
    for (target) |b| {
        if (b < 0x21 or b > 0x7e) return error.BadRequest;
    }
    assert(target[0] == '/');
    assert(target.len <= max_target_bytes);
}

fn parse_http_version(text: []const u8) Error!Version {
    if (std.mem.eql(u8, text, "HTTP/1.1")) {
        assert(text.len == 8);
        assert(text[7] == '1');
        return .http_1_1;
    }
    if (std.mem.eql(u8, text, "HTTP/1.0")) {
        assert(text.len == 8);
        assert(text[7] == '0');
        return .http_1_0;
    }
    if (text.len == 8 and std.mem.startsWith(u8, text, "HTTP/") and
        is_digit(text[5]) and text[6] == '.' and is_digit(text[7]))
    {
        return error.UnsupportedVersion;
    }
    return error.BadRequest;
}

fn parse_headers(lines: []const u8, body_limit: u32) Error!ParsedHeaders {
    assert(lines.len <= max_header_bytes);
    assert(body_limit <= max_body_bytes);
    var result: ParsedHeaders = .{};
    var pos: u32 = 0;
    var count: u32 = 0;
    for (0..max_headers + 1) |_| {
        if (pos == lines.len) break;
        if (count >= max_headers) return error.TooManyHeaders;
        const end = find_crlf(lines, pos) orelse return error.BadRequest;
        const line = lines[pos..end];
        if (line.len == 0) return error.BadRequest;
        if (line[0] == ' ' or line[0] == '\t') return error.BadRequest;
        try apply_header_line(&result, line, body_limit);
        pos = end + 2;
        count += 1;
    }
    if (pos != lines.len) return error.TooManyHeaders;
    return result;
}

fn apply_header_line(out: *ParsedHeaders, line: []const u8, body_limit: u32) Error!void {
    assert(line.len >= 1);
    assert(body_limit <= max_body_bytes);
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadRequest;
    const name = line[0..colon];
    if (name.len == 0) return error.BadRequest;
    for (name) |b| {
        if (!is_tchar(b)) return error.BadRequest;
    }
    const value = trim_ows(line[colon + 1 ..]);
    for (value) |b| {
        if (b == 0x7f or (b < 0x20 and b != '\t')) return error.BadRequest;
    }
    if (eql_ascii_ci(name, "transfer-encoding")) return error.UnsupportedTransferEncoding;
    if (eql_ascii_ci(name, "content-length")) {
        if (out.content_length != null) return error.AmbiguousContentLength;
        out.content_length = try parse_content_length(value, body_limit);
    } else if (eql_ascii_ci(name, "host")) {
        if (out.host != null) return error.DuplicateHost;
        try validate_host(value);
        out.host = value;
    } else if (eql_ascii_ci(name, "content-type")) {
        if (out.content_type != null) return error.BadRequest;
        try validate_content_type(value);
        out.content_type = value;
    } else if (eql_ascii_ci(name, "authorization")) {
        if (out.authorization != null) return error.BadRequest;
        if (value.len == 0) return error.BadRequest;
        if (value.len > max_auth_bytes) return error.HeaderTooLarge;
        out.authorization = value;
    } else if (eql_ascii_ci(name, "connection")) {
        parse_connection_tokens(out, value);
    }
}

fn parse_content_length(value: []const u8, body_limit: u32) Error!u32 {
    assert(body_limit <= max_body_bytes);
    if (value.len == 0 or value.len > 10) return error.AmbiguousContentLength;
    if (value.len > 1 and value[0] == '0') return error.AmbiguousContentLength;
    var acc: u64 = 0;
    for (value) |b| {
        if (!is_digit(b)) return error.AmbiguousContentLength;
        acc = acc * 10 + (b - '0');
        if (acc > max_body_bytes) return error.PayloadTooLarge;
    }
    const len: u32 = @intCast(acc);
    if (len > body_limit) return error.PayloadTooLarge;
    assert(len <= body_limit);
    return len;
}

pub fn validate_host(value: []const u8) Error!void {
    if (value.len == 0 or value.len > max_host_bytes) return error.BadRequest;
    for (value) |b| {
        if (b < 0x21 or b > 0x7e) return error.BadRequest;
    }
    assert(value.len >= 1);
    assert(value.len <= max_host_bytes);
}

fn validate_content_type(value: []const u8) Error!void {
    if (value.len == 0) return error.UnsupportedMediaType;
    const semi = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
    const media = trim_ows(value[0..semi]);
    const allowed = eql_ascii_ci(media, "application/json") or
        eql_ascii_ci(media, "text/plain") or
        eql_ascii_ci(media, "application/json-rpc");
    if (!allowed) return error.UnsupportedMediaType;
    assert(media.len >= 10);
    assert(semi <= value.len);
}

fn parse_connection_tokens(out: *ParsedHeaders, value: []const u8) void {
    assert(value.len <= max_header_bytes);
    var start: u32 = 0;
    const len: u32 = @intCast(value.len);
    for (0..len + 1) |i| {
        if (i == len or value[i] == ',') {
            const tok = trim_ows(value[start..i]);
            if (eql_ascii_ci(tok, "close")) out.saw_close = true;
            if (eql_ascii_ci(tok, "keep-alive")) out.saw_keep_alive = true;
            start = @intCast(@min(i + 1, len));
        }
    }
    assert(start <= len);
}

fn trim_ows(slice: []const u8) []const u8 {
    var start: u32 = 0;
    var end: u32 = @intCast(slice.len);
    for (0..slice.len) |_| {
        if (start == end) break;
        if (slice[start] != ' ' and slice[start] != '\t') break;
        start += 1;
    }
    for (0..slice.len) |_| {
        if (end == start) break;
        if (slice[end - 1] != ' ' and slice[end - 1] != '\t') break;
        end -= 1;
    }
    assert(start <= end);
    assert(end <= slice.len);
    return slice[start..end];
}

fn eql_ascii_ci(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    assert(a.len == b.len);
    assert(a.len == 0 or std.ascii.toLower(a[0]) == std.ascii.toLower(b[0]));
    return true;
}

fn is_digit(b: u8) bool {
    const ok = b >= '0' and b <= '9';
    if (ok) assert(b >= 0x30);
    if (ok) assert(b <= 0x39);
    return ok;
}

fn is_tchar(b: u8) bool {
    if ((b >= 'a' and b <= 'z') or (b >= 'A' and b <= 'Z') or (b >= '0' and b <= '9')) {
        assert(b >= 0x30);
        assert(b <= 0x7a);
        return true;
    }
    const special = switch (b) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
    if (special) assert(b >= 0x21);
    return special;
}

test "HTTP/1.1 framing: valid requests, incremental byte-by-byte, keep-alive, and response encode" {
    const raw =
        "POST / HTTP/1.1\r\n" ++
        "Host: 127.0.0.1:8232\r\n" ++
        "Content-Type: application/json; charset=utf-8\r\n" ++
        "Authorization: Basic dXNlcjpwYXNz\r\n" ++
        "Content-Length: 2\r\n" ++
        "\r\n" ++
        "{}";
    // Every proper prefix reports incomplete.
    for (0..raw.len) |cut| {
        const fr = try parse_frame(raw[0..cut], max_body_bytes);
        switch (fr) {
            .incomplete => {},
            .ready => return error.AcceptedTruncation,
        }
    }
    const req = try parse_request_exact(raw, max_body_bytes);
    try std.testing.expectEqual(Method.post, req.method);
    try std.testing.expectEqual(Version.http_1_1, req.version);
    try std.testing.expectEqualStrings("/", req.target);
    try std.testing.expectEqualStrings("127.0.0.1:8232", req.host.?);
    try std.testing.expectEqualStrings("Basic dXNlcjpwYXNz", req.authorization.?);
    try std.testing.expect(req.keep_alive);
    try std.testing.expectEqualStrings("{}", req.body);

    // Encode HTTP/1.1 response and check exact wire output.
    var resp_buf: [256]u8 = undefined;
    const resp = try encode_response(&resp_buf, .ok, "{\"result\":1}", true);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: 12\r\n" ++
            "Connection: keep-alive\r\n\r\n" ++
            "{\"result\":1}",
        resp,
    );
}

test "HTTP/1.1 smuggling and negative rejection: duplicate CL, TE, bare LF, obs-fold, oversize" {
    const dup_cl =
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(
        error.AmbiguousContentLength,
        parse_frame(dup_cl, max_body_bytes),
    );
    const te_cl =
        "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n" ++
        "Content-Length: 2\r\n\r\n{}";
    try std.testing.expectError(
        error.UnsupportedTransferEncoding,
        parse_frame(te_cl, max_body_bytes),
    );
    const missing_cl = "POST / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectError(
        error.AmbiguousContentLength,
        parse_frame(missing_cl, max_body_bytes),
    );
    const missing_host = "POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(error.MissingHost, parse_frame(missing_host, max_body_bytes));
    const space_before_colon =
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length : 2\r\n\r\n{}";
    try std.testing.expectError(error.BadRequest, parse_frame(space_before_colon, max_body_bytes));
    const bare_lf = "POST / HTTP/1.1\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(error.BadRequest, parse_frame(bare_lf, max_body_bytes));
    const obs_fold =
        "POST / HTTP/1.1\r\nHost: localhost\r\n continued\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(error.BadRequest, parse_frame(obs_fold, max_body_bytes));
    const bad_method = "GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
    try std.testing.expectError(error.MethodNotAllowed, parse_frame(bad_method, max_body_bytes));
    const bad_ver = "POST / HTTP/2.0\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(error.UnsupportedVersion, parse_frame(bad_ver, max_body_bytes));
    const bad_ct = "POST / HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Type: text/html\r\nContent-Length: 2\r\n\r\n{}";
    try std.testing.expectError(error.UnsupportedMediaType, parse_frame(bad_ct, max_body_bytes));
    const too_big = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n";
    try std.testing.expectError(error.PayloadTooLarge, parse_frame(too_big, 50));
    const lead_zero = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 02\r\n\r\n{}";
    try std.testing.expectError(
        error.AmbiguousContentLength,
        parse_frame(lead_zero, max_body_bytes),
    );
    const plus_cl = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}";
    try std.testing.expectError(
        error.AmbiguousContentLength,
        parse_frame(plus_cl, max_body_bytes),
    );
    const http10 = "POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
    const req10 = try parse_request_exact(http10, max_body_bytes);
    try std.testing.expectEqual(Version.http_1_0, req10.version);
    try std.testing.expect(!req10.keep_alive);
    try std.testing.expectEqual(@as(u32, 0), req10.content_length);
    const trailing = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}X";
    try std.testing.expectError(error.TrailingBytes, parse_request_exact(trailing, max_body_bytes));
}
