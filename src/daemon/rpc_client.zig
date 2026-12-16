//! Bounded loopback HTTP/1.1 JSON-RPC client for local daemon control and live mining.
//!
//! Uses explicit `127.0.0.1:<port>` sockets and cookie Basic authentication (`__cookie__:<token>`).
//! Zero recursion, zero unbounded loops, caller-owned request and response buffers.
const std = @import("std");
const assert = std.debug.assert;
const net = @import("socket.zig");

pub const Error = error{
    CookieReadFailed,
    BadCookie,
    ConnectFailed,
    WriteFailed,
    ReadFailed,
    BufferTooSmall,
    BadHttpResponse,
    HttpStatusError,
};

/// Reads the RPC cookie file (`__cookie__:<token>`) and encodes its HTTP Basic header value.
pub fn encode_cookie_auth(cookie_path: []const u8, dst: []u8) Error![]const u8 {
    assert(cookie_path.len > 0);
    var raw: [256]u8 = undefined;
    const file = std.fs.cwd().openFile(cookie_path, .{}) catch return error.CookieReadFailed;
    defer file.close();
    const n = file.readAll(&raw) catch return error.CookieReadFailed;
    const trimmed = std.mem.trim(u8, raw[0..n], " \r\n\t");
    if (trimmed.len < 12 or std.mem.indexOfScalar(u8, trimmed, ':') == null) {
        return error.BadCookie;
    }
    const enc = std.base64.standard.Encoder;
    const need = enc.calcSize(trimmed.len);
    if (dst.len < need) return error.BufferTooSmall;
    const out = enc.encode(dst[0..need], trimmed);
    assert(out.len == need);
    return out;
}

/// Sends one JSON-RPC POST `/` request to `127.0.0.1:<port>` and returns the response body slice.
pub fn post(
    port: u16,
    basic_auth: []const u8,
    body: []const u8,
    resp_buf: []u8,
) Error![]const u8 {
    assert(port != 0);
    assert(basic_auth.len > 0);
    const stream = std.net.tcpConnectToAddress(net.address(port)) catch return error.ConnectFailed;
    defer stream.close();
    const timeout = std.posix.timeval{ .sec = 15, .usec = 0 };
    std.posix.setsockopt(
        stream.handle,
        std.posix.SOL.SOCKET,
        std.posix.SO.RCVTIMEO,
        std.mem.asBytes(&timeout),
    ) catch {};
    std.posix.setsockopt(
        stream.handle,
        std.posix.SOL.SOCKET,
        std.posix.SO.SNDTIMEO,
        std.mem.asBytes(&timeout),
    ) catch {};

    var hdr_buf: [512]u8 = undefined;
    const req_hdr = std.fmt.bufPrint(
        &hdr_buf,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Basic {s}\r\n" ++
            "Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ port, basic_auth, body.len },
    ) catch return error.BufferTooSmall;
    stream.writeAll(req_hdr) catch return error.WriteFailed;
    stream.writeAll(body) catch return error.WriteFailed;

    var total: usize = 0;
    for (0..65_536) |_| {
        if (total == resp_buf.len) return error.BufferTooSmall;
        const got = stream.read(resp_buf[total..]) catch return error.ReadFailed;
        if (got == 0) break;
        total += got;
    }
    return parse_http_body(resp_buf[0..total]);
}

fn parse_http_body(raw: []const u8) Error![]const u8 {
    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.BadHttpResponse;
    const head = raw[0..sep];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..line_end];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.BadHttpResponse;
    if (std.mem.indexOf(u8, status_line, " 200 ") == null) return error.HttpStatusError;
    const body = raw[sep + 4 ..];
    assert(sep + 4 <= raw.len);
    assert(body.len <= raw.len);
    return body;
}

/// Extracts the inner slice of a JSON array `"<key>":[...]`, handling nested arrays and strings.
pub fn find_json_array(body: []const u8, key: []const u8) []const u8 {
    assert(key.len > 0 and key.len <= 64);
    var needle_buf: [72]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\":[", .{key}) catch return "";
    const start_key = std.mem.indexOf(u8, body, needle) orelse return "";
    const start = start_key + needle.len;
    var depth: u32 = 1;
    var in_str = false;
    var escaped = false;
    var pos = start;
    while (pos < body.len and depth > 0) : (pos += 1) {
        const ch = body[pos];
        if (in_str) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_str = false;
            }
            continue;
        }
        if (ch == '"') {
            in_str = true;
        } else if (ch == '[') {
            depth += 1;
        } else if (ch == ']') {
            depth -= 1;
            if (depth == 0) break;
        }
    }
    if (depth != 0) return "";
    assert(pos >= start and pos <= body.len);
    return body[start..pos];
}

test "rpc_client: cookie Basic auth encoding and HTTP 200 response parsing" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile("cookie", .{});
    defer f.close();
    try f.writeAll("__cookie__:deadbeef01234567\n");
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmp.dir.realpath("cookie", &path_buf);

    var auth_buf: [256]u8 = undefined;
    const auth = try encode_cookie_auth(path, &auth_buf);
    try testing.expectEqualStrings("X19jb29raWVfXzpkZWFkYmVlZjAxMjM0NTY3", auth);

    const ok = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"result\":{}}";
    try testing.expectEqualStrings("{\"result\":{}}", try parse_http_body(ok));
    const err_resp = "HTTP/1.1 500 Internal Server Error\r\n\r\n{}";
    try testing.expectError(error.HttpStatusError, parse_http_body(err_resp));

    const gbt =
        "{\"result\":{\"transactions\":[" ++
        "{\"data\":\"0102\",\"depends\":[]}," ++
        "{\"data\":\"0304\",\"depends\":[1]}," ++
        "{\"data\":\"0506\",\"depends\":[1,2]}" ++
        "],\"bits\":\"2007ffff\"}}";
    const arr = find_json_array(gbt, "transactions");
    try testing.expect(std.mem.indexOf(u8, arr, "\"0102\"") != null);
    try testing.expect(std.mem.indexOf(u8, arr, "\"0304\"") != null);
    try testing.expect(std.mem.indexOf(u8, arr, "\"0506\"") != null);
    try testing.expect(std.mem.indexOf(u8, arr, "2007ffff") == null);
}
