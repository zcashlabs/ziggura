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
}
