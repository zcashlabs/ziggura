//! Wire codec tests for `gettxout`, `getbestblockheightandhash`, and `z_getsubtreesbyindex`.
//!
//! Provenance:
//! - Stock Zakura RPC request/response schemas and parameter bounds:
//!   `crates/zakura-rpc/src/methods.rs`, `crates/zakura-rpc/src/methods/trees.rs`, and
//!   `crates/zakura-chain/src/subtree.rs` (MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const digest = @import("../../chain/root.zig").digest;
const reference = @import("../../testing/root.zig").reference;
const rpc = @import("root.zig");

fn expect_valid_json(bytes: []const u8) !void {
    assert(bytes.len >= 2);
    var sc = try rpc.json.Scanner.init(bytes);
    _ = try sc.scan_value_bounded(rpc.json.max_scan_items);
    try sc.expect_eof();
    assert(sc.pos == bytes.len);
}

fn expect_endpoint_roundtrip(
    ver: rpc.Version,
    id: rpc.RequestId,
    call: rpc.ControlCall,
) !void {
    assert(ver == .v1 or ver == .v2);
    var req_buf: [2048]u8 = undefined;
    var scratch: rpc.Scratch = .{};
    const http_req = try rpc.encode_http_endpoint_request(
        &req_buf,
        "127.0.0.1:8232",
        ver,
        id,
        .{ .control = call },
    );
    const decoded = rpc.decode_http_endpoint_frame(
        http_req,
        rpc.max_http_body_bytes,
        &scratch,
    ).request;
    try std.testing.expectEqual(ver, decoded.rpc.version);
    try std.testing.expectEqualDeep(id, decoded.rpc.id);
    try std.testing.expectEqualDeep(rpc.EndpointCall{ .control = call }, decoded.rpc.call);
    assert(decoded.http.body.len >= 20);
}

test "gettxout, getbestblockheightandhash, z_getsubtreesbyindex wire roundtrips" {
    var internal_txid: c.Hash = undefined;
    for (0..32) |i| internal_txid[i] = @intCast(i);
    const display_hex = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
    const display_upper = "1F1E1D1C1B1A191817161514131211100F0E0D0C0B0A09080706050403020100";

    const calls = [_]rpc.ControlCall{
        .{ .gettxout = .{ .txid = internal_txid, .n = 0, .include_mempool = true } },
        .{ .gettxout = .{ .txid = internal_txid, .n = 7, .include_mempool = false } },
        .{ .gettxout = .{
            .txid = internal_txid,
            .n = std.math.maxInt(u32),
            .include_mempool = true,
        } },
        .{ .getbestblockheightandhash = {} },
        .{ .z_getsubtreesbyindex = .{ .pool = .sapling, .start_index = 0, .limit = null } },
        .{ .z_getsubtreesbyindex = .{ .pool = .orchard, .start_index = 42, .limit = 0 } },
        .{ .z_getsubtreesbyindex = .{
            .pool = .ironwood,
            .start_index = std.math.maxInt(u16),
            .limit = std.math.maxInt(u16),
        } },
    };
    const ids = [_]rpc.RequestId{
        .{ .integer = 1 },
        .{ .string = "req-\"x\"" },
        .null_id,
        .absent,
        .{ .integer = -9 },
        .{ .string = "sub-1" },
        .{ .integer = 99 },
    };
    for (calls, 0..) |call, i| {
        const ver: rpc.Version = if (i % 2 == 0) .v2 else .v1;
        // JSON-RPC 1.0 requests always include an id; test notification on v2 only.
        const id: rpc.RequestId = if (ver == .v1 and ids[i].is_notification())
            .null_id
        else
            ids[i];
        try expect_endpoint_roundtrip(ver, id, call);
    }

    // Verify exact display hex (big-endian) wire representation for internal raw txid.
    var wire_buf: [512]u8 = undefined;
    const wire = try rpc.encode_control_request(
        &wire_buf,
        .v2,
        .{ .integer = 11 },
        .{ .gettxout = .{ .txid = internal_txid, .n = 3, .include_mempool = false } },
    );
    try std.testing.expect(std.mem.indexOf(u8, wire, display_hex) != null);

    // Optional defaults and null handling on direct JSON-RPC payloads.
    var scratch: rpc.Scratch = .{};
    const txout_default = rpc.decode_endpoint_request(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gettxout\",\"params\":[\"" ++
            display_upper ++ "\",4]}",
        &scratch,
    ).request;
    try std.testing.expectEqualSlices(
        u8,
        &internal_txid,
        &txout_default.call.control.gettxout.txid,
    );
    try std.testing.expectEqual(@as(u32, 4), txout_default.call.control.gettxout.n);
    try std.testing.expect(txout_default.call.control.gettxout.include_mempool);

    const txout_null = rpc.decode_endpoint_request(
        "{\"method\":\"gettxout\",\"params\":[\"" ++ display_hex ++ "\",0,null],\"id\":2}",
        &scratch,
    ).request;
    try std.testing.expectEqual(rpc.Version.v1, txout_null.version);
    try std.testing.expect(txout_null.call.control.gettxout.include_mempool);

    const hnh_forms = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"method\":\"getbestblockheightandhash\",\"id\":3}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"getbestblockheightandhash\",\"params\":null,\"id\":4}",
        "{\"method\":\"getbestblockheightandhash\",\"params\":[],\"id\":5}",
    };
    for (hnh_forms) |raw| {
        const dec = rpc.decode_endpoint_request(raw, &scratch).request;
        try std.testing.expectEqual(
            rpc.ControlMethod.getbestblockheightandhash,
            std.meta.activeTag(dec.call.control),
        );
    }

    const sub_null = rpc.decode_endpoint_request(
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"z_getsubtreesbyindex\"," ++
            "\"params\":[\"sap\\u006cing\",12,null]}",
        &scratch,
    ).request;
    const sp = sub_null.call.control.z_getsubtreesbyindex;
    try std.testing.expectEqual(rpc.SubtreePool.sapling, sp.pool);
    try std.testing.expectEqual(@as(u16, 12), sp.start_index);
    try std.testing.expect(sp.limit == null);
}

test "core Method/Call remains isolated from new control methods" {
    var scratch: rpc.Scratch = .{};
    const h = "0000000000000000000000000000000000000000000000000000000000000001";
    const names = [_][]const u8{
        "gettxout",
        "getbestblockheightandhash",
        "z_getsubtreesbyindex",
    };
    for (names) |name| {
        try std.testing.expect(rpc.Method.parse(name) == null);
        const parsed = rpc.ControlMethod.parse(name) orelse return error.MissingControlMethod;
        try std.testing.expectEqualStrings(name, parsed.name());
    }
    try std.testing.expect(rpc.ControlMethod.parse("GETTXOUT") == null);
    try std.testing.expect(rpc.ControlMethod.parse("gettxout ") == null);
    try std.testing.expect(rpc.ControlMethod.parse("") == null);

    try std.testing.expectEqual(rpc.SubtreePool.sapling, rpc.SubtreePool.parse("sapling").?);
    try std.testing.expectEqual(rpc.SubtreePool.orchard, rpc.SubtreePool.parse("orchard").?);
    try std.testing.expectEqual(rpc.SubtreePool.ironwood, rpc.SubtreePool.parse("ironwood").?);
    const bad_pools = [_][]const u8{ "", "sprout", "SAPLING", "Orchard", "ironwood ", "sapling2" };
    for (bad_pools) |bad| try std.testing.expect(rpc.SubtreePool.parse(bad) == null);

    // Core-only decode_request MUST still reject all three as method_not_found (-32601).
    const core_reqs = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"gettxout\",\"params\":[\"" ++ h ++ "\",0]}",
        "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"getbestblockheightandhash\",\"params\":[]}",
        "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"z_getsubtreesbyindex\"," ++
            "\"params\":[\"orchard\",0]}",
    };
    for (core_reqs, 10..) |raw, exp_id| {
        const fail = rpc.decode_request(raw, &scratch).failure;
        try std.testing.expectEqual(rpc.FailureKind.method_not_found, fail.kind);
        try std.testing.expectEqual(rpc.ErrorCode.method_not_found, fail.code);
        try std.testing.expectEqual(@as(i64, @intCast(exp_id)), fail.id.integer);
    }
}

test "gettxout, getbestblockheightandhash, z_getsubtreesbyindex negative requests" {
    var scratch: rpc.Scratch = .{};
    const h = "00000000000000000000000000000000000000000000000000000000000000aa";
    const bad_hex64 = "00000000000000000000000000000000000000000000000000000000000000gg";
    const esc_hex = "\\u0030" ++ ("0" ** 63);

    const Case = struct {
        body: []const u8,
        code: rpc.ErrorCode,
        kind: rpc.FailureKind,
    };
    const cases = [_]Case{
        // gettxout arity and named params
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gettxout\",\"params\":[]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\"]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",0,true,1]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"gettxout\",\"params\":{}}",
            .code = .invalid_params,
            .kind = .named_params_unsupported,
        },
        // gettxout invalid txid
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"gettxout\",\"params\":[123,0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"gettxout\"," ++
                "\"params\":[\"deadbeef\",0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"gettxout\",\"params\":[\"" ++
                bad_hex64 ++ "\",0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"gettxout\",\"params\":[\"" ++
                esc_hex ++ "\",0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        // gettxout invalid n and include_mempool
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",-1]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",-0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",4294967296]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",1.0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",\"0\"]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",0,1]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"gettxout\",\"params\":[\"" ++
                h ++ "\",0,\"true\"]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        // getbestblockheightandhash extra or named params
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"getbestblockheightandhash\"," ++
                "\"params\":[0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"getbestblockheightandhash\"," ++
                "\"params\":{}}",
            .code = .invalid_params,
            .kind = .named_params_unsupported,
        },
        // z_getsubtreesbyindex arity, named params, pool, start_index, limit
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":18,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"sapling\"]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":19,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"sapling\",0,1,2]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":{\"pool\":\"sapling\"}}",
            .code = .invalid_params,
            .kind = .named_params_unsupported,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[123,0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":22,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"sprout\",0]}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":23,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"SAPLING\",0]}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":24,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"oversized_pool_name_string\",0]}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":25,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"orchard\",-1]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":26,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"orchard\",-0]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":27,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"orchard\",65536]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":28,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"ironwood\",0,65536]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":29,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"ironwood\",0,-1]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"z_getsubtreesbyindex\"," ++
                "\"params\":[\"ironwood\",0,\"10\"]}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
    };
    for (cases, 1..) |bc, exp_id| {
        const fail = rpc.decode_endpoint_request(bc.body, &scratch).failure;
        try std.testing.expectEqual(@as(i64, @intCast(exp_id)), fail.id.integer);
        try std.testing.expectEqual(bc.code, fail.code);
        try std.testing.expectEqual(bc.kind, fail.kind);
    }

    // Truncated HTTP and JSON-RPC frames for all three new methods fail closed.
    const trunc_calls = [_]rpc.ControlCall{
        .{ .gettxout = .{ .txid = @splat(0x5a), .n = 1, .include_mempool = true } },
        .{ .getbestblockheightandhash = {} },
        .{ .z_getsubtreesbyindex = .{ .pool = .ironwood, .start_index = 2, .limit = 4 } },
    };
    var prng = std.Random.DefaultPrng.init(0x7a61_6b75_7261_3333);
    const rand = prng.random();
    var frame_buf: [1024]u8 = undefined;
    for (trunc_calls) |tc| {
        const full = try rpc.encode_http_endpoint_request(
            &frame_buf,
            "127.0.0.1:8232",
            .v2,
            .{ .integer = 1 },
            .{ .control = tc },
        );
        const body_off = std.mem.indexOf(u8, full, "\r\n\r\n").? + 4;
        const body = full[body_off..];
        for (0..16) |_| {
            const cut = rand.intRangeLessThan(usize, 0, full.len);
            const hres = rpc.decode_http_endpoint_frame(
                full[0..cut],
                rpc.max_http_body_bytes,
                &scratch,
            );
            try std.testing.expect(hres == .incomplete);
            const jcut = rand.intRangeLessThan(usize, 0, body.len);
            const jres = rpc.decode_endpoint_request(body[0..jcut], &scratch);
            try std.testing.expectEqual(rpc.FailureKind.parse_error, jres.failure.kind);
        }
    }
}

test "tx_out, height_and_hash, subtrees reply encoding and strict server JSON validation" {
    var buf: [2048]u8 = undefined;
    const bh = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";

    // 1) tx_out == null MUST serialize as JSON null in v2, v1, and HTTP/1.1.
    const null_v2 = try rpc.encode_reply(&buf, .v2, .{ .integer = 7 }, .{ .tx_out = null });
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":7}",
        null_v2,
    );
    const null_v1 = try rpc.encode_reply(&buf, .v1, .{ .string = "u0" }, .{ .tx_out = null });
    try std.testing.expectEqualStrings(
        "{\"result\":null,\"error\":null,\"id\":\"u0\"}",
        null_v1,
    );
    const null_http = try rpc.encode_http_reply(
        &buf,
        .v2,
        .{ .integer = 8 },
        .{ .tx_out = null },
        false,
    );
    const null_off = std.mem.indexOf(u8, null_http, "\r\n\r\n").? + 4;
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":8}",
        null_http[null_off..],
    );

    // 2) Valid server-produced JSON objects encode canonically for all three replies.
    const txout_obj = "{\"bestblock\":\"" ++ bh ++ "\",\"confirmations\":5,\"value\":1.25," ++
        "\"scriptPubKey\":{\"asm\":\"OP_DUP\",\"hex\":\"76a9\",\"type\":\"pubkeyhash\"}," ++
        "\"version\":4,\"coinbase\":false}";
    const hnh_obj = "{\"hash\":\"" ++ bh ++ "\",\"height\":3543405}";
    const sub_obj = "{\"pool\":\"ironwood\",\"start_index\":0,\"subtrees\":[" ++
        "{\"root\":\"" ++ bh ++ "\",\"end_height\":100}]}";

    const valid_replies = [_]rpc.Reply{
        .{ .tx_out = txout_obj },
        .{ .height_and_hash = hnh_obj },
        .{ .subtrees = sub_obj },
    };
    for (valid_replies, 0..) |rep, i| {
        const ver: rpc.Version = if (i % 2 == 0) .v2 else .v1;
        const http_rep = try rpc.encode_http_reply(
            &buf,
            ver,
            .{ .integer = @intCast(i + 1) },
            rep,
            true,
        );
        const off = std.mem.indexOf(u8, http_rep, "\r\n\r\n").? + 4;
        try expect_valid_json(http_rep[off..]);
    }

    // 3) Untrusted or malformed server JSON objects fail closed across all three variants.
    const bad_objs = [_][]const u8{
        "",
        "{",
        "}",
        "null",
        "[]",
        "123",
        "\"obj\"",
        " {}",
        "{} ",
        "{}{}",
        "{},\"injected\":1",
        "{\"a\":}",
        "{\"a\":1,}",
        "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":1}}}}}}}}}",
    };
    for (bad_objs) |bad| {
        try std.testing.expect(std.meta.isError(
            rpc.encode_reply(&buf, .v2, .{ .integer = 1 }, .{ .tx_out = bad }),
        ));
        try std.testing.expect(std.meta.isError(
            rpc.encode_reply(&buf, .v2, .{ .integer = 1 }, .{ .height_and_hash = bad }),
        ));
        try std.testing.expect(std.meta.isError(
            rpc.encode_reply(&buf, .v2, .{ .integer = 1 }, .{ .subtrees = bad }),
        ));
    }

    // 4) Output buffer NoSpace boundary for null and object replies.
    var tiny: [24]u8 = undefined;
    try std.testing.expectError(
        error.NoSpace,
        rpc.encode_reply(&tiny, .v2, .{ .integer = 1 }, .{ .tx_out = null }),
    );
    try std.testing.expectError(
        error.NoSpace,
        rpc.encode_reply(&tiny, .v2, .{ .integer = 1 }, .{ .height_and_hash = "{}" }),
    );
    try std.testing.expectError(
        error.NoSpace,
        rpc.encode_reply(&tiny, .v2, .{ .integer = 1 }, .{ .subtrees = "{}" }),
    );
}

test "real Mainnet nu7.zref txids and block hashes through new control wire codecs" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var scratch: rpc.Scratch = .{};
    var req_buf: [2048]u8 = undefined;
    var obj_buf: [1024]u8 = undefined;
    var rep_buf: [2048]u8 = undefined;
    var checked: u32 = 0;

    for (0..120) |i| {
        const record = try reader.next();
        if (i != 0 and i != 114 and i != 115) continue;
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);

        // Real block hash and height through height_and_hash + subtrees replies.
        var hnh_w: rpc.json.Writer = .{ .bytes = &obj_buf };
        try hnh_w.put_byte('{');
        try hnh_w.put_key("hash", true);
        try hnh_w.put_hash_display(record.hash);
        try hnh_w.put_key("height", false);
        try hnh_w.put_int(u32, record.height);
        try hnh_w.put_byte('}');
        const hnh_rep = try rpc.encode_reply(
            &rep_buf,
            .v2,
            .{ .integer = record.height },
            .{ .height_and_hash = hnh_w.written() },
        );
        try expect_valid_json(hnh_rep);

        var sub_w: rpc.json.Writer = .{ .bytes = &obj_buf };
        try sub_w.put_raw("{\"pool\":\"sapling\",\"start_index\":0,\"subtrees\":[{\"root\":");
        try sub_w.put_hash_display(record.roots[0]);
        try sub_w.put_raw(",\"end_height\":");
        try sub_w.put_int(u32, record.height);
        try sub_w.put_raw("}]}");
        const sub_rep = try rpc.encode_reply(
            &rep_buf,
            .v2,
            .{ .integer = record.height },
            .{ .subtrees = sub_w.written() },
        );
        try expect_valid_json(sub_rep);

        // Real transaction txid decoded from block roundtrips in internal raw byte order.
        var tx_reader = try c.Reader.init(parsed.transactions);
        const t = try tx.Tx.read(&tx_reader);
        const ids = digest.ids(&t);
        const wire_req = try rpc.encode_control_request(
            &req_buf,
            .v2,
            .{ .integer = record.height },
            .{ .gettxout = .{ .txid = ids.txid, .n = 0, .include_mempool = false } },
        );
        const dec = rpc.decode_endpoint_request(wire_req, &scratch).request;
        const p = dec.call.control.gettxout;
        try std.testing.expectEqualSlices(u8, &ids.txid, &p.txid);
        try std.testing.expectEqual(@as(u32, 0), p.n);
        try std.testing.expect(!p.include_mempool);

        // Display hex in wire JSON matches independent big-endian reversal of ids.txid.
        var reversed: c.Hash = ids.txid;
        std.mem.reverse(u8, &reversed);
        const formatted = std.fmt.bytesToHex(reversed, .lower);
        try std.testing.expect(std.mem.indexOf(u8, wire_req, &formatted) != null);
        checked += 1;
    }
    try std.testing.expectEqual(@as(u32, 3), checked);
}
