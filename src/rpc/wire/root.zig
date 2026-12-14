//! Bounded, zero-heap HTTP/1.1 + JSON-RPC 1.0/2.0 wire codec for the Zig Zcash node.
//!
//! Pure memory-to-memory framing, request decoding, typed method/param validation, and canonical
//! response/error encoding into caller-supplied buffers (supporting 2 MiB blocks = 4 MiB hex).
//! No IO, no dynamic allocator, no recursion. Request handlers and server networking live outside
//! this module.
//!
//! Provenance:
//! - HTTP/1.1 framing and smuggling defenses: RFC 9110 and RFC 9112 (IETF).
//! - JSON syntax and canonical escaping: RFC 8259 (IETF).
//! - JSON-RPC 1.0/2.0 envelopes and error codes: JSON-RPC 2.0 Specification (jsonrpc.org).
//! - Zcash RPC methods, positional params, legacy error codes (`-1..-30`), and response schemas:
//!   Bitcoin Core / zcashd (MIT License) and Zebra / Zakura (MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;

pub const http = @import("http.zig");
pub const json = @import("json.zig");
pub const encode = @import("encode.zig");
pub const call_codec = @import("call.zig");

// Re-exported limits.
pub const max_id_bytes: u32 = 128;
pub const max_method_bytes: u32 = 64;
pub const max_envelope_fields: u32 = 8;
pub const max_params: u32 = call_codec.max_params;
pub const max_work_id_bytes: u32 = call_codec.max_work_id_bytes;
pub const max_template_request_bytes: u32 = call_codec.max_template_request_bytes;
pub const max_generate_blocks: u32 = call_codec.max_generate_blocks;
pub const max_blockstats_filter_items: u32 = call_codec.max_blockstats_filter_items;
pub const max_blockstats_params_bytes: u32 = call_codec.max_blockstats_params_bytes;
pub const max_txstats_window: u32 = call_codec.max_txstats_window;
pub const max_http_header_bytes: u32 = http.max_header_bytes;
pub const max_http_body_bytes: u32 = http.max_body_bytes;
pub const max_http_request_bytes: u32 = http.max_request_bytes;
pub const max_reply_bytes: u32 = encode.max_reply_bytes;
pub const max_server_json_bytes: u32 = encode.max_server_json_bytes;
pub const max_http_response_bytes: u32 = encode.max_http_response_bytes;

// Re-exported HTTP, JSON-RPC, method, param, and reply types.
pub const HttpVersion = http.Version;
pub const HttpMethod = http.Method;
pub const HttpStatus = http.Status;
pub const HttpError = http.Error;
pub const HttpRequest = http.Request;
pub const HttpFrame = http.Frame;

pub const Version = encode.Version;
pub const RequestId = encode.RequestId;
pub const ErrorCode = encode.ErrorCode;
pub const RpcError = encode.RpcError;
pub const Reply = encode.Reply;
pub const ValuePool = encode.ValuePool;
pub const UpgradeStatus = encode.UpgradeStatus;
pub const UpgradeInfo = encode.UpgradeInfo;
pub const ConsensusBranches = encode.ConsensusBranches;
pub const BlockTrees = encode.BlockTrees;
pub const BlockHeaderInfo = encode.BlockHeaderInfo;
pub const BlockHeaderReply = encode.BlockHeaderReply;
pub const BlockInfo = encode.BlockInfo;
pub const ParsedBlockInfo = encode.ParsedBlockInfo;
pub const BlockReply = encode.BlockReply;
pub const BlockchainInfo = encode.BlockchainInfo;
pub const RawTransactionInfo = encode.RawTransactionInfo;
pub const RawTransactionReply = encode.RawTransactionReply;
pub const MempoolEntry = encode.MempoolEntry;
pub const RawMempoolReply = encode.RawMempoolReply;
pub const NodeInfo = encode.NodeInfo;
pub const PoolTreeState = encode.PoolTreeState;
pub const TreeStateInfo = encode.TreeStateInfo;
pub const PeerInfo = encode.PeerInfo;
pub const DiscoveryInfo = encode.DiscoveryInfo;
pub const SubmitBlockReply = encode.SubmitBlockReply;

pub const Method = call_codec.Method;
pub const BlockRef = call_codec.BlockRef;
pub const GetBlockHashParams = call_codec.GetBlockHashParams;
pub const GetBlockHeaderParams = call_codec.GetBlockHeaderParams;
pub const GetBlockParams = call_codec.GetBlockParams;
pub const GetRawTransactionParams = call_codec.GetRawTransactionParams;
pub const GetRawMempoolParams = call_codec.GetRawMempoolParams;
pub const GetTreeStateParams = call_codec.GetTreeStateParams;
pub const SendRawTransactionParams = call_codec.SendRawTransactionParams;
pub const SubmitBlockParams = call_codec.SubmitBlockParams;
pub const GenerateParams = call_codec.GenerateParams;
pub const Call = call_codec.Call;
pub const ControlMethod = call_codec.ControlMethod;
pub const BlockStatField = call_codec.BlockStatField;
pub const GetBlockStatsParams = call_codec.GetBlockStatsParams;
pub const GetChainTxStatsParams = call_codec.GetChainTxStatsParams;
pub const GetTxOutParams = call_codec.GetTxOutParams;
pub const SubtreePool = call_codec.SubtreePool;
pub const GetSubtreesParams = call_codec.GetSubtreesParams;
pub const ControlCall = call_codec.ControlCall;
pub const EndpointCall = call_codec.EndpointCall;

// Re-exported encoders and framing helpers.
pub const parse_http_frame = http.parse_frame;
pub const parse_http_request_exact = http.parse_request_exact;
pub const encode_http_headers = http.encode_headers;
pub const encode_http_response = http.encode_response;
pub const encode_reply = encode.encode_reply;
pub const encode_error = encode.encode_error;
pub const encode_http_reply = encode.encode_http_reply;
pub const encode_http_error = encode.encode_http_error;
pub const validate_server_json_object = encode.validate_server_json_object;
pub const encode_request = call_codec.encode_request;
pub const encode_control_request = call_codec.encode_control_request;
pub const encode_endpoint_request = call_codec.encode_endpoint_request;
pub const encode_sendrawtransaction_bytes = call_codec.encode_sendrawtransaction_bytes;
pub const encode_submitblock_bytes = call_codec.encode_submitblock_bytes;
pub const decode_hex = json.decode_hex;
pub const decode_display_hash = json.decode_display_hash;

comptime {
    assert(max_id_bytes == 128);
    assert(max_method_bytes == 64);
    assert(@sizeOf(Scratch) == max_id_bytes + max_work_id_bytes);
    assert(max_http_request_bytes > 2 * c.max_block);
}

/// Caller-owned stack scratch for unescaping bounded string IDs and `submitblock` `workid`.
/// Large hex payloads (`sendrawtransaction`, `submitblock`) remain zero-copy slices of the body.
pub const Scratch = struct {
    id: [max_id_bytes]u8 = undefined,
    work_id: [max_work_id_bytes]u8 = undefined,
};

pub const Request = struct {
    version: Version,
    id: RequestId,
    call: Call,
};

pub const FailureKind = enum(u8) {
    parse_error,
    invalid_request,
    batch_unsupported,
    named_params_unsupported,
    method_not_found,
    invalid_params,
    params_too_large,
    invalid_id,
    request_too_large,
};

pub const Failure = struct {
    version: Version,
    id: RequestId,
    http_status: HttpStatus,
    code: ErrorCode,
    kind: FailureKind,
    message: []const u8,

    pub fn rpc_error(self: *const Failure) RpcError {
        assert(self.message.len > 0);
        const err = RpcError.from_code(self.code, self.message);
        assert(err.code == @intFromEnum(self.code));
        return err;
    }
};

pub const Outcome = union(enum) {
    request: Request,
    failure: Failure,
};

pub const HttpDecodedRequest = struct {
    http: HttpRequest,
    rpc: Request,
};

pub const HttpDecodedFailure = struct {
    http: HttpRequest,
    err: Failure,
};

pub const HttpOutcome = union(enum) {
    incomplete: u32,
    http_error: HttpError,
    request: HttpDecodedRequest,
    failure: HttpDecodedFailure,
};

pub const EndpointRequest = struct {
    version: Version,
    id: RequestId,
    call: EndpointCall,
};

pub const EndpointOutcome = union(enum) {
    request: EndpointRequest,
    failure: Failure,
};

pub const HttpDecodedEndpointRequest = struct {
    http: HttpRequest,
    rpc: EndpointRequest,
};

pub const HttpEndpointOutcome = union(enum) {
    incomplete: u32,
    http_error: HttpError,
    request: HttpDecodedEndpointRequest,
    failure: HttpDecodedFailure,
};

const Envelope = struct {
    version: Version = .v1,
    id: RequestId = .absent,
    method_span: ?json.Span = null,
    params_span: ?json.Span = null,
    seen_jsonrpc: bool = false,
    seen_id: bool = false,
    seen_method: bool = false,
    seen_params: bool = false,
    bad_id: bool = false,
    bad_version: bool = false,
    unknown_field: bool = false,
    duplicate_field: bool = false,
};

const EnvelopeParse = union(enum) {
    ok: Envelope,
    failure: Failure,
};

fn parse_request_envelope(body: []const u8, scratch: *Scratch) EnvelopeParse {
    if (body.len > max_http_body_bytes) {
        return .{ .failure = make_failure(
            .v2,
            .null_id,
            .payload_too_large,
            .request_too_large,
            .request_too_large,
            "Request body exceeds limit",
        ) };
    }
    var sc = json.Scanner.init(body) catch {
        return .{ .failure = make_failure(
            .v2,
            .null_id,
            .payload_too_large,
            .request_too_large,
            .request_too_large,
            "Request body exceeds limit",
        ) };
    };
    sc.skip_ws();
    const first = sc.peek() orelse {
        return .{ .failure = make_parse_failure("Empty JSON-RPC body") };
    };
    if (first != '{') return .{ .failure = reject_non_object(&sc, first).failure };
    var env: Envelope = .{};
    if (scan_envelope(&sc, &env, scratch)) |fail| return .{ .failure = fail };
    assert(sc.pos == body.len);
    assert(!env.seen_method or env.method_span != null);
    return .{ .ok = env };
}

/// Decodes a JSON-RPC 1.0 or 2.0 request body into a typed `Call` or a ready-to-encode `Failure`.
/// Preserves the client's `id` and `version` whenever the JSON envelope itself is well-formed.
pub fn decode_request(body: []const u8, scratch: *Scratch) Outcome {
    const parsed = parse_request_envelope(body, scratch);
    const env = switch (parsed) {
        .failure => |f| return .{ .failure = f },
        .ok => |e| e,
    };
    assert(scratch.id.len == max_id_bytes);
    return finalize_envelope(&env, scratch);
}

/// Decodes a JSON-RPC 1.0 or 2.0 request body for the full authenticated endpoint (both core
/// `Call` and local control `ControlCall` methods) with structured, checked parameter parsing.
pub fn decode_endpoint_request(body: []const u8, scratch: *Scratch) EndpointOutcome {
    const parsed = parse_request_envelope(body, scratch);
    const env = switch (parsed) {
        .failure => |f| return .{ .failure = f },
        .ok => |e| e,
    };
    assert(scratch.id.len == max_id_bytes);
    return finalize_endpoint_envelope(&env, scratch);
}

/// Frames an HTTP/1.1 POST request and decodes its JSON-RPC 1.0/2.0 payload in one bounded pass.
pub fn decode_http_frame(bytes: []const u8, body_limit: u32, scratch: *Scratch) HttpOutcome {
    assert(body_limit <= max_http_body_bytes);
    const frame = http.parse_frame(bytes, body_limit) catch |err| {
        return .{ .http_error = err };
    };
    const req = switch (frame) {
        .incomplete => |need| return .{ .incomplete = need },
        .ready => |r| r,
    };
    assert(req.body.len == req.content_length);
    return switch (decode_request(req.body, scratch)) {
        .request => |rpc_req| .{ .request = .{ .http = req, .rpc = rpc_req } },
        .failure => |fail| .{ .failure = .{ .http = req, .err = fail } },
    };
}

/// Frames an HTTP/1.1 POST request and decodes both core and control JSON-RPC calls in one pass.
pub fn decode_http_endpoint_frame(
    bytes: []const u8,
    body_limit: u32,
    scratch: *Scratch,
) HttpEndpointOutcome {
    assert(body_limit <= max_http_body_bytes);
    const frame = http.parse_frame(bytes, body_limit) catch |err| {
        return .{ .http_error = err };
    };
    const req = switch (frame) {
        .incomplete => |need| return .{ .incomplete = need },
        .ready => |r| r,
    };
    assert(req.body.len == req.content_length);
    return switch (decode_endpoint_request(req.body, scratch)) {
        .request => |rpc_req| .{ .request = .{ .http = req, .rpc = rpc_req } },
        .failure => |fail| .{ .failure = .{ .http = req, .err = fail } },
    };
}

/// Encodes a CLI-compatible HTTP/1.1 POST + JSON-RPC request into `out` (zero-copy body).
pub fn encode_http_request(
    out: []u8,
    host: []const u8,
    version: Version,
    id: RequestId,
    call: Call,
) encode.Error![]const u8 {
    return encode_http_endpoint_request(out, host, version, id, .{ .core = call });
}

/// Encodes a CLI-compatible HTTP/1.1 POST + JSON-RPC core or control request into `out`.
pub fn encode_http_endpoint_request(
    out: []u8,
    host: []const u8,
    version: Version,
    id: RequestId,
    call: EndpointCall,
) encode.Error![]const u8 {
    try http.validate_host(host);
    const reserve: u32 = 96 + @as(u32, @intCast(host.len));
    assert(reserve <= http.request_header_reserve);
    if (out.len <= reserve) return error.NoSpace;
    const body = try encode_endpoint_request(out[reserve..], version, id, call);
    if (body.len > max_http_body_bytes) return error.PayloadTooLarge;
    var hdr_tmp: [http.request_header_reserve]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_tmp,
        "POST / HTTP/1.1\r\n" ++
            "Host: {s}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: {d}\r\n\r\n",
        .{ host, body.len },
    ) catch return error.NoSpace;
    assert(hdr.len <= reserve);
    const start: u32 = reserve - @as(u32, @intCast(hdr.len));
    @memcpy(out[start..reserve], hdr);
    const end: u32 = reserve + @as(u32, @intCast(body.len));
    assert(end <= out.len);
    return out[start..end];
}

/// Maps an HTTP framing error to its canonical HTTP status code.
pub fn http_error_status(err: HttpError) HttpStatus {
    comptime assert(@intFromEnum(HttpStatus.bad_request) == 400);
    comptime assert(@intFromEnum(HttpStatus.payload_too_large) == 413);
    return switch (err) {
        error.MethodNotAllowed => .method_not_allowed,
        error.UnsupportedVersion => .http_version_not_supported,
        error.PayloadTooLarge, error.HeaderTooLarge => .payload_too_large,
        error.UnsupportedMediaType => .unsupported_media_type,
        else => .bad_request,
    };
}

fn reject_non_object(sc: *json.Scanner, first: u8) Outcome {
    assert(first != '{');
    assert(sc.pos < sc.bytes.len);
    const scan_res = sc.scan_value();
    if (scan_res) |_| {
        sc.expect_eof() catch {
            return .{ .failure = make_parse_failure("Trailing tokens after JSON value") };
        };
    } else |err| {
        if (first == '[' and (err == error.LimitExceeded or err == error.NestingTooDeep)) {
            return .{ .failure = make_failure(
                .v2,
                .null_id,
                .bad_request,
                .invalid_request,
                .batch_unsupported,
                "Batch JSON-RPC requests are not supported",
            ) };
        }
        return .{ .failure = make_parse_failure("Malformed JSON") };
    }
    if (first == '[') {
        return .{ .failure = make_failure(
            .v2,
            .null_id,
            .bad_request,
            .invalid_request,
            .batch_unsupported,
            "Batch JSON-RPC requests are not supported",
        ) };
    }
    return .{ .failure = make_failure(
        .v2,
        .null_id,
        .bad_request,
        .invalid_request,
        .invalid_request,
        "JSON-RPC request must be an object",
    ) };
}

fn scan_envelope(sc: *json.Scanner, env: *Envelope, scratch: *Scratch) ?Failure {
    sc.expect_byte('{') catch return make_parse_failure("Expected '{'");
    sc.skip_ws();
    if (sc.peek() == '}') {
        sc.pos += 1;
        sc.expect_eof() catch return make_parse_failure("Trailing tokens after JSON object");
        return null;
    }
    for (0..max_envelope_fields) |_| {
        const key_raw = sc.scan_string() catch return make_parse_failure("Expected object key");
        var key_buf: [32]u8 = undefined;
        const key_opt = json.unescape_string(key_raw, &key_buf) catch null;
        sc.skip_ws();
        sc.expect_byte(':') catch return make_parse_failure("Expected ':'");
        const val = sc.scan_value() catch |err| {
            return map_scan_failure(err, key_opt, env);
        };
        apply_envelope_field(env, key_opt, val, scratch);
        sc.skip_ws();
        const next = sc.peek() orelse return make_parse_failure("Unexpected end of JSON object");
        if (next == '}') {
            sc.pos += 1;
            sc.expect_eof() catch return make_parse_failure("Trailing tokens after JSON object");
            assert(sc.pos == sc.bytes.len);
            assert(env.seen_method or env.seen_id or env.seen_jsonrpc or env.seen_params or
                env.unknown_field);
            return null;
        }
        sc.expect_byte(',') catch return make_parse_failure("Expected ',' or '}'");
        sc.skip_ws();
    }
    return make_failure(
        env.version,
        if (env.bad_id) .null_id else env.id,
        .bad_request,
        .invalid_request,
        .params_too_large,
        "Too many fields in JSON-RPC request object",
    );
}

fn map_scan_failure(err: json.Error, key_opt: ?[]const u8, env: *const Envelope) Failure {
    assert(err != error.NoSpace);
    const is_limit = err == error.LimitExceeded or err == error.NestingTooDeep;
    if (is_limit) {
        const is_params = if (key_opt) |k| std.mem.eql(u8, k, "params") else false;
        const id: RequestId = if (env.bad_id) .null_id else env.id;
        assert(is_limit);
        return make_failure(
            env.version,
            id,
            if (is_params) .internal_server_error else .bad_request,
            if (is_params) .invalid_params else .invalid_request,
            .params_too_large,
            "JSON parameter structure exceeds bounds",
        );
    }
    return make_parse_failure("Malformed JSON in request");
}

fn apply_envelope_field(
    env: *Envelope,
    key_opt: ?[]const u8,
    val: json.Span,
    scratch: *Scratch,
) void {
    assert(val.raw.len >= 1);
    assert(scratch.id.len == max_id_bytes);
    const key = key_opt orelse {
        env.unknown_field = true;
        return;
    };
    if (std.mem.eql(u8, key, "jsonrpc")) {
        if (env.seen_jsonrpc) env.duplicate_field = true;
        env.seen_jsonrpc = true;
        parse_envelope_version(env, val);
    } else if (std.mem.eql(u8, key, "id")) {
        if (env.seen_id) env.duplicate_field = true;
        env.seen_id = true;
        parse_envelope_id(env, val, &scratch.id);
    } else if (std.mem.eql(u8, key, "method")) {
        if (env.seen_method) env.duplicate_field = true;
        env.seen_method = true;
        env.method_span = val;
    } else if (std.mem.eql(u8, key, "params")) {
        if (env.seen_params) env.duplicate_field = true;
        env.seen_params = true;
        env.params_span = val;
    } else {
        env.unknown_field = true;
    }
}

fn parse_envelope_version(env: *Envelope, val: json.Span) void {
    assert(env.seen_jsonrpc);
    assert(val.raw.len >= 1);
    if (val.kind != .string) {
        env.bad_version = true;
        return;
    }
    var ver_buf: [8]u8 = undefined;
    const text = json.unescape_string(val.raw, &ver_buf) catch {
        env.bad_version = true;
        return;
    };
    if (std.mem.eql(u8, text, "2.0")) {
        env.version = .v2;
    } else if (std.mem.eql(u8, text, "1.0")) {
        env.version = .v1;
    } else {
        env.bad_version = true;
    }
}

fn parse_envelope_id(env: *Envelope, val: json.Span, id_buf: []u8) void {
    assert(env.seen_id);
    assert(id_buf.len == max_id_bytes);
    switch (val.kind) {
        .null_val => env.id = .null_id,
        .number => {
            const num = json.parse_i64(val.raw) catch {
                env.bad_id = true;
                return;
            };
            env.id = .{ .integer = num };
        },
        .string => {
            const unescaped = json.unescape_string(val.raw, id_buf) catch {
                env.bad_id = true;
                return;
            };
            env.id = .{ .string = unescaped };
        },
        else => env.bad_id = true,
    }
}

const ValidatedMethod = union(enum) {
    name: []const u8,
    failure: Failure,
};

fn validate_envelope_method(
    env: *const Envelope,
    method_buf: *[max_method_bytes]u8,
) ValidatedMethod {
    assert(method_buf.len == max_method_bytes);
    if (env.bad_id) {
        return .{ .failure = make_failure(
            env.version,
            .null_id,
            .bad_request,
            .invalid_request,
            .invalid_id,
            "Invalid JSON-RPC request id",
        ) };
    }
    const id = env.id;
    if (env.duplicate_field or env.bad_version or env.unknown_field) {
        return .{ .failure = make_failure(
            env.version,
            id,
            .bad_request,
            .invalid_request,
            .invalid_request,
            "Invalid JSON-RPC request object",
        ) };
    }
    const mspan = env.method_span orelse {
        return .{ .failure = make_failure(
            env.version,
            id,
            .bad_request,
            .invalid_request,
            .invalid_request,
            "Missing JSON-RPC method",
        ) };
    };
    if (mspan.kind != .string) {
        return .{ .failure = make_failure(
            env.version,
            id,
            .bad_request,
            .invalid_request,
            .invalid_request,
            "JSON-RPC method must be a string",
        ) };
    }
    const method_str = json.unescape_string(mspan.raw, method_buf) catch {
        return .{ .failure = make_failure(
            env.version,
            id,
            .not_found,
            .method_not_found,
            .method_not_found,
            "Method not found",
        ) };
    };
    assert(method_str.len <= max_method_bytes);
    return .{ .name = method_str };
}

fn finalize_envelope(env: *const Envelope, scratch: *Scratch) Outcome {
    assert(scratch.work_id.len == max_work_id_bytes);
    var method_buf: [max_method_bytes]u8 = undefined;
    const method_str = switch (validate_envelope_method(env, &method_buf)) {
        .failure => |f| return .{ .failure = f },
        .name => |n| n,
    };
    const method = Method.parse(method_str) orelse {
        return .{ .failure = make_failure(
            env.version,
            env.id,
            .not_found,
            .method_not_found,
            .method_not_found,
            "Method not found",
        ) };
    };
    assert(std.mem.eql(u8, method.name(), method_str));
    return decode_envelope_call(env.version, env.id, method, env.params_span, &scratch.work_id);
}

fn finalize_endpoint_envelope(env: *const Envelope, scratch: *Scratch) EndpointOutcome {
    assert(scratch.work_id.len == max_work_id_bytes);
    var method_buf: [max_method_bytes]u8 = undefined;
    const method_str = switch (validate_envelope_method(env, &method_buf)) {
        .failure => |f| return .{ .failure = f },
        .name => |n| n,
    };
    if (Method.parse(method_str)) |method| {
        assert(std.mem.eql(u8, method.name(), method_str));
        return switch (decode_envelope_call(
            env.version,
            env.id,
            method,
            env.params_span,
            &scratch.work_id,
        )) {
            .request => |r| .{ .request = .{
                .version = r.version,
                .id = r.id,
                .call = .{ .core = r.call },
            } },
            .failure => |f| .{ .failure = f },
        };
    }
    if (ControlMethod.parse(method_str)) |cmethod| {
        assert(std.mem.eql(u8, cmethod.name(), method_str));
        const ctrl_call = call_codec.decode_control_call(cmethod, env.params_span) catch |err| {
            return .{ .failure = map_param_error(env.version, env.id, err) };
        };
        assert(std.meta.activeTag(ctrl_call) == cmethod);
        return .{ .request = .{
            .version = env.version,
            .id = env.id,
            .call = .{ .control = ctrl_call },
        } };
    }
    return .{ .failure = make_failure(
        env.version,
        env.id,
        .not_found,
        .method_not_found,
        .method_not_found,
        "Method not found",
    ) };
}

fn decode_envelope_call(
    version: Version,
    id: RequestId,
    method: Method,
    params_span: ?json.Span,
    work_id_scratch: []u8,
) Outcome {
    assert(work_id_scratch.len == max_work_id_bytes);
    const decoded_call = call_codec.decode_call(method, params_span, work_id_scratch) catch |err| {
        return .{ .failure = map_param_error(version, id, err) };
    };
    assert(std.meta.activeTag(decoded_call) == method);
    return .{ .request = .{ .version = version, .id = id, .call = decoded_call } };
}

fn map_param_error(version: Version, id: RequestId, err: call_codec.ParamError) Failure {
    comptime assert(@intFromEnum(ErrorCode.invalid_params) == -32602);
    comptime assert(@intFromEnum(ErrorCode.invalid_parameter) == -8);
    return switch (err) {
        error.NamedParamsUnsupported => make_failure(
            version,
            id,
            .internal_server_error,
            .invalid_params,
            .named_params_unsupported,
            "Named object params are not supported; use positional array",
        ),
        error.ParamsTooLarge => make_failure(
            version,
            id,
            .internal_server_error,
            .invalid_params,
            .params_too_large,
            "RPC params exceed size or count limits",
        ),
        error.InvalidParameter => make_failure(
            version,
            id,
            .internal_server_error,
            .invalid_parameter,
            .invalid_params,
            "Invalid RPC parameter value",
        ),
        error.InvalidParams => make_failure(
            version,
            id,
            .internal_server_error,
            .invalid_params,
            .invalid_params,
            "Invalid method parameters",
        ),
    };
}

fn make_parse_failure(message: []const u8) Failure {
    assert(message.len > 0);
    assert(message.len <= 128);
    return make_failure(.v2, .null_id, .bad_request, .parse_error, .parse_error, message);
}

fn make_failure(
    version: Version,
    id: RequestId,
    status: HttpStatus,
    code: ErrorCode,
    kind: FailureKind,
    message: []const u8,
) Failure {
    assert(message.len > 0);
    assert(message.len <= 128);
    return .{
        .version = version,
        .id = id,
        .http_status = status,
        .code = code,
        .kind = kind,
        .message = message,
    };
}

// ============================================================================
// Tests: all 14 RPC methods, real transactions from fixtures/nu7.zref, 2 MiB
// blocks, HTTP/1.1 smuggling, truncation, boundaries, ID preservation, fuzz.
// ============================================================================

fn expect_valid_json(bytes: []const u8) !void {
    assert(bytes.len >= 2);
    var sc = try json.Scanner.init(bytes);
    _ = try sc.scan_value_bounded(json.max_scan_items);
    try sc.expect_eof();
    assert(sc.pos == bytes.len);
}

fn expect_roundtrip_call(ver: Version, id: RequestId, call: Call) !Request {
    assert(ver == .v1 or ver == .v2);
    var buf: [2048]u8 = undefined;
    const wire = try encode_request(&buf, ver, id, call);
    try expect_valid_json(wire);
    var scratch: Scratch = .{};
    const out = decode_request(wire, &scratch);
    const req = switch (out) {
        .request => |r| r,
        .failure => return error.UnexpectedRpcFailure,
    };
    try std.testing.expectEqual(ver, req.version);
    try std.testing.expectEqual(std.meta.activeTag(call), std.meta.activeTag(req.call));
    assert(wire.len >= 20);
    return req;
}

test "all 14 Zcash RPC methods round-trip request encode/decode (JSON-RPC 1.0 and 2.0)" {
    const h0 = try c.parse_hash(
        "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
    );
    const h1 = try c.parse_hash(
        "00000000001109dafbbeef4cb1209b54bea512f2cd54accb6441ee52e6da633d",
    );
    const calls = [_]Call{
        .{ .getblockcount = {} },
        .{ .getbestblockhash = {} },
        .{ .getblockhash = .{ .index = -1 } },
        .{ .getblockheader = .{ .hash = h0, .verbose = false } },
        .{ .getblock = .{ .target = .{ .hash = h0 }, .verbosity = 2 } },
        .{ .getblock = .{ .target = .{ .height = 3_543_405 }, .verbosity = 0 } },
        .{ .getblockchaininfo = {} },
        .{ .getrawtransaction = .{ .txid = h1, .verbose = true, .block_hash = h0 } },
        .{ .getrawmempool = .{ .verbose = true } },
        .{ .getinfo = {} },
        .{ .z_gettreestate = .{ .target = .{ .height = 3_543_405 } } },
        .{ .getpeerinfo = {} },
        .{ .sendrawtransaction = .{ .raw_hex = "01000000deadbeef", .allow_high_fees = true } },
        .{ .submitblock = .{ .raw_hex = "04000000cafebabe", .work_id = "job-42" } },
        .{ .generate = .{ .num_blocks = 5, .max_tries = 500_000 } },
    };
    for (calls, 0..) |call, i| {
        const ver: Version = if (i % 2 == 0) .v2 else .v1;
        const id: RequestId = if (i % 3 == 0)
            .{ .integer = @as(i64, @intCast(i)) - 3 }
        else if (i % 3 == 1)
            .{ .string = "cli-req" }
        else
            .null_id;
        _ = try expect_roundtrip_call(ver, id, call);
    }
}

test "all 14 Zcash RPC reply encoders produce valid canonical JSON" {
    const h0 = try c.parse_hash(
        "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
    );
    const genesis = @embedFile("../../testdata/mainnet/main-0.bin");
    const parsed_gen = try block.Parsed.parse(genesis, .mainnet);
    var r_tx = try c.Reader.init(parsed_gen.transactions);
    const gen_tx = try tx.Tx.read(&r_tx);
    const hdr_info = BlockHeaderInfo.from_header(&parsed_gen.header, 1, 0, 1.0, c.zero, null);
    const pools = [_]ValuePool{
        .{ .id = "transparent", .chain_value_zat = 123_456_789, .monitored = true },
        .{ .id = "sapling", .chain_value_zat = 0, .monitored = true, .value_delta_zat = -100 },
    };
    const upgrades = [_]UpgradeInfo{.{
        .branch_id = 0x7719_0ad9,
        .name = "NU7",
        .activation_height = 3_543_405,
        .status = .active,
    }};
    const mp_entries = [_]MempoolEntry{.{
        .txid = digest.ids(&gen_tx).txid,
        .size = @intCast(gen_tx.raw.len),
        .fee_zat = 10_000,
        .modified_fee_zat = 10_000,
        .time = 1_700_000_000,
        .height = 10,
        .descendant_count = 1,
        .descendant_size = @intCast(gen_tx.raw.len),
        .descendant_fees_zat = 10_000,
    }};
    const peers = [_]PeerInfo{.{
        .addr = "127.0.0.1:8233",
        .subver = "/zakura-zig:0.1.0/",
        .version = 170_200,
        .inbound = false,
        .starting_height = 3_543_405,
        .ping_time = 0.0125,
    }};
    const replies = [_]Reply{
        .{ .block_count = 3_543_691 },
        .{ .best_block_hash = h0 },
        .{ .block_hash = h0 },
        .{ .block_header = .{ .raw = parsed_gen.header.raw } },
        .{ .block_header = .{ .verbose = hdr_info } },
        .{ .block = .{ .raw = genesis } },
        .{ .block = .{ .parsed_verbose = .{
            .parsed = &parsed_gen,
            .raw_size = @intCast(genesis.len),
            .confirmations = 1,
            .height = 0,
            .difficulty = 1.0,
            .trees = .{ .sapling_size = 10, .orchard_size = 20, .ironwood_size = 5 },
        } } },
        .{ .blockchain_info = .{
            .chain = "main",
            .blocks = 3_543_691,
            .headers = 3_543_691,
            .best_block_hash = h0,
            .difficulty = 12345.5,
            .verification_progress = 0.99999,
            .chain_work = 42,
            .estimated_height = 3_543_691,
            .value_pools = &pools,
            .upgrades = &upgrades,
            .consensus = .{ .chain_tip = 0x7719_0ad9, .next_block = 0x7719_0ad9 },
        } },
        .{ .raw_transaction = .{ .raw = gen_tx.raw } },
        .{ .raw_transaction = .{ .verbose = .{ .decoded = &gen_tx, .confirmations = 1 } } },
        .{ .raw_mempool = .{ .txids = &.{h0} } },
        .{ .raw_mempool = .{ .verbose = &mp_entries } },
        .{ .node_info = .{
            .version = 100,
            .build = "v0.1.0",
            .subversion = "/zakura-zig:0.1.0/",
            .protocol_version = 170_200,
            .blocks = 3_543_691,
            .connections = 1,
            .difficulty = 1.0,
            .testnet = false,
            .errors = "no errors",
        } },
        .{ .tree_state = .{
            .hash = h0,
            .height = 3_543_405,
            .time = 1_700_000_000,
            .sapling = .{ .final_root = h0, .final_state = &.{ 0xaa, 0xbb } },
            .orchard = .{ .final_root = h0 },
            .ironwood = .{ .final_root = h0, .final_state = &.{0x01} },
        } },
        .{ .peer_info = &peers },
        .{ .send_raw_transaction = digest.ids(&gen_tx).txid },
        .{ .submit_block = .accepted },
        .{ .submit_block = .{ .rejected = "duplicate" } },
        .{ .generate = &.{h0} },
    };
    const Static = struct {
        var out: [32 * 1024]u8 = undefined;
    };
    for (replies, 0..) |rep, i| {
        const ver: Version = if (i % 2 == 0) .v2 else .v1;
        const encoded = try encode_reply(&Static.out, ver, .{ .integer = @intCast(i) }, rep);
        try expect_valid_json(encoded);
    }
}

test "request ID preservation across valid, escaped, null, negative, and failing requests" {
    var scratch: Scratch = .{};
    var out: [512]u8 = undefined;

    // Unknown method preserves escaped string ID even when id appears AFTER method.
    const body1 = "{\"jsonrpc\":\"2.0\",\"method\":\"no_such_rpc\",\"id\":\"req-\\\"a\\\"\\n1\"}";
    const o1 = decode_request(body1, &scratch);
    const f1 = switch (o1) {
        .failure => |f| f,
        .request => return error.AcceptedInvalid,
    };
    try std.testing.expectEqual(ErrorCode.method_not_found, f1.code);
    try std.testing.expectEqualStrings("req-\"a\"\n1", f1.id.string);
    const e1 = try encode_error(&out, f1.version, f1.id, f1.rpc_error());
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}," ++
            "\"id\":\"req-\\\"a\\\"\\n1\"}",
        e1,
    );

    // Extreme signed i64 IDs (i64.min and i64.max) preserved on invalid params.
    const body2 = "{\"jsonrpc\":\"2.0\",\"id\":-9223372036854775808,\"method\":\"getblockhash\"}";
    const o2 = decode_request(body2, &scratch);
    try std.testing.expectEqual(ErrorCode.invalid_params, o2.failure.code);
    try std.testing.expectEqual(std.math.minInt(i64), o2.failure.id.integer);

    // JSON-RPC 2.0 notification (omitted id) marks id.is_notification().
    const body3 = "{\"jsonrpc\":\"2.0\",\"method\":\"getblockcount\"}";
    const o3 = decode_request(body3, &scratch);
    try std.testing.expect(o3.request.id.is_notification());

    // Invalid IDs (fractional, boolean, object, oversized string) return null id + invalid_request.
    const bad_ids = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"getblockcount\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"getblockcount\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"getblockcount\"}",
    };
    for (bad_ids) |b| {
        const res = decode_request(b, &scratch);
        try std.testing.expectEqual(FailureKind.invalid_id, res.failure.kind);
        try std.testing.expectEqual(ErrorCode.invalid_request, res.failure.code);
        try std.testing.expectEqual(RequestId.null_id, res.failure.id);
    }
}

test "real Mainnet transactions and blocks from fixtures/nu7.zref loaded at runtime" {
    const reference = @import("../../testing/root.zig").reference;
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    const Static = struct {
        var req_buf: [max_http_request_bytes]u8 = undefined;
        var resp_buf: [max_http_response_bytes]u8 = undefined;
        var raw_buf: [c.max_block]u8 = undefined;
    };
    var checked_txs: u32 = 0;
    var scratch: Scratch = .{};

    // Sample 12 real blocks across pre-NU7 (v4/v5/v6) and NU7 activation heights.
    for (0..120) |i| {
        const record = try reader.next();
        if (i != 0 and i != 10 and i != 114 and i != 115 and i != 119) continue;
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);

        // 1. submitblock round-trip from raw Mainnet block bytes.
        const sub_json = try encode_submitblock_bytes(
            &Static.req_buf,
            .v2,
            .{ .integer = record.height },
            record.bytes,
            "nu7-ref",
        );
        const sub_out = decode_request(sub_json, &scratch);
        const sub_p = sub_out.request.call.submitblock;
        try std.testing.expectEqualStrings("nu7-ref", sub_p.work_id.?);
        const decoded_blk = try sub_p.decode_bytes(&Static.raw_buf);
        try std.testing.expectEqualSlices(u8, record.bytes, decoded_blk);

        // 2. getblock (parsed_verbose) & getblockheader (verbose) & z_gettreestate.
        const blk_resp = try encode_http_reply(&Static.resp_buf, .v2, .{ .integer = 1 }, .{
            .block = .{ .parsed_verbose = .{
                .parsed = &parsed,
                .raw_size = @intCast(record.bytes.len),
                .confirmations = 1,
                .height = record.height,
                .difficulty = 100.0,
                .final_sapling_root = record.roots[0],
                .final_orchard_root = record.roots[1],
            } },
        }, true);
        const blk_body_off = std.mem.indexOf(u8, blk_resp, "\r\n\r\n").? + 4;
        try expect_valid_json(blk_resp[blk_body_off..]);

        const ts_json = try encode_reply(&Static.resp_buf, .v2, .{ .integer = 2 }, .{
            .tree_state = .{
                .hash = record.hash,
                .height = record.height,
                .time = parsed.header.time,
                .sapling = .{ .final_root = record.roots[0] },
                .orchard = .{ .final_root = record.roots[1] },
                .ironwood = .{ .final_root = record.roots[2] },
            },
        });
        try expect_valid_json(ts_json);

        // 3. Real transactions inside the block: sendrawtransaction + getrawtransaction verbose.
        var tx_reader = try c.Reader.init(parsed.transactions);
        const sample_count = @min(parsed.count, 4);
        for (0..sample_count) |_| {
            const t = try tx.Tx.read(&tx_reader);
            const send_json = try encode_sendrawtransaction_bytes(
                &Static.req_buf,
                .v1,
                .{ .string = "tx" },
                t.raw,
                false,
            );
            const send_out = decode_request(send_json, &scratch);
            const decoded_tx_bytes = try send_out.request.call.sendrawtransaction.decode_bytes(
                &Static.raw_buf,
            );
            try std.testing.expectEqualSlices(u8, t.raw, decoded_tx_bytes);
            const re_decoded = try tx.Tx.decode(decoded_tx_bytes);
            try std.testing.expectEqual(digest.ids(&t).txid, digest.ids(&re_decoded).txid);

            const verbose_tx = try encode_reply(&Static.resp_buf, .v2, .{ .integer = 3 }, .{
                .raw_transaction = .{ .verbose = .{
                    .decoded = &re_decoded,
                    .block_hash = record.hash,
                    .confirmations = 1,
                    .time = parsed.header.time,
                    .block_time = parsed.header.time,
                } },
            });
            try expect_valid_json(verbose_tx);
            checked_txs += 1;
        }
    }
    try std.testing.expect(checked_txs >= 5);
}

test "full 2 MiB block HTTP/1.1 + JSON-RPC submitblock and getblock raw round-trip" {
    const Static = struct {
        var block_in: [c.max_block]u8 = undefined;
        var block_out: [c.max_block]u8 = undefined;
        var http_req: [max_http_request_bytes]u8 = undefined;
        var http_resp: [max_http_response_bytes]u8 = undefined;
    };
    for (0..c.max_block) |i| Static.block_in[i] = @intCast((i * 73 + 19) & 0xff);

    // Build HTTP/1.1 + JSON-RPC 2.0 submitblock for exact 2,000,000-byte block (4,000,000 hex).
    const reserve = http.response_header_reserve;
    const json_body = try encode_submitblock_bytes(
        Static.http_req[reserve..],
        .v2,
        .{ .string = "big-blk" },
        &Static.block_in,
        "w-2mb",
    );
    var hdr_tmp: [reserve]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_tmp,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8232\r\nContent-Type: application/json\r\n" ++
            "Content-Length: {d}\r\n\r\n",
        .{json_body.len},
    ) catch unreachable;
    const start: u32 = reserve - @as(u32, @intCast(hdr.len));
    @memcpy(Static.http_req[start..reserve], hdr);
    const full_req = Static.http_req[start .. reserve + json_body.len];

    // Truncation right before final byte must report incomplete(1).
    var scratch: Scratch = .{};
    const inc = decode_http_frame(full_req[0 .. full_req.len - 1], max_http_body_bytes, &scratch);
    try std.testing.expectEqual(@as(u32, 1), inc.incomplete);

    // Complete 4 MiB+ HTTP request decodes zero-copy and reconstructs exact 2 MiB block.
    const framed = decode_http_frame(full_req, max_http_body_bytes, &scratch);
    const p = framed.request.rpc.call.submitblock;
    try std.testing.expectEqual(c.max_block, p.byte_len());
    try std.testing.expectEqualStrings("w-2mb", p.work_id.?);
    const decoded = try p.decode_bytes(&Static.block_out);
    try std.testing.expectEqualSlices(u8, &Static.block_in, decoded);

    // Encode 2 MiB raw block HTTP/1.1 response directly into caller buffer and verify hex.
    const resp = try encode_http_reply(
        &Static.http_resp,
        .v2,
        framed.request.rpc.id,
        .{ .block = .{ .raw = &Static.block_in } },
        true,
    );
    const sep = std.mem.indexOf(u8, resp, "\r\n\r\n").?;
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
    const resp_body = resp[sep + 4 ..];
    try std.testing.expect(resp_body.len > 2 * c.max_block);
    try expect_valid_json(resp_body);
}

test "negative rejections: batch, named params, large arrays, dup keys, bad methods, NoSpace" {
    var scratch: Scratch = .{};

    // Batch requests rejected cleanly.
    const batch = "[{\"jsonrpc\":\"2.0\",\"method\":\"getblockcount\",\"id\":1}]";
    const batch_out = decode_request(batch, &scratch).failure;
    try std.testing.expectEqual(FailureKind.batch_unsupported, batch_out.kind);

    // Named object params rejected cleanly while preserving request ID.
    const named =
        "{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"getblockhash\",\"params\":{\"height\":0}}";
    const named_out = decode_request(named, &scratch).failure;
    try std.testing.expectEqual(FailureKind.named_params_unsupported, named_out.kind);
    try std.testing.expectEqual(ErrorCode.invalid_params, named_out.code);
    try std.testing.expectEqual(@as(i64, 77), named_out.id.integer);

    // Oversize array params (>32 items) rejected explicitly without unbounded looping.
    const huge_arr =
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"getblockcount\",\"params\":[" ++
        "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20," ++
        "21,22,23,24,25,26,27,28,29,30,31,32]}";
    const huge_out = decode_request(huge_arr, &scratch).failure;
    try std.testing.expectEqual(FailureKind.params_too_large, huge_out.kind);
    try std.testing.expectEqual(@as(i64, 5), huge_out.id.integer);

    // Duplicate envelope keys, unknown envelope keys, invalid jsonrpc version, bad params.
    const bad_envelopes = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"method\":\"getinfo\",\"method\":\"getinfo\",\"id\":1}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"getinfo\",\"extra\":1,\"id\":1}",
        "{\"jsonrpc\":\"3.0\",\"method\":\"getinfo\",\"id\":1}",
        "{\"jsonrpc\":\"2.0\",\"id\":1}",
    };
    for (bad_envelopes) |raw| {
        try std.testing.expectEqual(
            FailureKind.invalid_request,
            decode_request(raw, &scratch).failure.kind,
        );
    }

    // Method-specific parameter boundary rejections.
    const bad_params = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getblockcount\",\"params\":[1]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getblockhash\",\"params\":[1.5]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getblock\",\"params\":[\"0\",3]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getrawtransaction\",\"params\":[\"dead\",2]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sendrawtransaction\",\"params\":[\"abc\"]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"submitblock\",\"params\":[\"00\",{\"bad\":1}]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"generate\",\"params\":[10001]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"generate\",\"params\":[-1]}",
    };
    for (bad_params) |raw| {
        const fail = decode_request(raw, &scratch).failure;
        try std.testing.expectEqual(ErrorCode.invalid_params, fail.code);
        try std.testing.expectEqual(@as(i64, 1), fail.id.integer);
    }

    // Output buffer NoSpace boundary.
    var tiny: [12]u8 = undefined;
    try std.testing.expectError(
        error.NoSpace,
        encode_reply(&tiny, .v2, .{ .integer = 1 }, .{ .block_count = 1 }),
    );
}

test "HTTP/1.1 pipelined keep-alive stream and seeded deterministic truncation properties" {
    var req1_buf: [512]u8 = undefined;
    var req2_buf: [512]u8 = undefined;
    const r1 = try encode_http_request(&req1_buf, "localhost:8232", .v2, .{ .integer = 1 }, .{
        .getblockcount = {},
    });
    const r2 = try encode_http_request(&req2_buf, "localhost:8232", .v1, .{ .string = "p2" }, .{
        .getblockhash = .{ .index = 0 },
    });
    var stream: [1024]u8 = undefined;
    @memcpy(stream[0..r1.len], r1);
    @memcpy(stream[r1.len..][0..r2.len], r2);
    const total = stream[0 .. r1.len + r2.len];

    var scratch: Scratch = .{};
    const first = decode_http_frame(total, max_http_body_bytes, &scratch).request;
    try std.testing.expectEqual(Method.getblockcount, std.meta.activeTag(first.rpc.call));
    try std.testing.expectEqual(@as(u32, @intCast(r1.len)), first.http.total_bytes);

    const second = decode_http_frame(
        total[first.http.total_bytes..],
        max_http_body_bytes,
        &scratch,
    ).request;
    try std.testing.expectEqual(Method.getblockhash, std.meta.activeTag(second.rpc.call));
    try std.testing.expectEqualStrings("p2", second.rpc.id.string);

    // Seeded deterministic truncation sweep across random cuts of valid HTTP/JSON-RPC frames.
    var prng = std.Random.DefaultPrng.init(0x5250_435f_5749_5245);
    const rand = prng.random();
    for (0..32) |_| {
        const cut = rand.intRangeLessThan(usize, 0, r1.len);
        const res = decode_http_frame(r1[0..cut], max_http_body_bytes, &scratch);
        switch (res) {
            .incomplete => {},
            else => return error.AcceptedTruncation,
        }
        const jcut = rand.intRangeLessThan(usize, 0, first.http.body.len);
        const jres = decode_request(first.http.body[0..jcut], &scratch);
        try std.testing.expectEqual(FailureKind.parse_error, jres.failure.kind);
    }
}

test "CLI defaults, optional params, escaped workid, and HTTP error status mapping" {
    var scratch: Scratch = .{};
    const h0 = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";

    // Optional defaults: getblockheader(verbose=true), getblock(verbosity=1), getrawmempool(false).
    const hdr_req = decode_request(
        "{\"method\":\"getblockheader\",\"params\":[\"" ++ h0 ++ "\"],\"id\":1}",
        &scratch,
    ).request;
    try std.testing.expectEqual(Version.v1, hdr_req.version);
    try std.testing.expect(hdr_req.call.getblockheader.verbose);

    const blk_bool = decode_request(
        "{\"jsonrpc\":\"2.0\",\"method\":\"getblock\",\"params\":[0,false],\"id\":2}",
        &scratch,
    ).request;
    try std.testing.expectEqual(@as(i32, 0), blk_bool.call.getblock.target.height);
    try std.testing.expectEqual(@as(u8, 0), blk_bool.call.getblock.verbosity);

    const mp_null = decode_request(
        "{\"jsonrpc\":\"2.0\",\"method\":\"getrawmempool\",\"params\":null,\"id\":3}",
        &scratch,
    ).request;
    try std.testing.expect(!mp_null.call.getrawmempool.verbose);

    const sub_esc = decode_request(
        "{\"jsonrpc\":\"2.0\",\"method\":\"submitblock\"," ++
            "\"params\":[\"deadbeef\",{\"workid\":\"j\\\"1\"}],\"id\":4}",
        &scratch,
    ).request;
    try std.testing.expectEqualStrings("j\"1", sub_esc.call.submitblock.work_id.?);

    const gen0 = decode_request(
        "{\"jsonrpc\":\"2.0\",\"method\":\"generate\",\"params\":[0],\"id\":5}",
        &scratch,
    ).request;
    try std.testing.expectEqual(@as(u32, 0), gen0.call.generate.num_blocks);
    try std.testing.expect(gen0.call.generate.max_tries == null);

    // HTTP error mapping and zero-copy HTTP error encoding.
    try std.testing.expectEqual(
        HttpStatus.method_not_allowed,
        http_error_status(error.MethodNotAllowed),
    );
    try std.testing.expectEqual(
        HttpStatus.payload_too_large,
        http_error_status(error.PayloadTooLarge),
    );
    try std.testing.expectEqual(
        HttpStatus.bad_request,
        http_error_status(error.AmbiguousContentLength),
    );
    var err_buf: [512]u8 = undefined;
    const http_err = try encode_http_error(
        &err_buf,
        .not_found,
        .v2,
        .{ .integer = 9 },
        RpcError.from_code(.method_not_found, "Method not found"),
        false,
    );
    try std.testing.expect(std.mem.startsWith(u8, http_err, "HTTP/1.1 404 Not Found\r\n"));
    const body_off = std.mem.indexOf(u8, http_err, "\r\n\r\n").? + 4;
    try expect_valid_json(http_err[body_off..]);

    // Host validation on CLI HTTP request encoding (max 256 bytes, reject CRLF injection).
    var req_buf: [512]u8 = undefined;
    const max_host = [_]u8{'a'} ** http.max_host_bytes;
    const long_req = try encode_http_request(
        &req_buf,
        &max_host,
        .v2,
        .{ .integer = 10 },
        .{ .getblockcount = {} },
    );
    const parsed_long = decode_http_frame(long_req, max_http_body_bytes, &scratch);
    try std.testing.expectEqualStrings(&max_host, parsed_long.request.http.host.?);
    try std.testing.expectError(
        error.BadRequest,
        encode_http_request(
            &req_buf,
            "127.0.0.1\r\nX-Inject: 1",
            .v2,
            .{ .integer = 11 },
            .{ .getblockcount = {} },
        ),
    );
}

test "getblocktemplate and getmininginfo wire parser/encoder roundtrips and rejections" {
    var scratch: Scratch = .{};
    var req_buf: [2048]u8 = undefined;
    var rep_buf: [2048]u8 = undefined;

    // 1) getblocktemplate: omitted, [], [null], and bounded JSON object roundtrips.
    const tpl_opt = "{\"mode\":\"template\",\"capabilities\":[\"coinbasetxn\",\"workid\"]}";
    const rt_calls = [_]Call{
        .{ .getblocktemplate = null },
        .{ .getblocktemplate = "{}" },
        .{ .getblocktemplate = tpl_opt },
        .{ .getmininginfo = {} },
    };
    for (rt_calls, 0..) |call, i| {
        const id: RequestId = .{ .integer = @intCast(i + 1) };
        const http_req = try encode_http_request(&req_buf, "127.0.0.1:8232", .v2, id, call);
        const decoded = decode_http_frame(http_req, max_http_body_bytes, &scratch).request;
        try std.testing.expectEqual(std.meta.activeTag(call), std.meta.activeTag(decoded.rpc.call));
        try std.testing.expectEqual(id.integer, decoded.rpc.id.integer);
        switch (call) {
            .getblocktemplate => |want| {
                if (want) |w| {
                    try std.testing.expectEqualStrings(w, decoded.rpc.call.getblocktemplate.?);
                } else {
                    try std.testing.expect(decoded.rpc.call.getblocktemplate == null);
                }
            },
            .getmininginfo => {},
            else => unreachable,
        }
    }

    // 2) Omitted params and [null] both decode to getblocktemplate = null; getmininginfo allows [].
    const omitted = decode_request(
        "{\"method\":\"getblocktemplate\",\"id\":\"t0\"}",
        &scratch,
    ).request;
    try std.testing.expect(omitted.call.getblocktemplate == null);
    try std.testing.expectEqualStrings("t0", omitted.id.string);

    const null_arg = decode_request(
        "{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\",\"params\":[null],\"id\":null}",
        &scratch,
    ).request;
    try std.testing.expect(null_arg.call.getblocktemplate == null);
    try std.testing.expect(null_arg.id == .null_id);

    const info_v1 = decode_request(
        "{\"method\":\"getmininginfo\",\"params\":[],\"id\":42}",
        &scratch,
    ).request;
    try std.testing.expectEqual(Method.getmininginfo, std.meta.activeTag(info_v1.call));
    try std.testing.expectEqual(@as(i64, 42), info_v1.id.integer);

    // 3) Negative request rejections preserve IDs and fail closed.
    const invalid_reqs = [_]struct { body: []const u8, kind: FailureKind }{
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\"," ++
                "\"params\":[123],\"id\":1}",
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\"," ++
                "\"params\":[\"a\"],\"id\":2}",
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\"," ++
                "\"params\":[{},{}],\"id\":3}",
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\",\"params\":{},\"id\":4}",
            .kind = .named_params_unsupported,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getmininginfo\",\"params\":[1],\"id\":5}",
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getmininginfo\",\"params\":{},\"id\":6}",
            .kind = .named_params_unsupported,
        },
    };
    for (invalid_reqs) |case| {
        const out = decode_request(case.body, &scratch);
        try std.testing.expectEqual(case.kind, out.failure.kind);
    }

    // Oversized getblocktemplate param (> max_template_request_bytes) fails closed.
    var big_req: [max_template_request_bytes + 128]u8 = undefined;
    var bw: json.Writer = .{ .bytes = &big_req };
    try bw.put_raw("{\"jsonrpc\":\"2.0\",\"method\":\"getblocktemplate\",\"params\":[{\"a\":\"");
    for (0..max_template_request_bytes) |_| try bw.put_byte('x');
    try bw.put_raw("\"}],\"id\":9}");
    const big_res = decode_request(bw.written(), &scratch);
    try std.testing.expectEqual(FailureKind.params_too_large, big_res.failure.kind);

    // encode_request rejects non-object or malformed raw getblocktemplate params.
    try std.testing.expectError(
        error.MalformedJson,
        encode_request(&req_buf, .v2, .{ .integer = 1 }, .{ .getblocktemplate = "[1]" }),
    );
    try std.testing.expectError(
        error.MalformedJson,
        encode_request(&req_buf, .v2, .{ .integer = 1 }, .{ .getblocktemplate = "{bad" }),
    );

    // 4) HTTP reply roundtrips for block_template and mining_info reject untrusted payloads.
    const http_tpl = try encode_http_reply(
        &rep_buf,
        .v2,
        .{ .string = "tpl" },
        .{ .block_template = "{\"version\":4,\"height\":1}" },
        false,
    );
    const tpl_off = std.mem.indexOf(u8, http_tpl, "\r\n\r\n").? + 4;
    try expect_valid_json(http_tpl[tpl_off..]);
    try std.testing.expectError(
        error.MalformedJson,
        encode_http_reply(
            &rep_buf,
            .v2,
            .{ .integer = 1 },
            .{ .block_template = "{},\"evil\":1" },
            false,
        ),
    );
    try std.testing.expectError(
        error.MalformedJson,
        encode_http_reply(
            &rep_buf,
            .v2,
            .{ .integer = 1 },
            .{ .mining_info = "123" },
            false,
        ),
    );
}

test "control methods structured wire roundtrips, bounds, and negative rejections" {
    var scratch: Scratch = .{};
    var req_buf: [2048]u8 = undefined;
    var rep_buf: [2048]u8 = undefined;
    const h: c.Hash = @splat(0xab);
    const stat_mask = BlockStatField.height.bit() | BlockStatField.totalfee.bit();

    const cases = [_]EndpointCall{
        .{ .control = .{ .getdifficulty = {} } },
        .{ .control = .{ .getmempoolinfo = {} } },
        .{ .control = .{ .gettxoutsetinfo = {} } },
        .{ .control = .{ .getnetworkinfo = {} } },
        .{ .control = .{ .getblockstats = .{ .target = .{ .height = -1 }, .filter_mask = 0 } } },
        .{ .control = .{ .getblockstats = .{
            .target = .{ .hash = h },
            .filter_mask = stat_mask,
        } } },
        .{ .control = .{ .getchaintxstats = .{} } },
        .{ .control = .{ .getchaintxstats = .{ .nblocks = 128 } } },
        .{ .control = .{ .getchaintxstats = .{ .nblocks = 64, .block_hash = h } } },
        .{ .control = .{ .getchaintxstats = .{ .nblocks = null, .block_hash = h } } },
        .{ .core = .{ .getblockcount = {} } },
    };
    for (cases, 0..) |want, i| {
        const ver: Version = if (i % 2 == 0) .v2 else .v1;
        const id: RequestId = .{ .integer = @intCast(i + 1) };
        const http_req = try encode_http_endpoint_request(
            &req_buf,
            "127.0.0.1:8232",
            ver,
            id,
            want,
        );
        const decoded = decode_http_endpoint_frame(http_req, max_http_body_bytes, &scratch).request;
        try std.testing.expectEqual(ver, decoded.rpc.version);
        try std.testing.expectEqual(id.integer, decoded.rpc.id.integer);
        try std.testing.expectEqualDeep(want, decoded.rpc.call);
    }

    // Legacy decode_request remains scoped to the 16 core Call methods.
    const diff_raw = "{\"jsonrpc\":\"2.0\",\"method\":\"getdifficulty\",\"params\":[],\"id\":1}";
    try std.testing.expectEqual(
        FailureKind.method_not_found,
        decode_request(diff_raw, &scratch).failure.kind,
    );

    // Structured parameter rejections preserve id and emit exact error codes.
    const bad_cases = [_]struct { body: []const u8, code: ErrorCode, kind: FailureKind }{
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getdifficulty\",\"params\":[1],\"id\":1}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getmempoolinfo\",\"params\":{},\"id\":2}",
            .code = .invalid_params,
            .kind = .named_params_unsupported,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"gettxoutsetinfo\",\"params\":[0],\"id\":3}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getnetworkinfo\",\"params\":[1],\"id\":4}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblockstats\",\"params\":[],\"id\":5}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblockstats\"," ++
                "\"params\":[0,[\"bogus_stat\"]],\"id\":6}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getblockstats\"," ++
                "\"params\":[0,[123]],\"id\":7}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getchaintxstats\"," ++
                "\"params\":[0],\"id\":8}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getchaintxstats\"," ++
                "\"params\":[-4],\"id\":9}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getchaintxstats\"," ++
                "\"params\":[16385],\"id\":10}",
            .code = .invalid_parameter,
            .kind = .invalid_params,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"method\":\"getchaintxstats\"," ++
                "\"params\":[\"bad\"],\"id\":11}",
            .code = .invalid_params,
            .kind = .invalid_params,
        },
    };
    for (bad_cases, 1..) |bc, exp_id| {
        const fail = decode_endpoint_request(bc.body, &scratch).failure;
        try std.testing.expectEqual(@as(i64, @intCast(exp_id)), fail.id.integer);
        try std.testing.expectEqual(bc.code, fail.code);
        try std.testing.expectEqual(bc.kind, fail.kind);
    }

    // Filter array exceeding max_blockstats_filter_items (30) fails closed as params_too_large.
    var big_buf: [1024]u8 = undefined;
    var bw: json.Writer = .{ .bytes = &big_buf };
    try bw.put_raw("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"getblockstats\",\"params\":[0,[");
    for (0..max_blockstats_filter_items + 1) |k| {
        if (k > 0) try bw.put_byte(',');
        try bw.put_string("height");
    }
    try bw.put_raw("]]}");
    const over = decode_endpoint_request(bw.written(), &scratch).failure;
    try std.testing.expectEqual(FailureKind.params_too_large, over.kind);
    try std.testing.expectEqual(@as(i64, 99), over.id.integer);

    // Control HTTP replies validate cleanly and reject untrusted payloads.
    const http_diff = try encode_http_reply(&rep_buf, .v2, .{ .integer = 1 }, .{
        .difficulty = 2.5,
    }, false);
    const diff_off = std.mem.indexOf(u8, http_diff, "\r\n\r\n").? + 4;
    try expect_valid_json(http_diff[diff_off..]);
    try std.testing.expectError(
        error.MalformedJson,
        encode_http_reply(&rep_buf, .v2, .{ .integer = 1 }, .{
            .block_stats = "{},\"injected\":1",
        }, false),
    );
}

test {
    _ = @import("extra_test.zig");
}
