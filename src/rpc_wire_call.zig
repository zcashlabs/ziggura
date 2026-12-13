//! Typed Zcash RPC methods, positional parameter decoders, and CLI-compatible request encoders.
//!
//! Covers all 14 supported Zcash CLI / node RPC methods with zero heap allocation and zero
//! recursion. Large hex payloads (`sendrawtransaction`, `submitblock`) are validated in-place
//! as zero-copy slices and decoded on demand into caller-supplied buffers up to `codec.max_block`.
//!
//! Provenance:
//! - Method names, positional parameter positions, and defaults: zcashd RPC reference
//!   (MIT License) and Zebra / Zakura RPC specifications (MIT OR Apache-2.0).
//! - BIP 22 `submitblock` optional `workid` parameter object: Bitcoin BIP 22.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const json = @import("rpc_wire_json.zig");
const enc = @import("rpc_wire_encode.zig");

pub const max_params: u32 = 4;
pub const max_work_id_bytes: u32 = 128;
pub const max_submit_params_bytes: u32 = 256;
pub const max_template_request_bytes: u32 = 4_096;
pub const max_generate_blocks: u32 = 10_000;

comptime {
    assert(max_params >= 3);
    assert(max_work_id_bytes >= 64);
    assert(max_submit_params_bytes >= max_work_id_bytes + 16);
    assert(max_template_request_bytes <= json.max_json_bytes);
}

pub const ParamError = error{
    InvalidParams,
    ParamsTooLarge,
    NamedParamsUnsupported,
};

pub const Method = enum(u8) {
    getblockcount,
    getbestblockhash,
    getblockhash,
    getblockheader,
    getblock,
    getblockchaininfo,
    getrawtransaction,
    getrawmempool,
    getinfo,
    z_gettreestate,
    getpeerinfo,
    sendrawtransaction,
    submitblock,
    generate,
    getblocktemplate,
    getmininginfo,

    pub fn name(self: Method) []const u8 {
        comptime assert(std.meta.fields(Method).len == 16);
        const result = @tagName(self);
        assert(result.len >= 7);
        return result;
    }

    pub fn parse(text: []const u8) ?Method {
        comptime assert(std.meta.fields(Method).len == 16);
        if (text.len < 7 or text.len > 18) return null;
        inline for (std.meta.fields(Method)) |field| {
            if (std.mem.eql(u8, text, field.name)) {
                const m: Method = @enumFromInt(field.value);
                assert(std.mem.eql(u8, m.name(), text));
                return m;
            }
        }
        return null;
    }
};

pub const BlockRef = union(enum) {
    hash: c.Hash,
    height: i32,
};

pub const GetBlockHashParams = struct {
    index: i32,
};

pub const GetBlockHeaderParams = struct {
    hash: c.Hash,
    verbose: bool = true,
};

pub const GetBlockParams = struct {
    target: BlockRef,
    verbosity: u8 = 1,
};

pub const GetRawTransactionParams = struct {
    txid: c.Hash,
    verbose: bool = false,
    block_hash: ?c.Hash = null,
};

pub const GetRawMempoolParams = struct {
    verbose: bool = false,
};

pub const GetTreeStateParams = struct {
    target: BlockRef,
};

pub const SendRawTransactionParams = struct {
    raw_hex: []const u8,
    allow_high_fees: bool = false,

    pub fn byte_len(self: *const SendRawTransactionParams) u32 {
        assert(self.raw_hex.len % 2 == 0);
        assert(self.raw_hex.len / 2 <= c.max_block);
        return @intCast(self.raw_hex.len / 2);
    }

    pub fn decode_bytes(self: *const SendRawTransactionParams, out: []u8) json.Error![]const u8 {
        assert(self.raw_hex.len % 2 == 0);
        const raw = try json.decode_hex(self.raw_hex, out);
        assert(raw.len == self.byte_len());
        return raw;
    }
};

pub const SubmitBlockParams = struct {
    raw_hex: []const u8,
    work_id: ?[]const u8 = null,

    pub fn byte_len(self: *const SubmitBlockParams) u32 {
        assert(self.raw_hex.len % 2 == 0);
        assert(self.raw_hex.len / 2 <= c.max_block);
        return @intCast(self.raw_hex.len / 2);
    }

    pub fn decode_bytes(self: *const SubmitBlockParams, out: []u8) json.Error![]const u8 {
        assert(self.raw_hex.len % 2 == 0);
        const raw = try json.decode_hex(self.raw_hex, out);
        assert(raw.len == self.byte_len());
        return raw;
    }
};

pub const GenerateParams = struct {
    num_blocks: u32,
    max_tries: ?u32 = null,
};

pub const Call = union(Method) {
    getblockcount: void,
    getbestblockhash: void,
    getblockhash: GetBlockHashParams,
    getblockheader: GetBlockHeaderParams,
    getblock: GetBlockParams,
    getblockchaininfo: void,
    getrawtransaction: GetRawTransactionParams,
    getrawmempool: GetRawMempoolParams,
    getinfo: void,
    z_gettreestate: GetTreeStateParams,
    getpeerinfo: void,
    sendrawtransaction: SendRawTransactionParams,
    submitblock: SubmitBlockParams,
    generate: GenerateParams,
    /// Optional bounded raw JSON object parameter for `getblocktemplate` (validated via
    /// `rpc_template.parse_template_request` at dispatch time to keep `rpc_wire` cycle-free).
    getblocktemplate: ?[]const u8,
    getmininginfo: void,
};

const ArgList = struct {
    items: [max_params]json.Span = undefined,
    count: u32 = 0,
};

pub fn decode_call(
    method: Method,
    params_span: ?json.Span,
    work_id_scratch: []u8,
) ParamError!Call {
    assert(work_id_scratch.len >= max_work_id_bytes);
    const args = try parse_arg_list(params_span);
    assert(args.count <= max_params);
    return switch (method) {
        .getblockcount => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getblockcount = {} };
        },
        .getbestblockhash => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getbestblockhash = {} };
        },
        .getblockchaininfo => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getblockchaininfo = {} };
        },
        .getinfo => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getinfo = {} };
        },
        .getpeerinfo => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getpeerinfo = {} };
        },
        .getblockhash => .{ .getblockhash = try decode_getblockhash(&args) },
        .getblockheader => .{ .getblockheader = try decode_getblockheader(&args) },
        .getblock => .{ .getblock = try decode_getblock(&args) },
        .getrawtransaction => .{ .getrawtransaction = try decode_getrawtransaction(&args) },
        .getrawmempool => .{ .getrawmempool = try decode_getrawmempool(&args) },
        .z_gettreestate => .{ .z_gettreestate = try decode_z_gettreestate(&args) },
        .sendrawtransaction => .{ .sendrawtransaction = try decode_sendrawtransaction(&args) },
        .submitblock => .{ .submitblock = try decode_submitblock(&args, work_id_scratch) },
        .generate => .{ .generate = try decode_generate(&args) },
        .getblocktemplate => .{ .getblocktemplate = try decode_getblocktemplate(&args) },
        .getmininginfo => blk: {
            if (args.count != 0) return error.InvalidParams;
            break :blk .{ .getmininginfo = {} };
        },
    };
}

fn parse_arg_list(params_span: ?json.Span) ParamError!ArgList {
    const span = params_span orelse return .{};
    if (span.kind == .null_val) return .{};
    if (span.kind == .object) return error.NamedParamsUnsupported;
    if (span.kind != .array) return error.InvalidParams;
    var sc = json.Scanner.init(span.raw) catch return error.ParamsTooLarge;
    sc.expect_byte('[') catch return error.InvalidParams;
    sc.skip_ws();
    var out: ArgList = .{};
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        assert(out.count == 0);
        return out;
    }
    for (0..max_params + 1) |_| {
        if (out.count >= max_params) return error.ParamsTooLarge;
        out.items[out.count] = sc.scan_value() catch |err| {
            return if (err == error.LimitExceeded or err == error.NestingTooDeep)
                error.ParamsTooLarge
            else
                error.InvalidParams;
        };
        out.count += 1;
        sc.skip_ws();
        const next = sc.peek() orelse return error.InvalidParams;
        if (next == ']') {
            sc.pos += 1;
            break;
        }
        sc.expect_byte(',') catch return error.InvalidParams;
    }
    sc.expect_eof() catch return error.InvalidParams;
    assert(out.count >= 1);
    assert(out.count <= max_params);
    return out;
}

fn decode_getblockhash(args: *const ArgList) ParamError!GetBlockHashParams {
    assert(args.count <= max_params);
    if (args.count != 1) return error.InvalidParams;
    if (args.items[0].kind != .number) return error.InvalidParams;
    const idx = json.parse_i32(args.items[0].raw) catch return error.InvalidParams;
    assert(args.count == 1);
    return .{ .index = idx };
}

fn decode_getblockheader(args: *const ArgList) ParamError!GetBlockHeaderParams {
    assert(args.count <= max_params);
    if (args.count < 1 or args.count > 2) return error.InvalidParams;
    const hash = try parse_hash_arg(args.items[0]);
    var verbose: bool = true;
    if (args.count == 2 and args.items[1].kind != .null_val) {
        if (args.items[1].kind != .bool_val) return error.InvalidParams;
        verbose = json.parse_bool(args.items[1].raw) catch return error.InvalidParams;
    }
    assert(args.count >= 1);
    return .{ .hash = hash, .verbose = verbose };
}

fn decode_getblock(args: *const ArgList) ParamError!GetBlockParams {
    assert(args.count <= max_params);
    if (args.count < 1 or args.count > 2) return error.InvalidParams;
    const target = try parse_block_ref(args.items[0]);
    var verbosity: u8 = 1;
    if (args.count == 2 and args.items[1].kind != .null_val) {
        verbosity = try parse_block_verbosity(args.items[1]);
    }
    assert(verbosity <= 2);
    return .{ .target = target, .verbosity = verbosity };
}

fn parse_block_verbosity(span: json.Span) ParamError!u8 {
    const val: u8 = switch (span.kind) {
        .bool_val => blk: {
            const b = json.parse_bool(span.raw) catch return error.InvalidParams;
            break :blk if (b) 1 else 0;
        },
        .number => blk: {
            const n = json.parse_u32(span.raw) catch return error.InvalidParams;
            if (n > 2) return error.InvalidParams;
            break :blk @intCast(n);
        },
        else => return error.InvalidParams,
    };
    assert(val <= 2);
    assert(span.raw.len >= 1);
    return val;
}

fn decode_getrawtransaction(args: *const ArgList) ParamError!GetRawTransactionParams {
    assert(args.count <= max_params);
    if (args.count < 1 or args.count > 3) return error.InvalidParams;
    const txid = try parse_hash_arg(args.items[0]);
    var verbose: bool = false;
    if (args.count >= 2 and args.items[1].kind != .null_val) {
        verbose = try parse_bool_or_bit(args.items[1]);
    }
    var block_hash: ?c.Hash = null;
    if (args.count == 3 and args.items[2].kind != .null_val) {
        block_hash = try parse_hash_arg(args.items[2]);
    }
    assert(args.count >= 1);
    return .{ .txid = txid, .verbose = verbose, .block_hash = block_hash };
}

fn decode_getrawmempool(args: *const ArgList) ParamError!GetRawMempoolParams {
    assert(args.count <= max_params);
    if (args.count > 1) return error.InvalidParams;
    var verbose: bool = false;
    if (args.count == 1 and args.items[0].kind != .null_val) {
        verbose = try parse_bool_or_bit(args.items[0]);
    }
    assert(args.count <= 1);
    return .{ .verbose = verbose };
}

fn decode_z_gettreestate(args: *const ArgList) ParamError!GetTreeStateParams {
    assert(args.count <= max_params);
    if (args.count != 1) return error.InvalidParams;
    const target = try parse_block_ref(args.items[0]);
    assert(args.count == 1);
    return .{ .target = target };
}

fn decode_sendrawtransaction(args: *const ArgList) ParamError!SendRawTransactionParams {
    assert(args.count <= max_params);
    if (args.count < 1 or args.count > 2) return error.InvalidParams;
    const raw_hex = try parse_raw_hex_arg(args.items[0]);
    var allow_high_fees: bool = false;
    if (args.count == 2 and args.items[1].kind != .null_val) {
        if (args.items[1].kind != .bool_val) return error.InvalidParams;
        allow_high_fees = json.parse_bool(args.items[1].raw) catch return error.InvalidParams;
    }
    assert(raw_hex.len % 2 == 0);
    return .{ .raw_hex = raw_hex, .allow_high_fees = allow_high_fees };
}

fn decode_submitblock(
    args: *const ArgList,
    work_id_scratch: []u8,
) ParamError!SubmitBlockParams {
    assert(args.count <= max_params);
    assert(work_id_scratch.len >= max_work_id_bytes);
    if (args.count < 1 or args.count > 2) return error.InvalidParams;
    const raw_hex = try parse_raw_hex_arg(args.items[0]);
    var work_id: ?[]const u8 = null;
    if (args.count == 2 and args.items[1].kind != .null_val) {
        work_id = try parse_submit_options(args.items[1], work_id_scratch);
    }
    return .{ .raw_hex = raw_hex, .work_id = work_id };
}

fn parse_submit_options(span: json.Span, out: []u8) ParamError!?[]const u8 {
    assert(out.len >= max_work_id_bytes);
    if (span.kind != .object) return error.InvalidParams;
    if (span.raw.len > max_submit_params_bytes) return error.ParamsTooLarge;
    var sc = json.Scanner.init(span.raw) catch return error.ParamsTooLarge;
    sc.expect_byte('{') catch return error.InvalidParams;
    sc.skip_ws();
    if (sc.peek() == '}') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        return null;
    }
    var work_id: ?[]const u8 = null;
    var seen_work_id: bool = false;
    for (0..4) |_| {
        const key_raw = sc.scan_string() catch return error.InvalidParams;
        var key_buf: [32]u8 = undefined;
        const key = json.unescape_string(key_raw, &key_buf) catch return error.InvalidParams;
        sc.skip_ws();
        sc.expect_byte(':') catch return error.InvalidParams;
        const val = sc.scan_value() catch return error.InvalidParams;
        if (std.mem.eql(u8, key, "workid")) {
            if (seen_work_id) return error.InvalidParams;
            seen_work_id = true;
            if (val.kind != .string) return error.InvalidParams;
            work_id = json.unescape_string(val.raw, out[0..max_work_id_bytes]) catch
                return error.ParamsTooLarge;
        } else {
            return error.InvalidParams;
        }
        sc.skip_ws();
        const next = sc.peek() orelse return error.InvalidParams;
        if (next == '}') {
            sc.pos += 1;
            break;
        }
        sc.expect_byte(',') catch return error.InvalidParams;
    } else return error.ParamsTooLarge;
    sc.expect_eof() catch return error.InvalidParams;
    assert(seen_work_id == (work_id != null));
    assert(sc.pos == span.raw.len);
    return work_id;
}

fn decode_generate(args: *const ArgList) ParamError!GenerateParams {
    assert(args.count <= max_params);
    if (args.count < 1 or args.count > 2) return error.InvalidParams;
    if (args.items[0].kind != .number) return error.InvalidParams;
    const num_blocks = json.parse_u32(args.items[0].raw) catch return error.InvalidParams;
    if (num_blocks > max_generate_blocks) return error.ParamsTooLarge;
    var max_tries: ?u32 = null;
    if (args.count == 2 and args.items[1].kind != .null_val) {
        if (args.items[1].kind != .number) return error.InvalidParams;
        max_tries = json.parse_u32(args.items[1].raw) catch return error.InvalidParams;
    }
    assert(num_blocks <= max_generate_blocks);
    return .{ .num_blocks = num_blocks, .max_tries = max_tries };
}

fn decode_getblocktemplate(args: *const ArgList) ParamError!?[]const u8 {
    assert(args.count <= max_params);
    if (args.count == 0) return null;
    if (args.count > 1) return error.InvalidParams;
    const span = args.items[0];
    if (span.kind == .null_val) return null;
    if (span.kind != .object) return error.InvalidParams;
    if (span.raw.len > max_template_request_bytes) return error.ParamsTooLarge;
    assert(span.raw.len >= 2);
    assert(span.raw[0] == '{');
    return span.raw;
}

fn parse_hash_arg(span: json.Span) ParamError!c.Hash {
    if (span.kind != .string) return error.InvalidParams;
    if (json.string_has_escape(span.raw)) return error.InvalidParams;
    const inner = json.string_inner(span.raw);
    const hash = json.decode_display_hash(inner) catch return error.InvalidParams;
    assert(inner.len == 64);
    assert(hash.len == 32);
    return hash;
}

fn parse_block_ref(span: json.Span) ParamError!BlockRef {
    if (span.kind == .number) {
        const h = json.parse_i32(span.raw) catch return error.InvalidParams;
        assert(span.raw.len >= 1);
        return .{ .height = h };
    }
    if (span.kind != .string) return error.InvalidParams;
    if (json.string_has_escape(span.raw)) return error.InvalidParams;
    const inner = json.string_inner(span.raw);
    if (inner.len == 64) {
        const hash = json.decode_display_hash(inner) catch return error.InvalidParams;
        assert(hash.len == 32);
        return .{ .hash = hash };
    }
    const h = json.parse_i32(inner) catch return error.InvalidParams;
    assert(inner.len <= 11);
    return .{ .height = h };
}

fn parse_bool_or_bit(span: json.Span) ParamError!bool {
    const result: bool = switch (span.kind) {
        .bool_val => json.parse_bool(span.raw) catch return error.InvalidParams,
        .number => blk: {
            const n = json.parse_u32(span.raw) catch return error.InvalidParams;
            if (n > 1) return error.InvalidParams;
            break :blk n == 1;
        },
        else => return error.InvalidParams,
    };
    assert(span.raw.len >= 1);
    assert(span.kind == .bool_val or span.kind == .number);
    return result;
}

fn parse_raw_hex_arg(span: json.Span) ParamError![]const u8 {
    if (span.kind != .string) return error.InvalidParams;
    if (json.string_has_escape(span.raw)) return error.InvalidParams;
    const inner = json.string_inner(span.raw);
    const decoded_len = json.validate_hex(inner, c.max_block) catch |err| {
        return if (err == error.LimitExceeded) error.ParamsTooLarge else error.InvalidParams;
    };
    assert(decoded_len >= 1);
    assert(decoded_len <= c.max_block);
    return inner;
}

/// Encodes a `sendrawtransaction` request directly from raw binary transaction bytes into `out`.
pub fn encode_sendrawtransaction_bytes(
    out: []u8,
    version: enc.Version,
    id: enc.RequestId,
    raw_tx: []const u8,
    allow_high_fees: bool,
) json.Error![]const u8 {
    if (raw_tx.len == 0 or raw_tx.len > c.max_block) return error.LimitExceeded;
    var w: json.Writer = .{ .bytes = out };
    try write_request_prefix(&w, version, id, .sendrawtransaction);
    try w.put_byte('[');
    try w.put_hex_string(raw_tx);
    try w.put_byte(',');
    try w.put_bool(allow_high_fees);
    try w.put_raw("]}");
    assert(w.pos >= raw_tx.len * 2 + 20);
    assert(w.pos <= out.len);
    return w.written();
}

/// Encodes a `submitblock` request directly from raw binary block bytes (up to 2 MiB) into `out`.
pub fn encode_submitblock_bytes(
    out: []u8,
    version: enc.Version,
    id: enc.RequestId,
    raw_block: []const u8,
    work_id: ?[]const u8,
) json.Error![]const u8 {
    if (raw_block.len == 0 or raw_block.len > c.max_block) return error.LimitExceeded;
    var w: json.Writer = .{ .bytes = out };
    try write_request_prefix(&w, version, id, .submitblock);
    try w.put_byte('[');
    try w.put_hex_string(raw_block);
    if (work_id) |wid| {
        if (wid.len > max_work_id_bytes) return error.LimitExceeded;
        try w.put_raw(",{\"workid\":");
        try w.put_string(wid);
        try w.put_byte('}');
    }
    try w.put_raw("]}");
    assert(w.pos >= raw_block.len * 2 + 20);
    assert(w.pos <= out.len);
    return w.written();
}

fn write_request_prefix(
    w: *json.Writer,
    version: enc.Version,
    id: enc.RequestId,
    method: Method,
) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    var first = true;
    if (version == .v2) {
        try w.put_key("jsonrpc", true);
        try w.put_raw("\"2.0\"");
        first = false;
    }
    if (!id.is_notification()) {
        try w.put_key("id", first);
        first = false;
        switch (id) {
            .null_id, .absent => try w.put_null(),
            .integer => |v| try w.put_int(i64, v),
            .string => |s| try w.put_string(s),
        }
    }
    try w.put_key("method", first);
    try w.put_string(method.name());
    try w.put_key("params", false);
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

/// Encodes a typed JSON-RPC 1.0 or 2.0 request (CLI-compatible positional params) into `out`.
pub fn encode_request(
    out: []u8,
    version: enc.Version,
    id: enc.RequestId,
    call: Call,
) json.Error![]const u8 {
    assert(out.len <= std.math.maxInt(u32));
    var w: json.Writer = .{ .bytes = out };
    try write_request_prefix(&w, version, id, std.meta.activeTag(call));
    try write_call_params(&w, call);
    try w.put_byte('}');
    const written = w.written();
    assert(written.len >= 20);
    return written;
}

fn write_call_params(w: *json.Writer, call: Call) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    switch (call) {
        .getblockcount,
        .getbestblockhash,
        .getblockchaininfo,
        .getinfo,
        .getpeerinfo,
        .getmininginfo,
        => {},
        .getblockhash => |p| try w.put_int(i32, p.index),
        .getblockheader => |p| {
            try w.put_hash_display(p.hash);
            try w.put_byte(',');
            try w.put_bool(p.verbose);
        },
        .getblock => |p| {
            try write_block_ref(w, p.target);
            try w.put_byte(',');
            try w.put_int(u8, p.verbosity);
        },
        .getrawtransaction => |p| {
            try w.put_hash_display(p.txid);
            try w.put_byte(',');
            try w.put_int(u8, @intFromBool(p.verbose));
            if (p.block_hash) |bh| {
                try w.put_byte(',');
                try w.put_hash_display(bh);
            }
        },
        .getrawmempool => |p| try w.put_bool(p.verbose),
        .z_gettreestate => |p| try write_block_ref(w, p.target),
        .sendrawtransaction => |p| {
            try w.put_string(p.raw_hex);
            try w.put_byte(',');
            try w.put_bool(p.allow_high_fees);
        },
        .submitblock => |p| {
            try w.put_string(p.raw_hex);
            if (p.work_id) |wid| {
                try w.put_raw(",{\"workid\":");
                try w.put_string(wid);
                try w.put_byte('}');
            }
        },
        .generate => |p| {
            try w.put_int(u32, p.num_blocks);
            if (p.max_tries) |mt| {
                try w.put_byte(',');
                try w.put_int(u32, mt);
            }
        },
        .getblocktemplate => |opt_raw| {
            if (opt_raw) |raw| {
                try write_validated_template_param(w, raw);
            }
        },
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_validated_template_param(w: *json.Writer, raw: []const u8) json.Error!void {
    if (raw.len < 2) return error.MalformedJson;
    if (raw.len > max_template_request_bytes) return error.LimitExceeded;
    var sc = try json.Scanner.init(raw);
    const span = try sc.scan_value();
    try sc.expect_eof();
    if (span.kind != .object or span.raw.len != raw.len) return error.MalformedJson;
    try w.put_raw(raw);
    assert(span.raw[0] == '{');
    assert(span.raw[span.raw.len - 1] == '}');
}

fn write_block_ref(w: *json.Writer, target: BlockRef) json.Error!void {
    const before = w.pos;
    switch (target) {
        .hash => |h| try w.put_hash_display(h),
        .height => |h| {
            try w.put_byte('"');
            try w.put_int(i32, h);
            try w.put_byte('"');
        },
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}
