//! Strict, zero-heap request parameter validator for Zcash `getblocktemplate` and
//! `getmininginfo` RPC calls.
//!
//! Explicitly fails closed on unsupported mining options including `"mode": "proposal"`,
//! `"longpollid"`, `"data"`, custom mining/payout address parameters, unknown keys,
//! duplicate keys, non-object requests, and oversized capability/rule arrays.
//!
//! Provenance and licensing:
//! - `getblocktemplate` BIP 22 / BIP 23 request object schema (`mode`, `capabilities`,
//!   `rules`, `longpollid`, `data`): Bitcoin BIP 22 / BIP 23 and `zcashd`
//!   (`src/rpc/mining.cpp`, MIT License) / Zebra `zebra-rpc` (MIT OR Apache-2.0).
//! - JSON scanning and canonical string unescaping: local `src/rpc_wire_json.zig` (RFC 8259).

const std = @import("std");
const assert = std.debug.assert;
const json = @import("rpc_wire_json.zig");

pub const max_request_bytes: u32 = 4_096;
pub const max_capabilities: u32 = 8;
pub const max_rules: u32 = 8;
pub const max_string_bytes: u32 = 64;

comptime {
    assert(max_request_bytes <= json.max_json_bytes);
    assert(max_capabilities <= json.max_container_items);
    assert(max_rules <= json.max_container_items);
    assert(max_string_bytes >= 32);
}

pub const RequestError = error{
    InvalidRequest,
    UnsupportedMode,
    UnsupportedCapability,
    UnsupportedOption,
    CustomMiningAddressUnsupported,
};

pub const Mode = enum(u8) {
    template,
};

/// Validated `getblocktemplate` request options for regtest / modern-regtest template mode.
pub const TemplateRequest = struct {
    mode: Mode = .template,
    cap_coinbasetxn: bool = false,
    cap_coinbasevalue: bool = false,
    cap_workid: bool = false,
    cap_coinbase_append: bool = false,
    rule_count: u8 = 0,
};

const SeenFields = struct {
    mode: bool = false,
    capabilities: bool = false,
    rules: bool = false,
};

const custom_address_keys = [_][]const u8{
    "mineraddress",
    "miningaddress",
    "miner_address",
    "mining_address",
    "address",
    "payout",
    "payout_address",
    "payoutaddress",
    "coinbaseaddress",
    "coinbase_address",
};

const unsupported_option_keys = [_][]const u8{
    "longpollid",
    "data",
    "workid",
};

/// Returns true iff `key` names a custom mining/payout address parameter that must be rejected.
pub fn is_custom_address_key(key: []const u8) bool {
    assert(key.len <= max_string_bytes);
    for (custom_address_keys) |candidate| {
        if (std.mem.eql(u8, key, candidate)) return true;
    }
    assert(custom_address_keys.len == 10);
    return false;
}

/// Validates a pre-constructed `TemplateRequest` struct before template encoding.
pub fn validate_request(req: *const TemplateRequest) RequestError!void {
    if (req.mode != .template) return error.UnsupportedMode;
    if (req.rule_count > max_rules) return error.InvalidRequest;
    assert(req.mode == .template);
    assert(req.rule_count <= max_rules);
}

/// Parses and validates an optional JSON `template_request` argument for `getblocktemplate`.
/// Accepts `null` (omitted), `"null"`, or a bounded JSON object `{...}` containing only
/// supported template-mode fields. Rejects custom mining address parameters and unsupported modes.
pub fn parse_template_request(raw_json: ?[]const u8) RequestError!TemplateRequest {
    const raw = raw_json orelse return .{};
    if (raw.len == 0 or raw.len > max_request_bytes) return error.InvalidRequest;

    var sc = json.Scanner.init(raw) catch return error.InvalidRequest;
    sc.skip_ws();
    const first = sc.peek() orelse return error.InvalidRequest;
    if (first == 'n') {
        const span = sc.scan_scalar() catch return error.InvalidRequest;
        if (span.kind != .null_val) return error.InvalidRequest;
        sc.expect_eof() catch return error.InvalidRequest;
        assert(std.mem.eql(u8, span.raw, "null"));
        return .{};
    }
    if (first != '{') return error.InvalidRequest;

    sc.pos += 1;
    var req: TemplateRequest = .{};
    var seen: SeenFields = .{};
    try parse_request_fields(&sc, &req, &seen);
    sc.expect_eof() catch return error.InvalidRequest;
    try validate_request(&req);
    assert(sc.pos == raw.len);
    return req;
}

fn parse_request_fields(
    sc: *json.Scanner,
    req: *TemplateRequest,
    seen: *SeenFields,
) RequestError!void {
    assert(sc.pos >= 1);
    sc.skip_ws();
    if (sc.peek() == '}') {
        sc.pos += 1;
        return;
    }
    for (0..json.max_container_items) |i| {
        if (i > 0) {
            sc.skip_ws();
            const sep = sc.peek() orelse return error.InvalidRequest;
            if (sep == '}') {
                sc.pos += 1;
                return;
            }
            sc.expect_byte(',') catch return error.InvalidRequest;
            sc.skip_ws();
        }
        try parse_one_field(sc, req, seen);
    }
    return error.InvalidRequest;
}

fn parse_one_field(
    sc: *json.Scanner,
    req: *TemplateRequest,
    seen: *SeenFields,
) RequestError!void {
    const key_raw = sc.scan_string() catch return error.InvalidRequest;
    var key_buf: [max_string_bytes]u8 = undefined;
    const key = json.unescape_string(key_raw, &key_buf) catch return error.InvalidRequest;
    sc.skip_ws();
    sc.expect_byte(':') catch return error.InvalidRequest;
    sc.skip_ws();

    const val = sc.scan_value() catch return error.InvalidRequest;
    assert(val.raw.len >= 1);
    assert(key.len <= max_string_bytes);
    if (is_custom_address_key(key)) return error.CustomMiningAddressUnsupported;
    for (unsupported_option_keys) |bad| {
        if (std.mem.eql(u8, key, bad)) return error.UnsupportedOption;
    }
    if (std.mem.eql(u8, key, "mode")) {
        if (seen.mode) return error.InvalidRequest;
        seen.mode = true;
        return parse_mode(val, req);
    }
    if (std.mem.eql(u8, key, "capabilities")) {
        if (seen.capabilities) return error.InvalidRequest;
        seen.capabilities = true;
        return parse_capabilities(val, req);
    }
    if (std.mem.eql(u8, key, "rules")) {
        if (seen.rules) return error.InvalidRequest;
        seen.rules = true;
        return parse_rules(val, req);
    }
    return error.UnsupportedOption;
}

fn parse_mode(val: json.Span, req: *TemplateRequest) RequestError!void {
    if (val.kind == .null_val) return;
    if (val.kind != .string) return error.InvalidRequest;
    var buf: [max_string_bytes]u8 = undefined;
    const text = json.unescape_string(val.raw, &buf) catch return error.InvalidRequest;
    if (!std.mem.eql(u8, text, "template")) return error.UnsupportedMode;
    req.mode = .template;
    assert(req.mode == .template);
    assert(text.len == 8);
}

fn parse_capabilities(val: json.Span, req: *TemplateRequest) RequestError!void {
    if (val.kind != .array) return error.InvalidRequest;
    var sc = json.Scanner.init(val.raw) catch return error.InvalidRequest;
    sc.expect_byte('[') catch return error.InvalidRequest;
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidRequest;
        return;
    }
    for (0..max_capabilities) |i| {
        if (i > 0) {
            sc.skip_ws();
            if (sc.peek() == ']') {
                sc.pos += 1;
                sc.expect_eof() catch return error.InvalidRequest;
                return;
            }
            sc.expect_byte(',') catch return error.InvalidRequest;
            sc.skip_ws();
        }
        const item = sc.scan_scalar() catch return error.InvalidRequest;
        if (item.kind != .string) return error.InvalidRequest;
        var buf: [max_string_bytes]u8 = undefined;
        const cap = json.unescape_string(item.raw, &buf) catch return error.InvalidRequest;
        try record_capability(cap, req);
    }
    sc.skip_ws();
    if (sc.peek() != ']') return error.InvalidRequest;
    sc.pos += 1;
    sc.expect_eof() catch return error.InvalidRequest;
    assert(sc.pos == val.raw.len);
}

fn record_capability(cap: []const u8, req: *TemplateRequest) RequestError!void {
    assert(cap.len <= max_string_bytes);
    if (std.mem.eql(u8, cap, "coinbasetxn")) {
        req.cap_coinbasetxn = true;
    } else if (std.mem.eql(u8, cap, "coinbasevalue")) {
        req.cap_coinbasevalue = true;
    } else if (std.mem.eql(u8, cap, "workid")) {
        req.cap_workid = true;
    } else if (std.mem.eql(u8, cap, "coinbase/append")) {
        req.cap_coinbase_append = true;
    } else {
        return error.UnsupportedCapability;
    }
    assert(req.mode == .template);
}

fn parse_rules(val: json.Span, req: *TemplateRequest) RequestError!void {
    if (val.kind != .array) return error.InvalidRequest;
    var sc = json.Scanner.init(val.raw) catch return error.InvalidRequest;
    sc.expect_byte('[') catch return error.InvalidRequest;
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidRequest;
        req.rule_count = 0;
        return;
    }
    var count: u8 = 0;
    for (0..max_rules) |i| {
        if (i > 0) {
            sc.skip_ws();
            if (sc.peek() == ']') {
                sc.pos += 1;
                sc.expect_eof() catch return error.InvalidRequest;
                req.rule_count = count;
                assert(count <= max_rules);
                return;
            }
            sc.expect_byte(',') catch return error.InvalidRequest;
            sc.skip_ws();
        }
        const item = sc.scan_scalar() catch return error.InvalidRequest;
        if (item.kind != .string) return error.InvalidRequest;
        var buf: [max_string_bytes]u8 = undefined;
        const rule = json.unescape_string(item.raw, &buf) catch return error.InvalidRequest;
        if (rule.len == 0) return error.InvalidRequest;
        if (!is_supported_rule(rule)) return error.UnsupportedOption;
        count += 1;
    }
    sc.skip_ws();
    if (sc.peek() != ']') return error.InvalidRequest;
    sc.pos += 1;
    sc.expect_eof() catch return error.InvalidRequest;
    req.rule_count = count;
    assert(req.rule_count <= max_rules);
}

fn is_supported_rule(rule: []const u8) bool {
    assert(rule.len >= 1);
    assert(rule.len <= max_string_bytes);
    const allowed = [_][]const u8{
        "canopy",
        "nu5",
        "nu6",
        "nu6.1",
        "nu6.2",
        "nu6.3",
        "nu7",
        "nu8",
    };
    for (allowed) |name| {
        if (std.mem.eql(u8, rule, name)) return true;
    }
    return false;
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

test "parse_template_request accepts valid template requests and rejects unsupported options" {
    const r0 = try parse_template_request(null);
    try testing.expectEqual(Mode.template, r0.mode);
    try testing.expect(!r0.cap_coinbasetxn);

    const r1 = try parse_template_request("null");
    try testing.expectEqual(Mode.template, r1.mode);

    const r2 = try parse_template_request("{}");
    try testing.expectEqual(Mode.template, r2.mode);

    const r3 = try parse_template_request(
        "{\"mode\":\"template\"," ++
            "\"capabilities\":[\"coinbasetxn\",\"workid\",\"coinbase/append\"]," ++
            "\"rules\":[\"nu7\",\"nu8\"]}",
    );
    try testing.expectEqual(Mode.template, r3.mode);
    try testing.expect(r3.cap_coinbasetxn);
    try testing.expect(r3.cap_workid);
    try testing.expect(r3.cap_coinbase_append);
    try testing.expectEqual(@as(u8, 2), r3.rule_count);

    // Unsupported modes and options fail closed.
    try testing.expectError(
        error.UnsupportedMode,
        parse_template_request("{\"mode\":\"proposal\"}"),
    );
    try testing.expectError(
        error.UnsupportedOption,
        parse_template_request("{\"longpollid\":\"abc\"}"),
    );
    try testing.expectError(
        error.UnsupportedOption,
        parse_template_request("{\"data\":\"00\"}"),
    );
    try testing.expectError(
        error.UnsupportedOption,
        parse_template_request("{\"unknown\":1}"),
    );
    try testing.expectError(
        error.UnsupportedOption,
        parse_template_request("{\"rules\":[\"segwit\"]}"),
    );
    try testing.expectError(
        error.UnsupportedCapability,
        parse_template_request("{\"capabilities\":[\"longpoll\"]}"),
    );

    // Custom mining address fields fail closed with CustomMiningAddressUnsupported.
    const addr_cases = [_][]const u8{
        "{\"mineraddress\":\"tmTest\"}",
        "{\"miningaddress\":\"tmTest\"}",
        "{\"address\":\"tmTest\"}",
        "{\"payout\":\"51\"}",
        "{\"coinbaseaddress\":\"tmTest\"}",
    };
    for (addr_cases) |case| {
        try testing.expectError(
            error.CustomMiningAddressUnsupported,
            parse_template_request(case),
        );
    }

    // Malformed, duplicate-key, empty, and non-object inputs fail closed.
    const bad_cases = [_][]const u8{
        "",
        "[]",
        "123",
        "\"template\"",
        "{\"mode\":\"template\",\"mode\":\"template\"}",
        "{\"mode\":1}",
        "{\"capabilities\":\"coinbasetxn\"}",
        "{\"capabilities\":[1]}",
        "{}",
    };
    for (bad_cases[0 .. bad_cases.len - 1]) |case| {
        try testing.expectError(error.InvalidRequest, parse_template_request(case));
    }
}
