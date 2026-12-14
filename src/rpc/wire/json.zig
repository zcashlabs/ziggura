//! Strict, zero-heap, non-recursive JSON (RFC 8259) scanner, canonical encoder, and hex codec.
//!
//! Bounded iterative parsing prevents stack overflow and CPU amplification from deeply nested
//! or oversized JSON arrays/objects. Hex encoding streams directly into caller buffers so 2 MiB
//! Zcash blocks (4 MiB hex) require no intermediate allocation.
//!
//! Provenance:
//! - JSON syntax, escaping, and UTF-16 surrogate pair rules: RFC 8259 (IETF).
//! - Zcash display-order hash reversal matches `src/common/codec.zig` (Bitcoin Core / zcashd
//!   convention).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;

pub const max_depth: u32 = 8;
pub const max_container_items: u32 = 32;
pub const max_scan_items: u32 = 65_536;
pub const max_number_bytes: u32 = 64;
pub const max_json_bytes: u32 = 2 * c.max_block + 65_536;

comptime {
    assert(max_depth >= 4);
    assert(max_container_items >= 16);
    assert(max_json_bytes >= 2 * c.max_block);
    assert(max_json_bytes <= std.math.maxInt(u32) / 2);
}

pub const Error = error{
    MalformedJson,
    UnexpectedEof,
    TrailingTokens,
    NestingTooDeep,
    InvalidNumber,
    NumberOverflow,
    InvalidString,
    InvalidEscape,
    InvalidUtf8,
    InvalidHex,
    InvalidFloat,
    LimitExceeded,
    NoSpace,
};

pub const ValueKind = enum(u8) {
    null_val,
    bool_val,
    number,
    string,
    array,
    object,
};

pub const Span = struct {
    kind: ValueKind,
    raw: []const u8,
};

const FrameKind = enum(u8) {
    array_start,
    array_after_val,
    object_start,
    object_after_val,
};

const hex_lower = "0123456789abcdef";

const hex_decode_table: [256]u8 = blk: {
    var table: [256]u8 = @splat(0xff);
    for ('0'..'9' + 1) |b| table[b] = @intCast(b - '0');
    for ('a'..'f' + 1) |b| table[b] = @intCast(b - 'a' + 10);
    for ('A'..'F' + 1) |b| table[b] = @intCast(b - 'A' + 10);
    break :blk table;
};

pub const Scanner = struct {
    bytes: []const u8,
    pos: u32 = 0,

    pub fn init(bytes: []const u8) Error!Scanner {
        if (bytes.len > max_json_bytes) return error.LimitExceeded;
        const scanner: Scanner = .{ .bytes = bytes };
        assert(scanner.pos == 0);
        assert(scanner.bytes.len <= max_json_bytes);
        return scanner;
    }

    pub fn skip_ws(self: *Scanner) void {
        assert(self.pos <= self.bytes.len);
        const len: u32 = @intCast(self.bytes.len);
        for (self.pos..len) |_| {
            const b = self.bytes[self.pos];
            if (b != ' ' and b != '\t' and b != '\n' and b != '\r') break;
            self.pos += 1;
        }
        assert(self.pos <= len);
    }

    pub fn peek(self: *const Scanner) ?u8 {
        assert(self.pos <= self.bytes.len);
        if (self.pos == self.bytes.len) return null;
        assert(self.pos < self.bytes.len);
        return self.bytes[self.pos];
    }

    pub fn expect_byte(self: *Scanner, expected: u8) Error!void {
        assert(self.pos <= self.bytes.len);
        if (self.pos == self.bytes.len) return error.UnexpectedEof;
        if (self.bytes[self.pos] != expected) return error.MalformedJson;
        self.pos += 1;
        assert(self.pos <= self.bytes.len);
    }

    pub fn expect_eof(self: *Scanner) Error!void {
        self.skip_ws();
        if (self.pos != self.bytes.len) return error.TrailingTokens;
        assert(self.pos == self.bytes.len);
        assert(self.bytes.len <= max_json_bytes);
    }

    /// Iteratively validates and spans one complete JSON value with default request item limit.
    pub fn scan_value(self: *Scanner) Error!Span {
        assert(self.pos <= self.bytes.len);
        const span = try self.scan_value_bounded(max_container_items);
        assert(span.raw.len >= 1);
        return span;
    }

    /// Iteratively validates and spans one complete JSON value up to `item_limit` items.
    pub fn scan_value_bounded(self: *Scanner, item_limit: u32) Error!Span {
        assert(item_limit >= 1);
        assert(item_limit <= max_scan_items);
        self.skip_ws();
        const start = self.pos;
        const first = self.peek() orelse return error.UnexpectedEof;
        const root_kind = try classify_start(first);
        var stack: [max_depth]FrameKind = undefined;
        var depth: u32 = 0;
        var items: u32 = 0;
        var want_value: bool = true;
        const max_steps: u32 = item_limit * 4 + 4;
        for (0..max_steps) |_| {
            self.skip_ws();
            if (want_value) {
                const b = self.peek() orelse return error.UnexpectedEof;
                if (b == '{' or b == '[') {
                    if (depth >= max_depth) return error.NestingTooDeep;
                    stack[depth] = if (b == '{') .object_start else .array_start;
                    depth += 1;
                    self.pos += 1;
                    want_value = false;
                } else {
                    _ = try self.scan_scalar();
                    want_value = false;
                    if (depth == 0) break;
                }
            } else {
                assert(depth > 0);
                want_value = try self.step_container(&stack, &depth, &items, item_limit);
                if (depth == 0) break;
            }
        } else return error.LimitExceeded;
        assert(depth == 0);
        assert(self.pos > start);
        return .{ .kind = root_kind, .raw = self.bytes[start..self.pos] };
    }

    fn step_container(
        self: *Scanner,
        stack: *[max_depth]FrameKind,
        depth: *u32,
        items: *u32,
        item_limit: u32,
    ) Error!bool {
        assert(depth.* >= 1);
        assert(depth.* <= max_depth);
        const b = self.peek() orelse return error.UnexpectedEof;
        const top = &stack[depth.* - 1];
        switch (top.*) {
            .array_start => {
                if (b == ']') {
                    self.pos += 1;
                    depth.* -= 1;
                    return false;
                }
                if (items.* >= item_limit) return error.LimitExceeded;
                items.* += 1;
                top.* = .array_after_val;
                return true;
            },
            .array_after_val => {
                if (b == ']') {
                    self.pos += 1;
                    depth.* -= 1;
                    return false;
                }
                try self.expect_byte(',');
                if (items.* >= item_limit) return error.LimitExceeded;
                items.* += 1;
                return true;
            },
            .object_start => {
                if (b == '}') {
                    self.pos += 1;
                    depth.* -= 1;
                    return false;
                }
                if (items.* >= item_limit) return error.LimitExceeded;
                items.* += 1;
                top.* = .object_after_val;
                try self.scan_object_key_colon();
                return true;
            },
            .object_after_val => {
                if (b == '}') {
                    self.pos += 1;
                    depth.* -= 1;
                    return false;
                }
                try self.expect_byte(',');
                self.skip_ws();
                if (items.* >= item_limit) return error.LimitExceeded;
                items.* += 1;
                try self.scan_object_key_colon();
                return true;
            },
        }
    }

    fn scan_object_key_colon(self: *Scanner) Error!void {
        const key = try self.scan_string();
        assert(key.len >= 2);
        self.skip_ws();
        try self.expect_byte(':');
        assert(self.pos <= self.bytes.len);
    }

    pub fn scan_scalar(self: *Scanner) Error!Span {
        self.skip_ws();
        const b = self.peek() orelse return error.UnexpectedEof;
        assert(self.pos < self.bytes.len);
        const span: Span = switch (b) {
            '"' => .{ .kind = .string, .raw = try self.scan_string() },
            't' => .{ .kind = .bool_val, .raw = try self.scan_literal("true") },
            'f' => .{ .kind = .bool_val, .raw = try self.scan_literal("false") },
            'n' => .{ .kind = .null_val, .raw = try self.scan_literal("null") },
            '-', '0'...'9' => .{ .kind = .number, .raw = try self.scan_number() },
            else => return error.MalformedJson,
        };
        assert(span.raw.len >= 1);
        return span;
    }

    pub fn scan_literal(self: *Scanner, lit: []const u8) Error![]const u8 {
        assert(lit.len >= 4);
        assert(lit.len <= 5);
        const start = self.pos;
        if (self.bytes.len - start < lit.len) return error.UnexpectedEof;
        const slice = self.bytes[start..][0..lit.len];
        if (!std.mem.eql(u8, slice, lit)) return error.MalformedJson;
        self.pos += @intCast(lit.len);
        return slice;
    }

    pub fn scan_string(self: *Scanner) Error![]const u8 {
        self.skip_ws();
        const start = self.pos;
        try self.expect_byte('"');
        const len: u32 = @intCast(self.bytes.len);
        var has_high_utf8: bool = false;
        for (self.pos..len) |_| {
            if (self.pos >= len) return error.UnexpectedEof;
            const b = self.bytes[self.pos];
            if (b == '"') {
                self.pos += 1;
                const raw = self.bytes[start..self.pos];
                if (has_high_utf8 and !std.unicode.utf8ValidateSlice(raw[1 .. raw.len - 1])) {
                    return error.InvalidUtf8;
                }
                assert(raw.len >= 2);
                assert(raw[0] == '"');
                assert(raw[raw.len - 1] == '"');
                return raw;
            }
            if (b < 0x20) return error.InvalidString;
            if (b >= 0x80) has_high_utf8 = true;
            if (b == '\\') {
                try self.skip_escape();
            } else {
                self.pos += 1;
            }
        }
        return error.UnexpectedEof;
    }

    fn skip_escape(self: *Scanner) Error!void {
        assert(self.bytes[self.pos] == '\\');
        self.pos += 1;
        if (self.pos >= self.bytes.len) return error.UnexpectedEof;
        const esc = self.bytes[self.pos];
        self.pos += 1;
        switch (esc) {
            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => {},
            'u' => {
                const hi = try self.read_hex4();
                if (hi >= 0xdc00 and hi <= 0xdfff) return error.InvalidEscape;
                if (hi >= 0xd800 and hi <= 0xdbff) {
                    if (self.bytes.len - self.pos < 6) return error.InvalidEscape;
                    if (self.bytes[self.pos] != '\\' or self.bytes[self.pos + 1] != 'u') {
                        return error.InvalidEscape;
                    }
                    self.pos += 2;
                    const lo = try self.read_hex4();
                    if (lo < 0xdc00 or lo > 0xdfff) return error.InvalidEscape;
                }
            },
            else => return error.InvalidEscape,
        }
        assert(self.pos <= self.bytes.len);
    }

    fn read_hex4(self: *Scanner) Error!u16 {
        assert(self.pos <= self.bytes.len);
        if (self.bytes.len - self.pos < 4) return error.UnexpectedEof;
        const v = try parse_hex4(self.bytes[self.pos..][0..4]);
        self.pos += 4;
        assert(self.pos <= self.bytes.len);
        return v;
    }

    pub fn scan_number(self: *Scanner) Error![]const u8 {
        self.skip_ws();
        const start = self.pos;
        const limit: u32 = @intCast(@min(self.bytes.len, @as(u64, start) + max_number_bytes));
        if (self.pos < limit and self.bytes[self.pos] == '-') self.pos += 1;
        if (self.pos >= limit) return error.InvalidNumber;
        if (self.bytes[self.pos] == '0') {
            self.pos += 1;
            if (self.pos < limit and is_digit(self.bytes[self.pos])) return error.InvalidNumber;
        } else if (is_digit(self.bytes[self.pos])) {
            self.skip_digits(limit);
        } else {
            return error.InvalidNumber;
        }
        if (self.pos < limit and self.bytes[self.pos] == '.') {
            self.pos += 1;
            const frac_start = self.pos;
            self.skip_digits(limit);
            if (self.pos == frac_start) return error.InvalidNumber;
        }
        if (self.pos < limit and (self.bytes[self.pos] == 'e' or self.bytes[self.pos] == 'E')) {
            self.pos += 1;
            if (self.pos < limit and (self.bytes[self.pos] == '+' or self.bytes[self.pos] == '-')) {
                self.pos += 1;
            }
            const exp_start = self.pos;
            self.skip_digits(limit);
            if (self.pos == exp_start) return error.InvalidNumber;
        }
        if (self.pos == limit and self.pos < self.bytes.len and
            is_number_char(self.bytes[self.pos]))
        {
            return error.LimitExceeded;
        }
        assert(self.pos > start);
        assert(self.pos - start <= max_number_bytes);
        return self.bytes[start..self.pos];
    }

    fn skip_digits(self: *Scanner, limit: u32) void {
        assert(self.pos <= limit);
        assert(limit <= self.bytes.len);
        for (self.pos..limit) |_| {
            if (!is_digit(self.bytes[self.pos])) break;
            self.pos += 1;
        }
    }
};

fn classify_start(b: u8) Error!ValueKind {
    comptime assert(@intFromEnum(ValueKind.null_val) == 0);
    comptime assert(@intFromEnum(ValueKind.object) == 5);
    return switch (b) {
        'n' => .null_val,
        't', 'f' => .bool_val,
        '-', '0'...'9' => .number,
        '"' => .string,
        '[' => .array,
        '{' => .object,
        else => error.MalformedJson,
    };
}

pub fn string_inner(raw_quoted: []const u8) []const u8 {
    assert(raw_quoted.len >= 2);
    assert(raw_quoted[0] == '"');
    assert(raw_quoted[raw_quoted.len - 1] == '"');
    return raw_quoted[1 .. raw_quoted.len - 1];
}

pub fn string_has_escape(raw_quoted: []const u8) bool {
    const inner = string_inner(raw_quoted);
    const has = std.mem.indexOfScalar(u8, inner, '\\') != null;
    assert(inner.len + 2 == raw_quoted.len);
    if (!has) assert(std.mem.indexOfScalar(u8, inner, '\\') == null);
    return has;
}

/// Unescapes a validated quoted JSON string into `out`, or returns a zero-copy slice if plain.
pub fn unescape_string(raw_quoted: []const u8, out: []u8) Error![]const u8 {
    const inner = string_inner(raw_quoted);
    if (!string_has_escape(raw_quoted)) {
        if (inner.len > out.len) return error.NoSpace;
        return inner;
    }
    var src: u32 = 0;
    var dst: u32 = 0;
    const len: u32 = @intCast(inner.len);
    for (0..len) |_| {
        if (src >= len) break;
        if (inner[src] != '\\') {
            if (dst >= out.len) return error.NoSpace;
            out[dst] = inner[src];
            dst += 1;
            src += 1;
            continue;
        }
        src += 1;
        if (src >= len) return error.InvalidEscape;
        const esc = inner[src];
        src += 1;
        if (esc == 'u') {
            const cp = try decode_unicode_escape(inner, &src);
            var utf8: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &utf8) catch return error.InvalidEscape;
            if (n > out.len - dst) return error.NoSpace;
            @memcpy(out[dst..][0..n], utf8[0..n]);
            dst += @intCast(n);
        } else {
            if (dst >= out.len) return error.NoSpace;
            out[dst] = try decode_simple_escape(esc);
            dst += 1;
        }
    }
    assert(src == len);
    assert(dst <= out.len);
    return out[0..dst];
}

fn decode_simple_escape(esc: u8) Error!u8 {
    const out: u8 = switch (esc) {
        '"' => '"',
        '\\' => '\\',
        '/' => '/',
        'b' => 0x08,
        'f' => 0x0c,
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        else => return error.InvalidEscape,
    };
    assert(out <= 0x5c);
    assert(out != 0);
    return out;
}

fn decode_unicode_escape(inner: []const u8, src: *u32) Error!u21 {
    assert(src.* <= inner.len);
    if (inner.len - src.* < 4) return error.InvalidEscape;
    const hi = try parse_hex4(inner[src.*..][0..4]);
    src.* += 4;
    if (hi >= 0xdc00 and hi <= 0xdfff) return error.InvalidEscape;
    if (hi >= 0xd800 and hi <= 0xdbff) {
        if (inner.len - src.* < 6) return error.InvalidEscape;
        if (inner[src.*] != '\\' or inner[src.* + 1] != 'u') return error.InvalidEscape;
        src.* += 2;
        const lo = try parse_hex4(inner[src.*..][0..4]);
        src.* += 4;
        if (lo < 0xdc00 or lo > 0xdfff) return error.InvalidEscape;
        const cp: u21 = 0x10000 +
            ((@as(u21, hi - 0xd800) << 10) | @as(u21, lo - 0xdc00));
        assert(cp >= 0x10000);
        assert(cp <= 0x10ffff);
        return cp;
    }
    assert(hi < 0xd800 or hi > 0xdfff);
    return @intCast(hi);
}

fn parse_hex4(digits: *const [4]u8) Error!u16 {
    var acc: u16 = 0;
    for (digits) |b| {
        const v = hex_decode_table[b];
        if (v == 0xff) return error.InvalidEscape;
        acc = (acc << 4) | v;
    }
    assert(digits.len == 4);
    assert(hex_decode_table[digits[0]] <= 15);
    return acc;
}

pub fn parse_i64(raw_num: []const u8) Error!i64 {
    if (raw_num.len == 0 or raw_num.len > 20) return error.InvalidNumber;
    const neg = raw_num[0] == '-';
    const digits = if (neg) raw_num[1..] else raw_num;
    if (digits.len == 0) return error.InvalidNumber;
    if (digits.len > 1 and digits[0] == '0') return error.InvalidNumber;
    const max_mag: u64 = if (neg) 9_223_372_036_854_775_808 else 9_223_372_036_854_775_807;
    var acc: u64 = 0;
    for (digits) |b| {
        if (!is_digit(b)) return error.InvalidNumber;
        const d: u64 = b - '0';
        if (acc > (max_mag - d) / 10) return error.NumberOverflow;
        acc = acc * 10 + d;
    }
    assert(acc <= max_mag);
    if (neg) {
        if (acc == 9_223_372_036_854_775_808) return std.math.minInt(i64);
        const val: i64 = -@as(i64, @intCast(acc));
        assert(val <= 0);
        return val;
    }
    const val: i64 = @intCast(acc);
    assert(val >= 0);
    return val;
}

pub fn parse_i32(raw_num: []const u8) Error!i32 {
    const val = try parse_i64(raw_num);
    if (val < std.math.minInt(i32) or val > std.math.maxInt(i32)) return error.NumberOverflow;
    const out: i32 = @intCast(val);
    assert(out >= std.math.minInt(i32));
    assert(out <= std.math.maxInt(i32));
    return out;
}

pub fn parse_u32(raw_num: []const u8) Error!u32 {
    const val = try parse_i64(raw_num);
    if (val < 0 or val > std.math.maxInt(u32)) return error.NumberOverflow;
    const out: u32 = @intCast(val);
    assert(val >= 0);
    assert(out == @as(u32, @intCast(val)));
    return out;
}

pub fn parse_bool(raw: []const u8) Error!bool {
    if (std.mem.eql(u8, raw, "true")) {
        assert(raw.len == 4);
        assert(raw[0] == 't');
        return true;
    }
    if (std.mem.eql(u8, raw, "false")) {
        assert(raw.len == 5);
        assert(raw[0] == 'f');
        return false;
    }
    return error.MalformedJson;
}

pub fn validate_hex(hex_str: []const u8, max_bytes: u32) Error!u32 {
    assert(max_bytes <= c.max_message);
    if (hex_str.len == 0 or hex_str.len % 2 != 0) return error.InvalidHex;
    if (hex_str.len / 2 > max_bytes) return error.LimitExceeded;
    for (hex_str) |b| {
        if (hex_decode_table[b] == 0xff) return error.InvalidHex;
    }
    const decoded_len: u32 = @intCast(hex_str.len / 2);
    assert(decoded_len <= max_bytes);
    return decoded_len;
}

pub fn decode_hex(hex_str: []const u8, out: []u8) Error![]const u8 {
    if (hex_str.len % 2 != 0) return error.InvalidHex;
    const n: u32 = @intCast(hex_str.len / 2);
    if (n > out.len) return error.NoSpace;
    var i: u32 = 0;
    for (0..n) |_| {
        const hi = hex_decode_table[hex_str[i * 2]];
        const lo = hex_decode_table[hex_str[i * 2 + 1]];
        if (hi == 0xff or lo == 0xff) return error.InvalidHex;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    assert(i == n);
    assert(n <= out.len);
    return out[0..n];
}

pub fn decode_display_hash(hex_str: []const u8) Error!c.Hash {
    if (hex_str.len != 64) return error.InvalidHex;
    var hash: c.Hash = undefined;
    const raw = try decode_hex(hex_str, &hash);
    assert(raw.len == 32);
    const first = hash[0];
    std.mem.reverse(u8, &hash);
    assert(hash[31] == first);
    return hash;
}

pub const Writer = struct {
    bytes: []u8,
    pos: u32 = 0,

    pub fn put_raw(self: *Writer, data: []const u8) Error!void {
        assert(self.pos <= self.bytes.len);
        assert(self.bytes.len <= std.math.maxInt(u32));
        if (data.len > self.bytes.len - self.pos) return error.NoSpace;
        @memcpy(self.bytes[self.pos..][0..data.len], data);
        self.pos += @intCast(data.len);
    }

    pub fn put_byte(self: *Writer, b: u8) Error!void {
        assert(self.pos <= self.bytes.len);
        if (self.pos >= self.bytes.len) return error.NoSpace;
        self.bytes[self.pos] = b;
        self.pos += 1;
        assert(self.pos <= self.bytes.len);
    }

    pub fn put_null(self: *Writer) Error!void {
        const before = self.pos;
        try self.put_raw("null");
        assert(self.pos == before + 4);
        assert(self.pos <= self.bytes.len);
    }

    pub fn put_bool(self: *Writer, value: bool) Error!void {
        const before = self.pos;
        try self.put_raw(if (value) "true" else "false");
        assert(self.pos >= before + 4);
        assert(self.pos <= before + 5);
    }

    pub fn put_int(self: *Writer, comptime T: type, value: T) Error!void {
        comptime assert(@typeInfo(T) == .int);
        var tmp: [32]u8 = undefined;
        const text = std.fmt.bufPrint(&tmp, "{d}", .{value}) catch unreachable;
        assert(text.len >= 1);
        assert(text.len <= 20);
        try self.put_raw(text);
    }

    pub fn put_f64(self: *Writer, value: f64) Error!void {
        if (!std.math.isFinite(value)) return error.InvalidFloat;
        const normalized: f64 = if (value == 0.0) 0.0 else value;
        var tmp: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&tmp, "{d}", .{normalized}) catch return error.InvalidFloat;
        assert(text.len >= 1);
        assert(text.len <= 64);
        try self.put_raw(text);
    }

    /// Formats signed zatoshis as an exact decimal ZEC JSON number (e.g. `1.23456789`, `0.0`).
    pub fn put_zat_as_zec(self: *Writer, zats: i64) Error!void {
        if (zats < -c.max_money or zats > c.max_money) return error.NumberOverflow;
        const before = self.pos;
        const neg = zats < 0;
        const mag: u64 = if (neg) @intCast(-zats) else @intCast(zats);
        const whole: u64 = mag / 100_000_000;
        const frac: u32 = @intCast(mag % 100_000_000);
        var buf: [32]u8 = undefined;
        var n: u32 = 0;
        if (neg) {
            buf[0] = '-';
            n = 1;
        }
        const whole_txt = std.fmt.bufPrint(buf[n..], "{d}.", .{whole}) catch unreachable;
        n += @intCast(whole_txt.len);
        var frac_digits: [8]u8 = undefined;
        var rem = frac;
        for (0..8) |idx| {
            frac_digits[7 - idx] = @intCast('0' + (rem % 10));
            rem /= 10;
        }
        var frac_len: u32 = 8;
        for (0..7) |_| {
            if (frac_digits[frac_len - 1] != '0') break;
            frac_len -= 1;
        }
        @memcpy(buf[n..][0..frac_len], frac_digits[0..frac_len]);
        n += frac_len;
        try self.put_raw(buf[0..n]);
        assert(self.pos == before + n);
        assert(frac_len >= 1);
    }

    pub fn put_string(self: *Writer, text: []const u8) Error!void {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
        const start = self.pos;
        errdefer self.pos = start;
        try self.put_byte('"');
        for (text) |b| {
            switch (b) {
                '"' => try self.put_raw("\\\""),
                '\\' => try self.put_raw("\\\\"),
                0x08 => try self.put_raw("\\b"),
                0x0c => try self.put_raw("\\f"),
                '\n' => try self.put_raw("\\n"),
                '\r' => try self.put_raw("\\r"),
                '\t' => try self.put_raw("\\t"),
                0x00...0x07, 0x0b, 0x0e...0x1f => {
                    const esc = [_]u8{
                        '\\', 'u', '0', '0', hex_lower[b >> 4], hex_lower[b & 0x0f],
                    };
                    try self.put_raw(&esc);
                },
                else => try self.put_byte(b),
            }
        }
        try self.put_byte('"');
        assert(self.pos >= start + 2);
        assert(self.bytes[start] == '"');
    }

    pub fn put_key(self: *Writer, name: []const u8, first: bool) Error!void {
        if (!first) try self.put_byte(',');
        try self.put_string(name);
        try self.put_byte(':');
        assert(self.pos <= self.bytes.len);
        assert(self.bytes[self.pos - 1] == ':');
    }

    /// Streams raw bytes as a quoted lowercase hex JSON string directly into caller buffer.
    pub fn put_hex_string(self: *Writer, data: []const u8) Error!void {
        assert(self.pos <= self.bytes.len);
        const needed: u64 = @as(u64, data.len) * 2 + 2;
        if (needed > self.bytes.len - self.pos) return error.NoSpace;
        const start = self.pos;
        self.bytes[self.pos] = '"';
        self.pos += 1;
        for (data) |b| {
            self.bytes[self.pos] = hex_lower[b >> 4];
            self.bytes[self.pos + 1] = hex_lower[b & 0x0f];
            self.pos += 2;
        }
        self.bytes[self.pos] = '"';
        self.pos += 1;
        assert(self.pos == start + needed);
    }

    pub fn put_hash_display(self: *Writer, hash: c.Hash) Error!void {
        const before = self.pos;
        const text = c.display(hash);
        try self.put_byte('"');
        try self.put_raw(&text);
        try self.put_byte('"');
        assert(self.pos == before + 66);
        assert(self.pos <= self.bytes.len);
    }

    pub fn put_hash_raw(self: *Writer, hash: c.Hash) Error!void {
        const before = self.pos;
        try self.put_hex_string(&hash);
        assert(self.pos == before + 66);
        assert(self.pos <= self.bytes.len);
    }

    pub fn put_u32_be_hex(self: *Writer, value: u32) Error!void {
        const before = self.pos;
        var raw: [4]u8 = undefined;
        std.mem.writeInt(u32, &raw, value, .big);
        try self.put_hex_string(&raw);
        assert(self.pos == before + 10);
        assert(self.pos <= self.bytes.len);
    }

    pub fn written(self: *const Writer) []const u8 {
        assert(self.pos <= self.bytes.len);
        assert(self.bytes.len <= std.math.maxInt(u32));
        return self.bytes[0..self.pos];
    }
};

fn is_digit(b: u8) bool {
    const ok = b >= '0' and b <= '9';
    if (ok) assert(b >= 0x30);
    if (ok) assert(b <= 0x39);
    return ok;
}

fn is_number_char(b: u8) bool {
    const ok = is_digit(b) or b == '.' or b == 'e' or b == 'E' or b == '+' or b == '-';
    if (ok) assert(b >= '+');
    return ok;
}

test "JSON scanner: iterative validation, escape/surrogate unescaping, and strict rejections" {
    const valid =
        "{\"id\":\"a\\n\\\"b\\u0041\\uD83D\\uDE00\",\"n\":-42,\"arr\":[true,false,null,0]}";
    var s = try Scanner.init(valid);
    const root = try s.scan_value();
    try s.expect_eof();
    try std.testing.expectEqual(ValueKind.object, root.kind);

    var out: [64]u8 = undefined;
    const unescaped = try unescape_string("\"a\\n\\\"b\\u0041\\uD83D\\uDE00\"", &out);
    try std.testing.expectEqualStrings("a\n\"bA\xf0\x9f\x98\x80", unescaped);

    // Reject trailing comma, leading zero, bare control, lone surrogate, deep nesting.
    const bad_cases = [_][]const u8{
        "[1,]",
        "{\"a\":1,}",
        "01",
        "+1",
        "1.",
        "1e",
        "\"raw\nnewline\"",
        "\"\\uD800\"",
        "\"\\uDC00\"",
        "\"\\uD800\\u0041\"",
        "[[[[[[[[[0]]]]]]]]]",
    };
    for (bad_cases) |case| {
        var sc = try Scanner.init(case);
        try std.testing.expect(std.meta.isError(sc.scan_value()));
    }
}

test "JSON writer: canonical escaping, exact zatoshis->ZEC, and 2 MiB hex round-trip" {
    var buf: [256]u8 = undefined;
    var w: Writer = .{ .bytes = &buf };
    try w.put_byte('{');
    try w.put_key("esc", true);
    try w.put_string("a\"b\\c\n\x01\t");
    try w.put_key("z0", false);
    try w.put_zat_as_zec(0);
    try w.put_key("z1", false);
    try w.put_zat_as_zec(123_456_789);
    try w.put_key("zn", false);
    try w.put_zat_as_zec(-50_000_000);
    try w.put_byte('}');
    try std.testing.expectEqualStrings(
        "{\"esc\":\"a\\\"b\\\\c\\n\\u0001\\t\",\"z0\":0.0,\"z1\":1.23456789,\"zn\":-0.5}",
        w.written(),
    );
    try std.testing.expectError(error.InvalidFloat, w.put_f64(std.math.nan(f64)));
    try std.testing.expectError(error.InvalidFloat, w.put_f64(std.math.inf(f64)));

    // 2 MiB block hex stream directly into caller buffers (zero heap).
    const Static = struct {
        var raw: [c.max_block]u8 = undefined;
        var json_out: [2 * c.max_block + 8]u8 = undefined;
        var decoded: [c.max_block]u8 = undefined;
    };
    for (0..c.max_block) |i| Static.raw[i] = @intCast((i * 131 + 17) & 0xff);
    var hw: Writer = .{ .bytes = &Static.json_out };
    try hw.put_hex_string(&Static.raw);
    const quoted = hw.written();
    try std.testing.expectEqual(@as(usize, 2 * c.max_block + 2), quoted.len);
    const hex_inner = string_inner(quoted);
    try std.testing.expectEqual(c.max_block, try validate_hex(hex_inner, c.max_block));
    const round = try decode_hex(hex_inner, &Static.decoded);
    try std.testing.expectEqualSlices(u8, &Static.raw, round);
}
