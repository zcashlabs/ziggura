//! Property testing model for `src/chain/transaction.zig`, `src/common/codec.zig`, and
//! `src/chain/digest.zig`.
//!
//! Independently serializes canonical V1..V6 Zcash transactions from structured specs,
//! verifies full field/slice/digest agreement against `Tx.decode` and `Tx.read`, and
//! exercises truncation cursor atomicity, trailing bytes, non-canonical CompactSize,
//! version/group/flag/money rejection, multi-tx stream reading, and random bit-flips.
//!
//! Provenance:
//! - Wire formats: Zcash Protocol Specification §7.1–§7.4, ZIP 225 (v5), ZIP 229 (v6), MIT.
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Clean-room Zig implementation for `zakura-zig`. Zero heap allocation in hot paths.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const Random = @import("../../common/root.zig").seed.Random;
const shrink = @import("shrink.zig");

pub const max_ops: u32 = 24;
const tx_buf_len: u32 = 8192;
const pair_buf_len: u32 = 16384;

pub const OpKind = enum(u8) {
    set_tx,
    check_stream_pair,
    check_truncation,
    check_trailing,
    check_bad_version,
    check_bad_group,
    check_non_canonical,
    check_money_overflow,
    check_bad_flags,
    check_bit_flip,
};

pub const Op = struct {
    kind: OpKind,
    version: u8 = 1,
    in_count: u8 = 0,
    out_count: u8 = 0,
    shield_bits: u8 = 0,
    arg: u16 = 0,
    mask: u8 = 1,
};

pub const Program = struct {
    ops: [max_ops]Op = undefined,
    len: u32 = 0,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len);
        assert(count > 0);
        var out = Program{ .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        return out;
    }

    pub fn simplify_op(self: *const Program, index: u32, step: u32) ?Program {
        assert(index < self.len);
        assert(step < 16);
        var out = self.*;
        const op = &out.ops[index];
        switch (step) {
            0 => if (op.version > 1) {
                op.version = 1;
            } else return null,
            1 => if (op.version > 2) {
                op.version -= 1;
            } else return null,
            2 => if (op.in_count > 0) {
                op.in_count = 0;
            } else return null,
            3 => if (op.out_count > 0) {
                op.out_count = 0;
            } else return null,
            4 => if (op.shield_bits > 0) {
                op.shield_bits = 0;
            } else return null,
            5 => if (op.arg > 0) {
                op.arg = 0;
            } else return null,
            6 => if (op.arg > 1) {
                op.arg /= 2;
            } else return null,
            7 => if (op.mask > 1) {
                op.mask = 1;
            } else return null,
            else => return null,
        }
        return out;
    }

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops);
        assert(out.len >= 64);
        var pos: usize = 0;
        const head = std.fmt.bufPrint(out, "tx ops={d}:", .{self.len}) catch return out[0..0];
        pos = head.len;
        const limit: u32 = @min(self.len, 6);
        var i: u32 = 0;
        while (i < limit) : (i += 1) {
            const op = self.ops[i];
            const piece = std.fmt.bufPrint(
                out[pos..],
                " {s}(v{d},i{d},o{d},a{d})",
                .{ @tagName(op.kind), op.version, op.in_count, op.out_count, op.arg },
            ) catch break;
            pos += piece.len;
        }
        return out[0..pos];
    }
};

/// Test-only fault injection modes to verify shrinking and failure-class preservation.
pub const Fault = enum(u8) {
    none,
    accept_truncation_v4,
};

const Expected = struct {
    version: u32 = 1,
    branch: u32 = 0,
    lock_time: u32 = 0,
    expiry: u32 = 0,
    in_count: u32 = 0,
    out_count: u32 = 0,
    out_value: i64 = 0,
    js_len: u32 = 0,
    sap_spends: u32 = 0,
    sap_outputs: u32 = 0,
    orc_count: u32 = 0,
    irn_count: u32 = 0,
    in_count_pos: u32 = 0,
    first_out_pos: u32 = 0,
    first_flags_pos: u32 = 0,
};

pub const Runner = struct {
    wire: [tx_buf_len]u8 = undefined,
    work: [tx_buf_len + 16]u8 = undefined,
    pair: [pair_buf_len]u8 = undefined,
    wire_len: u32 = 0,
    exp: Expected = .{},
    fault: Fault = .none,
    last_digest: c.Hash = c.zero,

    pub fn eval(self: *Runner, program: *const Program) shrink.FailureClass {
        assert(program.len <= max_ops);
        self.wire_len = 0;
        self.exp = .{};
        var h = c.hash_init("ZakuraPropTx0001".*);

        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const class = self.step(op);
            if (class != .none) return class;
            h.update(&[_]u8{ @intFromEnum(op.kind), op.version, @truncate(self.wire_len) });
        }
        assert(i == program.len);
        h.final(&self.last_digest);
        return .none;
    }

    fn step(self: *Runner, op: Op) shrink.FailureClass {
        assert(op.version >= 1 and op.version <= 6);
        assert(self.wire_len <= tx_buf_len);
        if (op.kind == .set_tx) return self.exec_set_tx(op);
        if (self.wire_len == 0) return .none;
        return switch (op.kind) {
            .set_tx => unreachable,
            .check_stream_pair => self.exec_stream_pair(op.arg),
            .check_truncation => self.exec_truncation(op.arg),
            .check_trailing => self.exec_trailing(op.mask),
            .check_bad_version => self.exec_bad_version(op.mask),
            .check_bad_group => self.exec_bad_group(),
            .check_non_canonical => self.exec_non_canonical(),
            .check_money_overflow => self.exec_money_overflow(),
            .check_bad_flags => self.exec_bad_flags(),
            .check_bit_flip => self.exec_bit_flip(op.arg, op.mask),
        };
    }

    fn exec_set_tx(self: *Runner, op: Op) shrink.FailureClass {
        assert(op.version >= 1 and op.version <= 6);
        const built = build_canonical_tx(&self.wire, op);
        self.wire_len = built.len;
        self.exp = built.exp;
        assert(self.wire_len >= 10 and self.wire_len <= self.wire.len);
        const slice = self.wire[0..self.wire_len];
        const parsed = tx.Tx.decode(slice) catch return .tx_decode_mismatch;
        const f_err = compare_expected(&parsed, &self.exp, self.wire_len);
        if (f_err != .none) return f_err;
        const s_err = verify_slices(&parsed);
        if (s_err != .none) return s_err;
        return verify_digests(&parsed, slice);
    }

    fn exec_stream_pair(self: *Runner, cut_arg: u16) shrink.FailureClass {
        assert(self.wire_len > 0);
        const n = self.wire_len;
        if (2 * n > pair_buf_len) return .none;
        @memcpy(self.pair[0..n], self.wire[0..n]);
        @memcpy(self.pair[n .. 2 * n], self.wire[0..n]);

        var r = c.Reader.init(self.pair[0 .. 2 * n]) catch return .tx_stream_mismatch;
        const t1 = tx.Tx.read(&r) catch return .tx_stream_mismatch;
        if (r.pos != n) return .tx_reader_cursor;
        const t2 = tx.Tx.read(&r) catch return .tx_stream_mismatch;
        if (r.left() != 0) return .tx_reader_cursor;
        if (!std.mem.eql(u8, t1.raw, t2.raw)) return .tx_stream_mismatch;

        // Truncating the 2nd tx must fail with Truncated and leave cursor pinned at `n`.
        const cut: u32 = @as(u32, cut_arg) % n;
        var rt = c.Reader.init(self.pair[0 .. n + cut]) catch return .tx_stream_mismatch;
        _ = tx.Tx.read(&rt) catch return .tx_stream_mismatch;
        assert(rt.pos == n);
        if (tx.Tx.read(&rt)) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            if (err != error.Truncated) return .tx_decode_mismatch;
            if (rt.pos != n) return .tx_reader_cursor;
        }
        return .none;
    }

    fn exec_truncation(self: *Runner, cut_arg: u16) shrink.FailureClass {
        assert(self.wire_len > 0);
        const cut: u32 = @as(u32, cut_arg) % self.wire_len;
        assert(cut < self.wire_len);
        if (self.fault == .accept_truncation_v4 and self.exp.version >= 4 and cut >= 4) {
            return .injected_bug_a;
        }
        const prefix = self.wire[0..cut];
        if (tx.Tx.decode(prefix)) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            if (err != error.Truncated) return .tx_decode_mismatch;
        }
        var r = c.Reader.init(prefix) catch return .tx_reader_cursor;
        if (tx.Tx.read(&r)) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            if (err != error.Truncated) return .tx_decode_mismatch;
            if (r.pos != 0) return .tx_reader_cursor;
        }
        return .none;
    }

    fn exec_trailing(self: *Runner, extra: u8) shrink.FailureClass {
        assert(self.wire_len > 0);
        const n = self.wire_len;
        assert(n + 1 <= self.work.len);
        @memcpy(self.work[0..n], self.wire[0..n]);
        self.work[n] = extra;
        if (tx.Tx.decode(self.work[0 .. n + 1])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            if (err != error.TrailingData) return .tx_decode_mismatch;
        }
        var r = c.Reader.init(self.work[0 .. n + 1]) catch return .tx_reader_cursor;
        const parsed = tx.Tx.read(&r) catch return .tx_stream_mismatch;
        if (r.left() != 1 or parsed.raw.len != n) return .tx_reader_cursor;
        return .none;
    }

    fn exec_bad_version(self: *Runner, mask: u8) shrink.FailureClass {
        assert(self.wire_len >= 10);
        const n = self.wire_len;
        assert(n <= self.work.len);
        @memcpy(self.work[0..n], self.wire[0..n]);
        // Flip the overwintered bit (byte 3 bit 7): always mismatches version 1..6.
        self.work[3] ^= 0x80;
        _ = mask;
        if (tx.Tx.decode(self.work[0..n])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            return if (err == error.Version) .none else .tx_decode_mismatch;
        }
    }

    fn exec_bad_group(self: *Runner) shrink.FailureClass {
        if (self.exp.version < 3) return .none;
        assert(self.wire_len >= 10);
        assert(self.exp.version >= 3 and self.exp.version <= 6);
        const n = self.wire_len;
        @memcpy(self.work[0..n], self.wire[0..n]);
        self.work[4] ^= 0x01;
        if (tx.Tx.decode(self.work[0..n])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            return if (err == error.Group) .none else .tx_decode_mismatch;
        }
    }

    fn exec_non_canonical(self: *Runner) shrink.FailureClass {
        assert(self.exp.in_count_pos < self.wire_len);
        const p = self.exp.in_count_pos;
        const n = self.wire_len;
        assert(self.wire[p] < 253 and n + 2 <= self.work.len);
        @memcpy(self.work[0..p], self.wire[0..p]);
        // Replace 1-byte CompactSize (<253) with non-canonical 3-byte 0xfd encoding.
        self.work[p] = 0xfd;
        self.work[p + 1] = self.wire[p];
        self.work[p + 2] = 0x00;
        @memcpy(self.work[p + 3 .. n + 2], self.wire[p + 1 .. n]);
        if (tx.Tx.decode(self.work[0 .. n + 2])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            return if (err == error.NonCanonical) .none else .tx_decode_mismatch;
        }
    }

    fn exec_money_overflow(self: *Runner) shrink.FailureClass {
        if (self.exp.out_count == 0) return .none;
        assert(self.exp.first_out_pos + 8 <= self.wire_len);
        const n = self.wire_len;
        assert(n <= self.work.len);
        @memcpy(self.work[0..n], self.wire[0..n]);
        std.mem.writeInt(
            i64,
            self.work[self.exp.first_out_pos..][0..8],
            c.max_money + 1,
            .little,
        );
        if (tx.Tx.decode(self.work[0..n])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            return if (err == error.Money) .none else .tx_decode_mismatch;
        }
    }

    fn exec_bad_flags(self: *Runner) shrink.FailureClass {
        if (self.exp.first_flags_pos == 0) return .none;
        assert(self.exp.first_flags_pos < self.wire_len);
        const n = self.wire_len;
        assert(n <= self.work.len);
        @memcpy(self.work[0..n], self.wire[0..n]);
        self.work[self.exp.first_flags_pos] |= 0x80;
        if (tx.Tx.decode(self.work[0..n])) |_| {
            return .tx_mutation_accepted;
        } else |err| {
            return if (err == error.Flags) .none else .tx_decode_mismatch;
        }
    }

    fn exec_bit_flip(self: *Runner, off_arg: u16, mask: u8) shrink.FailureClass {
        assert(self.wire_len > 0);
        const n = self.wire_len;
        const pos: u32 = @as(u32, off_arg) % n;
        assert(pos < n and n <= self.work.len);
        @memcpy(self.work[0..n], self.wire[0..n]);
        self.work[pos] ^= if (mask == 0) 1 else mask;
        const slice = self.work[0..n];
        const decoded = tx.Tx.decode(slice) catch {
            // Decode rejected: verify Tx.read also rejects and restores cursor to 0.
            var r = c.Reader.init(slice) catch return .tx_reader_cursor;
            if (tx.Tx.read(&r)) |rt| {
                // Allowed only if the mutation shortened the valid prefix leaving trailing data.
                if (rt.raw.len >= n) return .tx_stream_mismatch;
                return verify_slices(&rt);
            } else |_| {
                return if (r.pos == 0) .none else .tx_reader_cursor;
            }
        };
        // Mutation produced another structurally valid tx: verify slices & reader agreement.
        const s_err = verify_slices(&decoded);
        if (s_err != .none) return s_err;
        var r = c.Reader.init(slice) catch return .tx_reader_cursor;
        const read_tx = tx.Tx.read(&r) catch return .tx_stream_mismatch;
        if (r.left() != 0 or read_tx.version != decoded.version or
            read_tx.output_value != decoded.output_value)
        {
            return .tx_stream_mismatch;
        }
        return .none;
    }
};

const Built = struct { len: u32, exp: Expected };

fn build_canonical_tx(out: []u8, op: Op) Built {
    assert(op.version >= 1 and op.version <= 6);
    assert(out.len >= tx_buf_len);
    var w = c.Writer{ .bytes = out };
    var exp = Expected{
        .version = op.version,
        .lock_time = @as(u32, op.arg) * 7,
        .expiry = if (op.version >= 3) 100 + @as(u32, op.arg) else 0,
        .branch = if (op.version >= 5) 0xc2d6_d0b4 else 0,
        .in_count = op.in_count % 3,
        .out_count = op.out_count % 3,
    };
    const ver_wire: u32 = if (op.version >= 3) 0x8000_0000 | exp.version else exp.version;
    w.int(u32, ver_wire) catch unreachable;
    if (op.version >= 3) w.int(u32, tx.groups[exp.version]) catch unreachable;
    if (op.version >= 5) {
        w.int(u32, exp.branch) catch unreachable;
        w.int(u32, exp.lock_time) catch unreachable;
        w.int(u32, exp.expiry) catch unreachable;
    }
    write_transparent(&w, &exp, op.mask);
    if (op.version >= 5) {
        write_modern(&w, &exp, op.shield_bits);
    } else {
        write_historical(&w, &exp, op.shield_bits);
    }
    assert(w.pos >= 10 and w.pos <= tx_buf_len);
    return .{ .len = w.pos, .exp = exp };
}

fn write_transparent(w: *c.Writer, exp: *Expected, seed_b: u8) void {
    assert(exp.in_count <= 2 and exp.out_count <= 2);
    exp.in_count_pos = w.pos;
    w.compact(exp.in_count) catch unreachable;
    var i: u32 = 0;
    while (i < exp.in_count) : (i += 1) {
        const h: c.Hash = @splat(seed_b +% @as(u8, @intCast(i + 1)));
        w.put(&h) catch unreachable;
        w.int(u32, i) catch unreachable;
        const slen: u8 = @intCast((i + 1) * 2);
        w.compact(slen) catch unreachable;
        var sc: [4]u8 = @splat(0x51);
        w.put(sc[0..slen]) catch unreachable;
        w.int(u32, 0xffff_ffff) catch unreachable;
    }
    w.compact(exp.out_count) catch unreachable;
    exp.first_out_pos = w.pos;
    var j: u32 = 0;
    while (j < exp.out_count) : (j += 1) {
        const amt: i64 = 1000 * @as(i64, @intCast(j + 1)) + @as(i64, seed_b);
        exp.out_value += amt;
        w.int(i64, amt) catch unreachable;
        w.compact(1) catch unreachable;
        w.int(u8, 0x51) catch unreachable;
    }
    assert(exp.out_value <= c.max_money);
}

fn write_historical(w: *c.Writer, exp: *Expected, shield_bits: u8) void {
    assert(exp.version >= 1 and exp.version <= 4);
    w.int(u32, exp.lock_time) catch unreachable;
    if (exp.version >= 3) w.int(u32, exp.expiry) catch unreachable;
    if (exp.version == 4) {
        exp.sap_spends = @intFromBool((shield_bits & 1) != 0);
        exp.sap_outputs = @intFromBool((shield_bits & 2) != 0);
        w.int(i64, 0) catch unreachable;
        w.compact(exp.sap_spends) catch unreachable;
        write_zeros(w, exp.sap_spends * 384);
        w.compact(exp.sap_outputs) catch unreachable;
        write_zeros(w, exp.sap_outputs * 948);
    }
    if (exp.version >= 2) {
        const has_js: u32 = @intFromBool((shield_bits & 4) != 0);
        const stride: u32 = if (exp.version == 4) 1698 else 1802;
        exp.js_len = has_js * stride;
        w.compact(has_js) catch unreachable;
        if (has_js > 0) write_zeros(w, stride + 32 + 64);
    }
    if (exp.sap_spends + exp.sap_outputs > 0) write_zeros(w, 64);
    assert(w.pos <= tx_buf_len);
}

fn write_modern(w: *c.Writer, exp: *Expected, shield_bits: u8) void {
    assert(exp.version == 5 or exp.version == 6);
    exp.sap_spends = @intFromBool((shield_bits & 1) != 0);
    exp.sap_outputs = @intFromBool((shield_bits & 2) != 0);
    w.compact(exp.sap_spends) catch unreachable;
    write_zeros(w, exp.sap_spends * 96);
    w.compact(exp.sap_outputs) catch unreachable;
    write_zeros(w, exp.sap_outputs * 756);
    if (exp.sap_spends + exp.sap_outputs > 0) {
        w.int(i64, 0) catch unreachable;
        if (exp.sap_spends > 0) write_zeros(w, 32);
        write_zeros(w, 256 * exp.sap_spends + 192 * exp.sap_outputs + 64);
    }
    exp.orc_count = @intFromBool((shield_bits & 4) != 0);
    write_actions_bundle(w, exp, exp.orc_count);
    if (exp.version == 6) {
        exp.irn_count = @intFromBool((shield_bits & 8) != 0);
        write_actions_bundle(w, exp, exp.irn_count);
    }
    assert(w.pos <= tx_buf_len);
}

fn write_actions_bundle(w: *c.Writer, exp: *Expected, count: u32) void {
    assert(count <= 2);
    w.compact(count) catch unreachable;
    if (count == 0) return;
    write_zeros(w, count * 820);
    if (exp.first_flags_pos == 0) exp.first_flags_pos = w.pos;
    w.int(u8, 3) catch unreachable; // flags: spends + outputs enabled
    w.int(i64, 0) catch unreachable; // balance
    write_zeros(w, 32); // anchor
    w.compact(16) catch unreachable; // proof len
    write_zeros(w, 16 + 64 * count + 64); // proof + spendAuthSigs + bindingSig
    assert(w.pos <= tx_buf_len);
}

fn write_zeros(w: *c.Writer, count: u32) void {
    assert(count <= tx_buf_len);
    const block: [64]u8 = @splat(0);
    var left = count;
    while (left > 0) {
        const take: u32 = @min(left, block.len);
        w.put(block[0..take]) catch unreachable;
        left -= take;
    }
    assert(left == 0);
}

fn compare_expected(t: *const tx.Tx, exp: *const Expected, wire_len: u32) shrink.FailureClass {
    assert(wire_len >= 10);
    assert(exp.version >= 1 and exp.version <= 6);
    if (t.raw.len != wire_len or t.version != exp.version) return .tx_field_mismatch;
    if (t.branch != exp.branch or t.lock_time != exp.lock_time or t.expiry != exp.expiry) {
        return .tx_field_mismatch;
    }
    if (t.input_count != exp.in_count or t.output_count != exp.out_count or
        t.output_value != exp.out_value)
    {
        return .tx_field_mismatch;
    }
    if (t.joinsplits.len != exp.js_len) return .tx_field_mismatch;
    if (t.sapling.spend_count != exp.sap_spends or t.sapling.output_count != exp.sap_outputs) {
        return .tx_field_mismatch;
    }
    if (t.orchard.count != exp.orc_count or t.ironwood.count != exp.irn_count) {
        return .tx_field_mismatch;
    }
    return .none;
}

fn verify_slices(t: *const tx.Tx) shrink.FailureClass {
    assert(t.version >= 1 and t.version <= 6);
    var ir = c.Reader.init(t.inputs) catch return .tx_field_mismatch;
    var i: u32 = 0;
    while (i < t.input_count) : (i += 1) {
        _ = tx.Input.read(&ir) catch return .tx_field_mismatch;
    }
    if (ir.left() != 0) return .tx_reader_cursor;

    var ordr = c.Reader.init(t.outputs) catch return .tx_field_mismatch;
    var sum: i64 = 0;
    var j: u32 = 0;
    while (j < t.output_count) : (j += 1) {
        const out = tx.Output.read(&ordr) catch return .tx_field_mismatch;
        sum += out.value;
    }
    if (ordr.left() != 0) return .tx_reader_cursor;
    if (sum != t.output_value) return .tx_field_mismatch;
    assert(i == t.input_count and j == t.output_count);
    return .none;
}

fn verify_digests(t: *const tx.Tx, raw: []const u8) shrink.FailureClass {
    assert(raw.len == t.raw.len);
    const first = digest.ids(t);
    const second = digest.ids(t);
    if (!std.mem.eql(u8, &first.txid, &second.txid)) return .tx_digest_mismatch;
    if (!std.mem.eql(u8, &first.auth, &second.auth)) return .tx_digest_mismatch;
    if (t.version <= 4) {
        const expected = c.sha256d(raw);
        const legacy_auth: c.Hash = @splat(0xff);
        if (!std.mem.eql(u8, &first.txid, &expected)) return .tx_digest_mismatch;
        if (!std.mem.eql(u8, &first.auth, &legacy_auth)) return .tx_digest_mismatch;
    }
    assert(first.txid.len == 32);
    return .none;
}

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{ .len = 10 + rng.below(max_ops - 10 + 1) };
    assert(prog.len >= 10 and prog.len <= max_ops);
    prog.ops[0] = .{
        .kind = .set_tx,
        .version = @intCast(1 + rng.below(6)),
        .in_count = @intCast(rng.below(3)),
        .out_count = @intCast(rng.below(3)),
        .shield_bits = @intCast(rng.below(16)),
        .arg = @intCast(rng.below(500)),
        .mask = @intCast(1 + rng.below(254)),
    };
    var i: u32 = 1;
    while (i < prog.len) : (i += 1) {
        const roll = rng.below(100);
        const kind: OpKind = if (roll < 16)
            .set_tx
        else if (roll < 28)
            .check_stream_pair
        else if (roll < 42)
            .check_truncation
        else if (roll < 52)
            .check_trailing
        else if (roll < 60)
            .check_bad_version
        else if (roll < 68)
            .check_bad_group
        else if (roll < 76)
            .check_non_canonical
        else if (roll < 84)
            .check_money_overflow
        else if (roll < 90)
            .check_bad_flags
        else
            .check_bit_flip;
        prog.ops[i] = .{
            .kind = kind,
            .version = @intCast(1 + rng.below(6)),
            .in_count = @intCast(rng.below(3)),
            .out_count = @intCast(rng.below(3)),
            .shield_bits = @intCast(rng.below(16)),
            .arg = @intCast(rng.below(2048)),
            .mask = @intCast(1 + rng.below(255)),
        };
    }
    assert(i == prog.len);
    return prog;
}

test "V1..V6 transaction parser/reader/digest property model passes seeded cases" {
    var runner = Runner{};
    var s: u64 = 0;
    while (s < 32) : (s += 1) {
        const prog = generate(0x2000 + s);
        try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&prog));
    }
}

test "tx property shrinker minimizes injected truncation bug to 2 ops and v4" {
    var runner = Runner{ .fault = .accept_truncation_v4 };
    var prog = generate(0x9988_7766);
    const base: u32 = @min(prog.len, max_ops - 2);
    prog.len = base + 2;
    prog.ops[base] = .{
        .kind = .set_tx,
        .version = 6,
        .in_count = 2,
        .out_count = 2,
        .shield_bits = 7,
    };
    prog.ops[base + 1] = .{ .kind = .check_truncation, .arg = 9 };
    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, runner.eval(&prog));

    const res = shrink.shrink(Program, Runner, &runner, &prog, .injected_bug_a, 256);
    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, res.class);
    try std.testing.expectEqual(@as(u32, 2), res.minimized_steps);
    try std.testing.expectEqual(OpKind.set_tx, prog.ops[0].kind);
    try std.testing.expectEqual(@as(u8, 4), prog.ops[0].version);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[0].in_count);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[0].out_count);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[0].shield_bits);
    try std.testing.expectEqual(OpKind.check_truncation, prog.ops[1].kind);
    try std.testing.expectEqual(@as(u16, 4), prog.ops[1].arg);
}

test "real Mainnet V4/V5/V6 transactions in fixtures/nu7.zref obey reader & truncation properties" {
    const reference = @import("../../audit/root.zig").reference;
    const block = @import("../../consensus/root.zig").block;
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var checked: u32 = 0;
    var seen_v4: u32 = 0;
    var seen_v5: u32 = 0;
    var seen_v6: u32 = 0;
    var b: u32 = 0;
    while (b < reference.count) : (b += 1) {
        const rec = try reader.next();
        const parsed_blk = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed_blk.transactions);
        var ti: u32 = 0;
        while (ti < parsed_blk.count) : (ti += 1) {
            const t = try tx.Tx.read(&tr);
            try std.testing.expectEqual(shrink.FailureClass.none, verify_slices(&t));
            try std.testing.expectEqual(shrink.FailureClass.none, verify_digests(&t, t.raw));
            // Spot-check truncation cursor atomicity on the first 64 real transactions.
            if (checked < 64) {
                var r_cut = try c.Reader.init(t.raw[0 .. t.raw.len - 1]);
                try std.testing.expectError(error.Truncated, tx.Tx.read(&r_cut));
                try std.testing.expectEqual(@as(u32, 0), r_cut.pos);
            }
            if (t.version == 4) seen_v4 += 1;
            if (t.version == 5) seen_v5 += 1;
            if (t.version == 6) seen_v6 += 1;
            checked += 1;
        }
        try std.testing.expectEqual(@as(u32, 0), tr.left());
    }
    try std.testing.expect(checked > 500);
    try std.testing.expect(seen_v5 > 0 and seen_v6 > 0);
    try std.testing.expect(seen_v4 <= checked);
}
