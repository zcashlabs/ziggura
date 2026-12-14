//! Ordered transparent script checks. A large transparent-only transaction
//! shares one sighash preparation and a read-only prevout slice across jobs.
//! Every range must succeed, including the last partial range.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const script = @import("script.zig");
const sighash = @import("sighash.zig");
const secp = @import("../../crypto/root.zig").secp256k1;
const Coin = sighash.Coin;
const Error = tx.Error || script.Error || sighash.Error;

pub const per_job: u32 = 256;
pub const max_parts: u32 = (c.max_block / 41 + per_job - 1) / per_job;

pub fn has_shielded(t: *const tx.Tx) bool {
    assert(t.version > 0 and t.version <= 6);
    assert(t.joinsplits.len <= c.max_block);
    return t.joinsplits.len != 0 or t.sapling.spend_count != 0 or
        t.sapling.output_count != 0 or t.orchard.count != 0 or t.ironwood.count != 0;
}

pub fn can_split(t: *const tx.Tx) bool {
    assert(t.input_count <= c.max_block / 41);
    comptime assert(per_job >= 2);
    return t.input_count > per_job and !t.is_coinbase() and !has_shielded(t);
}

pub const Plan = struct {
    prepared: sighash.Prepared,
    positions: [max_parts + 1]u32,
    parts: u32,

    /// Produce all boundaries before handing any part to a worker. Searching
    /// from input zero in each worker would make the split quadratic.
    pub fn init(t: *const tx.Tx, branch: u32, coins: []const Coin) Error!Plan {
        assert(can_split(t));
        var plan = Plan{
            .prepared = try sighash.Prepared.init(t, branch, coins),
            .positions = undefined,
            .parts = (t.input_count + per_job - 1) / per_job,
        };
        assert(plan.parts >= 2 and plan.parts <= max_parts);
        var r = try c.Reader.init(t.inputs);
        for (0..t.input_count) |i| {
            if (i % per_job == 0) plan.positions[i / per_job] = r.pos;
            _ = try tx.Input.read(&r);
        }
        assert(r.left() == 0);
        plan.positions[plan.parts] = r.pos;
        return plan;
    }

    pub fn range(self: *const Plan, part: u32) Range {
        assert(part < self.parts);
        assert(self.positions[part] < self.positions[part + 1]);
        const start = part * per_job;
        const stop = @min(start + per_job, self.prepared.input_count);
        assert(start < stop);
        return .{
            .prepared = self.prepared,
            .span = .{
                .first = start,
                .stop = stop,
                .offset = self.positions[part],
                .end = self.positions[part + 1],
            },
        };
    }
};

const Span = struct { first: u32, stop: u32, offset: u32, end: u32 };

pub const Range = struct {
    prepared: sighash.Prepared,
    span: Span,

    pub fn check(
        self: *const Range,
        machine: *script.Workspace,
        t: *const tx.Tx,
        coins: []const Coin,
    ) Error!void {
        assert(can_split(t));
        assert(self.span.stop - self.span.first <= per_job);
        return verify_span(machine, t, &self.prepared, coins, self.span);
    }
};

const Request = struct {
    transaction: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const Coin,
    position: u32 = 0,
    cursor: sighash.Cursor = .{},
    failure: ?sighash.Error = null,

    fn check(ctx: *const anyopaque, sig: []const u8, pk: []const u8, code: []const u8) bool {
        const self: *Request = @ptrCast(@alignCast(@constCast(ctx)));
        assert(sig.len <= 520);
        assert(pk.len <= 520);
        if (sig.len <= 1 or self.failure != null) return false;
        const input = sighash.Input{
            .index = self.position,
            .hash_type = sig[sig.len - 1],
            .script_code = code,
        };
        const hash = self.prepared.compute_with_cursor(
            &self.cursor,
            self.transaction,
            self.coins,
            input,
        ) catch |err| {
            self.failure = err;
            return false;
        };
        assert(self.position < self.coins.len);
        return secp.verify_digest(hash, sig[0 .. sig.len - 1], pk);
    }
};

pub fn verify(
    machine: *script.Workspace,
    t: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const Coin,
) Error!void {
    assert(!t.is_coinbase());
    assert(t.inputs.len <= c.max_block);
    return verify_span(machine, t, prepared, coins, .{
        .first = 0,
        .stop = t.input_count,
        .offset = 0,
        .end = @intCast(t.inputs.len),
    });
}

fn verify_span(
    machine: *script.Workspace,
    t: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const Coin,
    span: Span,
) Error!void {
    assert(t.input_count == coins.len);
    assert(span.first <= span.stop and span.stop <= coins.len);
    assert(span.offset <= span.end and span.end <= t.inputs.len);
    var req = Request{ .transaction = t, .prepared = prepared, .coins = coins };
    req.cursor = .{
        .inputs_ptr = t.inputs.ptr,
        .inputs_len = @intCast(t.inputs.len),
        .input_index = span.first,
        .input_pos = span.offset,
    };
    var inputs = try c.Reader.init(t.inputs);
    inputs.pos = span.offset;
    for (coins[span.first..span.stop], span.first..) |coin, n| {
        req.position = @intCast(n);
        const input = try tx.Input.read(&inputs);
        const passed = script.verify(machine, input.script, coin.script, .{
            .ctx = &req,
            .verify = Request.check,
        }, .{ .tx_lock_time = t.lock_time, .input_sequence = input.sequence });
        if (req.failure) |err| return err;
        try passed;
    }
    assert(inputs.pos == span.end);
}
