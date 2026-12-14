//! Independent, directly indexed coin oracle. Production uses a bounded hash
//! table with tombstones, script storage and reversible publication.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const index = @import("../state/root.zig").index;
const Random = @import("../common/root.zig").seed.Random;

const slots = 32;
const mutations = 16;
pub const steps_max: u32 = 4096;
const Store = index.Memory(.{
    .cells = 64,
    .changes = mutations,
    .scripts = 64 * 1024,
    .added_scripts = 16 * mutations,
});

const Entry = struct {
    height: u32,
    amount: i64,
    script: [16]u8,
    coinbase: bool,

    fn same(self: *const Entry, other: index.Coin) bool {
        assert(self.amount > 0);
        assert(self.height <= steps_max);
        return self.amount == other.amount and self.height == other.height and
            self.coinbase == other.coinbase and std.mem.eql(u8, &self.script, other.script);
    }
};

const Model = [slots]?Entry;
const Mismatch = error{ ModelMismatch, BadStepCount };
pub const Error = Mismatch || index.Error;

pub const Result = struct {
    published: u32 = 0,
    rejected: u32 = 0,
    reversed: u32 = 0,
    attempts: u32 = 0,
    digest: c.Hash = c.zero,
};

fn compare(store: *const index.Index, model: *const Model, overlay: bool) Error!void {
    var live: u32 = 0;
    for (model, 0..) |expected, id| {
        const key = index.outpoint(c.zero, @intCast(id));
        if (store.lookup(key, overlay)) |actual| {
            const entry = expected orelse return error.ModelMismatch;
            if (!entry.same(actual)) return error.ModelMismatch;
            live += 1;
        } else |err| {
            if (err != error.MissingCoin) return err;
            if (expected != null) return error.ModelMismatch;
        }
    }
    const size = if (overlay) store.pending_live else store.live;
    if (live != size) return error.ModelMismatch;
    assert(live <= slots);
    assert(model.len == slots);
}

fn change(
    store: *index.Index,
    model: *Model,
    random: *Random,
    height: u32,
) Error!bool {
    const id = random.below(slots);
    const key = index.outpoint(c.zero, id);
    assert(id < slots);
    const spend = (model[id] != null) != (random.below(12) == 0);
    if (spend) {
        if (store.spend(key)) |actual| {
            const old = model[id] orelse return error.ModelMismatch;
            if (!old.same(actual)) return error.ModelMismatch;
            model[id] = null;
            return true;
        } else |err| {
            if (err == error.MissingCoin and model[id] == null) return false;
            return err;
        }
    }
    var value: Entry = .{
        .amount = 1 + @as(i64, random.below(10_000_000)),
        .height = height,
        .coinbase = random.below(5) == 0,
        .script = undefined,
    };
    random.fill(&value.script);
    store.insert(key, .{
        .amount = value.amount,
        .height = height,
        .coinbase = value.coinbase,
        .script = &value.script,
    }) catch |err| {
        if (err == error.AlreadyPresent and model[id] != null) return false;
        if (err == error.ScriptCapacity) return false;
        return err;
    };
    if (model[id] != null) return error.ModelMismatch;
    model[id] = value;
    assert(store.pending_live <= slots);
    return true;
}

pub fn run(seed: u64, steps: u32) Error!Result {
    if (steps == 0 or steps > steps_max) return error.BadStepCount;
    var random = Random{ .state = seed };
    var memory: Store = undefined;
    var store = memory.init(c.zero);
    var model: Model = @splat(null);
    var result = Result{};
    for (0..steps) |i| {
        var next = model;
        const prior = store.stamp;
        try store.begin(prior);
        const length = 1 + random.below(mutations);
        const complete = for (0..length) |_| {
            result.attempts += 1;
            const valid = try change(&store, &next, &random, @intCast(i + 1));
            try compare(&store, &model, false);
            try compare(&store, &next, true);
            if (!valid) break false;
        } else true;
        if (!complete or random.below(8) == 0) {
            store.discard();
            result.rejected += 1;
            if (!store.stamp.same(prior)) return error.ModelMismatch;
        } else {
            var tip: c.Hash = undefined;
            random.fill(&tip);
            store.publish(tip);
            result.published += 1;
            try compare(&store, &next, false);
            if (random.below(4) == 0) {
                try store.undo_last(store.stamp);
                result.reversed += 1;
            } else {
                model = next;
            }
            if (store.stamp.same(prior)) return error.ModelMismatch;
        }
        try compare(&store, &model, false);
        result.digest = c.sha256d(&(result.digest ++ store.stamp.tip));
    }
    assert(result.published + result.rejected == steps);
    assert(result.reversed <= result.published);
    return result;
}

test "model agrees with the overlay at every mutation across seeded schedules" {
    for (0..32) |seed| {
        const result = run(seed, 64) catch |err| {
            std.debug.print("State model divergence, seed={d}\n", .{seed});
            return err;
        };
        try std.testing.expect(result.published > 0);
        try std.testing.expect(result.rejected > 0);
    }
}

test "two identical recordings have the same transitions and digest" {
    const first = try run(0xbad5eed, 128);
    const second = try run(0xbad5eed, 128);
    try std.testing.expectEqualDeep(first, second);
    try std.testing.expect(first.reversed > 0);
    try std.testing.expectError(error.BadStepCount, run(0, 0));
}
