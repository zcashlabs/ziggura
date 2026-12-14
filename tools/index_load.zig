//! Opt-in capacity check for one production-size state index (about 11 GiB).
//! tools/zig run -O ReleaseSafe --dep zakura -Mroot=tools/index_load.zig -Mzakura=src/root.zig
//! The first two counts use the NU7 fixture's tree sizes. All keys are synthetic.
//! The remaining load is a stress case. It is not a count of historical Sapling spends.
const std = @import("std");
const assert = std.debug.assert;
const index = @import("zakura").state.index;
const zero: index.Hash = @splat(0);
const orchard = 50_480_873;
const ironwood = 1_050_414;
const limits = index.Limits{
    .cells = 1 << 27,
    .changes = 1 << 18,
    .scripts = 2 * 1024 * 1024 * 1024,
};

fn synthetic_key(id: u32) index.Key {
    var hash = zero;
    std.mem.writeInt(u32, hash[0..4], id, .little);
    std.mem.writeInt(u64, hash[8..16], 0x1562608823529, .little);
    const pool: index.Pool = if (id < orchard)
        .orchard
    else if (id < orchard + ironwood)
        .ironwood
    else
        .sapling;
    assert(id < limits.cells);
    assert(std.mem.readInt(u32, hash[0..4], .little) == id);
    return index.nullifier(pool, hash);
}

fn fill(db: *index.Index, target: u32) !void {
    assert(db.live < target);
    assert(target <= limits.cells);
    while (db.live < target) {
        const height: u32 = @intCast(db.stamp.generation + 1);
        const end = @min(db.live + 16_384, target);
        try db.begin(db.stamp);
        for (db.live..end) |i| {
            db.mark(synthetic_key(@intCast(i)), height) catch |err| {
                db.discard();
                std.debug.print("failed at key {d}, committed {d}\n", .{ i, db.live });
                return err;
            };
        }
        var tip = zero;
        std.mem.writeInt(u32, tip[0..4], height, .little);
        db.publish(tip);
        if (db.live != end) return error.BadCount;
    }
    std.debug.print("committed {d} / {d}\n", .{ db.live, db.table.len });
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    const r = index.Reservation;
    const bytes = try allocator.alignedAlloc(u8, .fromByteUnits(r.alignment), r.size(limits));
    defer allocator.free(bytes);
    const memory = r.bind(limits, bytes);
    @memset(memory.table, .{});
    @memset(memory.mapping, 0);
    var db = index.Index{
        .stamp = .{ .generation = 0, .tip = zero },
        .table = memory.table,
        .mapping = memory.mapping,
        .scripts = memory.scripts,
        .writes = memory.writes,
        .added_scripts = memory.added_scripts,
    };
    std.debug.print("cell {d} reservation {d} bytes\n", .{
        @sizeOf(@TypeOf(memory.table[0])), bytes.len,
    });
    const unit = limits.cells / 16;
    const targets = [_]u32{ orchard + ironwood, 8 * unit, 9 * unit, 10 * unit, 12 * unit };
    for (targets) |target| try fill(&db, target);
    for (0..db.live) |i| {
        if (!try db.contains(synthetic_key(@intCast(i)))) return error.MissingKey;
    }
    for (db.live..db.live + 65_536) |i| {
        if (try db.contains(synthetic_key(@intCast(i)))) return error.UnexpectedKey;
    }
    std.debug.print("PASS {d} lookups, 65536 absent\n", .{db.live});
}
