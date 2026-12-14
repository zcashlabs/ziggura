//! Deterministic property, shrinking, boundary, real Mainnet (`main-1..9.bin` +
//! runtime `fixtures/nu7.zref`), and modern Regtest NU8 (`regtest-nu8.bin`) tests
//! for `src/sim/models/group.zig`.
//!
//! Provenance & licenses:
//! - Mainnet blocks 1..9 (`src/testdata/main-*.bin`), modern Regtest NU7/NU8 fixture
//!   (`src/testdata/regtest/regtest-nu8.bin`), and runtime `fixtures/nu7.zref` via
//!   `src/audit/reference.zig`: local `zakura-zig` test vectors.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../../node/root.zig").host;
const reference = @import("../../audit/root.zig").reference;
const gm = @import("group.zig");

const fixed_now: u64 = std.math.maxInt(u32);
const test_id: journal.JournalId = @splat(0x71);

const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls <= 16);
        assert(@sizeOf(CountingAllocator) > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_cb,
                .resize = resize_cb,
                .remap = remap_cb,
                .free = free_cb,
            },
        };
    }

    fn alloc_cb(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        self.alloc_calls += 1;
        assert(self.alloc_calls <= 16);
        return self.child.rawAlloc(len, a, ra);
    }

    fn resize_cb(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(m.len > 0);
        assert(n > 0);
        return self.child.rawResize(m, a, n, ra);
    }

    fn remap_cb(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(m.len > 0);
        assert(n > 0);
        return self.child.rawRemap(m, a, n, ra);
    }

    fn free_cb(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(m.len > 0);
        assert(self.alloc_calls > 0);
        self.child.rawFree(m, a, ra);
    }
};

const SliceSource = struct {
    blocks: []const []const u8,
    pos: u32 = 0,

    pub fn next(
        self: *SliceSource,
        _: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(self.pos <= self.blocks.len);
        if (self.pos >= self.blocks.len) return null;
        const raw = self.blocks[self.pos];
        assert(raw.len <= scratch.len);
        @memcpy(scratch[0..raw.len], raw);
        self.pos += 1;
        return scratch[0..raw.len];
    }
};

const FramedSource = struct {
    reader: c.Reader,
    remaining: u32,

    pub fn next(
        self: *FramedSource,
        _: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(self.remaining <= 64);
        if (self.remaining == 0) return null;
        const len = try self.reader.int(u32);
        const raw = try self.reader.take(len);
        assert(raw.len <= scratch.len);
        @memcpy(scratch[0..raw.len], raw);
        self.remaining -= 1;
        return scratch[0..raw.len];
    }
};

test "group_model.run is deterministic, zero-hot-path-alloc, and validates case bounds" {
    var f: gm.Failure = .{};
    try testing.expectError(error.InvalidCaseCount, gm.run(testing.allocator, 0, 0, &f));
    try testing.expectError(
        error.InvalidCaseCount,
        gm.run(testing.allocator, 0, gm.max_cases + 1, &f),
    );

    var counter = CountingAllocator{ .child = testing.allocator };
    const r1 = try gm.run(counter.allocator(), 0, 24, &f);
    try testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try testing.expectEqual(@as(u64, 0), r1.seed);
    try testing.expectEqual(@as(u32, 24), r1.cases);
    try testing.expect(r1.steps >= 24 * 6 and f.detail == null);

    const r2 = try gm.run(testing.allocator, 0, 24, &f);
    try testing.expectEqualDeep(r1, r2);
    const r3 = try gm.run(testing.allocator, 1, 24, &f);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "single-block write faults stop inside the operation" {
    const runner = try testing.allocator.create(gm.Runner);
    defer testing.allocator.destroy(runner);
    runner.fault = .none;
    for ([_]bool{ false, true }) |mapped| {
        for (0..8) |arg| {
            var p = gm.Program{ .mapped = mapped, .len = 1 };
            p.ops[0] = .{
                .kind = .append_disk_fault,
                .limit = 0,
                .avail = 5,
                .arg = @intCast(arg),
                .flag = true,
            };
            try testing.expectEqual(gm.FailureClass.none, runner.eval(&p));
        }
    }
}

test "class-preserving shrinking minimizes injected bugs and replays via failure.seed" {
    for ([_]struct { seed: u64, fault: gm.Fault }{
        .{ .seed = 10, .fault = .partial_eof_bug },
        .{ .seed = 50, .fault = .disk_fault_bug },
    }) |tc| {
        var f: gm.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            gm.run_with_fault(testing.allocator, tc.seed, 48, &f, tc.fault),
        );
        try testing.expectEqual(gm.FailureClass.injected_bug_a, f.class);
        try testing.expectEqual(@as(u32, 1), f.minimized);
        try testing.expect(f.minimized < f.steps and f.detail != null);

        var replay: gm.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            gm.run_with_fault(testing.allocator, f.seed, 1, &replay, tc.fault),
        );
        try testing.expectEqual(f.minimized, replay.minimized);
        try testing.expectEqual(f.shrink_rounds, replay.shrink_rounds);
        try testing.expectEqualStrings(f.text(), replay.text());
    }

    const runner = try testing.allocator.create(gm.Runner);
    defer testing.allocator.destroy(runner);
    runner.fault = .class_slide_guard;
    var prog = gm.Program{ .mapped = true, .len = 6 };
    prog.ops[0] = .{ .kind = .append_bad_size };
    prog.ops[1] = .{ .kind = .accept_single, .tag = 9 };
    prog.ops[2] = .{ .kind = .append_group, .limit = 4, .avail = 2, .tag = 7 };
    prog.ops[3] = .{ .kind = .crash_reopen };
    prog.ops[4] = .{ .kind = .append_corrupt, .limit = 3, .avail = 1, .arg = 2 };
    prog.ops[5] = .{ .kind = .rollback, .arg = 0 };

    try testing.expectEqual(gm.FailureClass.injected_bug_a, runner.eval(&prog));
    const shrunk = gm.shrink(runner, &prog, .injected_bug_a, 128);
    try testing.expectEqual(gm.FailureClass.injected_bug_a, shrunk.class);
    try testing.expectEqual(@as(u32, 1), shrunk.minimized_steps);
    try testing.expect(!prog.mapped and prog.ops[0].kind == .append_group);
    try testing.expectEqual(gm.FailureClass.injected_bug_a, runner.eval(&prog));
}

test "real Mainnet blocks 1..9 and runtime fixtures/nu7.zref verify grouped vs sequential" {
    const runner = try testing.allocator.create(gm.Runner);
    defer testing.allocator.destroy(runner);
    const main_blocks = [_][]const u8{
        @embedFile(
            "../../testdata/mainnet/main-1.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-2.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-3.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-4.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-5.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-6.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-7.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-8.bin",
        ),
        @embedFile("../../testdata/mainnet/main-9.bin"),
    };
    var g_disk = journal.FaultStore.init(&runner.g_staged, &runner.g_durable);
    var s_disk = journal.FaultStore.init(&runner.s_staged, &runner.s_durable);
    var g_host: node.Trial = undefined;
    var s_host: node.Trial = undefined;
    try g_host.open(&runner.g_mem, &g_disk, .mainnet, test_id, fixed_now);
    try s_host.open(&runner.s_mem, &s_disk, .mainnet, test_id, fixed_now);

    const max_g = journal.replacement_max;
    var src = SliceSource{ .blocks = &main_blocks };
    try testing.expectEqual(@as(u32, 4), try g_host.append_offline(&src, 4, fixed_now));
    try testing.expectEqual(@as(u32, 4), try g_host.append_offline(&src, 4, fixed_now));
    try testing.expectEqual(@as(u32, 1), try g_host.append_offline(&src, max_g, fixed_now));
    try testing.expectEqual(@as(u32, 0), try g_host.append_offline(&src, 4, fixed_now));
    try testing.expectError(error.InvalidGroupSize, g_host.append_offline(&src, 0, fixed_now));
    try testing.expectError(
        error.InvalidGroupSize,
        g_host.append_offline(&src, max_g + 1, fixed_now),
    );
    for (main_blocks) |raw| _ = try s_host.accept(raw, fixed_now);
    try testing.expectEqual(gm.FailureClass.none, gm.verify_equal(&g_host, &s_host));

    const zref = try std.fs.cwd().readFileAlloc(testing.allocator, "fixtures/nu7.zref", 64 << 20);
    defer testing.allocator.free(zref);
    var reader = try reference.Reader.init(zref);
    const rec = try reader.next();
    const bad = [_][]const u8{rec.bytes};
    var bad_src = SliceSource{ .blocks = &bad };
    const stamp0 = g_host.index.stamp;
    try testing.expectError(error.WrongParent, g_host.append_offline(&bad_src, 2, fixed_now));
    try testing.expect(g_host.index.stamp.same(stamp0));
    try testing.expectEqual(gm.FailureClass.none, gm.verify_equal(&g_host, &s_host));
}

test "modern Regtest NU7->NU8 open_profile grouped publication matches sequential replay" {
    const runner = try testing.allocator.create(gm.Runner);
    defer testing.allocator.destroy(runner);
    var g_disk = journal.FaultStore.init(&runner.g_staged, &runner.g_durable);
    var s_disk = journal.FaultStore.init(&runner.s_staged, &runner.s_durable);
    var g_host: node.Trial = undefined;
    var s_host: node.Trial = undefined;
    const map = &runner.g_staged;
    try g_host.open_mapped(&runner.g_mem, &g_disk, .regtest, test_id, fixed_now, true, map);
    try s_host.open_profile(&runner.s_mem, &s_disk, .regtest, test_id, fixed_now, true);

    const fixture = @embedFile("../../testdata/regtest/regtest-nu8.bin");
    var g_src = FramedSource{ .reader = try c.Reader.init(fixture), .remaining = 33 };
    try testing.expectEqual(@as(u32, 10), try g_host.append_offline(&g_src, 10, fixed_now));
    try testing.expectEqual(@as(u32, 18), try g_host.append_offline(&g_src, 18, fixed_now));
    try testing.expectEqual(@as(u32, 5), try g_host.append_offline(&g_src, 16, fixed_now));
    try testing.expectEqual(@as(u32, 0), try g_host.append_offline(&g_src, 4, fixed_now));

    var s_reader = try c.Reader.init(fixture);
    for (0..33) |_| _ = try s_host.accept(try s_reader.take(try s_reader.int(u32)), fixed_now);
    try testing.expectEqual(gm.FailureClass.none, gm.verify_equal(&g_host, &s_host));

    g_disk.crash_drop_unflushed();
    try g_host.open_mapped(&runner.g_mem, &g_disk, .regtest, @splat(0x72), fixed_now, true, map);
    try testing.expectEqual(gm.FailureClass.none, gm.verify_equal(&g_host, &s_host));
}

test "groups replay includes the last seed and wraps to zero" {
    // At maxInt(u64), the minimized case selected one block and a write fault.
    // The byte budget must stop inside the single-block write, before it completes.
    var f = gm.Failure{};
    const report = try gm.run(testing.allocator, std.math.maxInt(u64) - 1, 32, &f);
    var digest: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &digest,
        "4d039a99aa4b51c5c199564a25a6388e075a8e8a884061c36eeed3dabd76fbc4",
    );
    try testing.expectEqual(370, report.steps);
    try testing.expectEqual(digest, report.digest);
}
