//! Construct reproducible Regtest blocks and submit them through the node.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const node = @import("../node/root.zig").host;
const regtest = @import("../node/root.zig").regtest;
const transport = @import("../daemon/root.zig").tcp;
const print = @import("io.zig").print;
const group_limit = @import("io.zig").group_limit;

const Generated = struct {
    random: @import("../common/root.zig").seed.Random,
    assembly: *regtest.Workspace,
    last_len: u32 = 0,

    pub fn next(
        self: *Generated,
        parent: *const @import("../state/root.zig").ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        const params = regtest.Params{ .tag = self.random.next(), .nonce = self.random.next() };
        const out = scratch[0..512];
        const raw = if (parent.modern)
            try regtest.modern_candidate(parent, params, self.assembly, out)
        else
            try regtest.candidate(parent, params, out);
        assert(raw.ptr == out.ptr);
        assert(raw.len > 0 and raw.len <= out.len);
        self.last_len = @intCast(raw.len);
        return raw;
    }
};

pub fn mine(
    allocator: std.mem.Allocator,
    host: *node.Production,
    args: *std.process.ArgIterator,
    quiet: bool,
) !void {
    if (host.network != .regtest) return error.PrivateNetworkOnly;
    const blocks = args.next() orelse return error.MissingCount;
    const start = args.next() orelse return error.MissingSeed;
    const limit = if (quiet) try group_limit(args) else 1;
    if (args.next() != null) return error.InvalidArguments;
    const count = try std.fmt.parseUnsigned(u32, blocks, 10);
    const max: u32 = if (quiet) 1 << 20 else 4096;
    if (count < 1 or count > max) return error.BadStepCount;
    if (count >= host.catalog.entries.len - host.catalog.height) return error.CatalogFull;
    const seed = try std.fmt.parseUnsigned(u64, start, 0);
    const before = host.catalog.height;
    const now = try transport.seconds();
    const assembly = try allocator.create(regtest.Workspace);
    defer allocator.destroy(assembly);
    var source = Generated{ .random = .{ .state = seed }, .assembly = assembly };
    var done: u32 = 0;
    for (0..count) |_| {
        const n = @min(limit, count - done);
        const accepted = try host.append_offline(&source, n, now);
        assert(accepted == n);
        done += accepted;
        if (quiet) {
            if (host.catalog.height % 32768 < n) {
                try print("height {d} occupied {d} slots {d}\n", .{
                    host.catalog.height, host.index.live, host.index.table.len,
                });
            }
        } else {
            assert(n == 1);
            const bytes = host.memory.scratch[0..source.last_len];
            try print("mined {d} {s} {x}\n", .{
                host.catalog.height, &c.display(host.catalog.tip()), bytes,
            });
        }
        if (done == count) break;
    }
    assert(host.catalog.height == before + count);
}
