//! Construct reproducible Regtest blocks or mine public Testnet/Mainnet Equihash blocks.
const std = @import("std");
const p = std.posix;
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const equihash = @import("../consensus/root.zig").equihash_solver;
const pow = @import("../consensus/root.zig").pow;
const node = @import("../node/root.zig").host;
const node_mining = @import("../node/root.zig").mining;
const regtest = @import("../node/root.zig").regtest;
const transport = @import("../daemon/root.zig").tcp;
const print = @import("io.zig").print;
const group_limit = @import("io.zig").group_limit;
const session = @import("session.zig");

const reserve_flags: p.MAP = blk: {
    var flags: p.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(p.MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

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
    if (host.network != .regtest) {
        if (quiet) return error.PrivateNetworkOnly;
        return mine_public(allocator, host, args);
    }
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

fn parse_public_payout(
    network: @import("../chain/root.zig").rules.Network,
    args: *std.process.ArgIterator,
) !node_mining.Payout {
    const flag = args.next() orelse return error.MissingAddress;
    const value = args.next() orelse return error.MissingAddress;
    if (std.mem.eql(u8, flag, "--miner-address")) {
        return node_mining.parse_payout(network, value, null);
    }
    if (std.mem.eql(u8, flag, "--miner-pq-lock")) {
        return node_mining.parse_payout(network, null, value);
    }
    return error.InvalidArguments;
}

fn mine_public(
    allocator: std.mem.Allocator,
    host: *node.Production,
    args: *std.process.ArgIterator,
) !void {
    const payout = try parse_public_payout(host.network, args);
    const count = if (args.next()) |s| try std.fmt.parseUnsigned(u32, s, 10) else 1;
    const max_nonces = if (args.next()) |s| try std.fmt.parseUnsigned(u32, s, 10) else 256;
    if (args.next() != null or count == 0 or max_nonces == 0) return error.InvalidArguments;

    const ws_arena = try p.mmap(
        null,
        @sizeOf(equihash.Workspace),
        p.PROT.READ | p.PROT.WRITE,
        reserve_flags,
        -1,
        0,
    );
    defer p.munmap(ws_arena);
    const ws: *equihash.Workspace = @ptrCast(@alignCast(ws_arena.ptr));
    const work = try allocator.create(node_mining.Workspace);
    defer allocator.destroy(work);
    const raw_buf = try allocator.alloc(u8, c.max_block);
    defer allocator.free(raw_buf);

    var mined: u32 = 0;
    for (0..count) |_| {
        const now: u32 = @intCast(try transport.seconds());
        var nonce: [32]u8 = undefined;
        session.entropy.bytes(&nonce);
        const tag = session.entropy.int(u64);
        const raw = try node_mining.candidate(
            &host.head,
            payout,
            now,
            tag,
            nonce,
            null,
            &host.index,
            work,
            raw_buf,
        );
        const bits = std.mem.readInt(u32, raw[104..108], .little);
        const target = try pow.decode_target(bits);
        const res = equihash.mine_header(
            ws,
            raw_buf[0..equihash.header_bytes],
            target,
            max_nonces,
            null,
        );
        if (!res.found) return error.MiningLimitReached;
        _ = try host.accept(raw, try transport.seconds());
        mined += 1;
        try print("mined {d} {s} nonces {d} solutions {d}\n", .{
            host.catalog.height, &c.display(res.hash), res.nonces_checked, res.solutions_checked,
        });
    }
    assert(mined == count);
    assert(!host.stopped);
}
