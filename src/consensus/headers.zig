//! Parent-specific context shared by live validation, fork checks and offline replay.
//! An independent snapshot can be validated without mutating the published parent.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const block = @import("block.zig");
const pow = @import("pow.zig");
const difficulty = @import("difficulty.zig");

pub const Error = block.Error || pow.Error || difficulty.Error || error{
    HeightOverflow,
    WrongDifficulty,
    WorkOverflow,
    FutureBlock,
};

pub fn check_pow(network: rules.Network, header: *const block.Header) Error!u256 {
    const net: difficulty.Network = @enumFromInt(@intFromEnum(network));
    const limit = difficulty.pow_limit(net);
    const target = try pow.decode_target(header.bits);
    if (target > limit) return error.TargetExceedsLimit;
    // Regtest deliberately disables Equihash. Its blocks are never eligible on a public net.
    if (network != .regtest) {
        if (header.solution.len != 1344 or header.raw.len != 1487) return error.WrongSolution;
        try pow.check_hash(header.hash, header.bits, limit);
        try pow.verify_equihash(header.raw[0..140], header.solution[0..1344]);
    } else if (header.solution.len != 36) return error.WrongSolution;
    const work = pow.work(target);
    assert(work > 0);
    assert(target <= limit);
    return work;
}

pub const Chain = struct {
    network: rules.Network,
    height: u32,
    tip: c.Hash,
    work: u256,
    samples: [difficulty.need_history]difficulty.Sample = undefined,
    count: u32 = 0,

    pub fn init(network: rules.Network) Error!Chain {
        const first = try block.Parsed.parse(block.genesis(network), network);
        assert(std.mem.eql(u8, &first.header.parent, &c.zero));
        const chain = seed(network, 0, &first.header, try check_pow(network, &first.header));
        assert(chain.count == 1);
        assert(chain.height == 0);
        return chain;
    }

    // Only the offline fixture reader starts from an explicit recorded ancestor.
    pub fn seed(
        network: rules.Network,
        height: u32,
        header: *const block.Header,
        work: u256,
    ) Chain {
        assert(work > 0);
        var chain = Chain{
            .network = network,
            .height = height,
            .tip = header.hash,
            .work = work,
        };
        chain.remember(header);
        assert(chain.count == 1);
        return chain;
    }

    fn remember(self: *Chain, header: *const block.Header) void {
        assert(self.count <= self.samples.len);
        const len = @min(self.count, self.samples.len - 1);
        std.mem.copyBackwards(difficulty.Sample, self.samples[1 .. len + 1], self.samples[0..len]);
        self.samples[0] = .{ .time = header.time, .bits = header.bits };
        self.count = len + 1;
        assert(self.count <= difficulty.need_history);
        assert(self.samples[0].bits == header.bits);
    }

    pub fn next_height(self: *const Chain) Error!u32 {
        assert(self.count > 0);
        assert(self.count <= difficulty.need_history);
        return std.math.add(u32, self.height, 1) catch error.HeightOverflow;
    }

    pub fn check_context(
        self: *const Chain,
        header: *const block.Header,
        now: u64,
    ) Error!void {
        const net: difficulty.Network = @enumFromInt(@intFromEnum(self.network));
        const height = try self.next_height();
        const history = self.samples[0..self.count];
        if (!std.mem.eql(u8, &header.parent, &self.tip)) return error.WrongParent;
        if (net == .regtest) {
            // With proof of work disabled, Zakura still requires a positive
            // in-range target. Count its actual work in advance(), even when
            // the miner chose a harder target than the default template.
            const target = pow.decode_target(header.bits) catch return error.WrongDifficulty;
            if (target > difficulty.pow_limit(net)) return error.WrongDifficulty;
        } else {
            const expected = try difficulty.expected_bits(net, height, header.time, history);
            if (header.bits != expected) return error.WrongDifficulty;
        }
        switch (try difficulty.check_time(net, height, header.time, now, history)) {
            .now => {},
            .retry_at => return error.FutureBlock,
        }
        assert(history.len <= height);
        assert(self.height + 1 == height);
    }

    pub fn advance(self: *Chain, header: *const block.Header, now: u64) Error!void {
        const before = self.height;
        try self.check_context(header, now);
        const work = try check_pow(self.network, header);
        try self.extend_recording(header, work);
        assert(self.height == before + 1);
        assert(std.mem.eql(u8, &self.tip, &header.hash));
    }

    // The first historical samples lack predecessor timestamps. They are never published.
    pub fn extend_recording(self: *Chain, header: *const block.Header, work: u256) Error!void {
        if (!std.mem.eql(u8, &header.parent, &self.tip)) return error.WrongParent;
        const height = try self.next_height();
        const total = std.math.add(u256, self.work, work) catch return error.WorkOverflow;
        assert(total > self.work);
        self.height = height;
        self.work = total;
        self.tip = header.hash;
        self.remember(header);
        assert(self.samples[0].time == header.time);
    }
};

comptime {
    for (std.meta.fields(rules.Network)) |field| {
        assert(field.value == @intFromEnum(@field(difficulty.Network, field.name)));
    }
    assert(@sizeOf(Chain) <= 1024);
}

test "all public genesis work and the first ten contiguous Mainnet headers" {
    _ = try Chain.init(.regtest);
    _ = try Chain.init(.testnet);
    var chain = try Chain.init(.mainnet);
    inline for (1..11) |height| {
        const path = std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{height});
        const parsed = try block.Parsed.parse(@embedFile(path), .mainnet);
        try chain.advance(&parsed.header, parsed.header.time);
        try std.testing.expectEqual(height, chain.height);
    }
}

test "future, bad target, and wrong parent do not advance the tip" {
    var chain = try Chain.init(.mainnet);
    const first = try block.Parsed.parse(@embedFile("../testdata/mainnet/main-1.bin"), .mainnet);
    const old = chain.tip;
    const old_work = chain.work;
    var candidate = first.header;
    const early = candidate.time - 7201;
    try std.testing.expectError(error.FutureBlock, chain.advance(&candidate, early));
    candidate.bits -= 1;
    try std.testing.expectError(error.WrongDifficulty, chain.advance(&candidate, candidate.time));
    candidate.parent[0] ^= 0x80;
    try std.testing.expectError(error.WrongParent, chain.advance(&candidate, candidate.time));
    try std.testing.expectEqual(0, chain.height);
    try std.testing.expectEqual(old, chain.tip);
    try std.testing.expectEqual(old_work, chain.work);
    try chain.advance(&first.header, first.header.time - 7200);
}
