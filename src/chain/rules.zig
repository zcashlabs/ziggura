//! Epochs are derived from the network and candidate height, never from a peer.
//! Keep the private profile explicit. It has no authority on either public chain.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("transaction.zig");
pub const Network = enum { mainnet, testnet, regtest };
// Zakura parameters/network/testnet.rs::new_regtest enables unshielded
// coinbase spending on the private network. Maturity applies on every network.
// Treat both kinds of transparent output alike, including PQ outputs.
pub const OriginError = error{ WrongOrigin, ImmatureCoinbase, CoinbaseMustShield };

pub fn check_origin(
    network: Network,
    height: u32,
    created: u32,
    is_coinbase: bool,
    has_transparent: bool,
) OriginError!void {
    if (created == 0 or created > height) return error.WrongOrigin;
    assert(height >= created);
    assert(height > 0);
    if (!is_coinbase) return;
    if (height - created < 100) return error.ImmatureCoinbase;
    if (has_transparent and network != .regtest) return error.CoinbaseMustShield;
}

pub const Epoch = enum(u8) {
    sprout,
    overwinter,
    sapling,
    blossom,
    heartwood,
    canopy,
    nu5,
    nu6,
    nu6_1,
    nu6_2,
    nu6_3,
    nu7,
    nu8,
    nu9,

    pub fn branch(self: Epoch) u32 {
        const ids = [_]u32{
            0,          0x5ba81b19, 0x76b809bb, 0x2bb40e60, 0xf5b9230b,
            0xe9ff75a6, 0xc2d6d0b4, 0xc8e71055, 0x4dec4df0, 0x5437f330,
            0x37a5165b, 0x77190ad9, 0x42e13092, 0x3d9f4c21,
        };
        comptime assert(ids.len == std.meta.fields(Epoch).len);
        const value = ids[@intFromEnum(self)];
        assert((value == 0) == (self == .sprout));
        return value;
    }

    pub fn at_least(self: Epoch, start: Epoch) bool {
        comptime assert(@intFromEnum(Epoch.sprout) == 0);
        comptime assert(@intFromEnum(Epoch.nu7) > @intFromEnum(Epoch.nu6_3));
        return @intFromEnum(self) >= @intFromEnum(start);
    }

    pub fn permits(self: Epoch, version: u32) bool {
        comptime assert(tx.groups.len == 8);
        comptime assert(tx.groups[6] != tx.groups[7]);
        return switch (version) {
            1, 2 => self == .sprout,
            3 => self == .overwinter,
            4 => self.at_least(.sapling) and !self.at_least(.nu7),
            5 => self.at_least(.nu5),
            6 => self.at_least(.nu6_3),
            7 => self.at_least(.nu8),
            else => false,
        };
    }
};

const public_main = [_]u32{
    0,         347_500,   419_200,   653_600,   903_000,   1_046_400, 1_687_104,
    2_726_400, 3_146_400, 3_364_600, 3_428_143, 3_543_405, 3_685_000,
};
const public_test = [_]u32{
    0,         207_500,   280_000,   584_000,   903_800,   1_028_500, 1_842_420,
    2_976_000, 3_536_500, 4_052_000, 4_134_000, 4_465_026, 4_726_000,
};

pub fn epoch(network: Network, height: u32) Epoch {
    if (network == .regtest) return if (height == 0) .sprout else .canopy;
    const schedule: []const u32 = if (network == .mainnet) &public_main else &public_test;
    var active: Epoch = .sprout;
    assert(schedule[0] == 0);
    for (schedule[1..], 1..) |activation, i| {
        if (height < activation) break;
        active = @enumFromInt(i);
    }
    assert(height >= schedule[@intFromEnum(active)]);
    return active;
}

pub const Error = tx.Error || error{
    Branch,
    Coinbase,
    CoinbaseHeight,
    Expiry,
    Locked,
    MissingInput,
    MissingOutput,
    NullPrevout,
    BadBalance,
    ShieldedBudget,
    ProofLength,
    UnsupportedRule,
};

pub const nu7_action_limit: u32 = 330;

pub const Budget = struct {
    sapling: u32 = 0,
    orchard: u32 = 0,
    ironwood: u32 = 0,

    pub fn charge(self: *Budget, t: *const tx.Tx, active: Epoch) Error!void {
        const s = t.sapling.spend_count + t.sapling.output_count;
        const o = t.orchard.count;
        const i = t.ironwood.count;
        // A decoded block bounds these sums much more tightly than u32.
        assert(s + o + i <= c.max_block / 96);
        assert(self.sapling + self.orchard + self.ironwood <= c.max_block / 96);
        const after: Budget = .{
            .sapling = self.sapling + s,
            .orchard = self.orchard + o,
            .ironwood = self.ironwood + i,
        };
        if (active.at_least(.nu7)) {
            if (after.sapling > 300) return error.ShieldedBudget;
            if (after.sapling + after.orchard + after.ironwood > nu7_action_limit) {
                return error.ShieldedBudget;
            }
        }
        self.* = after;
    }
};

pub fn height_script(height: u32, buffer: *[6]u8) []const u8 {
    if (height <= 16) {
        buffer[0] = if (height == 0) 0 else @intCast(0x50 + height);
        return buffer[0..1];
    }
    // CScriptNum uses the high bit for sign. A leading zero preserves positivity.
    const bits: u32 = 32 - @as(u32, @clz(height));
    const len: u8 = @intCast(bits / 8 + 1);
    assert(len >= 1);
    assert(len <= 5);
    buffer[0] = len;
    std.mem.writeInt(u32, buffer[1..5], height, .little);
    buffer[5] = 0;
    assert(buffer[len] & 0x80 == 0);
    return buffer[0 .. 1 + len];
}

fn coinbase(t: *const tx.Tx, active: Epoch, height: u32) Error!void {
    assert(t.input_count == 1);
    assert(t.is_coinbase());
    var reader = try c.Reader.init(t.inputs);
    const input = try tx.Input.read(&reader);
    if (input.script.len < 2 or input.script.len > 100) return error.Coinbase;
    if (height != 0) {
        var prefix: [6]u8 = undefined;
        if (!std.mem.startsWith(u8, input.script, height_script(height, &prefix))) {
            return error.CoinbaseHeight;
        }
    }
    if (t.joinsplits.len != 0 or t.sapling.spend_count != 0) return error.Coinbase;
    if (!active.at_least(.heartwood) and t.sapling.output_count != 0) return error.Coinbase;
    if ((t.ironwood.flags | t.orchard.flags) & 1 != 0) return error.Coinbase;
    if (t.sapling.balance > 0 or t.ironwood.balance > 0 or t.orchard.balance > 0) {
        return error.Coinbase;
    }
    if (active.at_least(.nu5) and t.expiry != height) return error.Expiry;
}

fn action_rules(a: *const tx.Actions, active: Epoch) Error!void {
    assert(a.items.len == a.count * 820);
    assert(a.count <= c.max_block / 820);
    if (a.count == 0) return;
    if (a.flags & 3 == 0) return error.Flags;
    if (a.flags & 1 == 0 and a.balance > 0) return error.BadBalance;
    if (a.flags & 2 == 0 and a.balance < 0) return error.BadBalance;
    if (active.at_least(.nu6_3) and a.proof.len != 2720 + 2272 * a.count) {
        return error.ProofLength;
    }
}

pub fn transaction_rules(
    t: *const tx.Tx,
    active: Epoch,
    height: u32,
    block_time: u32,
    first: bool,
) Error!void {
    assert(t.raw.len <= c.max_block);
    assert(t.raw.len >= 10);
    if (!active.permits(t.version)) return error.Version;
    if (t.version >= 5 and t.branch != active.branch()) return error.Branch;
    if (first != t.is_coinbase()) return error.Coinbase;
    const s = &t.sapling;
    const actions = t.orchard.flags | t.ironwood.flags;
    if (t.inputs.len + t.joinsplits.len + s.spends.len == 0 and actions & 1 == 0) {
        return error.MissingInput;
    }
    if (t.outputs.len + t.joinsplits.len + s.outputs.len == 0 and actions & 2 == 0) {
        return error.MissingOutput;
    }
    if (s.spends.len == 0 and s.balance > 0) return error.BadBalance;
    if (s.outputs.len == 0 and s.balance < 0) return error.BadBalance;
    try action_rules(&t.orchard, active);
    try action_rules(&t.ironwood, active);
    if (active.at_least(.nu6_3)) {
        if (first and t.orchard.count > 0) return error.Coinbase;
        if (t.orchard.balance < 0) return error.BadBalance;
    }
    if (active.at_least(.nu8)) {
        if (first and s.output_count > 0) return error.Coinbase;
        if (s.balance < 0) return error.BadBalance;
    }
    if (first) try coinbase(t, active, height);
    if (!first or !active.at_least(.nu5)) {
        if (t.expiry >= 500_000_000) return error.Expiry;
        if (!first and t.expiry > 0 and height > t.expiry) return error.Expiry;
    }
    const target = if (t.lock_time < 500_000_000) height else block_time;
    var inputs = try c.Reader.init(t.inputs);
    for (0..t.input_count) |_| {
        const item = try tx.Input.read(&inputs);
        if (!first and item.prev.is_null()) return error.NullPrevout;
        if (t.lock_time >= target and t.lock_time != 0 and item.sequence != 0xffffffff) {
            return error.Locked;
        }
    }
    assert(inputs.left() == 0);
}

test "all public epoch edges select the next height and the correct branch" {
    for ([_]Network{ .mainnet, .testnet }) |network| {
        const table: []const u32 = if (network == .mainnet) &public_main else &public_test;
        for (table[1..], 1..) |height, i| {
            const here = epoch(network, height);
            const before = epoch(network, height - 1);
            try std.testing.expectEqual(i, @intFromEnum(here));
            try std.testing.expectEqual(i - 1, @intFromEnum(before));
            try std.testing.expect(here.branch() != before.branch());
        }
    }
    try std.testing.expect(!epoch(.mainnet, 3_543_405).permits(4));
    try std.testing.expect(epoch(.mainnet, 3_543_404).permits(4));
    try std.testing.expect(!epoch(.mainnet, 3_684_999).permits(7));
    try std.testing.expect(epoch(.mainnet, 3_685_000).permits(7));
    try std.testing.expect(!epoch(.testnet, 4_725_999).permits(7));
    try std.testing.expect(epoch(.testnet, 4_726_000).permits(7));
}

test "BIP34 minimal sequence at sign and small-integer boundaries" {
    var raw: [6]u8 = undefined;
    try std.testing.expectEqualSlices(u8, "\x51", height_script(1, &raw));
    try std.testing.expectEqualSlices(u8, "\x60", height_script(16, &raw));
    try std.testing.expectEqualSlices(u8, "\x01\x11", height_script(17, &raw));
    try std.testing.expectEqualSlices(u8, "\x01\x7f", height_script(127, &raw));
    try std.testing.expectEqualSlices(u8, "\x02\x80\x00", height_script(128, &raw));
    try std.testing.expectEqualSlices(u8, "\x03\x00\x80\x00", height_script(0x8000, &raw));
}

test "the NU7 shielded action budget does not apply to historical NU5 blocks" {
    const expect = std.testing.expectEqual;
    var budget = Budget{};
    // Mainnet 1,780,001 contains a 526-action Orchard transaction.
    var t = tx.Tx{ .version = 5 };
    t.orchard.count = 526;
    try budget.charge(&t, .nu5);
    try expect(526, budget.orchard);
    budget = .{};
    try std.testing.expectError(error.ShieldedBudget, budget.charge(&t, .nu7));
    try expect(0, budget.orchard);
    t.orchard.count = 30;
    t.sapling.output_count = 300;
    try budget.charge(&t, .nu7);
    t.orchard.count = 0;
    t.sapling.output_count = 0;
    t.ironwood.count = 1;
    try std.testing.expectError(error.ShieldedBudget, budget.charge(&t, .nu7));
    try expect(0, budget.ironwood);
    try expect(300, budget.sapling);
    try expect(30, budget.orchard);
}
