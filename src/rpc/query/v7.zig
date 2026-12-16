//! Profile-aware epoch, upgrade schedule, and fee policy helpers for regular Zcash networks
//! and the `modern_regtest.Profile.phase7_default()` profile (`head.modern == true`).
//!
//! Pure, zero-heap, zero-recursion metadata bridge. Uses comptime field detection
//! (`@hasField(HeadT, "modern")`) so `rpc_query` and `rpc_query_trees` compile cleanly both
//! before and after `ledger.State.modern` lands, while enforcing fail-closed regtest-only
//! profile invariants.
//!
//! Provenance and licensing:
//! - Modern Regtest phase 7 activation schedule (`NU6.3 = 1`, `NU7 = 1`, `NU8 = 25`):
//!   local `src/state/modern_regtest.zig` and Zakura `Parameters::new_regtest` (MIT OR Apache-2.0).
//! - Zcash consensus branch IDs and ZIP 317/2009 fee revisions: Zcash ZIPs 200..280,
//!   ZIP 317, and ZIP 2009 (MIT License), verified against `src/chain/rules.zig` and
//!   `src/mempool/policy.zig`.

const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../../chain/root.zig").rules;
const policy = @import("../../mempool/root.zig").policy;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const rpc = @import("../wire/root.zig");

pub const max_upgrades: u32 = 13;

pub const UpgradeSpec = struct {
    branch_id: u32,
    name: []const u8,
    activation_height: u32,
};

fn spec(ep: rules.Epoch, name: []const u8, activation_height: u32) UpgradeSpec {
    assert(ep != .sprout);
    assert(activation_height >= 1);
    return .{
        .branch_id = ep.branch(),
        .name = name,
        .activation_height = activation_height,
    };
}

/// Overwinter through NU7 activate at height 1, NU8 at 25 and draft NU9 at 256.
pub const modern_regtest_upgrades = [_]UpgradeSpec{
    spec(.overwinter, "Overwinter", 1),
    spec(.sapling, "Sapling", 1),
    spec(.blossom, "Blossom", 1),
    spec(.heartwood, "Heartwood", 1),
    spec(.canopy, "Canopy", 1),
    spec(.nu5, "NU5", 1),
    spec(.nu6, "NU6", 1),
    spec(.nu6_1, "NU6.1", 1),
    spec(.nu6_2, "NU6.2", 1),
    spec(.nu6_3, "NU6.3", 1),
    spec(.nu7, "NU7", 1),
    spec(.nu8, "NU8", modern_regtest.default_nu8_height),
    spec(.nu9, "NU9", modern_regtest.default_nu9_height),
};

comptime {
    const prof = modern_regtest.Profile.phase7_default();
    assert(modern_regtest_upgrades.len == max_upgrades);
    assert(prof.nu6_3 == 1);
    assert(prof.nu7 == 1);
    assert(prof.nu8 == 25);
    assert((modern_regtest.epoch(&prof, 0) catch unreachable) == .sprout);
    assert((modern_regtest.epoch(&prof, 1) catch unreachable) == .nu7);
    assert((modern_regtest.epoch(&prof, 24) catch unreachable) == .nu7);
    assert((modern_regtest.epoch(&prof, 25) catch unreachable) == .nu8);
}

/// Reads optional `head.modern: bool` at comptime-safe cost without requiring `ledger.State`
/// to define the field yet. Accepts either a pointer or value of any head struct.
pub fn is_modern_head(head: anytype) bool {
    const T = @TypeOf(head);
    const info = @typeInfo(T);
    const Child = if (info == .pointer and info.pointer.size == .one) info.pointer.child else T;
    comptime {
        assert(@typeInfo(Child) == .@"struct");
    }
    if (@hasField(Child, "modern")) {
        comptime assert(@TypeOf(@field(@as(Child, undefined), "modern")) == bool);
        return head.modern;
    }
    return false;
}

/// Resolves the consensus epoch for `(network, modern, height)`.
/// When `modern == true`, uses `modern_regtest.Profile.phase7_default()` (`0 -> .sprout`,
/// `1..24 -> .nu7`, `25..255 -> .nu8`, `256+ -> .nu9`).
pub fn active_epoch(network: rules.Network, modern: bool, height: u32) rules.Epoch {
    if (!modern) {
        const ep = rules.epoch(network, height);
        assert(height != 0 or ep == .sprout);
        return ep;
    }
    assert(network == .regtest);
    if (height == 0) return .sprout;
    const ep = modern_regtest.default_epoch(height);
    assert(ep.at_least(.nu7));
    return ep;
}

/// Resolves the next block's consensus epoch (`height + 1`), failing closed on `u32` overflow.
pub fn next_epoch(
    network: rules.Network,
    modern: bool,
    height: u32,
) error{HeightOutOfRange}!rules.Epoch {
    const next_h = std.math.add(u32, height, 1) catch return error.HeightOutOfRange;
    const ep = active_epoch(network, modern, next_h);
    assert(next_h > 0);
    assert(!modern or ep.at_least(.nu7));
    return ep;
}

/// Returns the active relay fee floor (zatoshis/kB) for `(network, modern, next_height)`.
pub fn relay_fee_per_kb(network: rules.Network, modern: bool, next_height: u32) u64 {
    if (!modern) {
        const fee = policy.policy_for(network, next_height).min_relay_fee_per_kb;
        assert(fee > 0);
        return fee;
    }
    assert(network == .regtest);
    const rev = policy.Revision.modern(modern_regtest.default_epoch(next_height));
    const fee = policy.Policy.for_revision(rev).min_relay_fee_per_kb;
    assert(fee > 0);
    return fee;
}

/// Populates `out` with `modern_regtest.Profile.phase7_default()` upgrade entries and statuses.
pub fn populate_modern_upgrades(
    out: []rpc.UpgradeInfo,
    tip_height: u32,
) []const rpc.UpgradeInfo {
    assert(out.len >= modern_regtest_upgrades.len);
    for (modern_regtest_upgrades, 0..) |item, i| {
        const status: rpc.UpgradeStatus = if (tip_height >= item.activation_height)
            .active
        else
            .pending;
        out[i] = .{
            .branch_id = item.branch_id,
            .name = item.name,
            .activation_height = item.activation_height,
            .status = status,
        };
    }
    assert(out[0].branch_id == rules.Epoch.overwinter.branch());
    return out[0..modern_regtest_upgrades.len];
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

test "modern regtest profile epochs, consensus edges, and upgrades match phase7_default" {
    const prof = modern_regtest.Profile.phase7_default();
    const heights = [_]u32{ 0, 1, 2, 23, 24, 25, 26, 100, 255, 256, 257 };
    for (heights) |h| {
        const expected = try modern_regtest.epoch(&prof, h);
        try testing.expectEqual(expected, active_epoch(.regtest, true, h));
    }
    try testing.expectEqual(rules.Epoch.nu7, try next_epoch(.regtest, true, 0));
    try testing.expectEqual(rules.Epoch.nu7, try next_epoch(.regtest, true, 23));
    try testing.expectEqual(rules.Epoch.nu8, try next_epoch(.regtest, true, 24));
    try testing.expectEqual(rules.Epoch.nu8, try next_epoch(.regtest, true, 25));
    try testing.expectError(
        error.HeightOutOfRange,
        next_epoch(.regtest, true, std.math.maxInt(u32)),
    );

    var buf: [max_upgrades]rpc.UpgradeInfo = undefined;
    const up0 = populate_modern_upgrades(&buf, 0);
    try testing.expectEqual(@as(usize, 13), up0.len);
    for (up0) |item| try testing.expectEqual(rpc.UpgradeStatus.pending, item.status);

    const up24 = populate_modern_upgrades(&buf, 24);
    try testing.expectEqual(rpc.UpgradeStatus.active, up24[10].status); // NU7
    try testing.expectEqual(rpc.UpgradeStatus.pending, up24[11].status); // NU8

    const up25 = populate_modern_upgrades(&buf, 25);
    try testing.expectEqual(rpc.UpgradeStatus.active, up25[11].status); // NU8

    const up256 = populate_modern_upgrades(&buf, 256);
    try testing.expectEqual(rpc.UpgradeStatus.active, up256[12].status);
    try testing.expectEqual(rules.Epoch.nu9, try next_epoch(.regtest, true, 255));
    try testing.expectEqual(rules.Epoch.canopy, try next_epoch(.regtest, false, 255));

    const RegularHead = struct { height: u32 = 0 };
    const ModernHead = struct { modern: bool = true };
    const reg_head: RegularHead = .{};
    const mod_head: ModernHead = .{ .modern = true };
    const mod_off: ModernHead = .{ .modern = false };
    try testing.expect(!is_modern_head(&reg_head));
    try testing.expect(is_modern_head(&mod_head));
    try testing.expect(!is_modern_head(&mod_off));
    try testing.expectEqual(@as(u64, 100), relay_fee_per_kb(.regtest, true, 25));
}
