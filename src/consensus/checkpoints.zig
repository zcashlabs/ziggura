//! Pinned Mainnet block-hash checkpoints and bounded backward header-chain
//! authentication for opt-in checkpoint fast sync.
//!
//! Security model:
//! - Checkpoints are generated from full genesis-to-tip verification and
//!   cross-checked against Mainnet consensus.
//! - A block at height `h` may skip cryptographic authorization ONLY when
//!   `Window.authenticate` has proven a contiguous SHA-256d parent-hash chain
//!   from the current verified tip through `h` to a pinned checkpoint hash.
//! - Any block outside an authenticated checkpoint window automatically falls
//!   back to full cryptographic verification.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;

pub const Error = error{
    CheckpointMismatch,
};

pub const stride: u32 = 128;
pub const host_window: u32 = 160;
pub const max_window: u32 = 1024;
pub const mainnet_stride_last: u32 = 3_675_008;
pub const mainnet_final_height: u32 = 3_675_083;

const mainnet_table = @embedFile("../params/mainnet-checkpoints.bin");
const mainnet_final_hex =
    "000000000095e0b86924872b5f3fb3a515e9234656322951378fd7cf3c34ee04";
const mainnet_genesis_hex =
    "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";

pub const mainnet_final_hash: c.Hash = parse_comptime(mainnet_final_hex);
const mainnet_genesis_hash: c.Hash = parse_comptime(mainnet_genesis_hex);

comptime {
    assert(stride > 0 and stride <= host_window and host_window <= max_window);
    assert(mainnet_stride_last % stride == 0);
    assert(mainnet_final_height > mainnet_stride_last);
    assert(mainnet_final_height - mainnet_stride_last <= host_window);
    assert(mainnet_table.len == (@as(usize, mainnet_stride_last / stride) + 1) * 32);
    assert(std.mem.eql(u8, mainnet_table[0..32], &mainnet_genesis_hash));
}

fn parse_comptime(comptime display_hex: *const [64]u8) c.Hash {
    @setEvalBranchQuota(10_000);
    comptime assert(display_hex.len == 64);
    var out: c.Hash = undefined;
    const written = std.fmt.hexToBytes(&out, display_hex) catch unreachable;
    comptime assert(written.len == 32);
    std.mem.reverse(u8, &out);
    return out;
}

/// Highest pinned checkpoint height for `network` (`0` when no checkpoints exist).
pub fn max_height(network: rules.Network) u32 {
    const h: u32 = switch (network) {
        .mainnet => mainnet_final_height,
        .testnet, .regtest => 0,
    };
    assert(h == 0 or network == .mainnet);
    assert(h <= mainnet_final_height);
    return h;
}

/// Returns the pinned internal-byte-order block hash at `height`, if checkpointed.
pub fn expected(network: rules.Network, height: u32) ?c.Hash {
    if (network != .mainnet) return null;
    if (height == mainnet_final_height) return mainnet_final_hash;
    if (height > mainnet_stride_last or height % stride != 0) return null;
    const slot: usize = height / stride;
    const offset = slot * 32;
    assert(offset + 32 <= mainnet_table.len);
    assert(slot <= mainnet_stride_last / stride);
    return mainnet_table[offset..][0..32].*;
}

/// Highest pinned checkpoint height at or below `height` for `network`.
pub fn last_at_or_below(network: rules.Network, height: u32) u32 {
    if (network != .mainnet) return 0;
    if (height >= mainnet_final_height) return mainnet_final_height;
    const capped = @min(height, mainnet_stride_last);
    const result = (capped / stride) * stride;
    assert(result <= height);
    assert(expected(network, result) != null);
    return result;
}

/// Rejects a block whose height is checkpointed and whose hash disagrees.
pub fn check(network: rules.Network, height: u32, hash: c.Hash) Error!void {
    const want = expected(network, height) orelse return;
    assert(network == .mainnet);
    if (!std.mem.eql(u8, &want, &hash)) return error.CheckpointMismatch;
    assert(std.mem.eql(u8, &want, &hash));
}

/// Fixed-size window of header hashes proven by backward SHA-256d chaining
/// from a pinned checkpoint back to `(base_height, base_hash)`.
pub const Window = struct {
    network: rules.Network = .mainnet,
    base_height: u32 = 0,
    len: u32 = 0,
    hashes: [max_window]c.Hash = undefined,

    pub fn reset(self: *Window) void {
        self.network = .mainnet;
        self.base_height = 0;
        self.len = 0;
        assert(self.len == 0);
        assert(self.base_height == 0);
    }

    pub fn clear(self: *Window) void {
        assert(self.len <= max_window);
        self.len = 0;
        assert(self.len == 0);
    }

    /// Returns true only when `height` is inside the authenticated window and
    /// `hash` matches the exact backward-chained block hash at `height`.
    pub fn is_authenticated(
        self: *const Window,
        network: rules.Network,
        height: u32,
        hash: c.Hash,
    ) bool {
        assert(self.len <= max_window);
        if (self.len == 0 or self.network != network) return false;
        if (height <= self.base_height or height > self.base_height + self.len) return false;
        const slot = height - self.base_height - 1;
        assert(slot < self.len);
        return std.mem.eql(u8, &self.hashes[slot], &hash);
    }

    /// Returns true if the window currently covers `height` (regardless of hash).
    pub fn covers(self: *const Window, network: rules.Network, height: u32) bool {
        assert(self.len <= max_window);
        if (self.len == 0 or self.network != network) return false;
        return height > self.base_height and height <= self.base_height + self.len;
    }

    /// Authenticates the longest prefix of `hashes` ending at a pinned checkpoint
    /// whose parent links chain cleanly back to `(base_height, base_hash)`.
    /// Returns the authenticated count (`0` if no checkpoint was reached or links
    /// did not connect); returns `error.CheckpointMismatch` if a checkpointed
    /// height carries a conflicting hash.
    pub fn authenticate(
        self: *Window,
        network: rules.Network,
        base_height: u32,
        base_hash: c.Hash,
        parents: []const c.Hash,
        hashes: []const c.Hash,
    ) Error!u32 {
        assert(parents.len == hashes.len);
        assert(hashes.len <= max_window);
        self.len = 0;
        if (hashes.len == 0 or network != .mainnet) return 0;
        if (base_height >= max_height(network)) return 0;
        const anchor = try find_anchor(network, base_height, hashes) orelse return 0;
        if (!links_back(base_hash, parents[0 .. anchor + 1], hashes[0 .. anchor + 1])) {
            return 0;
        }
        self.network = network;
        self.base_height = base_height;
        self.len = @intCast(anchor + 1);
        @memcpy(self.hashes[0..self.len], hashes[0..self.len]);
        assert(self.len <= hashes.len);
        assert(expected(network, base_height + self.len) != null);
        return self.len;
    }
};

fn find_anchor(
    network: rules.Network,
    base_height: u32,
    hashes: []const c.Hash,
) Error!?usize {
    assert(hashes.len > 0 and hashes.len <= max_window);
    var anchor: ?usize = null;
    for (hashes, 0..) |hash, i| {
        const height = base_height + 1 + @as(u32, @intCast(i));
        const want = expected(network, height) orelse continue;
        if (!std.mem.eql(u8, &want, &hash)) return error.CheckpointMismatch;
        anchor = i;
    }
    assert(anchor == null or anchor.? < hashes.len);
    return anchor;
}

fn links_back(
    base_hash: c.Hash,
    parents: []const c.Hash,
    hashes: []const c.Hash,
) bool {
    assert(parents.len == hashes.len and hashes.len > 0);
    var i: usize = hashes.len;
    while (i > 1) {
        i -= 1;
        if (!std.mem.eql(u8, &parents[i], &hashes[i - 1])) return false;
    }
    assert(i == 1 or hashes.len == 1);
    return std.mem.eql(u8, &parents[0], &base_hash);
}

const testing = std.testing;

test "mainnet checkpoints lookup and bounds" {
    try testing.expectEqual(mainnet_final_height, max_height(.mainnet));
    try testing.expectEqual(@as(u32, 0), max_height(.testnet));
    try testing.expectEqual(@as(u32, 0), max_height(.regtest));
    try testing.expectEqual(mainnet_genesis_hash, expected(.mainnet, 0).?);
    try testing.expectEqual(mainnet_final_hash, expected(.mainnet, mainnet_final_height).?);
    try testing.expect(expected(.mainnet, 128) != null);
    try testing.expect(expected(.mainnet, 129) == null);
    try testing.expectEqual(@as(u32, 128), last_at_or_below(.mainnet, 200));
    try testing.expectEqual(
        mainnet_final_height,
        last_at_or_below(.mainnet, mainnet_final_height + 5),
    );
    try check(.mainnet, 0, mainnet_genesis_hash);
    var bad = mainnet_genesis_hash;
    bad[0] ^= 1;
    try testing.expectError(error.CheckpointMismatch, check(.mainnet, 0, bad));
}

test "window authenticates backward chain and rejects tamper or unanchored blocks" {
    const h128 = expected(.mainnet, 128).?;
    var parents: [128]c.Hash = undefined;
    var hashes: [128]c.Hash = undefined;
    var prev = mainnet_genesis_hash;
    for (0..128) |i| {
        parents[i] = prev;
        if (i == 127) {
            hashes[i] = h128;
        } else {
            hashes[i] = @splat(@as(u8, @intCast(i + 1)));
        }
        prev = hashes[i];
    }
    var win = Window{};
    // Partial prefix without reaching checkpoint 128 returns 0 (full verify fallback).
    try testing.expectEqual(
        @as(u32, 0),
        try win.authenticate(.mainnet, 0, mainnet_genesis_hash, parents[0..64], hashes[0..64]),
    );
    try testing.expect(!win.is_authenticated(.mainnet, 1, hashes[0]));

    // Full 128-block chain ending at pinned h128 authenticates all 128 blocks.
    try testing.expectEqual(
        @as(u32, 128),
        try win.authenticate(.mainnet, 0, mainnet_genesis_hash, &parents, &hashes),
    );
    try testing.expect(win.is_authenticated(.mainnet, 1, hashes[0]));
    try testing.expect(win.is_authenticated(.mainnet, 128, h128));
    var forged = hashes[50];
    forged[0] ^= 0xff;
    try testing.expect(!win.is_authenticated(.mainnet, 51, forged));

    // Broken parent link refuses authentication.
    parents[40][0] ^= 1;
    try testing.expectEqual(
        @as(u32, 0),
        try win.authenticate(.mainnet, 0, mainnet_genesis_hash, &parents, &hashes),
    );
    parents[40][0] ^= 1;

    // Tampered checkpoint hash fails closed with CheckpointMismatch.
    hashes[127][0] ^= 1;
    try testing.expectError(
        error.CheckpointMismatch,
        win.authenticate(.mainnet, 0, mainnet_genesis_hash, &parents, &hashes),
    );
}
