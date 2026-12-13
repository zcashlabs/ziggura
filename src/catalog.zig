//! Bounded serving cache of the selected chain. The journal is authoritative.
//! A prospective body reserves its exact space before any durable mutation.
//!
//! Hash-to-height lookup uses an intrusive iterative AVL tree stored directly in
//! `Entry` (`avl_left`, `avl_right`, `avl_height`) with zero extra caller allocations,
//! zero recursion, and zero uninitialized reads beyond `0..=height`.
//!
//! Bounds and tradeoffs:
//! - Maximum catalog capacity is `max_entries = 1 << 20` (1,048,576 blocks).
//! - By the AVL Fibonacci lower bound `M(29) = F_31 - 1 = 1,346,268 > 2^20`, every
//!   valid tree of up to `2^20` blocks has height `<= 28` (`<= 19` at 16,384 blocks).
//! - `height_of` is strictly O(log N) (`<= 28` comparisons) for hits and adversarial
//!   remote locator misses alike, never degrading to a linear scan.
//! - `init` is O(1) (only touches `entries[0]`); `publish` is O(log N); `rewind(h)`
//!   runs in O(min(h + 1, height - h) * log N) (O(1) when `h == 0`), keeping both
//!   shallow reorgs and deep resets fast.
//! - Tradeoff vs open-addressed hash buckets: +8 bytes per `Entry` and ~19..28
//!   comparisons instead of ~1..2 expected probes, in exchange for O(1) `init`,
//!   support for arbitrary non-power-of-two `entries.len`, and strict deterministic
//!   worst-case O(log N) lookup immunity against adversarial locator miss hashes.
//!
//! Provenance and licensing:
//! - Zcash block header framing and genesis blocks: Zcash Protocol Specification
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT) and local `src/block.zig`.
//! - Balanced AVL tree invariants and single/double rotations: Adelson-Velsky & Landis
//!   (1962), standard textbook iterative formulation.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const rules = @import("rules.zig");
const block = @import("block.zig");

pub const Error = block.Error || error{ CatalogFull, BodyCapacity, UnknownHeight };

pub const max_entries: u32 = 1 << 20;
const none: u32 = std.math.maxInt(u32);
const max_avl_depth: u32 = 32;

comptime {
    // Verify Fibonacci lower bound M(29) > max_entries so height <= 28 < max_avl_depth.
    var prev: u64 = 0;
    var cur: u64 = 1;
    var h: u32 = 1;
    while (h < 29) : (h += 1) {
        const next = 1 + cur + prev;
        prev = cur;
        cur = next;
    }
    assert(cur == 1_346_268);
    assert(cur > max_entries);
    assert(max_entries < none);
    assert(max_avl_depth >= 30);
}

pub const Entry = struct {
    hash: c.Hash,
    start: u32,
    len: u32,
    header_len: u16,
    avl_left: u32 = none,
    avl_right: u32 = none,
    avl_height: u8 = 0,
};

const PathStep = struct {
    node: u32,
    went_left: bool,
};

pub const Catalog = struct {
    network: rules.Network,
    entries: []Entry,
    bodies: []u8,
    height: u32,
    used: u32,
    root: u32 = none,

    pub fn init(network: rules.Network, entries: []Entry, bytes: []u8) Error!Catalog {
        if (entries.len == 0 or entries.len > max_entries) return error.CatalogFull;
        if (bytes.len > std.math.maxInt(u32)) return error.BodyCapacity;
        const genesis = block.genesis(network);
        if (bytes.len < genesis.len) return error.BodyCapacity;
        const parsed = try block.Parsed.parse(genesis, network);
        @memcpy(bytes[0..genesis.len], genesis);
        entries[0] = .{
            .hash = parsed.header.hash,
            .start = 0,
            .len = @intCast(genesis.len),
            .header_len = @intCast(parsed.header.raw.len),
            .avl_left = none,
            .avl_right = none,
            .avl_height = 1,
        };
        const self = Catalog{
            .network = network,
            .height = 0,
            .entries = entries,
            .bodies = bytes,
            .used = @intCast(genesis.len),
            .root = 0,
        };
        assert(self.used <= self.bodies.len);
        assert(self.entries[0].len > self.entries[0].header_len);
        assert(self.root == 0);
        return self;
    }

    pub fn tip(self: *const Catalog) c.Hash {
        assert(self.height < self.entries.len);
        assert(self.used == self.entries[self.height].start + self.entries[self.height].len);
        return self.entries[self.height].hash;
    }

    pub fn height_of(self: *const Catalog, hash: c.Hash) ?u32 {
        assert(self.height < self.entries.len);
        assert(self.root <= self.height);
        var cur = self.root;
        var steps: u32 = 0;
        while (cur != none) : (steps += 1) {
            assert(steps < max_avl_depth);
            assert(cur <= self.height);
            const entry = &self.entries[cur];
            switch (std.mem.order(u8, &hash, &entry.hash)) {
                .eq => return cur,
                .lt => cur = entry.avl_left,
                .gt => cur = entry.avl_right,
            }
        }
        return null;
    }

    pub fn at(self: *const Catalog, height: u32) Error![]const u8 {
        if (height > self.height) return error.UnknownHeight;
        const entry = &self.entries[height];
        assert(entry.len <= c.max_block);
        assert(entry.start + entry.len <= self.used);
        return self.bodies[entry.start..][0..entry.len];
    }

    pub fn header(self: *const Catalog, height: u32) Error![]const u8 {
        const bytes = try self.at(height);
        const len = self.entries[height].header_len;
        assert(len < bytes.len);
        assert(len == 177 or len == 1487);
        return bytes[0..len];
    }

    pub fn reserve(self: *const Catalog, parsed: *const block.Parsed, size: usize) Error!void {
        if (!std.mem.eql(u8, &parsed.header.parent, &self.tip())) return error.WrongParent;
        if (self.height + 1 >= self.entries.len) return error.CatalogFull;
        if (size > self.bodies.len - self.used) return error.BodyCapacity;
        if (self.height_of(parsed.header.hash) != null) return error.WrongId;
        assert(size <= c.max_block);
        assert(size > parsed.header.raw.len);
    }

    pub fn publish(self: *Catalog, parsed: *const block.Parsed, bytes: []const u8) void {
        self.reserve(parsed, bytes.len) catch unreachable;
        assert(parsed.header.raw.ptr == bytes.ptr);
        const len: u32 = @intCast(bytes.len);
        @memcpy(self.bodies[self.used..][0..len], bytes);
        self.height += 1;
        self.entries[self.height] = .{
            .hash = parsed.header.hash,
            .start = self.used,
            .len = len,
            .header_len = @intCast(parsed.header.raw.len),
            .avl_left = none,
            .avl_right = none,
            .avl_height = 1,
        };
        self.used += len;
        self.avl_insert(self.height);
        assert(std.mem.eql(u8, &self.tip(), &parsed.header.hash));
        assert(self.height_of(parsed.header.hash).? == self.height);
    }

    pub fn rewind(self: *Catalog, height: u32) void {
        assert(height <= self.height);
        if (height == self.height) return;
        if (height == 0) {
            self.entries[0].avl_left = none;
            self.entries[0].avl_right = none;
            self.entries[0].avl_height = 1;
            self.root = 0;
        } else if (height + 1 < self.height - height) {
            // Fewer entries survive than are removed: rebuild the smaller prefix.
            self.root = none;
            for (0..height + 1) |i| self.avl_insert(@intCast(i));
        } else {
            // Remove only the discarded suffix in descending height order.
            var h = self.height;
            while (h > height) : (h -= 1) self.avl_delete(h);
        }
        self.used = self.entries[height].start + self.entries[height].len;
        self.height = height;
        assert(self.used <= self.bodies.len);
        assert(self.root <= self.height);
    }

    pub fn locator(self: *const Catalog, hashes: *[64]c.Hash) []const c.Hash {
        var height = self.height;
        var step: u32 = 1;
        for (hashes, 0..) |*hash, index| {
            hash.* = self.entries[height].hash;
            if (height == 0) {
                assert(std.mem.eql(u8, &hashes[0], &self.tip()));
                assert(std.mem.eql(u8, hash, &self.entries[0].hash));
                return hashes[0 .. index + 1];
            }
            height -|= step;
            if (index >= 10) step *= 2;
        }
        unreachable; // Eleven direct parents plus twenty doublings span the catalog.
    }

    fn avl_insert(self: *Catalog, node: u32) void {
        assert(node <= self.height);
        self.entries[node].avl_left = none;
        self.entries[node].avl_right = none;
        self.entries[node].avl_height = 1;
        if (self.root == none) {
            self.root = node;
            return;
        }
        var path: [max_avl_depth]PathStep = undefined;
        var depth: u32 = 0;
        var cur = self.root;
        const target = &self.entries[node].hash;
        while (cur != none) {
            assert(depth < max_avl_depth);
            assert(cur <= self.height);
            const ord = std.mem.order(u8, target, &self.entries[cur].hash);
            assert(ord != .eq);
            const go_left = ord == .lt;
            path[depth] = .{ .node = cur, .went_left = go_left };
            depth += 1;
            cur = if (go_left) self.entries[cur].avl_left else self.entries[cur].avl_right;
        }
        assert(depth > 0);
        self.rebalance_path(path[0..depth], node);
    }

    fn avl_delete(self: *Catalog, target_node: u32) void {
        assert(target_node <= self.height);
        assert(self.root != none);
        var path: [max_avl_depth]PathStep = undefined;
        var depth: u32 = 0;
        var cur = self.root;
        const target_hash = &self.entries[target_node].hash;
        while (cur != target_node) {
            assert(cur != none);
            assert(depth < max_avl_depth);
            const ord = std.mem.order(u8, target_hash, &self.entries[cur].hash);
            assert(ord != .eq);
            const go_left = ord == .lt;
            path[depth] = .{ .node = cur, .went_left = go_left };
            depth += 1;
            cur = if (go_left) self.entries[cur].avl_left else self.entries[cur].avl_right;
        }

        const left = self.entries[target_node].avl_left;
        const right = self.entries[target_node].avl_right;
        var child: u32 = none;
        if (left == none or right == none) {
            child = if (left != none) left else right;
        } else {
            // Physically relocate the in-order successor into target_node's slot in the tree.
            const target_pos = depth;
            path[depth] = .{ .node = target_node, .went_left = false };
            depth += 1;
            var succ = right;
            while (self.entries[succ].avl_left != none) {
                assert(depth < max_avl_depth);
                path[depth] = .{ .node = succ, .went_left = true };
                depth += 1;
                succ = self.entries[succ].avl_left;
            }
            child = self.entries[succ].avl_right;
            self.entries[succ].avl_left = left;
            if (succ != right) self.entries[succ].avl_right = right;
            path[target_pos].node = succ;
        }
        self.entries[target_node].avl_left = none;
        self.entries[target_node].avl_right = none;
        self.entries[target_node].avl_height = 0;
        self.rebalance_path(path[0..depth], child);
    }

    fn rebalance_path(self: *Catalog, path: []const PathStep, initial_child: u32) void {
        assert(path.len <= max_avl_depth);
        var child = initial_child;
        var i: u32 = @intCast(path.len);
        while (i > 0) {
            i -= 1;
            const step = path[i];
            if (step.went_left) {
                self.entries[step.node].avl_left = child;
            } else {
                self.entries[step.node].avl_right = child;
            }
            child = rebalance(self.entries, step.node);
        }
        self.root = child;
        assert(self.root == none or self.root <= self.height);
    }
};

fn node_height(entries: []const Entry, node: u32) u8 {
    if (node == none) return 0;
    assert(node < entries.len);
    assert(entries[node].avl_height <= max_avl_depth);
    return entries[node].avl_height;
}

fn update_height(entries: []Entry, node: u32) void {
    assert(node < entries.len);
    const lh = node_height(entries, entries[node].avl_left);
    const rh = node_height(entries, entries[node].avl_right);
    entries[node].avl_height = 1 + @max(lh, rh);
    assert(entries[node].avl_height <= max_avl_depth);
}

fn balance_factor(entries: []const Entry, node: u32) i16 {
    assert(node < entries.len);
    const lh: i16 = node_height(entries, entries[node].avl_left);
    const rh: i16 = node_height(entries, entries[node].avl_right);
    assert(@abs(lh - rh) <= 2);
    return lh - rh;
}

fn rotate_right(entries: []Entry, y: u32) u32 {
    const x = entries[y].avl_left;
    assert(x != none);
    const t2 = entries[x].avl_right;
    entries[x].avl_right = y;
    entries[y].avl_left = t2;
    update_height(entries, y);
    update_height(entries, x);
    assert(entries[x].avl_right == y);
    return x;
}

fn rotate_left(entries: []Entry, x: u32) u32 {
    const y = entries[x].avl_right;
    assert(y != none);
    const t2 = entries[y].avl_left;
    entries[y].avl_left = x;
    entries[x].avl_right = t2;
    update_height(entries, x);
    update_height(entries, y);
    assert(entries[y].avl_left == x);
    return y;
}

fn rebalance(entries: []Entry, node: u32) u32 {
    update_height(entries, node);
    const bf = balance_factor(entries, node);
    if (bf > 1) {
        const left = entries[node].avl_left;
        if (balance_factor(entries, left) < 0) {
            entries[node].avl_left = rotate_left(entries, left);
        }
        return rotate_right(entries, node);
    }
    if (bf < -1) {
        const right = entries[node].avl_right;
        if (balance_factor(entries, right) > 0) {
            entries[node].avl_right = rotate_right(entries, right);
        }
        return rotate_left(entries, node);
    }
    assert(bf >= -1 and bf <= 1);
    return node;
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const reference = @import("reference.zig");

const CheckFrame = struct {
    node: u32,
    min_node: u32,
    max_node: u32,
};

fn verify_avl_invariants(cat: *const Catalog) void {
    assert(cat.height < cat.entries.len);
    assert(cat.root <= cat.height);
    var stack: [max_avl_depth * 2]CheckFrame = undefined;
    var sp: u32 = 1;
    stack[0] = .{ .node = cat.root, .min_node = none, .max_node = none };
    var visited: u32 = 0;

    while (sp > 0) {
        sp -= 1;
        const frame = stack[sp];
        const u = frame.node;
        assert(u <= cat.height);
        const e = &cat.entries[u];
        if (frame.min_node != none) {
            assert(std.mem.order(u8, &cat.entries[frame.min_node].hash, &e.hash) == .lt);
        }
        if (frame.max_node != none) {
            assert(std.mem.order(u8, &e.hash, &cat.entries[frame.max_node].hash) == .lt);
        }
        const lh = node_height(cat.entries, e.avl_left);
        const rh = node_height(cat.entries, e.avl_right);
        assert(e.avl_height == 1 + @max(lh, rh));
        assert(@abs(@as(i16, lh) - @as(i16, rh)) <= 1);
        visited += 1;
        if (e.avl_right != none) {
            assert(sp < stack.len);
            stack[sp] = .{ .node = e.avl_right, .min_node = u, .max_node = frame.max_node };
            sp += 1;
        }
        if (e.avl_left != none) {
            assert(sp < stack.len);
            stack[sp] = .{ .node = e.avl_left, .min_node = frame.min_node, .max_node = u };
            sp += 1;
        }
    }
    assert(visited == cat.height + 1);
}

const regtest_template = @embedFile("testdata/regtest-1.bin");
const regtest_block_cap: u32 = 384;

fn make_regtest_block(buf: *[regtest_block_cap]u8, parent: c.Hash, tag: u64) []const u8 {
    assert(regtest_template.len <= buf.len);
    @memcpy(buf[0..regtest_template.len], regtest_template);
    @memcpy(buf[4..36], &parent);
    std.mem.writeInt(u64, buf[108..116], tag, .little);
    return buf[0..regtest_template.len];
}

fn poison_unused_entries(cat: *Catalog) void {
    const start = cat.height + 1;
    if (start < cat.entries.len) {
        @memset(std.mem.sliceAsBytes(cat.entries[start..]), 0xaa);
    }
}

test "every prefix is visible at its exact height, and rewind hides the suffix" {
    var entries: [11]Entry = undefined;
    var buffer: [32 * 1024]u8 = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    var chain = try Catalog.init(.mainnet, &entries, &buffer);
    var locator: [64]c.Hash = undefined;
    inline for (1..11) |i| {
        const bytes = @embedFile(std.fmt.comptimePrint("testdata/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(bytes, .mainnet);
        try chain.reserve(&parsed, bytes.len);
        try testing.expectEqual(i - 1, chain.height);
        chain.publish(&parsed, bytes);
        verify_avl_invariants(&chain);
        try testing.expectEqual(@as(?u32, i), chain.height_of(parsed.header.hash));
        try testing.expectEqualSlices(u8, bytes, try chain.at(i));
        try testing.expectEqual(i + 1, chain.locator(&locator).len);
    }
    const last = chain.tip();
    chain.rewind(4);
    poison_unused_entries(&chain);
    verify_avl_invariants(&chain);
    try testing.expect(chain.height_of(last) == null);
    try testing.expectEqual(@as(?u32, 4), chain.height_of(chain.tip()));
    try testing.expectError(error.UnknownHeight, chain.at(5));
    try testing.expectEqual(5, chain.locator(&locator).len);
}

test "genesis rules, capacity limits, duplicate hash rejection, and unknown heights" {
    var one_entry: [1]Entry = undefined;
    var tiny_buf: [64]u8 = undefined;
    try testing.expectError(error.CatalogFull, Catalog.init(.mainnet, &.{}, &tiny_buf));
    try testing.expectError(error.BodyCapacity, Catalog.init(.mainnet, &one_entry, &tiny_buf));

    var buf: [4096]u8 = undefined;
    inline for ([_]rules.Network{ .mainnet, .testnet, .regtest }) |net| {
        @memset(std.mem.asBytes(&one_entry), 0xaa);
        const cat = try Catalog.init(net, &one_entry, &buf);
        verify_avl_invariants(&cat);
        try testing.expectEqual(@as(?u32, 0), cat.height_of(cat.tip()));
        try testing.expectEqualSlices(u8, block.genesis(net), try cat.at(0));
        const hdr = try cat.header(0);
        try testing.expectEqual(@as(usize, if (net == .regtest) 177 else 1487), hdr.len);
        try testing.expectError(error.UnknownHeight, cat.at(1));
        try testing.expectError(error.UnknownHeight, cat.header(1));
    }

    var entries: [3]Entry = undefined;
    var small_bodies: [1200]u8 = undefined;
    var cat = try Catalog.init(.regtest, &entries, &small_bodies);
    var blk: [regtest_block_cap]u8 = undefined;
    const b1 = make_regtest_block(&blk, cat.tip(), 1);
    const p1 = try block.Parsed.parse(b1, .regtest);
    cat.publish(&p1, b1);

    // Wrong parent fails closed.
    const bad_parent = make_regtest_block(&blk, c.zero, 2);
    const p_bad = try block.Parsed.parse(bad_parent, .regtest);
    try testing.expectError(error.WrongParent, cat.reserve(&p_bad, bad_parent.len));

    // Duplicate hash with matching parent fails closed with WrongId.
    var dup_parsed = p1;
    dup_parsed.header.parent = cat.tip();
    try testing.expectError(error.WrongId, cat.reserve(&dup_parsed, b1.len));

    // CatalogFull when entries are full; BodyCapacity when body bytes are exhausted.
    const b2 = make_regtest_block(&blk, cat.tip(), 2);
    const p2 = try block.Parsed.parse(b2, .regtest);
    cat.publish(&p2, b2);
    const b3 = make_regtest_block(&blk, cat.tip(), 3);
    const p3 = try block.Parsed.parse(b3, .regtest);
    try testing.expectError(error.CatalogFull, cat.reserve(&p3, b3.len));

    var tight_bodies: [400]u8 = undefined;
    var cat_tight = try Catalog.init(.regtest, &entries, &tight_bodies);
    const bt = make_regtest_block(&blk, cat_tight.tip(), 7);
    const pt = try block.Parsed.parse(bt, .regtest);
    try testing.expectError(error.BodyCapacity, cat_tight.reserve(&pt, bt.len));
    verify_avl_invariants(&cat);
}

const ModelCap: u32 = 64;

const LinearModel = struct {
    hashes: [ModelCap]c.Hash = undefined,
    height: u32 = 0,

    fn init(genesis_hash: c.Hash) LinearModel {
        var m = LinearModel{};
        m.hashes[0] = genesis_hash;
        return m;
    }

    fn height_of(self: *const LinearModel, hash: c.Hash) ?u32 {
        for (0..self.height + 1) |i| {
            if (std.mem.eql(u8, &self.hashes[i], &hash)) return @intCast(i);
        }
        return null;
    }
};

fn check_differential_state(
    cat: *const Catalog,
    model: *const LinearModel,
    orphans: []const c.Hash,
    rng: std.Random,
) !void {
    verify_avl_invariants(cat);
    try testing.expectEqual(model.height, cat.height);
    try testing.expectEqual(model.hashes[model.height], cat.tip());

    for (0..model.height + 1) |i| {
        const h: u32 = @intCast(i);
        try testing.expectEqual(@as(?u32, h), cat.height_of(model.hashes[i]));
        var near = model.hashes[i];
        near[31] ^= 0x01;
        try testing.expectEqual(model.height_of(near), cat.height_of(near));
    }
    for (orphans) |old| {
        try testing.expectEqual(model.height_of(old), cat.height_of(old));
    }
    var rand_hash: c.Hash = undefined;
    rng.bytes(&rand_hash);
    try testing.expectEqual(model.height_of(rand_hash), cat.height_of(rand_hash));

    var loc_buf: [64]c.Hash = undefined;
    const loc = cat.locator(&loc_buf);
    try testing.expectEqual(cat.tip(), loc[0]);
    try testing.expectEqual(model.hashes[0], loc[loc.len - 1]);
    for (loc) |h| {
        try testing.expectEqual(model.height_of(h), cat.height_of(h));
    }
}

test "seeded differential property test vs linear model with arbitrary rewinds and diverging tips" {
    var entries: [ModelCap]Entry = undefined;
    var bodies: [ModelCap * regtest_block_cap]u8 = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    var cat = try Catalog.init(.regtest, &entries, &bodies);
    var model = LinearModel.init(cat.tip());

    var prng = std.Random.DefaultPrng.init(0x4341_5441_4c4f_4721);
    const rng = prng.random();
    var orphans: [64]c.Hash = undefined;
    var orphan_len: u32 = 0;
    var nonce: u64 = 1;
    var blk_buf: [regtest_block_cap]u8 = undefined;

    for (0..400) |_| {
        const op = rng.intRangeLessThan(u8, 0, 10);
        if (op < 7 and cat.height + 1 < ModelCap) {
            const raw = make_regtest_block(&blk_buf, cat.tip(), nonce);
            nonce += 1;
            const parsed = try block.Parsed.parse(raw, .regtest);
            try cat.reserve(&parsed, raw.len);
            cat.publish(&parsed, raw);
            model.height += 1;
            model.hashes[model.height] = parsed.header.hash;
        } else if (cat.height > 0) {
            const target = switch (rng.intRangeLessThan(u8, 0, 4)) {
                0 => 0,
                1 => cat.height - 1,
                else => rng.intRangeLessThan(u32, 0, cat.height),
            };
            if (orphan_len < orphans.len) {
                orphans[orphan_len] = cat.tip();
                orphan_len += 1;
            } else {
                orphans[rng.intRangeLessThan(usize, 0, orphans.len)] = cat.tip();
            }
            cat.rewind(target);
            poison_unused_entries(&cat);
            model.height = target;
        }
        try check_differential_state(&cat, &model, orphans[0..orphan_len], rng);
    }
}

test "over 16k blocks: bounded AVL height, diverging rewinds, and real NU7 locator misses" {
    const scale: u32 = 20_000;
    const entries = try testing.allocator.alloc(Entry, scale);
    defer testing.allocator.free(entries);
    const bodies = try testing.allocator.alloc(u8, scale * regtest_block_cap);
    defer testing.allocator.free(bodies);
    @memset(std.mem.sliceAsBytes(entries), 0xaa);

    var cat = try Catalog.init(.regtest, entries, bodies);
    var blk_buf: [regtest_block_cap]u8 = undefined;
    var nonce: u64 = 1;
    for (1..scale) |_| {
        const raw = make_regtest_block(&blk_buf, cat.tip(), nonce);
        nonce += 1;
        const parsed = try block.Parsed.parse(raw, .regtest);
        cat.publish(&parsed, raw);
    }
    try testing.expectEqual(scale - 1, cat.height);
    try testing.expect(cat.entries[cat.root].avl_height <= 21);
    verify_avl_invariants(&cat);

    // Every published block resolves in O(log N) and real NU7 Mainnet hashes miss cleanly.
    for (0..scale) |i| {
        const h: u32 = @intCast(i);
        try testing.expectEqual(@as(?u32, h), cat.height_of(cat.entries[h].hash));
    }
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);
    var reader = try reference.Reader.init(zref);
    for (0..reference.count) |_| {
        const record = try reader.next();
        try testing.expect(cat.height_of(record.hash) == null);
    }

    // Shallow rewind, diverging publish, deep rewind, and full reset to genesis.
    const old_tip = cat.tip();
    cat.rewind(scale - 250);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expect(cat.height_of(old_tip) == null);
    for (0..50) |_| {
        const raw = make_regtest_block(&blk_buf, cat.tip(), nonce);
        nonce += 1;
        const parsed = try block.Parsed.parse(raw, .regtest);
        cat.publish(&parsed, raw);
    }
    verify_avl_invariants(&cat);
    cat.rewind(64);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expectEqual(@as(?u32, 64), cat.height_of(cat.tip()));
    cat.rewind(0);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expectEqual(@as(?u32, 0), cat.height_of(cat.tip()));
}
