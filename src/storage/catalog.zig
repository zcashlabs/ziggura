//! Bounded serving cache of the selected chain. The journal is authoritative.
//! A prospective body reserves its exact space before any durable mutation.
//!
//! Backing storage (`catalog_storage.Storage`) supports three zero-allocation, zero-OS
//! modes behind one canonical read API (`at`, `header`, `tip`, `height_of`, `locator`):
//! - `.buffer`: caller-owned writable `[]u8` slice (`init`, `reserve`, `publish`).
//! - `.mapped`: caller-owned read-only `[]const u8` slice referencing a fixed virtual
//!   mapping of the journal file (`init_mapped`, `reserve_mapped`, `publish_mapped`),
//!   with holes, superblocks, record headers, seals, and rollback records between bodies.
//! - `.staged`: bounded fork staging over a mapped prefix (`begin_staging`), routing
//!   subsequent `reserve`/`publish` into a caller-owned `scratch` buffer with contiguous
//!   logical offsets `<= mapping.len`, preflight-checked (`check_staging`) before durable
//!   journal commit and infallibly relinked to mapped storage (`finish_staging`).
//!
//! Hash-to-height lookup uses an intrusive iterative AVL tree stored directly in
//! `Entry` (`avl_left`, `avl_right`, `avl_height`) with zero extra caller allocations,
//! zero recursion, and zero uninitialized reads beyond `0..=height`.
//!
//! Bounds and tradeoffs:
//! - Maximum catalog capacity is `max_entries = 1 << 24` (16,777,216 blocks), with
//!   `u64` byte offsets (`Entry.start`, `Catalog.used`) lifting the 4 GiB `u32` cap.
//! - By the AVL Fibonacci lower bound `M(h) = F_{h+2} - 1`:
//!     `M(34) = F_36 - 1 = 14,930,351 <= 2^24 < 24,157,816 = F_37 - 1 = M(35)`.
//!   Therefore every valid AVL tree of up to `2^24` blocks has balanced height `<= 34`
//!   (and transient pre-rotation height `<= 35 < max_avl_depth = 40`).
//! - `height_of` is strictly O(log N) (`<= 34` comparisons) for hits and adversarial
//!   remote locator misses alike, never degrading to a linear scan.
//! - No O(capacity) eager memory touch: `init`/`init_mapped` only touch `entries[0]`
//!   and the genesis slice; `reserve`/`reserve_mapped` never dereference backing bytes;
//!   `at`/`header` return borrowed slices directly from backing memory without copying;
//!   `rewind(h)` runs in O(min(h + 1, height - h) * log N) without touching body bytes.
//!
//! Provenance and licensing:
//! - Zcash block header framing and genesis blocks: Zcash Protocol Specification
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT) and local `src/consensus/block.zig`.
//! - Balanced AVL tree invariants and single/double rotations: Adelson-Velsky & Landis
//!   (1962), standard textbook iterative formulation.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
pub const storage = @import("catalog_storage.zig");

pub const Storage = storage.Storage;
pub const StorageMode = storage.Mode;
pub const Error = block.Error || storage.Error || error{ CatalogFull, UnknownHeight };

pub const max_entries: u32 = 1 << 24;
pub const max_avl_height: u32 = 34;
const none: u32 = std.math.maxInt(u32);
const max_avl_depth: u32 = 40;

comptime {
    // AVL Fibonacci lower bound: M(0) = 0, M(1) = 1, M(h) = 1 + M(h-1) + M(h-2) = F_{h+2} - 1.
    // Verify historical 2^20 bound M(29) > 2^20 and new 2^24 bound M(34) <= 2^24 < M(35).
    var prev: u64 = 0;
    var cur: u64 = 1;
    var h: u32 = 1;
    while (h < max_avl_height) : (h += 1) {
        const next = 1 + cur + prev;
        prev = cur;
        cur = next;
        if (h + 1 == 29) assert(cur == 1_346_268 and cur > (1 << 20));
    }
    assert(cur == 14_930_351); // M(34) = F_36 - 1 <= 2^24 (tightness)
    assert(cur <= max_entries);
    const m35 = 1 + cur + prev;
    assert(m35 == 24_157_816); // M(35) = F_37 - 1 > 2^24 (strict upper bound)
    assert(m35 > max_entries);
    assert(max_entries < none);
    assert(max_avl_depth >= max_avl_height + 2);
    assert(max_avl_depth <= std.math.maxInt(u8));
    // Verify locator(64) spans max_entries: 11 single steps + 24 doublings reach height 0 in <= 35.
    assert(11 + ((@as(u64, 1) << 24) - 2) > max_entries);
}

pub const Entry = struct {
    hash: c.Hash,
    start: u64,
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

pub fn validate_entry_count(count: usize) Error!void {
    if (count == 0 or count > max_entries) return error.CatalogFull;
    assert(count >= 1);
    assert(count <= max_entries);
}

pub const Catalog = struct {
    network: rules.Network,
    entries: []Entry,
    bodies: []const u8,
    storage: Storage,
    height: u32,
    used: u64,
    root: u32 = none,

    pub fn init(network: rules.Network, entries: []Entry, bytes: []u8) Error!Catalog {
        try validate_entry_count(entries.len);
        const backing = Storage.from_buffer(bytes);
        const genesis = block.genesis(network);
        const end = try backing.check_append(0, genesis.len);
        const parsed = try block.Parsed.parse(genesis, network);
        const written_end = backing.write_append(0, genesis);
        assert(written_end == end);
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
            .bodies = backing.bytes_const(),
            .storage = backing,
            .used = end,
            .root = 0,
        };
        assert(!self.storage.is_read_only());
        assert(self.used <= self.bodies.len);
        assert(self.entries[0].len > self.entries[0].header_len);
        assert(self.root == 0);
        return self;
    }

    pub fn init_mapped(
        network: rules.Network,
        entries: []Entry,
        mapping: []const u8,
        genesis_offset: u64,
    ) Error!Catalog {
        try validate_entry_count(entries.len);
        const backing = Storage.from_mapped(mapping);
        const genesis = block.genesis(network);
        const end = try backing.check_range(genesis_offset, genesis.len);
        const mapped_genesis = backing.slice(genesis_offset, @intCast(genesis.len));
        if (!std.mem.eql(u8, mapped_genesis, genesis)) return error.WrongGenesis;
        const parsed = try block.Parsed.parse(mapped_genesis, network);
        entries[0] = .{
            .hash = parsed.header.hash,
            .start = genesis_offset,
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
            .bodies = backing.bytes_const(),
            .storage = backing,
            .used = end,
            .root = 0,
        };
        assert(self.storage.is_mapped());
        assert(self.used <= self.bodies.len);
        assert(self.entries[0].len > self.entries[0].header_len);
        assert(self.root == 0);
        return self;
    }

    pub fn is_mapped(self: *const Catalog) bool {
        const mapped = self.storage.is_mapped();
        assert(mapped == self.storage.is_read_only());
        assert(self.bodies.len == self.storage.capacity());
        return mapped;
    }

    pub fn is_read_only(self: *const Catalog) bool {
        const ro = self.storage.is_read_only();
        assert(ro == self.storage.is_mapped());
        assert(self.bodies.len == self.storage.capacity());
        return ro;
    }

    pub fn is_staged(self: *const Catalog) bool {
        const staged = self.storage.is_staged();
        assert(!staged or !self.storage.is_read_only());
        assert(self.bodies.len == self.storage.capacity());
        return staged;
    }

    pub fn staged_count(self: *const Catalog) u32 {
        assert(self.height < self.entries.len);
        const count: u32 = switch (self.storage) {
            .staged => |s| blk: {
                assert(self.height >= s.base_height);
                break :blk self.height - s.base_height;
            },
            .buffer, .mapped => 0,
        };
        assert(count <= self.height);
        return count;
    }

    /// Transitions a `.mapped` catalog into `.staged` mode using caller-owned `scratch`
    /// for provisional fork blocks appended via `reserve`/`publish`. Zero eager touch.
    pub fn begin_staging(self: *Catalog, scratch: []u8) Error!void {
        if (!self.storage.is_mapped()) return error.WrongStorageMode;
        const mapping = self.storage.mapped;
        self.storage = try Storage.from_staged(mapping, scratch, self.height, self.used);
        self.bodies = self.storage.bytes_const();
        assert(self.storage.is_staged());
        assert(self.used <= self.bodies.len);
    }

    /// Preflight-checks that `body_offsets` validly, monotonically, and non-overlappingly
    /// place every provisional staged block inside `mapping` after the mapped prefix.
    /// Pure `u64` arithmetic with zero memory touches; safe before durable journal commit.
    pub fn check_staging(self: *const Catalog, body_offsets: []const u64) Error!void {
        if (self.storage != .staged) return error.WrongStorageMode;
        const st = self.storage.staged;
        assert(self.height >= st.base_height);
        const count = self.height - st.base_height;
        if (body_offsets.len != count) return error.InvalidRange;
        const cap: u64 = @intCast(st.mapping.len);
        var min_off: u64 = st.base_used;
        for (body_offsets, 0..) |offset, i| {
            const h: u32 = st.base_height + 1 + @as(u32, @intCast(i));
            const entry = &self.entries[h];
            assert(entry.len > entry.header_len and entry.len <= c.max_block);
            min_off = try storage.validate_mapped_range(cap, min_off, offset, entry.len);
        }
        assert(min_off <= cap);
    }

    /// Infallibly relinks staged provisional entries to their committed raw journal
    /// `body_offsets` in `mapping` and returns the catalog to pure `.mapped` mode.
    /// Caller must call `check_staging(body_offsets)` and commit the journal first.
    pub fn finish_staging(self: *Catalog, body_offsets: []const u64) void {
        self.check_staging(body_offsets) catch unreachable;
        const st = self.storage.staged;
        for (body_offsets, 0..) |offset, i| {
            const h: u32 = st.base_height + 1 + @as(u32, @intCast(i));
            const entry = &self.entries[h];
            const rel: usize = @intCast(entry.start - st.base_used);
            const staged_hdr = st.scratch[rel..][0..entry.header_len];
            const mapped_hdr = st.mapping[@intCast(offset)..][0..entry.header_len];
            assert(std.mem.eql(u8, mapped_hdr, staged_hdr));
            entry.start = offset;
        }
        const tail = &self.entries[self.height];
        self.used = tail.start + @as(u64, tail.len);
        self.storage = Storage.from_mapped(st.mapping);
        self.bodies = self.storage.bytes_const();
        assert(self.storage.is_mapped());
        assert(self.used <= self.bodies.len);
    }

    pub fn tip(self: *const Catalog) c.Hash {
        assert(self.height < self.entries.len);
        const last = &self.entries[self.height];
        assert(self.used == last.start + @as(u64, last.len));
        return last.hash;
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
        assert(entry.start + @as(u64, entry.len) <= self.used);
        return self.storage.slice_entry(height, entry.start, entry.len);
    }

    pub fn header(self: *const Catalog, height: u32) Error![]const u8 {
        const bytes = try self.at(height);
        const len = self.entries[height].header_len;
        assert(len < bytes.len);
        assert(len == 177 or len == 1487);
        return bytes[0..len];
    }

    pub fn reserve(self: *const Catalog, parsed: *const block.Parsed, size: usize) Error!void {
        if (self.storage.is_read_only()) return error.ReadOnlyStorage;
        if (!std.mem.eql(u8, &parsed.header.parent, &self.tip())) return error.WrongParent;
        if (self.height + 1 >= self.entries.len) return error.CatalogFull;
        if (size <= parsed.header.raw.len or size > c.max_block) return error.InvalidRange;
        _ = try self.storage.check_append(self.used, size);
        if (self.height_of(parsed.header.hash) != null) return error.WrongId;
        assert(size <= c.max_block);
        assert(size > parsed.header.raw.len);
    }

    pub fn reserve_mapped(
        self: *const Catalog,
        parsed: *const block.Parsed,
        size: usize,
        offset: u64,
    ) Error!void {
        if (!self.storage.is_mapped()) return error.WrongStorageMode;
        if (!std.mem.eql(u8, &parsed.header.parent, &self.tip())) return error.WrongParent;
        if (self.height + 1 >= self.entries.len) return error.CatalogFull;
        if (size <= parsed.header.raw.len or size > c.max_block) return error.InvalidRange;
        const end = try self.storage.check_mapped_range(self.used, offset, size);
        if (self.height_of(parsed.header.hash) != null) return error.WrongId;
        assert(offset >= self.used);
        assert(end <= self.bodies.len);
    }

    pub fn publish(self: *Catalog, parsed: *const block.Parsed, bytes: []const u8) void {
        self.reserve(parsed, bytes.len) catch unreachable;
        assert(parsed.header.raw.ptr == bytes.ptr);
        const start = self.used;
        const end = self.storage.write_append(start, bytes);
        self.commit_entry(parsed, start, @intCast(bytes.len), end);
        assert(std.mem.eql(u8, &self.tip(), &parsed.header.hash));
        assert(self.height_of(parsed.header.hash).? == self.height);
    }

    pub fn publish_mapped(
        self: *Catalog,
        parsed: *const block.Parsed,
        offset: u64,
        size: usize,
    ) void {
        self.reserve_mapped(parsed, size, offset) catch unreachable;
        const len: u32 = @intCast(size);
        const mapped = self.storage.slice(offset, len);
        assert(std.mem.eql(u8, mapped[0..parsed.header.raw.len], parsed.header.raw));
        self.commit_entry(parsed, offset, len, offset + @as(u64, len));
        assert(std.mem.eql(u8, &self.tip(), &parsed.header.hash));
        assert(self.height_of(parsed.header.hash).? == self.height);
    }

    fn commit_entry(
        self: *Catalog,
        parsed: *const block.Parsed,
        start: u64,
        len: u32,
        end: u64,
    ) void {
        assert(end == start + @as(u64, len));
        assert(end <= self.bodies.len);
        self.height += 1;
        self.entries[self.height] = .{
            .hash = parsed.header.hash,
            .start = start,
            .len = len,
            .header_len = @intCast(parsed.header.raw.len),
            .avl_left = none,
            .avl_right = none,
            .avl_height = 1,
        };
        self.used = end;
        self.avl_insert(self.height);
    }

    // The target bank is initialized with the same network and backing mode.
    // Copy only initialized AVL nodes. Rewind removes the losing leaves.
    // A mapped prefix borrows all bodies from the same verified journal.
    pub fn clone_prefix(self: *Catalog, source: *const Catalog, height: u32) void {
        assert(self.network == source.network);
        assert(self.height == 0 and height < source.height);
        assert(self.entries.len == source.entries.len);
        assert(self.entries.ptr != source.entries.ptr);
        assert(self.bodies.len == source.bodies.len);
        assert(self.is_mapped() == source.is_mapped());
        assert(!self.is_staged() and !source.is_staged());
        const count = source.height + 1;
        @memcpy(self.entries[0..count], source.entries[0..count]);
        self.height = source.height;
        self.used = source.used;
        self.root = source.root;
        self.rewind(height);
        if (self.is_mapped()) {
            assert(self.bodies.ptr == source.bodies.ptr);
        } else {
            assert(self.bodies.ptr != source.bodies.ptr);
            @memcpy(self.storage.buffer[0..self.used], source.bodies[0..self.used]);
        }
        assert(self.height == height);
        assert(std.mem.eql(u8, &self.tip(), &source.entries[height].hash));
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
        const tail = &self.entries[height];
        self.used = tail.start + @as(u64, tail.len);
        self.height = height;
        self.storage.rewind_staged(height, self.used);
        assert(self.used <= self.bodies.len);
        assert(self.root <= self.height);
    }

    pub fn locator(self: *const Catalog, hashes: *[64]c.Hash) []const c.Hash {
        assert(self.height < self.entries.len);
        assert(self.height < max_entries);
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
            if (index >= 10) step *|= 2;
        }
        unreachable; // Eleven direct parents plus twenty-four doublings span 2^24 blocks.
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
const reference = @import("../testing/root.zig").reference;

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

const regtest_template = @embedFile("../testdata/regtest/regtest-1.bin");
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
        const bytes = @embedFile(std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{i}));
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

const journal = @import("journal.zig");
const tx = @import("../chain/root.zig").transaction;

fn rebuild_mapped_from_journal(
    comptime Store: type,
    log: *journal.Journal(Store),
    network: rules.Network,
    entries: []Entry,
    mapping: []const u8,
) !Catalog {
    assert(entries.len > 0);
    assert(mapping.len > journal.records_start_offset);
    const tip_info = log.tip();
    try testing.expect(tip_info.has_genesis);
    var rec_offsets: [64]u64 = undefined;
    var rec_lens: [64]u32 = undefined;
    assert(tip_info.height < rec_offsets.len);

    var off = tip_info.block_offset;
    for (0..tip_info.height + 1) |back| {
        const h = tip_info.height - @as(u32, @intCast(back));
        const meta = try log.read_meta_at(off);
        try testing.expectEqual(journal.RecordKind.block, meta.kind);
        try testing.expectEqual(h, meta.height);
        rec_offsets[h] = meta.offset + journal.record_header_bytes;
        rec_lens[h] = meta.body_bytes;
        off = meta.parent_offset;
    }
    try testing.expectEqual(@as(u64, 0), off);

    var rebuilt = try Catalog.init_mapped(network, entries, mapping, rec_offsets[0]);
    for (1..tip_info.height + 1) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = mapping[@intCast(rec_offsets[h])..][0..rec_lens[h]];
        const parsed = try block.Parsed.parse(raw, network);
        try rebuilt.reserve_mapped(&parsed, raw.len, rec_offsets[h]);
        rebuilt.publish_mapped(&parsed, rec_offsets[h], raw.len);
    }
    return rebuilt;
}

fn verify_mapped_equivalence(a: *const Catalog, b: *const Catalog, mapping: []const u8) !void {
    assert(a.is_mapped() and b.is_mapped());
    assert(a.bodies.ptr == mapping.ptr and b.bodies.ptr == mapping.ptr);
    verify_avl_invariants(a);
    verify_avl_invariants(b);
    try testing.expectEqual(a.height, b.height);
    try testing.expectEqual(a.used, b.used);
    try testing.expectEqual(a.tip(), b.tip());
    for (0..a.height + 1) |i| {
        const h: u32 = @intCast(i);
        const ba = try a.at(h);
        const bb = try b.at(h);
        try testing.expectEqual(@intFromPtr(ba.ptr), @intFromPtr(bb.ptr));
        try testing.expectEqual(
            @intFromPtr(mapping.ptr) + a.entries[h].start,
            @intFromPtr(ba.ptr),
        );
        try testing.expectEqualSlices(u8, ba, bb);
        const ha = try a.header(h);
        const hb = try b.header(h);
        try testing.expectEqual(@intFromPtr(ba.ptr), @intFromPtr(ha.ptr));
        try testing.expectEqual(@intFromPtr(ha.ptr), @intFromPtr(hb.ptr));
        try testing.expectEqual(@as(?u32, h), b.height_of(a.entries[h].hash));
    }
    var loc_a: [64]c.Hash = undefined;
    var loc_b: [64]c.Hash = undefined;
    const la = a.locator(&loc_a);
    const lb = b.locator(&loc_b);
    try testing.expectEqual(la.len, lb.len);
    for (la, lb) |x, y| try testing.expectEqual(x, y);
}

test "max_entries 2^24 boundary and AVL Fibonacci growth proof" {
    try testing.expectEqual(@as(u32, 1 << 24), max_entries);
    try testing.expectEqual(@as(u32, 34), max_avl_height);

    // Exact AVL Fibonacci minimum-node recurrence M(h) = 1 + M(h-1) + M(h-2).
    var prev: u64 = 0;
    var cur: u64 = 1;
    var h: u32 = 1;
    while (h < max_avl_height) : (h += 1) {
        const next = 1 + cur + prev;
        prev = cur;
        cur = next;
    }
    try testing.expectEqual(@as(u64, 14_930_351), cur);
    try testing.expect(cur <= max_entries);
    try testing.expectEqual(@as(u64, 24_157_816), 1 + cur + prev);
    try testing.expect(1 + cur + prev > max_entries);

    try testing.expectError(error.CatalogFull, validate_entry_count(0));
    try validate_entry_count(1);
    try validate_entry_count(1 << 20);
    try validate_entry_count(max_entries);
    try testing.expectError(error.CatalogFull, validate_entry_count(max_entries + 1));

    // Verify locator span covers max_entries - 1 within <= 35 (< 64) hashes.
    var height: u32 = max_entries - 1;
    var step: u32 = 1;
    var count: u32 = 0;
    while (count < 64) : (count += 1) {
        if (height == 0) break;
        height -|= step;
        if (count >= 10) step *|= 2;
    }
    try testing.expectEqual(@as(u32, 0), height);
    try testing.expect(count + 1 <= 35);
}

test "mapped catalog over real mainnet journal: pointers, txs, read-only, rebuild" {
    const alloc = testing.allocator;
    const reserve_len: usize = 256 * 1024;
    const staged = try alloc.alloc(u8, reserve_len);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, reserve_len);
    defer alloc.free(durable);

    var store = journal.FaultStore.init(staged, durable);
    var log = try journal.Journal(*journal.FaultStore).init(&store, .{
        .network = .mainnet,
        .journal_id = @splat(0x11),
    });

    const genesis = block.genesis(.mainnet);
    const g_parsed = try block.Parsed.parse(genesis, .mainnet);
    const g_meta = try log.append(0, g_parsed.header.hash, c.zero, genesis);
    const g_off = g_meta.offset + journal.record_header_bytes;

    var entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    const ro_map: []const u8 = store.durable;
    var cat = try Catalog.init_mapped(.mainnet, &entries, ro_map, g_off);
    try testing.expect(cat.is_mapped());
    try testing.expect(cat.is_read_only());
    try testing.expectEqual(ro_map.ptr, cat.bodies.ptr);
    try testing.expectEqual(ro_map.len, cat.bodies.len);

    var decoded_txs: u32 = 0;
    inline for (1..11) |i| {
        const raw = @embedFile(std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(raw, .mainnet);
        const predicted_off = log.committed_tail() + journal.record_header_bytes;
        // Reserve BEFORE log.append writes bytes into durable (proves zero dereference).
        try cat.reserve_mapped(&parsed, raw.len, predicted_off);
        try testing.expectError(error.ReadOnlyStorage, cat.reserve(&parsed, raw.len));

        const meta = try log.append(i, parsed.header.hash, parsed.header.parent, raw);
        const actual_off = meta.offset + journal.record_header_bytes;
        try testing.expectEqual(predicted_off, actual_off);
        cat.publish_mapped(&parsed, actual_off, raw.len);
        verify_avl_invariants(&cat);

        const borrowed = try cat.at(i);
        try testing.expectEqual(@intFromPtr(ro_map.ptr) + actual_off, @intFromPtr(borrowed.ptr));
        try testing.expectEqualSlices(u8, raw, borrowed);
        const hdr = try cat.header(i);
        try testing.expectEqual(@intFromPtr(borrowed.ptr), @intFromPtr(hdr.ptr));
        try testing.expectEqual(@as(usize, 1487), hdr.len);

        const reparsed = try block.Parsed.parse(borrowed, .mainnet);
        var tr = try c.Reader.init(reparsed.transactions);
        for (0..reparsed.count) |_| {
            const parsed_tx = try tx.Tx.read(&tr);
            try testing.expect(parsed_tx.raw.len > 0);
            decoded_txs += 1;
        }
    }
    try testing.expect(decoded_txs >= 10);

    // Rebuild from scratch via Journal.open and verify exact equivalence & pointers.
    var reopened = try journal.Journal(*journal.FaultStore).open(&store, .{ .network = .mainnet });
    var entries2: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries2), 0xaa);
    const rebuilt = try rebuild_mapped_from_journal(
        *journal.FaultStore,
        &reopened,
        .mainnet,
        &entries2,
        ro_map,
    );
    try verify_mapped_equivalence(&cat, &rebuilt, ro_map);
}

test "mapped catalog reorg, rollback records, holes, and restart rebuild over journal" {
    const alloc = testing.allocator;
    const reserve_len: usize = 256 * 1024;
    const staged = try alloc.alloc(u8, reserve_len);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, reserve_len);
    defer alloc.free(durable);

    var store = journal.FaultStore.init(staged, durable);
    var log = try journal.Journal(*journal.FaultStore).init(&store, .{
        .network = .regtest,
        .journal_id = @splat(0x22),
    });
    const genesis = block.genesis(.regtest);
    const g_parsed = try block.Parsed.parse(genesis, .regtest);
    const g_meta = try log.append(0, g_parsed.header.hash, c.zero, genesis);

    var entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    const ro_map: []const u8 = store.durable;
    var cat = try Catalog.init_mapped(
        .regtest,
        &entries,
        ro_map,
        g_meta.offset + journal.record_header_bytes,
    );

    var blk_buf: [regtest_block_cap]u8 = undefined;
    var old_hashes: [6]c.Hash = undefined;
    old_hashes[0] = cat.tip();
    for (1..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, cat.tip(), h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        const off = log.committed_tail() + journal.record_header_bytes;
        try cat.reserve_mapped(&parsed, raw.len, off);
        const meta = try log.append(h, parsed.header.hash, parsed.header.parent, raw);
        try testing.expectEqual(off, meta.offset + journal.record_header_bytes);
        cat.publish_mapped(&parsed, off, raw.len);
        old_hashes[h] = parsed.header.hash;
    }
    const ptr_h2_before = @intFromPtr((try cat.at(2)).ptr);

    // Reorg to height 2 via real journal rollback record, then append fork 3'..6'.
    _ = try log.rollback(2, old_hashes[2]);
    cat.rewind(2);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expectEqual(ptr_h2_before, @intFromPtr((try cat.at(2)).ptr));
    for (3..6) |h| try testing.expect(cat.height_of(old_hashes[h]) == null);

    for (3..7) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, cat.tip(), 100 + h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        const off = log.committed_tail() + journal.record_header_bytes;
        try testing.expect(off > cat.used);
        try cat.reserve_mapped(&parsed, raw.len, off);
        const meta = try log.append(h, parsed.header.hash, parsed.header.parent, raw);
        try testing.expectEqual(off, meta.offset + journal.record_header_bytes);
        cat.publish_mapped(&parsed, off, raw.len);
    }
    verify_avl_invariants(&cat);
    try testing.expectEqual(@as(u32, 6), cat.height);

    // Restart/rebuild across rollback record & discarded fork holes.
    var reopened = try journal.Journal(*journal.FaultStore).open(&store, .{ .network = .regtest });
    var entries2: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries2), 0xaa);
    const rebuilt1 = try rebuild_mapped_from_journal(
        *journal.FaultStore,
        &reopened,
        .regtest,
        &entries2,
        ro_map,
    );
    try verify_mapped_equivalence(&cat, &rebuilt1, ro_map);

    // Deep reorg all the way back to genesis (height 0), then build new fork 1''..2''.
    _ = try log.rollback(0, old_hashes[0]);
    cat.rewind(0);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    for (1..3) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, cat.tip(), 200 + h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        const off = log.committed_tail() + journal.record_header_bytes;
        try cat.reserve_mapped(&parsed, raw.len, off);
        _ = try log.append(h, parsed.header.hash, parsed.header.parent, raw);
        cat.publish_mapped(&parsed, off, raw.len);
    }
    var reopened2 = try journal.Journal(*journal.FaultStore).open(&store, .{ .network = .regtest });
    const rebuilt2 = try rebuild_mapped_from_journal(
        *journal.FaultStore,
        &reopened2,
        .regtest,
        &entries2,
        ro_map,
    );
    try verify_mapped_equivalence(&cat, &rebuilt2, ro_map);
}

test "mapped catalog negative cases, invalid ranges, mode mismatches, no eager touch" {
    const alloc = testing.allocator;
    const entries = try alloc.alloc(Entry, 4096);
    defer alloc.free(entries);
    @memset(std.mem.sliceAsBytes(entries), 0xaa);

    const backing = try alloc.alloc(u8, 64 * 1024);
    defer alloc.free(backing);
    @memset(backing, 0xfe);

    const genesis = block.genesis(.regtest);
    const g_off: u64 = 8448;
    @memcpy(backing[@intCast(g_off)..][0..genesis.len], genesis);

    // init_mapped negative paths.
    try testing.expectError(error.CatalogFull, Catalog.init_mapped(.regtest, &.{}, backing, g_off));
    try testing.expectError(
        error.InvalidRange,
        Catalog.init_mapped(.regtest, entries, backing, std.math.maxInt(u64)),
    );
    try testing.expectError(
        error.BodyCapacity,
        Catalog.init_mapped(.regtest, entries, backing, backing.len - genesis.len + 1),
    );
    try testing.expectError(
        error.WrongGenesis,
        Catalog.init_mapped(.regtest, entries, backing, 0),
    );
    try testing.expectError(
        error.WrongGenesis,
        Catalog.init_mapped(.mainnet, entries, backing, g_off),
    );
    backing[@intCast(g_off)] ^= 0x01;
    try testing.expectError(
        error.WrongGenesis,
        Catalog.init_mapped(.regtest, entries, backing, g_off),
    );
    backing[@intCast(g_off)] ^= 0x01;

    var cat = try Catalog.init_mapped(.regtest, entries, backing, g_off);
    // No O(capacity) eager touch: entries[1..] still 0xaa, holes before/after genesis still 0xfe.
    try testing.expectEqual(@as(u8, 0xaa), std.mem.sliceAsBytes(entries[1..])[0]);
    try testing.expectEqual(@as(u8, 0xaa), std.mem.sliceAsBytes(entries[4095..])[0]);
    try testing.expectEqual(@as(u8, 0xfe), backing[0]);
    try testing.expectEqual(@as(u8, 0xfe), backing[backing.len - 1]);

    var blk_buf: [regtest_block_cap]u8 = undefined;
    const b1 = make_regtest_block(&blk_buf, cat.tip(), 1);
    const p1 = try block.Parsed.parse(b1, .regtest);
    const off1: u64 = 16_384 + 256;

    // Read-only rejection on in-memory reserve; WrongStorageMode on in-memory reserve_mapped.
    try testing.expectError(error.ReadOnlyStorage, cat.reserve(&p1, b1.len));
    var mem_entries: [4]Entry = undefined;
    var mem_buf: [2048]u8 = undefined;
    const mem_cat = try Catalog.init(.regtest, &mem_entries, &mem_buf);
    try testing.expectError(error.WrongStorageMode, mem_cat.reserve_mapped(&p1, b1.len, 512));

    // Invalid ranges on reserve_mapped.
    try testing.expectError(error.InvalidRange, cat.reserve_mapped(&p1, 0, off1));
    try testing.expectError(
        error.InvalidRange,
        cat.reserve_mapped(&p1, p1.header.raw.len, off1),
    );
    try testing.expectError(error.InvalidRange, cat.reserve_mapped(&p1, c.max_block + 1, off1));
    try testing.expectError(error.InvalidRange, cat.reserve_mapped(&p1, b1.len, 0));
    try testing.expectError(error.InvalidRange, cat.reserve_mapped(&p1, b1.len, g_off));
    try testing.expectError(error.InvalidRange, cat.reserve_mapped(&p1, b1.len, cat.used - 1));
    try testing.expectError(
        error.InvalidRange,
        cat.reserve_mapped(&p1, b1.len, std.math.maxInt(u64) - 10),
    );
    try testing.expectError(error.BodyCapacity, cat.reserve_mapped(&p1, b1.len, backing.len));
    try testing.expectError(
        error.BodyCapacity,
        cat.reserve_mapped(&p1, b1.len, backing.len - b1.len + 1),
    );

    // Reserve succeeds while [off1..off1+b1.len) is still 0xfe poison (proves no read on reserve).
    try testing.expectEqual(@as(u8, 0xfe), backing[@intCast(off1)]);
    try cat.reserve_mapped(&p1, b1.len, off1);
    @memcpy(backing[@intCast(off1)..][0..b1.len], b1);
    cat.publish_mapped(&p1, off1, b1.len);

    // Wrong parent, duplicate hash, and CatalogFull.
    const bad_p = make_regtest_block(&blk_buf, c.zero, 2);
    const p_bad = try block.Parsed.parse(bad_p, .regtest);
    try testing.expectError(error.WrongParent, cat.reserve_mapped(&p_bad, bad_p.len, off1 + 1024));
    var dup_p = p1;
    dup_p.header.parent = cat.tip();
    try testing.expectError(error.WrongId, cat.reserve_mapped(&dup_p, b1.len, off1 + 1024));

    var tiny_entries: [1]Entry = undefined;
    const full_cat = try Catalog.init_mapped(.regtest, &tiny_entries, backing, g_off);
    try testing.expectError(error.CatalogFull, full_cat.reserve_mapped(&p1, b1.len, off1));
}

fn check_mapped_pointers(cat: *const Catalog, backing: []const u8) !void {
    assert(cat.is_mapped());
    assert(cat.bodies.ptr == backing.ptr);
    for (0..cat.height + 1) |i| {
        const h: u32 = @intCast(i);
        const body = try cat.at(h);
        const hdr = try cat.header(h);
        const expected = @intFromPtr(backing.ptr) + cat.entries[h].start;
        try testing.expectEqual(expected, @intFromPtr(body.ptr));
        try testing.expectEqual(expected, @intFromPtr(hdr.ptr));
    }
}

test "seeded mapped differential test with variable holes, reorgs, and periodic rebuilds" {
    const alloc = testing.allocator;
    const map_len: usize = 512 * 1024;
    const backing = try alloc.alloc(u8, map_len);
    defer alloc.free(backing);
    @memset(backing, 0xfe);

    const genesis = block.genesis(.regtest);
    const g_off: u64 = 8448;
    @memcpy(backing[@intCast(g_off)..][0..genesis.len], genesis);

    var entries: [ModelCap]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    var cat = try Catalog.init_mapped(.regtest, &entries, backing, g_off);
    var model = LinearModel.init(cat.tip());

    var prng = std.Random.DefaultPrng.init(0x4d41_5050_4544_4341);
    const rng = prng.random();
    var orphans: [64]c.Hash = undefined;
    var orphan_len: u32 = 0;
    var write_cursor: u64 = g_off + genesis.len;
    var nonce: u64 = 1;
    var blk_buf: [regtest_block_cap]u8 = undefined;

    for (0..300) |step| {
        const op = rng.intRangeLessThan(u8, 0, 10);
        const hole: u64 = 64 + rng.intRangeLessThan(u64, 0, 512);
        const next_off = write_cursor + hole;
        if (op < 7 and cat.height + 1 < ModelCap and next_off + regtest_block_cap <= map_len) {
            const raw = make_regtest_block(&blk_buf, cat.tip(), nonce);
            nonce += 1;
            const parsed = try block.Parsed.parse(raw, .regtest);
            try cat.reserve_mapped(&parsed, raw.len, next_off);
            @memcpy(backing[@intCast(next_off)..][0..raw.len], raw);
            cat.publish_mapped(&parsed, next_off, raw.len);
            write_cursor = next_off + raw.len;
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
            // Simulate a rollback record occupying space in the append-only mapped journal.
            write_cursor += 512;
            cat.rewind(target);
            poison_unused_entries(&cat);
            model.height = target;
        }
        try check_differential_state(&cat, &model, orphans[0..orphan_len], rng);
        try check_mapped_pointers(&cat, backing);

        if (step % 50 == 49) {
            var entries2: [ModelCap]Entry = undefined;
            @memset(std.mem.asBytes(&entries2), 0xaa);
            var rebuilt = try Catalog.init_mapped(
                .regtest,
                &entries2,
                backing,
                cat.entries[0].start,
            );
            for (1..cat.height + 1) |h_usize| {
                const h: u32 = @intCast(h_usize);
                const off = cat.entries[h].start;
                const len = cat.entries[h].len;
                const raw = backing[@intCast(off)..][0..len];
                const parsed = try block.Parsed.parse(raw, .regtest);
                try rebuilt.reserve_mapped(&parsed, raw.len, off);
                rebuilt.publish_mapped(&parsed, off, raw.len);
            }
            try verify_mapped_equivalence(&cat, &rebuilt, backing);
        }
    }
}

fn derive_mapped_prefix(
    selected: *const Catalog,
    entries: []Entry,
    base_height: u32,
) !Catalog {
    assert(selected.is_mapped());
    assert(base_height <= selected.height);
    const mapping = selected.bodies;
    var fork = try Catalog.init_mapped(
        selected.network,
        entries,
        mapping,
        selected.entries[0].start,
    );
    for (1..base_height + 1) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const off = selected.entries[h].start;
        const raw = try selected.at(h);
        const parsed = try block.Parsed.parse(raw, selected.network);
        try fork.reserve_mapped(&parsed, raw.len, off);
        fork.publish_mapped(&parsed, off, raw.len);
    }
    return fork;
}

fn plan_replace_offsets(
    tail_offset: u64,
    blocks: []const journal.Replacement,
    out: []u64,
) void {
    assert(blocks.len == out.len);
    assert(tail_offset >= journal.records_start_offset);
    // Match `journal.Journal.replace`: 24-byte rollback intent record followed by blocks.
    var cursor = tail_offset + journal.record_total_bytes(24);
    for (blocks, 0..) |item, i| {
        out[i] = cursor + journal.record_header_bytes;
        cursor += journal.record_total_bytes(@intCast(item.body.len));
    }
}

test "fork staging over real journal replace: hybrid reads, preflight, relink, continue mapped" {
    const alloc = testing.allocator;
    const reserve_len: usize = 256 * 1024;
    const staged_disk = try alloc.alloc(u8, reserve_len);
    defer alloc.free(staged_disk);
    const durable = try alloc.alloc(u8, reserve_len);
    defer alloc.free(durable);

    var store = journal.FaultStore.init(staged_disk, durable);
    var log = try journal.Journal(*journal.FaultStore).init(&store, .{
        .network = .regtest,
        .journal_id = @splat(0x33),
    });
    const genesis = block.genesis(.regtest);
    const g_parsed = try block.Parsed.parse(genesis, .regtest);
    const g_meta = try log.append(0, g_parsed.header.hash, c.zero, genesis);

    var sel_entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&sel_entries), 0xaa);
    const ro_map: []const u8 = store.durable;
    var selected = try Catalog.init_mapped(
        .regtest,
        &sel_entries,
        ro_map,
        g_meta.offset + journal.record_header_bytes,
    );

    // Build selected chain 0..4 in the real journal.
    var blk_buf: [regtest_block_cap]u8 = undefined;
    for (1..5) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, selected.tip(), h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        const off = log.committed_tail() + journal.record_header_bytes;
        try selected.reserve_mapped(&parsed, raw.len, off);
        _ = try log.append(h, parsed.header.hash, parsed.header.parent, raw);
        selected.publish_mapped(&parsed, off, raw.len);
    }

    // Derive fork prefix 0..2 via init_mapped/publish_mapped, then enter staging.
    var fork_entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&fork_entries), 0xaa);
    var fork = try derive_mapped_prefix(&selected, &fork_entries, 2);
    const base_used = fork.used;

    var scratch: [4096]u8 = @splat(0xdd);
    const scr_slice: []u8 = &scratch;
    try fork.begin_staging(scr_slice);
    try testing.expect(fork.is_staged());
    try testing.expect(!fork.is_mapped());
    try testing.expect(!fork.is_read_only());
    try testing.expectEqual(@as(u32, 0), fork.staged_count());
    try testing.expectEqual(@as(u8, 0xdd), scratch[0]);
    try testing.expectEqual(@as(u8, 0xdd), scratch[scratch.len - 1]);

    // Stage 3 fork blocks (heights 3, 4, 5) using normal reserve + publish into scratch.
    var expected_logical = base_used;
    for (3..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, fork.tip(), 500 + h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        try testing.expectError(
            error.WrongStorageMode,
            fork.reserve_mapped(&parsed, raw.len, log.committed_tail() + 256),
        );
        try fork.reserve(&parsed, raw.len);
        fork.publish(&parsed, raw);
        try testing.expectEqual(expected_logical, fork.entries[h].start);
        expected_logical += raw.len;
        try testing.expectEqual(expected_logical, fork.used);
        try testing.expect(fork.used <= ro_map.len);
        verify_avl_invariants(&fork);
    }
    try testing.expectEqual(@as(u32, 3), fork.staged_count());

    // Confirm BOTH read modes during staging: 0..=2 from mapping, 3..=5 from scratch.
    for (0..3) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const body = try fork.at(h);
        const hdr = try fork.header(h);
        const want_ptr = @intFromPtr(ro_map.ptr) + fork.entries[h].start;
        try testing.expectEqual(want_ptr, @intFromPtr(body.ptr));
        try testing.expectEqual(want_ptr, @intFromPtr(hdr.ptr));
        try testing.expectEqualSlices(u8, try selected.at(h), body);
    }
    for (3..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const body = try fork.at(h);
        const hdr = try fork.header(h);
        const want_ptr = @intFromPtr(scr_slice.ptr) + (fork.entries[h].start - base_used);
        try testing.expectEqual(want_ptr, @intFromPtr(body.ptr));
        try testing.expectEqual(want_ptr, @intFromPtr(hdr.ptr));
    }

    // Build replacement slice directly from fork.at(), preflight check_staging BEFORE commit.
    var replacements: [3]journal.Replacement = undefined;
    for (0..3) |i| {
        const h: u32 = @intCast(3 + i);
        replacements[i] = .{ .hash = fork.entries[h].hash, .body = try fork.at(h) };
    }
    var body_offsets: [3]u64 = undefined;
    plan_replace_offsets(log.committed_tail(), &replacements, &body_offsets);
    try fork.check_staging(&body_offsets);

    // Durable journal commit via log.replace, then infallible finish_staging.
    try log.replace(2, fork.entries[2].hash, &replacements);
    fork.finish_staging(&body_offsets);
    try testing.expect(fork.is_mapped());
    try testing.expect(!fork.is_staged());
    try testing.expect(fork.is_read_only());
    try testing.expectEqual(@as(u32, 0), fork.staged_count());
    verify_avl_invariants(&fork);

    // Poison scratch completely: proves zero remaining dependency on scratch after relink.
    @memset(&scratch, 0xcc);
    for (0..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const body = try fork.at(h);
        const hdr = try fork.header(h);
        const want_ptr = @intFromPtr(ro_map.ptr) + fork.entries[h].start;
        try testing.expectEqual(want_ptr, @intFromPtr(body.ptr));
        try testing.expectEqual(want_ptr, @intFromPtr(hdr.ptr));
        const reparsed = try block.Parsed.parse(body, .regtest);
        try testing.expectEqual(fork.entries[h].hash, reparsed.header.hash);
    }

    // Normal mapped reserve_mapped / publish_mapped works again; in-memory reserve fails closed.
    const raw6 = make_regtest_block(&blk_buf, fork.tip(), 600);
    const p6 = try block.Parsed.parse(raw6, .regtest);
    const off6 = log.committed_tail() + journal.record_header_bytes;
    try testing.expectError(error.ReadOnlyStorage, fork.reserve(&p6, raw6.len));
    try fork.reserve_mapped(&p6, raw6.len, off6);
    _ = try log.append(6, p6.header.hash, p6.header.parent, raw6);
    fork.publish_mapped(&p6, off6, raw6.len);
    verify_avl_invariants(&fork);

    // Reopen journal and rebuild from scratch: bit-for-bit identical to relinked fork catalog.
    var reopened = try journal.Journal(*journal.FaultStore).open(&store, .{ .network = .regtest });
    var rebuilt_entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&rebuilt_entries), 0xaa);
    const rebuilt = try rebuild_mapped_from_journal(
        *journal.FaultStore,
        &reopened,
        .regtest,
        &rebuilt_entries,
        ro_map,
    );
    try verify_mapped_equivalence(&fork, &rebuilt, ro_map);
}

test "fork staging negative cases: mode errors, scratch/mapping overflows, overlap & bounds" {
    const genesis = block.genesis(.regtest);
    var backing: [16 * 1024]u8 = @splat(0xfe);
    const g_off: u64 = 8448;
    @memcpy(backing[@intCast(g_off)..][0..genesis.len], genesis);

    // Mode errors on in-memory catalog.
    var mem_entries: [4]Entry = undefined;
    var mem_buf: [2048]u8 = undefined;
    var mem_cat = try Catalog.init(.regtest, &mem_entries, &mem_buf);
    var scratch: [512]u8 = @splat(0xdd);
    try testing.expectError(error.WrongStorageMode, mem_cat.begin_staging(&scratch));
    try testing.expectError(error.WrongStorageMode, mem_cat.check_staging(&.{}));

    var entries: [8]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    var cat = try Catalog.init_mapped(.regtest, &entries, &backing, g_off);
    try testing.expectError(error.WrongStorageMode, cat.check_staging(&.{}));
    try testing.expectError(error.BodyCapacity, cat.begin_staging(&.{}));
    try testing.expectError(error.InvalidRange, cat.begin_staging(backing[0..256]));

    try cat.begin_staging(&scratch);
    try testing.expectError(error.WrongStorageMode, cat.begin_staging(&scratch));

    // Stage one block; second block overflows 512-byte scratch while mapping has ample room.
    var blk_buf: [regtest_block_cap]u8 = undefined;
    const b1 = make_regtest_block(&blk_buf, cat.tip(), 1);
    const p1 = try block.Parsed.parse(b1, .regtest);
    try cat.reserve(&p1, b1.len);
    cat.publish(&p1, b1);

    const b2 = make_regtest_block(&blk_buf, cat.tip(), 2);
    const p2 = try block.Parsed.parse(b2, .regtest);
    try testing.expectError(error.BodyCapacity, cat.reserve(&p2, b2.len));

    // Mapping logical ceiling overflow even when scratch is larger than remaining mapping.
    const tight_len: usize = @intCast(g_off + genesis.len + 100);
    var tight_entries: [4]Entry = undefined;
    var tight_cat = try Catalog.init_mapped(.regtest, &tight_entries, backing[0..tight_len], g_off);
    var big_scratch: [2048]u8 = undefined;
    try tight_cat.begin_staging(&big_scratch);
    try testing.expectError(error.BodyCapacity, tight_cat.reserve(&p1, b1.len));

    // Stage 2 blocks into a larger scratch to test all check_staging failure modes.
    var cat2_entries: [8]Entry = undefined;
    var cat2 = try Catalog.init_mapped(.regtest, &cat2_entries, &backing, g_off);
    var scratch2: [2048]u8 = undefined;
    try cat2.begin_staging(&scratch2);
    const base_used = cat2.used;
    cat2.publish(&p1, b1);
    const b2_ok = make_regtest_block(&blk_buf, cat2.tip(), 2);
    const p2_ok = try block.Parsed.parse(b2_ok, .regtest);
    cat2.publish(&p2_ok, b2_ok);
    const len1: u64 = cat2.entries[1].len;
    const len2: u64 = cat2.entries[2].len;

    // Wrong offset counts.
    try testing.expectError(error.InvalidRange, cat2.check_staging(&.{}));
    try testing.expectError(error.InvalidRange, cat2.check_staging(&.{base_used}));
    try testing.expectError(
        error.InvalidRange,
        cat2.check_staging(&.{ base_used, base_used + 512, base_used + 1024 }),
    );
    // Overlap with prefix or superblock.
    try testing.expectError(error.InvalidRange, cat2.check_staging(&.{ 0, base_used + 512 }));
    try testing.expectError(
        error.InvalidRange,
        cat2.check_staging(&.{ base_used - 1, base_used + 512 }),
    );
    // Duplicate, overlapping, or out-of-order consecutive offsets.
    const off_a = base_used + 512;
    try testing.expectError(error.InvalidRange, cat2.check_staging(&.{ off_a, off_a }));
    try testing.expectError(
        error.InvalidRange,
        cat2.check_staging(&.{ off_a, off_a + len1 - 1 }),
    );
    try testing.expectError(error.InvalidRange, cat2.check_staging(&.{ off_a + 1024, off_a }));
    // Overflow and past-end bounds.
    try testing.expectError(
        error.InvalidRange,
        cat2.check_staging(&.{ off_a, std.math.maxInt(u64) - 4 }),
    );
    try testing.expectError(
        error.BodyCapacity,
        cat2.check_staging(&.{ off_a, backing.len - len2 + 1 }),
    );
    try testing.expectError(error.BodyCapacity, cat2.check_staging(&.{ off_a, backing.len }));
    // Exact boundary fit succeeds without mutating state.
    try cat2.check_staging(&.{ off_a, backing.len - len2 });
    try testing.expect(cat2.is_staged());
    try testing.expectEqual(@as(u32, 2), cat2.staged_count());
}

test "fork staging rewinds: partial suffix, back to base, past base, zero-block finish" {
    const genesis = block.genesis(.regtest);
    var backing: [32 * 1024]u8 = @splat(0xfe);
    const g_off: u64 = 4096;
    @memcpy(backing[@intCast(g_off)..][0..genesis.len], genesis);

    var entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    var cat = try Catalog.init_mapped(.regtest, &entries, &backing, g_off);

    // Mapped prefix heights 0..2.
    var blk_buf: [regtest_block_cap]u8 = undefined;
    var cursor: u64 = g_off + genesis.len + 256;
    for (1..3) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, cat.tip(), h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        try cat.reserve_mapped(&parsed, raw.len, cursor);
        @memcpy(backing[@intCast(cursor)..][0..raw.len], raw);
        cat.publish_mapped(&parsed, cursor, raw.len);
        cursor += raw.len + 256;
    }
    const base_used = cat.used;
    const h1_end = cat.entries[1].start + cat.entries[1].len;

    var scratch: [4096]u8 = @splat(0xdd);
    const scr_slice: []u8 = &scratch;
    try cat.begin_staging(scr_slice);
    for (3..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const raw = make_regtest_block(&blk_buf, cat.tip(), 100 + h);
        const parsed = try block.Parsed.parse(raw, .regtest);
        cat.publish(&parsed, raw);
    }
    const h5_hash = cat.tip();
    try testing.expectEqual(@as(u32, 3), cat.staged_count());

    // 1. Rewind within staged suffix (5 -> 4), stage replacement 5'.
    cat.rewind(4);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expect(cat.is_staged());
    try testing.expectEqual(@as(u32, 2), cat.staged_count());
    try testing.expect(cat.height_of(h5_hash) == null);
    const b5p = make_regtest_block(&blk_buf, cat.tip(), 205);
    const p5p = try block.Parsed.parse(b5p, .regtest);
    cat.publish(&p5p, b5p);
    try testing.expectEqual(@as(u32, 3), cat.staged_count());

    // 2. Rewind back to base_height (2): scratch resets to 0; new block 3' starts at scratch[0].
    cat.rewind(2);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expectEqual(@as(u32, 0), cat.staged_count());
    try testing.expectEqual(base_used, cat.used);
    const b3p = make_regtest_block(&blk_buf, cat.tip(), 303);
    const p3p = try block.Parsed.parse(b3p, .regtest);
    cat.publish(&p3p, b3p);
    try testing.expectEqual(@intFromPtr(scr_slice.ptr), @intFromPtr((try cat.at(3)).ptr));

    // 3. Rewind past base_height into mapped prefix (3 -> 1): base shrinks to 1.
    cat.rewind(1);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try testing.expect(cat.is_staged());
    try testing.expectEqual(@as(u32, 0), cat.staged_count());
    try testing.expectEqual(h1_end, cat.used);
    try testing.expectEqual(
        @intFromPtr(&backing[0]) + cat.entries[1].start,
        @intFromPtr((try cat.at(1)).ptr),
    );
    const b2p = make_regtest_block(&blk_buf, cat.tip(), 402);
    const p2p = try block.Parsed.parse(b2p, .regtest);
    cat.publish(&p2p, b2p);
    try testing.expectEqual(@as(u32, 1), cat.staged_count());
    try testing.expectEqual(@intFromPtr(scr_slice.ptr), @intFromPtr((try cat.at(2)).ptr));

    // 4. Rewind to genesis (0), finish_staging with 0 offsets returns cleanly to .mapped.
    cat.rewind(0);
    poison_unused_entries(&cat);
    verify_avl_invariants(&cat);
    try cat.check_staging(&.{});
    cat.finish_staging(&.{});
    try testing.expect(cat.is_mapped());
    try testing.expect(!cat.is_staged());
    const b1_next = make_regtest_block(&blk_buf, cat.tip(), 501);
    const p1_next = try block.Parsed.parse(b1_next, .regtest);
    const off_next = cursor + 512;
    try cat.reserve_mapped(&p1_next, b1_next.len, off_next);
    @memcpy(backing[@intCast(off_next)..][0..b1_next.len], b1_next);
    cat.publish_mapped(&p1_next, off_next, b1_next.len);
    verify_avl_invariants(&cat);
}

test "fork staging with real mainnet blocks 0..10: hybrid tx decode, relink, rebuild" {
    const alloc = testing.allocator;
    const reserve_len: usize = 256 * 1024;
    const staged_disk = try alloc.alloc(u8, reserve_len);
    defer alloc.free(staged_disk);
    const durable = try alloc.alloc(u8, reserve_len);
    defer alloc.free(durable);

    var store = journal.FaultStore.init(staged_disk, durable);
    var log = try journal.Journal(*journal.FaultStore).init(&store, .{
        .network = .mainnet,
        .journal_id = @splat(0x44),
    });
    const genesis = block.genesis(.mainnet);
    const g_parsed = try block.Parsed.parse(genesis, .mainnet);
    const g_meta = try log.append(0, g_parsed.header.hash, c.zero, genesis);

    var entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&entries), 0xaa);
    const ro_map: []const u8 = store.durable;
    var cat = try Catalog.init_mapped(
        .mainnet,
        &entries,
        ro_map,
        g_meta.offset + journal.record_header_bytes,
    );

    // Mapped mainnet prefix 1..4.
    inline for (1..5) |i| {
        const raw = @embedFile(std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(raw, .mainnet);
        const off = log.committed_tail() + journal.record_header_bytes;
        try cat.reserve_mapped(&parsed, raw.len, off);
        _ = try log.append(i, parsed.header.hash, parsed.header.parent, raw);
        cat.publish_mapped(&parsed, off, raw.len);
    }

    // Stage real mainnet blocks 5..10 into scratch.
    var scratch: [32 * 1024]u8 = @splat(0xee);
    try cat.begin_staging(&scratch);
    inline for (5..11) |i| {
        const raw = @embedFile(std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(raw, .mainnet);
        try cat.reserve(&parsed, raw.len);
        cat.publish(&parsed, raw);
    }
    try testing.expectEqual(@as(u32, 6), cat.staged_count());

    // Decode real transactions across both mapped prefix (0..4) and staged scratch (5..10).
    var decoded_txs: u32 = 0;
    for (0..11) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const borrowed = try cat.at(h);
        const parsed = try block.Parsed.parse(borrowed, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&tr);
            try testing.expect(t.raw.len > 0);
            decoded_txs += 1;
        }
    }
    try testing.expect(decoded_txs >= 11);

    // Compute committed offsets for appending 5..10, preflight check_staging, commit, relink.
    var offsets: [6]u64 = undefined;
    var cursor = log.committed_tail();
    for (0..6) |i| {
        const h: u32 = @intCast(5 + i);
        offsets[i] = cursor + journal.record_header_bytes;
        cursor += journal.record_total_bytes(cat.entries[h].len);
    }
    try cat.check_staging(&offsets);
    for (0..6) |i| {
        const h: u32 = @intCast(5 + i);
        const body = try cat.at(h);
        const meta = try log.append(h, cat.entries[h].hash, cat.entries[h - 1].hash, body);
        try testing.expectEqual(offsets[i], meta.offset + journal.record_header_bytes);
    }
    cat.finish_staging(&offsets);
    @memset(&scratch, 0xcc);

    var reopened = try journal.Journal(*journal.FaultStore).open(&store, .{ .network = .mainnet });
    var rebuilt_entries: [16]Entry = undefined;
    @memset(std.mem.asBytes(&rebuilt_entries), 0xaa);
    const rebuilt = try rebuild_mapped_from_journal(
        *journal.FaultStore,
        &reopened,
        .mainnet,
        &rebuilt_entries,
        ro_map,
    );
    try verify_mapped_equivalence(&cat, &rebuilt, ro_map);
}
