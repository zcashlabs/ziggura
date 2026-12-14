//! Single-stripe W2 bodies for Zakura BPv1, sections 2 and 3 of docs/specs/bpv1.md.
//! The block size bound implies at most one stripe. Count includes the coinbase, body
//! bytes exclude it. Payloads and returned parts borrow storage until the next mutation.
//! A completed body still requires canonical parsing and full block validation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const profile = @import("profile.zig");
const rs = @import("rs.zig");
const tree = @import("tree.zig");

pub const Coding = profile.Coding;
pub const Proof = [tree.max_proof_depth]c.Hash;
pub const Part = struct { payload: []const u8, siblings: []const c.Hash };
pub const Outcome = enum { duplicate, accepted, complete };
pub const State = enum { empty, collecting, systematic, ready, failed };

pub const Error = profile.Error || rs.Error || tree.Error || error{
    BodyUnavailable,
    PartUnavailable,
    NonZeroTail,
    CodewordMismatch,
};

pub const max_part_bytes = profile.Profile.w2.part_bytes_for(c.max_block);
pub const max_encoded_bytes = max_part_bytes * profile.w2_max_n;
const max_depth: u32 = std.math.log2_int_ceil(u32, profile.w2_max_n);

comptime {
    assert(c.max_block == profile.max_block_bytes);
    assert(max_part_bytes == 31_296);
    assert(max_part_bytes <= rs.max_shard_bytes);
    assert(max_part_bytes * profile.w2_stripe_k >= c.max_block);
    assert(profile.w2_stripe_k == rs.max_k);
    assert(profile.w2_max_n == rs.max_n);
    assert(max_depth == 7 and max_depth <= tree.max_proof_depth);
    assert(@sizeOf(Body) <= 3 * 1024 * 1024);
}

pub const Body = struct {
    coding: Coding,
    root: c.Hash,
    state: State,
    count: u32,
    sources: u32,
    present: [profile.w2_max_n]bool,
    proofs: [profile.w2_max_n][max_depth]c.Hash,
    math: rs.Workspace,
    merkle: tree.Tree,
    bytes: [max_encoded_bytes]u8,

    /// Initialize once at startup. No eager writes to unused shards.
    pub fn init(self: *Body) void {
        self.math.init();
        self.clear();
        assert(self.state == .empty);
        assert(self.count == 0);
    }

    pub fn clear(self: *Body) void {
        self.state = .empty;
        self.count = 0;
        self.sources = 0;
        self.present = @splat(false);
        self.root = c.zero;
        self.coding = profile.derive(0, 1) catch unreachable;
        assert(self.coding.n == 0);
        assert(self.raw() == null);
    }

    /// The caller's source slice must be disjoint from this workspace.
    pub fn encode(self: *Body, bytes: []const u8, tx_count: u32) Error!void {
        if (bytes.len > c.max_block) return error.BlockTooLarge;
        const coding = try profile.derive(bytes.len, tx_count);
        try coding.validate();
        self.start(coding);
        errdefer self.state = .failed;
        const shards = &self.bytes;
        @memcpy(shards[0..bytes.len], bytes);
        const end = coding.k * coding.part_bytes;
        assert(end >= bytes.len);
        @memset(shards[bytes.len..end], 0);
        try self.encode_parity();
        try self.build_tree();
        self.root = self.merkle.root();
        self.state = .ready;
        self.sources = coding.k;
        self.count = coding.n;
        @memset(self.present[0..coding.n], true);
        assert(self.raw().?.len == bytes.len);
        assert(self.count >= coding.k);
    }

    /// A zero-length body has a mandatory, uniquely determined pad root.
    pub fn begin(self: *Body, coding: Coding, root: c.Hash) Error!void {
        try coding.validate();
        if (coding.k == 0) {
            const empty = tree.pad_hash(tree.encoding_id(coding), 0);
            if (!std.mem.eql(u8, &empty, &root)) return error.RootMismatch;
        }
        self.start(coding);
        self.root = root;
        if (coding.k == 0) {
            try self.build_tree();
            assert(std.mem.eql(u8, &root, &self.merkle.root()));
            self.state = .ready;
        }
        assert((self.state == .collecting) == (coding.k != 0));
        assert(self.count == 0);
    }

    fn start(self: *Body, coding: Coding) void {
        assert(coding.stripes <= 1);
        assert(coding.part_bytes <= max_part_bytes);
        assert(coding.n <= self.present.len);
        assert(coding.tree_depth() <= max_depth);
        self.clear();
        self.coding = coding;
        self.state = .collecting;
    }

    /// Authenticate first, including replays. Only the first copy spends a slot. Once k
    /// distinct parts have arrived there is exactly one reconstruction attempt.
    pub fn accept(
        self: *Body,
        index: u32,
        payload: []const u8,
        siblings: []const c.Hash,
    ) Error!Outcome {
        if (self.state != .collecting) return error.BodyUnavailable;
        const coding = self.coding;
        try tree.verify_part(coding, self.root, index, payload, siblings);
        assert(index < coding.n);
        assert(siblings.len <= max_depth);
        if (self.present[index]) return .duplicate;
        assert(self.count < coding.k);
        const bytes = &self.bytes;
        const shard = bytes[index * coding.part_bytes ..][0..coding.part_bytes];
        @memcpy(shard[0..payload.len], payload);
        @memset(shard[payload.len..], 0);
        const proofs = &self.proofs;
        @memcpy(proofs[index][0..siblings.len], siblings);
        self.present[index] = true;
        self.count += 1;
        if (index < coding.k) self.sources += 1;
        if (self.count < coding.k) return .accepted;
        errdefer self.state = .failed;
        try self.finish();
        assert(self.raw() != null);
        return .complete;
    }

    fn finish(self: *Body) Error!void {
        const coding = self.coding;
        assert(self.count == coding.k and self.count != 0);
        assert(self.sources <= self.count);
        const bytes = &self.bytes;
        if (self.sources == coding.k) {
            // All systematic bytes already have individual proofs. A dishonest parity
            // commitment can prevent regeneration, but cannot veto an intact body.
            try self.encode_parity();
        } else {
            const s = coding.part_bytes;
            try self.math.restore(
                coding.k,
                coding.n,
                s,
                bytes[0 .. coding.n * s],
                self.present[0..coding.n],
            );
            const tail = bytes[@intCast(coding.body_bytes) .. coding.k * s];
            if (!std.mem.allEqual(u8, tail, 0)) return error.NonZeroTail;
        }
        try self.build_tree();
        if (!std.mem.eql(u8, &self.root, &self.merkle.root())) {
            if (self.sources != coding.k) return error.CodewordMismatch;
            self.state = .systematic;
            return;
        }
        self.state = .ready;
    }

    fn encode_parity(self: *Body) Error!void {
        const coding = self.coding;
        assert(coding.k <= coding.n);
        assert(coding.n <= rs.max_n);
        if (coding.k == 0) return;
        const end = coding.k * coding.part_bytes;
        const bytes = &self.bytes;
        try self.math.encode(
            coding.k,
            coding.n,
            coding.part_bytes,
            bytes[0..end],
            bytes[end .. coding.n * coding.part_bytes],
        );
    }

    fn build_tree(self: *Body) Error!void {
        const coding = self.coding;
        assert(coding.stripes <= 1);
        const len = coding.n * coding.part_bytes;
        const bytes = &self.bytes;
        assert(len <= bytes.len);
        try self.merkle.init(coding, bytes[0..len]);
    }

    pub fn raw(self: *const Body) ?[]const u8 {
        if (self.state != .ready and self.state != .systematic) return null;
        assert(self.count >= self.coding.k);
        assert(self.coding.body_bytes <= c.max_block);
        const bytes = &self.bytes;
        return bytes[0..@intCast(self.coding.body_bytes)];
    }

    /// A verified original can be forwarded immediately. Regenerated parts require
    /// a complete codeword whose root matches the signed root.
    pub fn part(self: *const Body, index: u32, out: *Proof) Error!Part {
        if (self.state == .failed or self.state == .empty) return error.BodyUnavailable;
        const coding = self.coding;
        const len = coding.wire_len(index) orelse return error.IndexOutOfRange;
        assert(index < coding.n);
        assert(len > 0 and len <= coding.part_bytes);
        const bytes = &self.bytes;
        const payload = bytes[index * coding.part_bytes ..][0..len];
        if (self.state == .ready) {
            return .{ .payload = payload, .siblings = try self.merkle.proof(index, out) };
        }
        if (!self.present[index]) return error.PartUnavailable;
        const proofs = &self.proofs;
        const depth = coding.tree_depth();
        @memcpy(out[0..depth], proofs[index][0..depth]);
        return .{ .payload = payload, .siblings = out[0..depth] };
    }
};

test {
    _ = @import("body_test.zig");
}
