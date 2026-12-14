//! Negative controls for the pinned NU7 recording. Change authorization bytes
//! without changing the txid. The original, unchanged header still has valid
//! proof of work. Require a *specific* failure before the commitment comparison.
//! These probes run only on a private scratch index, never on a serving node.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const ledger = @import("../state/root.zig").ledger;
const block = @import("../consensus/root.zig").block;
const idx = @import("../state/root.zig").index;
const Kind = enum {
    script,
    sapling_spend,
    sapling_output,
    sapling_signature,
    sapling_binding,
    orchard_proof,
    orchard_signature,
    orchard_binding,
    ironwood_proof,
    ironwood_signature,
    ironwood_binding,
};
const classes = std.meta.fields(Kind).len;
const Done = std.EnumSet(Kind);

pub const Error = ledger.Error || error{
    AcceptedMutation,
    ChangedParent,
    MissingNegativeControl,
};

pub const Probe = struct {
    bytes: [c.max_block]u8,
    done: Done,
    index: *idx.Index,
    parent: *const ledger.State,
    work: *ledger.Workspace,
    raw: []const u8,

    pub fn init(
        self: *Probe,
        index: *idx.Index,
        state: *const ledger.State,
        work: *ledger.Workspace,
    ) void {
        assert(index.state != .preparing);
        assert(std.mem.eql(u8, &index.stamp.tip, &state.chain.tip));
        self.done = Done.initEmpty();
        self.index = index;
        self.parent = state;
        self.work = work;
    }

    pub fn scan(self: *Probe, bytes: []const u8, parsed: *const block.Parsed) Error!void {
        if (self.done.count() == classes) return;
        assert(bytes.len <= c.max_block);
        assert(self.index.state != .preparing);
        self.raw = bytes;
        var reader = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&reader);
            if (t.version < 5 or t.is_coinbase()) continue;
            try self.transparent(&t);
            try self.sapling(&t.sapling);
            try self.actions(&t.orchard, false);
            try self.actions(&t.ironwood, true);
        }
        assert(reader.left() == 0);
    }

    fn transparent(self: *Probe, t: *const tx.Tx) Error!void {
        if (self.done.contains(.script)) return;
        assert(!t.is_coinbase());
        var reader = try c.Reader.init(t.inputs);
        for (0..t.input_count) |_| {
            const script = (try tx.Input.read(&reader)).script;
            if (script.len < 70 or script[0] < 69 or script[1] != 0x30) continue;
            // Flip a low bit inside the DER integer. Leave all lengths intact.
            assert(script[3] == 2);
            try self.reject(.script, script[25..26], 1, error.EvalFalse);
            return;
        }
    }

    fn sapling(self: *Probe, s: *const tx.Sapling) Error!void {
        assert(s.spends.len == s.spend_count * 96);
        assert(s.outputs.len == s.output_count * 756);
        if (s.spend_count > 0) {
            // Negate A in the proof. Its encoding and subgroup stay valid.
            try self.reject(.sapling_spend, s.auth, 0x20, error.InvalidProof);
            const sig = s.auth[192 * s.spend_count ..];
            try self.reject(.sapling_signature, sig[32..], 1, error.InvalidSpendSignature);
        }
        if (s.output_count > 0) {
            const proof = s.auth[256 * s.spend_count ..];
            try self.reject(.sapling_output, proof, 0x20, error.InvalidProof);
        }
        if (s.auth.len != 0) {
            const scalar = s.auth[s.auth.len - 32 ..];
            try self.reject(.sapling_binding, scalar, 1, error.InvalidBindingSignature);
        }
    }

    fn actions(self: *Probe, a: *const tx.Actions, iron: bool) Error!void {
        if (a.count == 0) return;
        assert(a.auth.len == a.proof.len + 64 * (a.count + 1));
        assert(a.proof.len > 32);
        const proof: Kind = if (iron) .ironwood_proof else .orchard_proof;
        const signature: Kind = if (iron) .ironwood_signature else .orchard_signature;
        const binding: Kind = if (iron) .ironwood_binding else .orchard_binding;
        try self.reject(proof, a.proof[31..], 0x80, error.InvalidProof);
        const scalar = a.auth[a.proof.len + 32 ..];
        try self.reject(signature, scalar, 1, error.InvalidSpendSignature);
        try self.reject(binding, a.auth[a.auth.len - 32 ..], 1, error.InvalidBindingSignature);
    }

    fn reject(
        self: *Probe,
        kind: Kind,
        target: []const u8,
        bit: u8,
        expected: Error,
    ) Error!void {
        if (self.done.contains(kind)) return;
        const offset = @intFromPtr(target.ptr) - @intFromPtr(self.raw.ptr);
        assert(target.len > 0 and offset < self.raw.len);
        assert(@popCount(bit) == 1);
        const modified = self.bytes[0..self.raw.len];
        @memcpy(modified, self.raw);
        modified[offset] ^= bit;
        const parsed = try block.Parsed.parse(modified, .mainnet);
        const stamp = self.index.stamp;
        const live = self.index.live;
        const used = self.index.used;
        if (self.work.prepare(self.index, self.parent, &parsed, parsed.header.time)) {
            self.index.discard();
            return error.AcceptedMutation;
        } else |observed| {
            if (observed != expected) return observed;
        }
        if (!self.index.stamp.same(stamp)) return error.ChangedParent;
        if (self.index.live != live or self.index.used != used) return error.ChangedParent;
        if (self.index.state == .preparing) return error.ChangedParent;
        self.done.insert(kind);
        assert(self.done.contains(kind));
    }

    pub fn finish(self: *const Probe) Error!u32 {
        assert(self.done.count() <= classes);
        assert(self.index.state != .preparing);
        inline for (std.meta.tags(Kind)) |tag| {
            if (!self.done.contains(tag)) {
                std.debug.print("Missing negative control {s}\n", .{@tagName(tag)});
                return error.MissingNegativeControl;
            }
        }
        return @intCast(self.done.count());
    }
};
