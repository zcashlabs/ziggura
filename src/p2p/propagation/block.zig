//! Tip extension by Zakura BPv1. Metadata and parts are untrusted until checked.
//! No path here publishes a block. Callers submit the canonical bytes to Service.accept.
//! Unknown parents, failed codewords and competing branches use ordinary chain sync.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const body = @import("../../wire/root.zig").propagation.body;
const bp = @import("../../wire/root.zig").propagation.commitment;
const profile = @import("../../wire/root.zig").propagation.profile;
const wire = @import("../../wire/root.zig").propagation.wire;
const headers = @import("../../consensus/root.zig").headers;
const ledger = @import("../../state/root.zig").ledger;
const rules = @import("../../chain/root.zig").rules;
const regtest = @import("../../node/root.zig").regtest;
const txpool = @import("../../mempool/root.zig").pool;
const BlockTx = @import("../../consensus/root.zig").block_transaction.BlockTx;

pub const Error = regtest.CandidateError;

pub const Phase = enum { idle, receiving, assembled, failed };
const Path = [bp.max_path_depth]c.Hash;

fn hashes(view: wire.HashListView, bound: usize) Error![]const c.Hash {
    if (view.bytes.len % 32 != 0 or view.bytes.len / 32 > bound) return error.BadPathLength;
    const items = std.mem.bytesAsSlice(c.Hash, view.bytes);
    assert(items.len <= bound);
    assert(items.len * 32 == view.bytes.len);
    return items;
}

fn binding_for(meta: *const wire.HeaderMetaView) Error!bp.CoinbaseBinding {
    const binding = &meta.binding;
    const txids = try hashes(binding.txid_siblings, bp.max_path_depth);
    const auth = try hashes(binding.auth_siblings, bp.max_path_depth);
    if (txids.len != auth.len) return error.BadPathLength;
    if (txids.len != bp.expected_tx_path_depth(meta.coding.tx_count)) {
        return error.BadPathLength;
    }
    assert(txids.len <= bp.max_path_depth);
    assert(txids.len == auth.len);
    return .{
        .coinbase = binding.coinbase,
        .txid_siblings = txids,
        .auth_siblings = auth,
        .light_client_root = binding.light_client_root,
    };
}

fn verify_metadata(
    parent: *const ledger.State,
    header: *const block.Header,
    binding: *const bp.CoinbaseBinding,
    fields: bp.CommitmentFields,
    now: u64,
) Error!void {
    const chain = &parent.chain;
    const height = try chain.next_height();
    const active = parent.epoch(height);
    try chain.check_context(header, now);
    const prior_root = parent.tree.root() orelse c.zero;
    if (!std.mem.eql(u8, &binding.light_client_root, &prior_root)) return error.WrongHistoryRoot;
    const coinbase = try bp.verify_commitment_active(active, header, binding, fields);
    if (try coinbase.coinbase_height() != height) return error.InvalidCoinbaseHeight;
    var reader = try c.Reader.init(binding.coinbase);
    const tx = try BlockTx.read_for_epoch(&reader, active);
    try tx.check_context(active, height, header.time, true);
    if (reader.left() != 0) return error.TrailingData;
    _ = try headers.check_pow(chain.network, header);
    assert(std.mem.eql(u8, &header.parent, &chain.tip));
    assert(height == chain.height + 1);
}

/// Single owner. Retains no references to decoded stream buffers or the pending pool.
pub const Block = struct {
    parts: body.Body,
    bytes: [c.max_block]u8,
    txids: Path,
    auth: Path,
    depth: u32,
    id: c.Hash,
    proposer: c.Hash,
    history: c.Hash,
    height: u32,
    network: rules.Network,
    active: rules.Epoch,
    header_len: u32,
    coinbase_start: u32,
    body_start: u32,
    len: u32,
    phase: Phase,

    pub fn init(self: *Block) void {
        self.parts.init();
        self.clear();
        assert(self.phase == .idle);
        assert(self.raw() == null);
    }

    pub fn clear(self: *Block) void {
        const parts = &self.parts;
        self.parts.clear();
        self.phase = .idle;
        self.id = c.zero;
        self.proposer = c.zero;
        self.height = 0;
        self.len = 0;
        assert(parts.count == 0);
        assert(self.raw() == null);
    }

    /// Check the binding under the selected parent before changing the current slot.
    pub fn admit(
        self: *Block,
        parent: *const ledger.State,
        meta: *const wire.HeaderMetaView,
        now: u64,
    ) Error!void {
        const network = parent.chain.network;
        const cb_len = meta.binding.coinbase.len;
        try profile.Profile.w2.validate_coding(meta.coding, meta.header.len, cb_len);
        if (meta.coding.tx_count > c.max_block / 10) return error.Limit;
        var reader = try c.Reader.init(meta.header);
        const header = try block.Header.read(&reader, network);
        if (reader.left() != 0) return error.TrailingData;
        const binding = try binding_for(meta);
        try verify_metadata(parent, &header, &binding, .{
            .chain_id = bp.chain_id(network),
            .coding = meta.coding,
            .part_root = meta.part_root,
            .proposer_node = meta.proposer_node,
        }, now);
        try self.parts.begin(meta.coding, meta.part_root);
        errdefer self.phase = .failed;
        self.record(parent, &header, &binding, meta.proposer_node);
        var writer = c.Writer{ .bytes = &self.bytes };
        try writer.put(meta.header);
        try writer.compact(meta.coding.tx_count);
        try writer.put(binding.coinbase);
        assert(writer.pos == self.body_start);
        assert(self.phase == .receiving);
        if (self.parts.raw() != null) try self.assemble();
    }

    fn record(
        self: *Block,
        parent: *const ledger.State,
        header: *const block.Header,
        binding: *const bp.CoinbaseBinding,
        proposer: c.Hash,
    ) void {
        const parts = &self.parts;
        self.phase = .receiving;
        self.id = header.hash;
        self.history = binding.light_client_root;
        self.proposer = proposer;
        self.height = parent.chain.height + 1;
        self.active = parent.epoch(self.height);
        self.network = parent.chain.network;
        self.depth = @intCast(binding.txid_siblings.len);
        @memcpy(self.txids[0..self.depth], binding.txid_siblings);
        @memcpy(self.auth[0..self.depth], binding.auth_siblings);
        const coding = parts.coding;
        self.header_len = @intCast(header.raw.len);
        self.coinbase_start = self.header_len + c.compact_len(coding.tx_count);
        self.body_start = self.coinbase_start + @as(u32, @intCast(binding.coinbase.len));
        self.len = self.body_start + @as(u32, @intCast(coding.body_bytes));
        assert(self.body_start <= self.len);
        assert(self.len <= c.max_block);
    }

    pub fn accept(self: *Block, incoming: *const wire.PartView) Error!body.Outcome {
        const parts = &self.parts;
        if (self.phase != .receiving) return error.NoMetadata;
        if (!std.mem.eql(u8, &incoming.block_id, &self.id)) return error.WrongBlockId;
        const proof = try hashes(incoming.siblings, profile.w2_max_proof_depth);
        const result = self.parts.accept(incoming.index, incoming.payload, proof) catch |err| {
            if (parts.state == .failed) self.phase = .failed;
            return err;
        };
        if (result == .complete) try self.assemble();
        assert((self.phase == .assembled) == (result == .complete));
        assert(parts.count <= parts.coding.k);
        return result;
    }

    fn assemble(self: *Block) Error!void {
        const parts = &self.parts;
        assert(self.phase == .receiving);
        const data = self.parts.raw().?;
        const bytes = &self.bytes;
        assert(self.body_start + data.len == self.len);
        @memcpy(bytes[self.body_start..self.len], data);
        errdefer self.phase = .failed;
        const parsed = try block.Parsed.parse(bytes[0..self.len], self.network);
        const context = block.Context{ .network = self.network, .height = self.height };
        const report = try parsed.inspect_active(context, self.active);
        try report.check_commitment(&parsed.header, self.history);
        assert(std.mem.eql(u8, &parsed.header.hash, &self.id));
        assert(parsed.count == parts.coding.tx_count);
        self.phase = .assembled;
    }

    pub fn raw(self: *const Block) ?[]const u8 {
        if (self.phase != .assembled) return null;
        assert(self.len <= c.max_block);
        assert(self.parts.raw() != null);
        const bytes = &self.bytes;
        return bytes[0..self.len];
    }

    pub fn metadata(self: *const Block) Error!wire.HeaderMetaView {
        const parts = &self.parts;
        if (self.phase == .idle or self.phase == .failed) return error.NoMetadata;
        const bytes = &self.bytes;
        assert(self.coinbase_start > self.header_len);
        assert(self.body_start > self.coinbase_start);
        return .{
            .header = bytes[0..self.header_len],
            .binding = .{
                .coinbase = bytes[self.coinbase_start..self.body_start],
                .txid_siblings = .from_hashes(self.txids[0..self.depth]),
                .auth_siblings = .from_hashes(self.auth[0..self.depth]),
                .light_client_root = self.history,
            },
            .coding = parts.coding,
            .part_root = parts.root,
            .proposer_node = self.proposer,
        };
    }

    pub fn part(self: *const Block, index: u32, proof: *body.Proof) Error!wire.PartView {
        const parts = &self.parts;
        if (self.phase == .idle or self.phase == .failed) return error.NoMetadata;
        const p = try self.parts.part(index, proof);
        assert(index < parts.coding.n);
        assert(p.payload.len <= body.max_part_bytes);
        return .{
            .block_id = self.id,
            .index = index,
            .siblings = .from_hashes(p.siblings),
            .payload = p.payload,
        };
    }

    /// Reserve exactly one commitment before transaction selection. The final pass
    /// must keep the same transaction sequence, coinbase length and body bytes.
    pub fn build(
        self: *Block,
        proposer: c.Hash,
        parent: *const ledger.State,
        params: regtest.Params,
        pending: *const txpool.Pool,
        work: *regtest.Workspace,
    ) Error![]const u8 {
        const parts = &self.parts;
        if (!parent.modern or parent.chain.network != .regtest) return error.PrivateNetworkOnly;
        if (params.bp_commitment != null) return error.UnsupportedBpCommitment;
        self.clear();
        errdefer self.phase = .failed;
        var pass = params;
        pass.bp_commitment = c.zero;
        const bytes = &self.bytes;
        const first = try regtest.modern_template(parent, pass, pending, work, bytes);
        const parsed = try block.Parsed.parse(first, .regtest);
        var paths: bp.PathWorkspace = undefined;
        const before = try bp.coinbase_paths(&parsed, &paths);
        const cb_len = before.coinbase.len;
        try self.parts.encode(parsed.transactions[cb_len..], parsed.count);
        const fields = bp.CommitmentFields{
            .chain_id = bp.chain_id(.regtest),
            .coding = parts.coding,
            .part_root = parts.root,
            .proposer_node = proposer,
        };
        pass.bp_commitment = bp.commit_hash(fields);
        const raw_bytes = try regtest.modern_template(parent, pass, pending, work, bytes);
        const result = try block.Parsed.parse(raw_bytes, .regtest);
        const after = try bp.coinbase_paths(&result, &paths);
        if (parsed.count != result.count or cb_len != after.coinbase.len or
            !std.mem.eql(u8, self.parts.raw().?, result.transactions[cb_len..]))
        {
            return error.CandidateChanged;
        }
        const binding = bp.CoinbaseBinding{
            .coinbase = after.coinbase,
            .txid_siblings = after.txid_siblings,
            .auth_siblings = after.auth_siblings,
            .light_client_root = parent.tree.root() orelse c.zero,
        };
        try verify_metadata(parent, &result.header, &binding, fields, std.math.maxInt(u32));
        self.record(parent, &result.header, &binding, proposer);
        if (self.len != raw_bytes.len) return error.WrongBlockLength;
        assert(self.height == parent.chain.height + 1);
        assert(self.network == .regtest);
        self.phase = .assembled;
        return raw_bytes;
    }
};

/// Keep template construction disjoint from the last published candidate. A slot only
/// becomes visible after the node has durably accepted its exact hash as the tip.
pub const Publisher = struct {
    node_id: c.Hash,
    slots: [2]Block,
    staging: u1,

    pub fn init(self: *Publisher, node_id: c.Hash) void {
        self.node_id = node_id;
        self.staging = 0;
        const slots = &self.slots;
        for (slots) |*slot| slot.init();
        const first = &slots[0];
        const second = &slots[1];
        assert(first.phase == .idle);
        assert(second.phase == .idle);
    }

    /// Borrow this publisher for the lifetime of the service attachment.
    pub fn template_source(self: *Publisher) regtest.TemplateSource {
        return .{ .context = self, .build = build_template };
    }

    fn build_template(
        context: *anyopaque,
        parent: *const ledger.State,
        params: regtest.Params,
        pending: *const txpool.Pool,
        work: *regtest.Workspace,
    ) Error![]const u8 {
        const self: *Publisher = @ptrCast(@alignCast(context));
        return self.candidate(parent, params, pending, work);
    }

    pub fn candidate(
        self: *Publisher,
        parent: *const ledger.State,
        params: regtest.Params,
        pending: *const txpool.Pool,
        work: *regtest.Workspace,
    ) Error![]const u8 {
        const slots = &self.slots;
        if (self.current(parent)) |current_block| {
            if (current_block == &slots[self.staging]) self.staging ^= 1;
            assert(current_block != &slots[self.staging]);
        }
        const staging = &slots[self.staging];
        const raw = try staging.build(self.node_id, parent, params, pending, work);
        assert(staging.phase == .assembled);
        assert(staging.height == parent.chain.height + 1);
        return raw;
    }

    pub fn current(self: *const Publisher, state: *const ledger.State) ?*const Block {
        const slots = &self.slots;
        for (slots) |*slot| {
            if (slot.phase != .assembled or slot.height != state.chain.height) continue;
            if (!std.mem.eql(u8, &state.chain.tip, &slot.id)) continue;
            assert(slot.network == state.chain.network);
            const parts = &slot.parts;
            assert(parts.state == .ready);
            return slot;
        }
        return null;
    }
};

comptime {
    assert(@sizeOf(Block) <= 5 * 1024 * 1024);
    assert(@sizeOf(Publisher) <= 10 * 1024 * 1024);
}

test {
    _ = @import("block_test.zig");
}
