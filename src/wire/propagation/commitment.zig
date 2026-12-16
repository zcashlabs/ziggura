//! Native Zakura BPv1 post-NU7 coinbase commitment construction, verification, and
//! index-0 txid/auth-data Merkle path derivation.
//!
//! Provenance and licenses:
//! - Commitment transcript `C = T("commit", chain_id || u16(profile) || coding || part_root ||
//!   proposer_node)` using BLAKE3 key-derivation mode with context `"Zakura BPv1 commit"`,
//!   version-01 script `6a 23 "BP" 01 C`, verification steps check-2..check-5, v6/v7 coinbase
//!   decoding rules, and index-0 path construction are derived from stock Zakura
//!   (`../zakura/crates/zakura-network/src/zakura/bpv1/{commitment.rs,tree.rs}`,
//!   dual-licensed MIT OR Apache-2.0).
//! - Zcash transaction Merkle tree, ZIP 244 authorizing data Merkle tree (`ZcashAuthDatHash`),
//!   and `hashBlockCommitments` (`ZcashBlockCommit`) follow Zcash Protocol Specification §7.6,
//!   ZIP 244, ZIP 229 (v6), and draft ZIP 248 / ZIP 280 (v7 / NU8) (MIT License).
//! - Clean-room TigerStyle Zig implementation: zero heap allocation, zero recursion, zero I/O,
//!   zero floats, caller-owned bounded workspaces (`PathWorkspace`), and fail-closed errors.

const std = @import("std");
const assert = std.debug.assert;
const Blake3 = std.crypto.hash.Blake3;

const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;
const v7 = @import("../../chain/root.zig").v7;
const profile = @import("profile.zig");

/// 32-byte Zakura transport node identity (`zakura_quic::NodeId`).
pub const NodeId = [32]u8;

/// Negotiated W2 profile identifier (`2`).
pub const w2_profile_id: u16 = profile.w2_profile_id;

/// Maximum serialized coinbase size accepted by W2 (`2,000,000` bytes).
pub const max_coinbase_bytes: usize = profile.w2_max_coinbase_bytes;

/// Maximum index-0 Merkle sibling depth (`32`, covering all `u32` tx counts).
pub const max_path_depth: usize = profile.w2_max_commitment_path_depth;

/// Exact 5-byte prefix of a version-01 commitment script:
/// `OP_RETURN (0x6a) || PUSH_35 (0x23) || "BP" || 0x01`.
pub const commitment_script_prefix: [5]u8 = .{ 0x6a, 0x23, 'B', 'P', 0x01 };

/// Byte length of the version-01 null-data push (`"BP" || 0x01 || C`, `3 + 32 = 35`).
pub const commitment_payload_len: usize = 35;

/// Exact byte length of a version-01 commitment locking script (`2 + 35 = 37`).
pub const commitment_script_len: usize = 2 + commitment_payload_len;

/// BLAKE3 KDF context string for `T("commit", ...)`: `"Zakura BPv1 " ++ "commit"`.
pub const commit_kdf_context = "Zakura BPv1 commit";

/// ZIP 244 authorizing digest placeholder (`[0xff; 32]`) for pre-v5 transactions.
pub const auth_digest_placeholder: c.Hash = @splat(0xff);

comptime {
    assert(commitment_script_prefix[1] == commitment_payload_len);
    assert(commitment_script_len == commitment_script_prefix.len + 32);
    assert(max_coinbase_bytes == c.max_block);
    assert(max_path_depth == 32);
    assert(profile.coding_bytes == 30);
}

/// Fail-closed error set matching `bpv1::commitment::CommitmentError` plus bounded path errors.
pub const Error = error{
    UnsupportedNetworkUpgrade,
    CoinbaseOutOfBounds,
    WrongPathDepth,
    InvalidCoinbaseEncoding,
    TrailingCoinbaseBytes,
    UnsupportedCoinbaseVersion,
    NotCoinbase,
    TxidPathMismatch,
    BlockCommitmentMismatch,
    MissingCommitmentOutput,
    MultipleCommitmentOutputs,
    CommitmentHashMismatch,
    EmptyBlock,
    InvalidBlockEncoding,
    InvalidCoinbaseHeight,
    TooManyTransactions,
};

/// Metadata fields committed by `C`.
pub const CommitmentFields = struct {
    /// Consensus genesis block hash (raw 32-byte internal order).
    chain_id: c.Hash,
    /// Negotiated profile identifier (W2: `2`).
    profile_id: u16 = w2_profile_id,
    /// Canonical block body coding tuple.
    coding: profile.Coding,
    /// Root of the BPv1 part Merkle tree.
    part_root: c.Hash,
    /// Transport identity of the proposer (`NodeId`).
    proposer_node: NodeId,
};

/// Wire binding carried inside `HeaderMeta` proving the coinbase commitment.
/// All slices borrow caller-owned bytes with zero allocation.
pub const CoinbaseBinding = struct {
    /// Canonical serialized coinbase transaction bytes.
    coinbase: []const u8,
    /// Index-0 txid Merkle path siblings (leaf-to-root, `0..=32`).
    txid_siblings: []const c.Hash,
    /// Index-0 ZIP 244 auth-data Merkle path siblings (leaf-to-root, `0..=32`).
    auth_siblings: []const c.Hash,
    /// `hashLightClientRoot` combined with `hashAuthDataRoot` to recompute `header.commitment`.
    light_client_root: c.Hash,
};

/// Zero-copy decoded post-NU7 coinbase transaction (v6 legacy or NU8 v7).
pub const DecodedCoinbase = struct {
    kind: union(enum) {
        v6: tx.Tx,
        v7: v7.View,
    },
    txid: c.Hash,
    auth_digest: c.Hash,

    pub fn version(self: *const DecodedCoinbase) u32 {
        const ver: u32 = switch (self.kind) {
            .v6 => 6,
            .v7 => 7,
        };
        assert(ver == 6 or ver == 7);
        assert(self.raw_bytes().len >= 10);
        return ver;
    }

    pub fn raw_bytes(self: *const DecodedCoinbase) []const u8 {
        const bytes = switch (self.kind) {
            .v6 => |*t| t.raw,
            .v7 => |*v| v.raw,
        };
        assert(bytes.len >= 10);
        assert(bytes.len <= max_coinbase_bytes);
        return bytes;
    }

    pub fn ids(self: *const DecodedCoinbase) digest.Ids {
        assert(self.txid.len == 32);
        assert(self.auth_digest.len == 32);
        return .{ .txid = self.txid, .auth = self.auth_digest };
    }

    pub fn output_count(self: *const DecodedCoinbase) u32 {
        const count = switch (self.kind) {
            .v6 => |*t| t.output_count,
            .v7 => |*v| v.transparent.output_count,
        };
        assert(count <= max_coinbase_bytes / 9);
        assert(self.raw_bytes().len >= 10);
        return count;
    }

    pub fn outputs_bytes(self: *const DecodedCoinbase) []const u8 {
        const out = switch (self.kind) {
            .v6 => |*t| t.outputs,
            .v7 => |*v| v.transparent.outputs,
        };
        assert(out.len <= self.raw_bytes().len);
        assert(self.output_count() == 0 or out.len >= 9);
        return out;
    }

    /// Extracts the committed block height: BIP 34 minimal CScriptNum for v6, or
    /// `CoinbaseBundle.block_height` for ZIP 248 v7.
    pub fn coinbase_height(self: *const DecodedCoinbase) Error!u32 {
        switch (self.kind) {
            .v7 => |*v| {
                assert(v.coinbase.present);
                assert(v.version == v7.tx_version);
                return v.coinbase.block_height;
            },
            .v6 => |*t| {
                assert(t.version == 6);
                assert(t.input_count == 1);
                var r = c.Reader.init(t.inputs) catch return error.InvalidCoinbaseHeight;
                const input = tx.Input.read(&r) catch return error.InvalidCoinbaseHeight;
                return decode_bip34_height(input.script);
            },
        }
    }
};

/// Caller-owned O(log N) workspace (~4 KiB) for single-pass index-0 Merkle path construction.
pub const PathWorkspace = struct {
    txid_siblings: [max_path_depth]c.Hash = undefined,
    auth_siblings: [max_path_depth]c.Hash = undefined,
    txid_peaks: [max_path_depth]c.Hash = undefined,
    auth_peaks: [max_path_depth]c.Hash = undefined,
};

/// A block's borrowed coinbase bytes and its index-0 txid and auth-data Merkle paths.
pub const CoinbasePaths = struct {
    /// Serialized coinbase transaction bytes borrowed from the source block.
    coinbase: []const u8,
    /// Total transaction count in the block (coinbase included).
    tx_count: u32,
    /// Index-0 txid Merkle siblings (borrowed from caller's `PathWorkspace`).
    txid_siblings: []const c.Hash,
    /// Index-0 ZIP 244 auth-data Merkle siblings (borrowed from caller's `PathWorkspace`).
    auth_siblings: []const c.Hash,
};

/// Index-0 Merkle paths for a mining template body before the coinbase exists.
pub const TemplatePaths = struct {
    /// Total transaction count (`1 + after_coinbase.len`).
    tx_count: u32,
    /// Index-0 txid Merkle siblings (borrowed from caller's `PathWorkspace`).
    txid_siblings: []const c.Hash,
    /// Index-0 ZIP 244 auth-data Merkle siblings (borrowed from caller's `PathWorkspace`).
    auth_siblings: []const c.Hash,
};

/// Returns the raw 32-byte genesis header hash (`chain_id`) for `network`.
pub fn chain_id(network: rules.Network) c.Hash {
    const parsed = block.Parsed.parse(block.genesis(network), network) catch unreachable;
    assert(std.mem.eql(u8, &parsed.header.parent, &c.zero));
    assert(!std.mem.eql(u8, &parsed.header.hash, &c.zero));
    return parsed.header.hash;
}

/// Computes `C = T("commit", chain_id || u16(profile_id) || coding || part_root || proposer_node)`.
pub fn commit_hash(fields: CommitmentFields) c.Hash {
    var profile_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &profile_bytes, fields.profile_id, .little);
    const coding_bytes = fields.coding.to_bytes();
    comptime assert(profile_bytes.len == 2);
    comptime assert(coding_bytes.len == 30);

    var hasher = Blake3.initKdf(commit_kdf_context, .{});
    hasher.update(&fields.chain_id);
    hasher.update(&profile_bytes);
    hasher.update(&coding_bytes);
    hasher.update(&fields.part_root);
    hasher.update(&fields.proposer_node);

    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Builds the 35-byte version-01 null-data push committing `commit`: `"BP" || 0x01 || C`.
pub fn commitment_payload(commit: c.Hash) [commitment_payload_len]u8 {
    const script = commitment_script(commit);
    var payload: [commitment_payload_len]u8 = undefined;
    @memcpy(&payload, script[2..]);
    assert(payload[0] == 'B' and payload[1] == 'P' and payload[2] == 0x01);
    assert(std.mem.eql(u8, payload[3..], &commit));
    return payload;
}

/// Builds the exact 37-byte `OP_RETURN` locking script committing `commit`.
pub fn commitment_script(commit: c.Hash) [commitment_script_len]u8 {
    var script: [commitment_script_len]u8 = undefined;
    @memcpy(script[0..commitment_script_prefix.len], &commitment_script_prefix);
    @memcpy(script[commitment_script_prefix.len..], &commit);
    assert(script[0] == 0x6a and script[1] == 0x23);
    assert(std.mem.eql(u8, script[5..], &commit));
    return script;
}

/// Returns the expected index-0 Merkle tree path depth for `tx_count` transactions:
/// `0` when `tx_count <= 1`, else `ceil(log2(tx_count))` in `0..=32`.
/// Total across the entire `u32` domain (`0..=maxInt(u32)`).
pub fn expected_tx_path_depth(tx_count: u32) usize {
    if (tx_count <= 1) return 0;
    const pow2 = std.math.ceilPowerOfTwoAssert(u64, @as(u64, tx_count));
    const depth: usize = @ctz(pow2);
    assert(depth >= 1);
    assert(depth <= max_path_depth);
    return depth;
}

/// Verifies a `HeaderMeta`'s coinbase commitment binding against an already headerchain-admitted
/// header using the network's public activation schedule (check-2..check-5, decision-9).
pub fn verify_commitment(
    network: rules.Network,
    admitted_height: u32,
    header: *const block.Header,
    binding: *const CoinbaseBinding,
    fields: CommitmentFields,
) Error!DecodedCoinbase {
    const active = rules.epoch(network, admitted_height);
    assert(header.raw.len >= 140);
    assert(binding.light_client_root.len == 32);
    return verify_commitment_active(active, header, binding, fields);
}

/// Verifies a `HeaderMeta`'s coinbase commitment binding under an explicit active epoch
/// (supporting both public networks and modern Regtest NU7/NU8 profiles).
pub fn verify_commitment_active(
    active: rules.Epoch,
    header: *const block.Header,
    binding: *const CoinbaseBinding,
    fields: CommitmentFields,
) Error!DecodedCoinbase {
    if (!active.at_least(.nu7)) return error.UnsupportedNetworkUpgrade;

    const coinbase = try verify_txid_path(header, binding, fields.coding.tx_count);
    try check_block_commitments(
        header,
        &coinbase,
        binding.auth_siblings,
        binding.light_client_root,
    );

    const found_c = try extract_single_commitment(&coinbase);
    const expected_c = commit_hash(fields);
    if (!std.mem.eql(u8, &found_c, &expected_c)) {
        return error.CommitmentHashMismatch;
    }

    assert(coinbase.version() == 6 or coinbase.version() == 7);
    assert(std.mem.eql(u8, &found_c, &expected_c));
    return coinbase;
}

/// check-2: validates sibling path depths against `tx_count`, decodes the coinbase (v6 or v7),
/// and verifies its txid at index 0 reaches `header.merkle_root` through `txid_siblings`.
pub fn verify_txid_path(
    header: *const block.Header,
    binding: *const CoinbaseBinding,
    tx_count: u32,
) Error!DecodedCoinbase {
    const expected_depth = expected_tx_path_depth(tx_count);
    if (binding.txid_siblings.len != expected_depth or
        binding.auth_siblings.len != expected_depth)
    {
        return error.WrongPathDepth;
    }

    const coinbase = try decode_coinbase(binding.coinbase);
    try check_txid_path(header, &coinbase, binding.txid_siblings);
    assert(binding.txid_siblings.len == expected_depth);
    assert(binding.auth_siblings.len == expected_depth);
    return coinbase;
}

/// Checks that `coinbase`'s txid at index 0 reaches `header.merkle_root` via `txid_siblings`.
pub fn check_txid_path(
    header: *const block.Header,
    coinbase: *const DecodedCoinbase,
    txid_siblings: []const c.Hash,
) Error!void {
    if (txid_siblings.len > max_path_depth) return error.WrongPathDepth;
    const computed = fold_index0(coinbase.txid, txid_siblings, .transactions);
    if (!std.mem.eql(u8, &computed, &header.merkle_root)) {
        return error.TxidPathMismatch;
    }
    assert(computed.len == 32);
    assert(std.mem.eql(u8, &computed, &header.merkle_root));
}

/// Decodes a canonical v6 or ZIP 248 v7 coinbase transaction bounded by `max_coinbase_bytes`.
pub fn decode_coinbase(bytes: []const u8) Error!DecodedCoinbase {
    if (bytes.len == 0 or bytes.len > max_coinbase_bytes) {
        return error.CoinbaseOutOfBounds;
    }
    var r = c.Reader.init(bytes) catch return error.InvalidCoinbaseEncoding;
    if (v7.is_v7_prefix(&r)) {
        const view = v7.read(&r) catch return error.InvalidCoinbaseEncoding;
        if (view.branch != v7.nu8_branch_id and view.branch != v7.nu9_branch_id) {
            return error.InvalidCoinbaseEncoding;
        }
        if (r.left() != 0) return error.TrailingCoinbaseBytes;
        if (!view.is_coinbase()) return error.NotCoinbase;
        const computed = v7.ids(&view) catch return error.InvalidCoinbaseEncoding;
        assert(view.version == v7.tx_version);
        assert(view.raw.len == bytes.len);
        return .{
            .kind = .{ .v7 = view },
            .txid = computed.txid,
            .auth_digest = computed.auth,
        };
    }

    const legacy = tx.Tx.read(&r) catch return error.InvalidCoinbaseEncoding;
    if (r.left() != 0) return error.TrailingCoinbaseBytes;
    if (legacy.version != 6) return error.UnsupportedCoinbaseVersion;
    if (!legacy.is_coinbase()) return error.NotCoinbase;
    const computed = digest.ids(&legacy);
    assert(legacy.version == 6);
    assert(legacy.raw.len == bytes.len);
    return .{
        .kind = .{ .v6 = legacy },
        .txid = computed.txid,
        .auth_digest = computed.auth,
    };
}

/// check-3: verifies that `coinbase.auth_digest` at index 0 reaches `hashAuthDataRoot` via
/// `auth_siblings`, and `ZcashBlockCommit(light_client_root, hashAuthDataRoot, 0)` equals
/// `header.commitment`.
pub fn check_block_commitments(
    header: *const block.Header,
    coinbase: *const DecodedCoinbase,
    auth_siblings: []const c.Hash,
    light_client_root: c.Hash,
) Error!void {
    if (auth_siblings.len > max_path_depth) return error.WrongPathDepth;
    const auth_root = fold_index0(coinbase.auth_digest, auth_siblings, .authorizations);
    const expected = c.digest("ZcashBlockCommit", .{
        &light_client_root,
        &auth_root,
        &c.zero,
    });
    if (!std.mem.eql(u8, &expected, &header.commitment)) {
        return error.BlockCommitmentMismatch;
    }
    assert(auth_root.len == 32);
    assert(std.mem.eql(u8, &expected, &header.commitment));
}

/// check-4 (bpv1-70): extracts `C` from the coinbase's unique version-01 commitment output.
/// Non-matching outputs (including other versions, lengths, push encodings, or values) are
/// ignored; zero matches returns `MissingCommitmentOutput`, two or more returns
/// `MultipleCommitmentOutputs`.
pub fn extract_single_commitment(coinbase: *const DecodedCoinbase) Error!c.Hash {
    const count = coinbase.output_count();
    var r = c.Reader.init(coinbase.outputs_bytes()) catch return error.InvalidCoinbaseEncoding;
    var found: ?c.Hash = null;

    for (0..count) |_| {
        const out = tx.Output.read(&r) catch return error.InvalidCoinbaseEncoding;
        if (commitment_from_output(out.value, out.script)) |commit| {
            if (found != null) return error.MultipleCommitmentOutputs;
            found = commit;
        }
    }
    if (r.left() != 0) return error.InvalidCoinbaseEncoding;
    const result = found orelse return error.MissingCommitmentOutput;
    assert(r.left() == 0);
    assert(result.len == 32);
    return result;
}

/// Builds index-0 txid and auth-data Merkle paths directly from a parsed block using
/// caller-owned O(log N) workspace `work`, borrowing the coinbase slice from `parsed`.
pub fn coinbase_paths(parsed: *const block.Parsed, work: *PathWorkspace) Error!CoinbasePaths {
    if (parsed.count == 0) return error.EmptyBlock;
    var r = c.Reader.init(parsed.transactions) catch return error.InvalidBlockEncoding;
    var txid_acc = PathAccumulator.init(.transactions, &work.txid_peaks, &work.txid_siblings);
    var auth_acc = PathAccumulator.init(.authorizations, &work.auth_peaks, &work.auth_siblings);

    var coinbase_slice: []const u8 = &.{};
    for (0..parsed.count) |i| {
        const start = r.pos;
        const item_ids = try read_tx_ids(&r);
        if (i == 0) {
            coinbase_slice = parsed.transactions[start..r.pos];
        }
        txid_acc.push(item_ids.txid);
        auth_acc.push(item_ids.auth);
    }
    if (r.left() != 0) return error.InvalidBlockEncoding;

    const txid_depth = txid_acc.finish();
    const auth_depth = auth_acc.finish();
    assert(txid_depth == auth_depth);
    assert(txid_depth == expected_tx_path_depth(parsed.count));
    return .{
        .coinbase = coinbase_slice,
        .tx_count = parsed.count,
        .txid_siblings = work.txid_siblings[0..txid_depth],
        .auth_siblings = work.auth_siblings[0..auth_depth],
    };
}

/// Convenience wrapper parsing `raw_block` for `network` and building its `CoinbasePaths`.
pub fn coinbase_paths_from_bytes(
    raw_block: []const u8,
    network: rules.Network,
    work: *PathWorkspace,
) Error!CoinbasePaths {
    const parsed = block.Parsed.parse(raw_block, network) catch return error.InvalidBlockEncoding;
    const paths = try coinbase_paths(&parsed, work);
    assert(paths.coinbase.len >= 10);
    assert(paths.txid_siblings.len == paths.auth_siblings.len);
    return paths;
}

/// Builds index-0 txid and auth-data Merkle paths for a mining template whose post-coinbase
/// transactions have `(txid, auth)` digests `after_coinbase`, using caller-owned `work`.
pub fn template_paths(
    after_coinbase: []const digest.Ids,
    work: *PathWorkspace,
) Error!TemplatePaths {
    if (after_coinbase.len >= std.math.maxInt(u32)) return error.TooManyTransactions;
    const tx_count: u32 = @intCast(1 + after_coinbase.len);
    var txid_acc = PathAccumulator.init(.transactions, &work.txid_peaks, &work.txid_siblings);
    var auth_acc = PathAccumulator.init(.authorizations, &work.auth_peaks, &work.auth_siblings);

    // Leaf 0 is the coinbase placeholder; no sibling on the index-0 path ever reads leaf 0.
    txid_acc.push(c.zero);
    auth_acc.push(c.zero);
    for (after_coinbase) |item| {
        txid_acc.push(item.txid);
        auth_acc.push(item.auth);
    }

    const txid_depth = txid_acc.finish();
    const auth_depth = auth_acc.finish();
    assert(txid_depth == auth_depth);
    assert(txid_depth == expected_tx_path_depth(tx_count));
    return .{
        .tx_count = tx_count,
        .txid_siblings = work.txid_siblings[0..txid_depth],
        .auth_siblings = work.auth_siblings[0..auth_depth],
    };
}

const TreeKind = enum(u8) {
    transactions,
    authorizations,
};

fn hash_pair(kind: TreeKind, left: c.Hash, right: c.Hash) c.Hash {
    comptime assert(@sizeOf(c.Hash) == 32);
    comptime assert("ZcashAuthDatHash".len == 16);
    return switch (kind) {
        .transactions => c.sha256d(&(left ++ right)),
        .authorizations => c.digest("ZcashAuthDatHash", .{ &left, &right }),
    };
}

fn fold_index0(leaf: c.Hash, siblings: []const c.Hash, kind: TreeKind) c.Hash {
    assert(siblings.len <= max_path_depth);
    var cur = leaf;
    for (siblings) |sibling| {
        cur = hash_pair(kind, cur, sibling);
    }
    assert(cur.len == 32);
    return cur;
}

/// Streaming O(log N) index-0 sibling path accumulator.
/// Partitioning leaves into disjoint power-of-two blocks `[2^d .. 2^(d+1))` yields each
/// index-0 sibling `d` in a single forward pass with exact Bitcoin odd-duplication or
/// ZIP 244 zero-padding semantics on the final partial block.
const PathAccumulator = struct {
    kind: TreeKind,
    total: u64 = 0,
    level: usize = 0,
    sub_count: u64 = 0,
    peaks: *[max_path_depth]c.Hash,
    siblings: *[max_path_depth]c.Hash,

    fn init(
        kind: TreeKind,
        peaks: *[max_path_depth]c.Hash,
        siblings: *[max_path_depth]c.Hash,
    ) PathAccumulator {
        assert(peaks != siblings);
        assert(max_path_depth == 32);
        return .{ .kind = kind, .peaks = peaks, .siblings = siblings };
    }

    fn push(self: *PathAccumulator, leaf: c.Hash) void {
        assert(self.level < max_path_depth);
        if (self.total == 0) {
            self.total = 1;
            return;
        }
        var carry = leaf;
        const merge_height: usize = @ctz(~self.sub_count);
        assert(merge_height <= self.level);
        for (0..merge_height) |h| {
            carry = hash_pair(self.kind, self.peaks[h], carry);
        }
        self.peaks[merge_height] = carry;
        self.sub_count += 1;
        self.total += 1;

        const target: u64 = @as(u64, 1) << @intCast(self.level);
        if (self.sub_count == target) {
            self.siblings[self.level] = self.peaks[self.level];
            self.level += 1;
            self.sub_count = 0;
        }
    }

    fn finish(self: *PathAccumulator) usize {
        if (self.sub_count == 0) {
            assert(self.level <= max_path_depth);
            return self.level;
        }
        assert(self.level < max_path_depth);
        const first: usize = @ctz(self.sub_count);
        var right = self.peaks[first];
        var zero = c.zero;
        var depth: usize = first;
        for (0..self.level) |lvl| {
            const bit: u64 = @as(u64, 2) << @intCast(lvl);
            if (depth == lvl) {
                const pad = if (self.kind == .transactions) right else zero;
                right = hash_pair(self.kind, right, pad);
                depth += 1;
            }
            if (lvl >= first and (self.sub_count & bit) != 0) {
                assert(depth == lvl + 1);
                right = hash_pair(self.kind, self.peaks[lvl + 1], right);
                depth += 1;
            }
            if (self.kind == .authorizations) zero = hash_pair(self.kind, zero, zero);
        }
        assert(depth == self.level);
        self.siblings[self.level] = right;
        return self.level + 1;
    }
};

fn read_tx_ids(r: *c.Reader) Error!digest.Ids {
    assert(r.pos <= r.bytes.len);
    if (v7.is_v7_prefix(r)) {
        const view = v7.read(r) catch return error.InvalidBlockEncoding;
        const computed = v7.ids(&view) catch return error.InvalidBlockEncoding;
        assert(computed.txid.len == 32);
        return .{ .txid = computed.txid, .auth = computed.auth };
    }
    const item = tx.Tx.read(r) catch return error.InvalidBlockEncoding;
    const computed = digest.ids(&item);
    assert(computed.txid.len == 32);
    return computed;
}

fn commitment_from_output(value: i64, script: []const u8) ?c.Hash {
    assert(value >= 0 and value <= c.max_money);
    if (value != 0) return null;
    if (script.len != commitment_script_len) return null;
    if (!std.mem.startsWith(u8, script, &commitment_script_prefix)) return null;
    const commit: c.Hash = script[commitment_script_prefix.len..][0..32].*;
    assert(commit.len == 32);
    return commit;
}

fn decode_bip34_height(script: []const u8) Error!u32 {
    if (script.len < 2 or script.len > 100) return error.InvalidCoinbaseHeight;
    const op = script[0];
    if (op == 0x00) return 0;
    if (op >= 0x51 and op <= 0x60) return op - 0x50;
    if (op < 1 or op > 5 or script.len < 1 + @as(usize, op)) {
        return error.InvalidCoinbaseHeight;
    }
    const data = script[1 .. 1 + @as(usize, op)];
    // Reject negative CScriptNum or non-minimal zero padding (BIP 34 / Zcash §7.6).
    const msb = data[data.len - 1];
    if ((msb & 0x80) != 0) return error.InvalidCoinbaseHeight;
    if (msb == 0 and (data.len == 1 or (data[data.len - 2] & 0x80) == 0)) {
        return error.InvalidCoinbaseHeight;
    }
    var height: u64 = 0;
    for (data, 0..) |b, i| {
        height |= @as(u64, b) << @intCast(i * 8);
    }
    if (height <= 16 or height > std.math.maxInt(u32)) return error.InvalidCoinbaseHeight;
    const result: u32 = @intCast(height);
    var canonical: [6]u8 = undefined;
    const expected = rules.height_script(result, &canonical);
    if (!std.mem.eql(u8, script[0..expected.len], expected)) return error.InvalidCoinbaseHeight;
    assert(result > 16);
    assert(expected.len == 1 + @as(usize, op));
    return result;
}

test {
    _ = @import("commitment_test.zig");
}
