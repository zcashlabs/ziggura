//! Native Zig deterministic public verifier for draft NU8 Bonsai post-quantum signatures
//! (ZPQ-B2SB-160), together with draft ZIP 273 transparent script commitment helpers.
//!
//! Specification & Provenance:
//! - Draft ZIP 274 ("Bonsai: Post-Quantum Hash-Based Signatures", MIT License,
//!   `../zips/zips/zip-0274.md`): normative ZPQ-B2SB-160 verification algorithm, hash domains,
//!   compressed 22-byte addressing, FORS, WOTS+C, and 3-layer hypertree parameters.
//! - Draft ZIP 273 ("Post-Quantum Transparent Protocol", MIT License,
//!   `../zips/zips/zip-0273.md`) and Draft ZIP 248 ("Version 7 Transactions", MIT License):
//!   v7 transparent PQ output format 0 / scheme 1 (Bonsai), signing context `"ZcashT"`,
//!   script commitment `BLAKE2b-256("ZcashIP273Script", body)`, single-key body encoding,
//!   and input check budget.
//! - Cross-checked against pinned upstream Rust reference `zpq-blake2-160` v0.4.0-rc.2
//!   (Apache-2.0 License, https://github.com/valargroup/bonsai, commit
//!   `58258f1a40850bf6ea13460efb8d23a585e2f358`, `vectors/kat.json` SHA-256
//!   `bb02e4dad232f9777e3392e10943673b91093786bf6fb3a495fcaf233eff5b1c`) and
//!   `zcash_transparent` PQ module (MIT / Apache-2.0).
//!
//! Scope & Safety:
//! - Public verification and commitment helpers ONLY: no key generation, no signing, no secrets.
//! - Pure stack-only bounded execution: zero heap allocation, zero recursion, zero hidden I/O.
//! - Draft NU8 protocol: not active on pre-NU8 Mainnet blocks (v1-v6 transactions).

const std = @import("std");
const assert = std.debug.assert;
const blake2 = std.crypto.hash.blake2;
const Blake2s256 = blake2.Blake2s256;
const Blake2b256 = blake2.Blake2b256;
const Blake2b512 = blake2.Blake2b512;

/// Explicit fail-closed error set for Bonsai verification and ZIP 273 commitment helpers.
pub const Error = error{
    InvalidPublicKeyLength,
    InvalidSignatureLength,
    ContextTooLong,
    MessageTooLong,
    BodyTooLong,
    InvalidWotsDigits,
    RootMismatch,
};

// ZIP 274 (ZPQ-B2SB-160) normative parameters.
pub const node_bytes: u32 = 20;
pub const public_key_bytes: u32 = 2 * node_bytes;
pub const fors_trees: u32 = 18;
pub const fors_height: u32 = 10;
pub const fors_proof_bytes: u32 = (1 + fors_height) * node_bytes;
pub const hypertree_layers: u32 = 3;
pub const hypertree_heights = [hypertree_layers]u8{ 8, 8, 16 };
pub const live_heights = [hypertree_layers]u8{ 7, 7, 9 };
pub const total_height: u32 = 32;
pub const grind_bits: u32 = 0;
pub const wots_digit_bits: u32 = 3;
pub const wots_max_digit: u32 = (1 << wots_digit_bits) - 1;
pub const wots_leading_zero_bits: u32 = 1;
pub const wots_chains: u32 = (8 * node_bytes - wots_leading_zero_bits) / wots_digit_bits;
pub const wots_digit_sum: u32 = 232;
pub const wots_counter_bytes: u32 = 4;
pub const wots_bytes: u32 = wots_counter_bytes + wots_chains * node_bytes;
pub const signature_bytes: u32 = node_bytes +
    fors_trees * fors_proof_bytes +
    hypertree_layers * wots_bytes +
    total_height * node_bytes;
pub const max_context_bytes: u32 = 255;
pub const max_message_bytes: u32 = 2 * 1024 * 1024;
pub const address_bytes: u32 = 22;

// ZIP 274 BLAKE2 personalization strings (RFC 7693 native parameter block fields).
pub const message_personalization: [16]u8 = "ZPQMSGv1\x00\x00\x00\x00\x00\x00\x00\x00".*;
pub const digest_personalization: [16]u8 = "ZPQDGSv1\x00\x00\x00\x00\x00\x00\x00\x00".*;
pub const randomizer_personalization: [16]u8 = "ZPQRNDv1\x00\x00\x00\x00\x00\x00\x00\x00".*;
pub const wots_personalization: [8]u8 = "ZPQWOTv1".*;
pub const pruned_node_personalization: [16]u8 = "ZPQPRNv1\x00\x00\x00\x00\x00\x00\x00\x00".*;

// ZIP 274 published parameter block (171 bytes) and its BLAKE2b-512 fingerprint.
pub const parameter_block_bytes: u32 = 171;
pub const parameter_block: [parameter_block_bytes]u8 = build_parameter_block();
pub const parameter_block_blake2b: [64]u8 = .{
    0xed, 0xf0, 0xbd, 0x5e, 0x5b, 0x93, 0xb2, 0x83,
    0x9f, 0x6d, 0xa2, 0x09, 0x45, 0x99, 0x80, 0x0a,
    0xe7, 0xc9, 0x64, 0xa6, 0xc3, 0xe3, 0x66, 0xdc,
    0x35, 0x7a, 0x8a, 0x1d, 0x2b, 0xce, 0x89, 0x07,
    0xb6, 0x4a, 0xfd, 0x35, 0x70, 0x38, 0xe3, 0xba,
    0xad, 0x5d, 0xae, 0xba, 0x66, 0xcb, 0x9a, 0x45,
    0x73, 0x99, 0xce, 0x16, 0x6d, 0x23, 0xbc, 0xb9,
    0xa2, 0x6c, 0x48, 0xf7, 0xdf, 0x1a, 0x3e, 0x8a,
};

// ZIP 273 draft Post-Quantum Transparent Protocol constants.
pub const pq_format_0: u8 = 0;
pub const pq_scheme_bonsai: u8 = 1;
pub const pq_output_bytes: u32 = 42;
pub const commitment_bytes: u32 = 32;
pub const commitment_personalization: [16]u8 = "ZcashIP273Script".*;
pub const signing_context: *const [6]u8 = "ZcashT";
pub const single_key_body_bytes: u32 = 42;
pub const max_input_checks: u32 = 20;
pub const max_argument_bytes: u32 = signature_bytes;
pub const max_input_script_bytes: u32 = 170 * 1024;
pub const max_body_bytes: u32 = 10_000;
pub const max_stack_bytes: u32 = 1024 * 1024;
pub const op_checkpqsig: u8 = 0xba;
pub const op_checkpqsigverify: u8 = 0xbb;
pub const op_checkpqsigadd: u8 = 0xbc;

const Node = [node_bytes]u8;
const Address = [address_bytes]u8;

const AddrKind = enum(u8) {
    wots_chain = 0,
    wots_public_key = 1,
    tree = 2,
    fors = 3,
    fors_roots = 4,
};

comptime {
    assert(public_key_bytes == 40);
    assert(wots_chains == 53);
    assert(wots_max_digit == 7);
    assert(wots_bytes == 1_064);
    assert(fors_proof_bytes == 220);
    assert(signature_bytes == 7_812);
    assert(hypertree_heights[0] + hypertree_heights[1] + hypertree_heights[2] == total_height);
    assert(fors_trees * fors_height + total_height + grind_bits <= 512);
    assert(wots_digit_sum <= wots_chains * wots_max_digit);
    assert(single_key_body_bytes == 1 + public_key_bytes + 1);
    assert(max_input_script_bytes == 174_080);
}

fn build_parameter_block() [parameter_block_bytes]u8 {
    comptime {
        var out: [parameter_block_bytes]u8 = @splat(0);
        var pos: u32 = 0;
        const ints = [_]u32{
            node_bytes,
            fors_trees,
            fors_height,
            grind_bits,
            hypertree_layers,
            hypertree_heights[0],
            live_heights[0],
            hypertree_heights[1],
            live_heights[1],
            hypertree_heights[2],
            live_heights[2],
            wots_digit_bits,
            wots_chains,
            wots_digit_sum,
            wots_leading_zero_bits,
            wots_counter_bytes,
        };
        for (ints) |val| {
            std.mem.writeInt(u32, out[pos..][0..4], val, .big);
            pos += 4;
        }
        const labels = [_][]const u8{
            &message_personalization,
            &digest_personalization,
            &randomizer_personalization,
            &wots_personalization,
            &pruned_node_personalization,
            "BLAKE2s-256",
        };
        for (labels) |label| {
            std.mem.writeInt(u32, out[pos..][0..4], @intCast(label.len), .big);
            pos += 4;
            @memcpy(out[pos..][0..label.len], label);
            pos += @intCast(label.len);
        }
        assert(ints.len == 16);
        assert(pos == parameter_block_bytes);
        return out;
    }
}

/// Verify a fixed-size Bonsai (ZPQ-B2SB-160) signature over `message` under `context`.
/// Fails closed on oversized context/message, invalid WOTS+C digit constraints, or root mismatch.
pub fn verify(
    public_key: [public_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    signature: *const [signature_bytes]u8,
) Error!void {
    comptime assert(public_key_bytes == 40);
    comptime assert(signature_bytes == 7_812);
    if (context.len > max_context_bytes) return error.ContextTooLong;
    if (message.len > max_message_bytes) return error.MessageTooLong;

    const pk_seed: Node = public_key[0..node_bytes].*;
    const expected_root: Node = public_key[node_bytes..public_key_bytes].*;
    const hashes = Hashes.init(pk_seed);
    var cursor: SigCursor = .{ .bytes = signature };

    const randomizer = cursor.take_node();
    const digest = compute_message_digest(randomizer, public_key, message, context);

    var signed = recover_fors_pk(&hashes, &digest, &cursor);
    assert(cursor.pos == node_bytes + fors_trees * fors_proof_bytes);

    var index = digest.index;
    var layer: u8 = 0;
    while (layer < hypertree_layers) : (layer += 1) {
        const pos = Position.init(layer, index);
        const wots_pk = try recover_wots_pk(&hashes, pos, signed, &cursor);
        const path_len: u32 = @as(u32, hypertree_heights[layer]) * node_bytes;
        const path = cursor.take_slice(path_len);
        signed = fold_merkle_path(&hashes, pos, .tree, 0, wots_pk, pos.leaf, path);
        index = pos.tree;
    }

    assert(index == 0);
    assert(cursor.pos == signature_bytes);
    if (!std.crypto.timing_safe.eql(Node, signed, expected_root)) {
        return error.RootMismatch;
    }
}

/// Verify a Bonsai signature given untrusted byte slices for public key and signature.
/// Enforces exact 40-byte public key, exact 7,812-byte signature, and context/message bounds.
pub fn verify_slices(
    public_key: []const u8,
    message: []const u8,
    context: []const u8,
    signature: []const u8,
) Error!void {
    if (public_key.len != public_key_bytes) return error.InvalidPublicKeyLength;
    if (signature.len != signature_bytes) return error.InvalidSignatureLength;
    if (context.len > max_context_bytes) return error.ContextTooLong;
    if (message.len > max_message_bytes) return error.MessageTooLong;

    assert(public_key.len == public_key_bytes);
    assert(signature.len == signature_bytes);
    return verify(
        public_key[0..public_key_bytes].*,
        message,
        context,
        signature[0..signature_bytes],
    );
}

/// Verify a ZIP 273 transparent PQ signature over a 32-byte Variant 0 PQ signature digest
/// under the normative signing context `"ZcashT"`.
pub fn verify_transparent(
    public_key: []const u8,
    sighash: [32]u8,
    signature: []const u8,
) Error!void {
    comptime assert(signing_context.len == 6);
    comptime assert(signing_context.len <= max_context_bytes);
    return verify_slices(public_key, &sighash, signing_context, signature);
}

/// Return whether a ZIP 273 `(format, scheme)` pair selects Bonsai format 0 / scheme 1.
pub fn is_supported_output(format: u8, scheme: u8) bool {
    comptime assert(pq_format_0 == 0);
    comptime assert(pq_scheme_bonsai == 1);
    return format == pq_format_0 and scheme == pq_scheme_bonsai;
}

/// Compute the ZIP 273 format-0 body commitment: `BLAKE2b-256("ZcashIP273Script", body)`.
/// Rejects bodies exceeding `max_body_bytes` (10,000 bytes).
pub fn body_commitment(body: []const u8) Error![commitment_bytes]u8 {
    comptime assert(commitment_bytes == Blake2b256.digest_length);
    comptime assert(commitment_personalization.len == 16);
    if (body.len > max_body_bytes) return error.BodyTooLong;

    var out: [commitment_bytes]u8 = undefined;
    Blake2b256.hash(body, &out, .{ .context = commitment_personalization });
    return out;
}

/// Encode the canonical 42-byte ZIP 273 single-key script body: `0x28 || pk[40] || OP_CHECKPQSIG`.
pub fn single_key_body(public_key: [public_key_bytes]u8) [single_key_body_bytes]u8 {
    comptime assert(public_key_bytes == 0x28);
    comptime assert(single_key_body_bytes == 42);
    var body: [single_key_body_bytes]u8 = undefined;
    body[0] = @intCast(public_key_bytes);
    @memcpy(body[1 .. 1 + public_key_bytes], &public_key);
    body[1 + public_key_bytes] = op_checkpqsig;
    assert(body[0] == 0x28 and body[single_key_body_bytes - 1] == 0xba);
    return body;
}

/// Compute the ZIP 273 format-0 commitment for a single Bonsai public key.
pub fn single_key_commitment(public_key: [public_key_bytes]u8) [commitment_bytes]u8 {
    comptime assert(single_key_body_bytes <= max_body_bytes);
    comptime assert(commitment_bytes == 32);
    const body = single_key_body(public_key);
    return body_commitment(&body) catch unreachable;
}

/// Compute the ZIP 273 per-input PQ signature check budget:
/// `min(floor(input_script_len / 7812), 20)`.
pub fn check_budget(input_script_len: u32) u32 {
    comptime assert(signature_bytes == 7_812);
    comptime assert(max_input_checks == 20);
    const raw = input_script_len / signature_bytes;
    const budget = @min(raw, max_input_checks);
    assert(budget <= max_input_checks);
    return budget;
}

const Position = struct {
    layer: u8,
    tree: u32,
    leaf: u32,

    fn init(layer: u8, index: u32) Position {
        assert(layer < hypertree_layers);
        const height: u5 = @intCast(hypertree_heights[layer]);
        assert(height == 8 or height == 16);
        const mask: u32 = (@as(u32, 1) << height) - 1;
        const pos: Position = .{
            .layer = layer,
            .tree = index >> height,
            .leaf = index & mask,
        };
        assert(((pos.tree << height) | pos.leaf) == index);
        return pos;
    }

    fn address(self: Position, kind: AddrKind, w1: u32, w2: u32, w3: u32) Address {
        assert(self.layer < hypertree_layers);
        comptime assert(address_bytes == 22);
        var out: Address = undefined;
        out[0] = self.layer;
        std.mem.writeInt(u64, out[1..9], @as(u64, self.tree), .big);
        out[9] = @intFromEnum(kind);
        std.mem.writeInt(u32, out[10..14], w1, .big);
        std.mem.writeInt(u32, out[14..18], w2, .big);
        std.mem.writeInt(u32, out[18..22], w3, .big);
        assert(out[0] == self.layer and out[9] == @intFromEnum(kind));
        return out;
    }
};

const Hashes = struct {
    pk_seed: Node,
    short: Blake2s256,
    long: Blake2b512,

    fn init(pk_seed: Node) Hashes {
        comptime assert(Blake2s256.block_length == 64);
        comptime assert(Blake2b512.block_length == 128);
        comptime assert(node_bytes < Blake2s256.block_length);

        // Every F, H, and T input appends at least a 22-byte address after the padded seed block,
        // so compressing the seed block once with the non-final flag clear is exact.
        var padded_short = [_]u8{0} ** (Blake2s256.block_length + 1);
        @memcpy(padded_short[0..node_bytes], &pk_seed);
        var short = Blake2s256.init(.{});
        short.update(&padded_short);
        assert(short.t == Blake2s256.block_length);
        assert(short.buf_len == 1);
        short.buf_len = 0;

        var padded_long = [_]u8{0} ** (Blake2b512.block_length + 1);
        @memcpy(padded_long[0..node_bytes], &pk_seed);
        var long = Blake2b512.init(.{});
        long.update(&padded_long);
        assert(long.t == Blake2b512.block_length);
        assert(long.buf_len == 1);
        long.buf_len = 0;

        return .{ .pk_seed = pk_seed, .short = short, .long = long };
    }

    fn f(self: *const Hashes, addr: Address, value: Node) Node {
        assert(self.short.t == Blake2s256.block_length);
        assert(self.short.buf_len == 0);
        var state = self.short;
        var block: [address_bytes + node_bytes]u8 = undefined;
        @memcpy(block[0..address_bytes], &addr);
        @memcpy(block[address_bytes..], &value);
        state.update(&block);
        var digest: [Blake2s256.digest_length]u8 = undefined;
        state.final(&digest);
        return digest[0..node_bytes].*;
    }

    fn h(self: *const Hashes, addr: Address, left: Node, right: Node) Node {
        assert(self.short.t == Blake2s256.block_length);
        assert(self.short.buf_len == 0);
        var state = self.short;
        var block: [address_bytes + 2 * node_bytes]u8 = undefined;
        @memcpy(block[0..address_bytes], &addr);
        @memcpy(block[address_bytes .. address_bytes + node_bytes], &left);
        @memcpy(block[address_bytes + node_bytes ..], &right);
        state.update(&block);
        var digest: [Blake2s256.digest_length]u8 = undefined;
        state.final(&digest);
        return digest[0..node_bytes].*;
    }

    fn t(self: *const Hashes, addr: Address, nodes_bytes: []const u8) Node {
        assert(self.long.t == Blake2b512.block_length);
        assert(self.long.buf_len == 0);
        assert(nodes_bytes.len > 0 and nodes_bytes.len % node_bytes == 0);
        var state = self.long;
        state.update(&addr);
        state.update(nodes_bytes);
        var digest: [Blake2b512.digest_length]u8 = undefined;
        state.final(&digest);
        return digest[0..node_bytes].*;
    }
};

const SigCursor = struct {
    bytes: *const [signature_bytes]u8,
    pos: u32 = 0,

    fn take_node(self: *SigCursor) Node {
        assert(self.pos <= signature_bytes - node_bytes);
        const out: Node = self.bytes[self.pos..][0..node_bytes].*;
        self.pos += node_bytes;
        assert(self.pos <= signature_bytes);
        return out;
    }

    fn take_counter(self: *SigCursor) [wots_counter_bytes]u8 {
        assert(self.pos <= signature_bytes - wots_counter_bytes);
        const out: [wots_counter_bytes]u8 = self.bytes[self.pos..][0..wots_counter_bytes].*;
        self.pos += wots_counter_bytes;
        assert(self.pos <= signature_bytes);
        return out;
    }

    fn take_slice(self: *SigCursor, len: u32) []const u8 {
        assert(len > 0);
        assert(self.pos <= signature_bytes - len);
        const out = self.bytes[self.pos..][0..len];
        self.pos += len;
        assert(self.pos <= signature_bytes);
        return out;
    }
};

const MessageDigest = struct {
    fors_leaves: [fors_trees]u32,
    index: u32,
};

fn read_bits_msb(data: []const u8, start: u32, count: u32) u32 {
    assert(count > 0 and count <= 32);
    assert(start + count <= data.len * 8);
    var value: u32 = 0;
    var offset: u32 = 0;
    while (offset < count) : (offset += 1) {
        const bit = start + offset;
        const shift: u3 = @intCast(7 - (bit & 7));
        const bit_val: u32 = (data[bit >> 3] >> shift) & 1;
        value = (value << 1) | bit_val;
    }
    if (count < 32) {
        assert(value < (@as(u32, 1) << @intCast(count)));
    }
    return value;
}

fn compute_message_digest(
    randomizer: Node,
    public_key: [public_key_bytes]u8,
    message: []const u8,
    context: []const u8,
) MessageDigest {
    assert(context.len <= max_context_bytes);
    assert(message.len <= max_message_bytes);
    comptime assert(grind_bits == 0);

    var inner_hasher = Blake2b512.init(.{ .context = message_personalization });
    inner_hasher.update(&randomizer);
    inner_hasher.update(&public_key);
    const domain_header = [2]u8{ 0x00, @intCast(context.len) };
    inner_hasher.update(&domain_header);
    inner_hasher.update(context);
    inner_hasher.update(message);
    var inner: [Blake2b512.digest_length]u8 = undefined;
    inner_hasher.final(&inner);

    var stage2_input: [node_bytes + node_bytes + Blake2b512.digest_length]u8 = undefined;
    @memcpy(stage2_input[0..node_bytes], &randomizer);
    @memcpy(stage2_input[node_bytes .. 2 * node_bytes], public_key[0..node_bytes]);
    @memcpy(stage2_input[2 * node_bytes ..], &inner);
    var digest: [Blake2b512.digest_length]u8 = undefined;
    Blake2b512.hash(&stage2_input, &digest, .{ .context = digest_personalization });

    var fors_leaves: [fors_trees]u32 = undefined;
    var tree: u32 = 0;
    while (tree < fors_trees) : (tree += 1) {
        fors_leaves[tree] = read_bits_msb(&digest, tree * fors_height, fors_height);
    }
    const index = read_bits_msb(&digest, fors_trees * fors_height, total_height);
    assert(tree == fors_trees);
    return .{ .fors_leaves = fors_leaves, .index = index };
}

fn fold_merkle_path(
    hashes: *const Hashes,
    pos: Position,
    kind: AddrKind,
    w1: u32,
    start_node: Node,
    start_index: u32,
    path: []const u8,
) Node {
    assert(kind == .fors or kind == .tree);
    assert(path.len > 0 and path.len % node_bytes == 0);
    const steps: u32 = @intCast(path.len / node_bytes);
    assert(steps == fors_height or steps == 8 or steps == 16);

    var node = start_node;
    var index = start_index;
    var height: u32 = 1;
    while (height <= steps) : (height += 1) {
        const offset: u32 = (height - 1) * node_bytes;
        const sibling: Node = path[offset..][0..node_bytes].*;
        const left = if ((index & 1) == 0) node else sibling;
        const right = if ((index & 1) == 0) sibling else node;
        index >>= 1;
        const addr = pos.address(kind, w1, height, index);
        node = hashes.h(addr, left, right);
    }
    assert(height == steps + 1);
    return node;
}

fn recover_fors_pk(
    hashes: *const Hashes,
    digest: *const MessageDigest,
    cursor: *SigCursor,
) Node {
    assert(cursor.pos == node_bytes);
    const pos = Position.init(0, digest.index);
    var roots: [fors_trees * node_bytes]u8 = undefined;
    var tree: u32 = 0;
    while (tree < fors_trees) : (tree += 1) {
        const leaf_in_tree = digest.fors_leaves[tree];
        assert(leaf_in_tree < (@as(u32, 1) << fors_height));
        const leaf_index = (tree << fors_height) + leaf_in_tree;
        const secret = cursor.take_node();
        const leaf = hashes.f(pos.address(.fors, pos.leaf, 0, leaf_index), secret);
        const path = cursor.take_slice(fors_height * node_bytes);
        const root = fold_merkle_path(hashes, pos, .fors, pos.leaf, leaf, leaf_index, path);
        @memcpy(roots[tree * node_bytes ..][0..node_bytes], &root);
    }
    assert(tree == fors_trees);
    return hashes.t(pos.address(.fors_roots, pos.leaf, 0, 0), &roots);
}

fn wots_digits_checked(
    hashes: *const Hashes,
    pos: Position,
    message: Node,
    counter: [wots_counter_bytes]u8,
) Error![wots_chains]u8 {
    assert(pos.layer < hypertree_layers);
    comptime assert(wots_leading_zero_bits == 1);
    comptime assert(wots_digit_bits == 3);
    comptime assert(wots_chains == 53);

    var input: [node_bytes + address_bytes + node_bytes + wots_counter_bytes]u8 = undefined;
    const addr = pos.address(.wots_chain, pos.leaf, 0, 0);
    @memcpy(input[0..node_bytes], &hashes.pk_seed);
    @memcpy(input[node_bytes .. node_bytes + address_bytes], &addr);
    @memcpy(input[node_bytes + address_bytes .. 2 * node_bytes + address_bytes], &message);
    @memcpy(input[2 * node_bytes + address_bytes ..], &counter);

    var digest: [Blake2s256.digest_length]u8 = undefined;
    Blake2s256.hash(&input, &digest, .{ .context = wots_personalization });

    if ((digest[0] & 0x80) != 0) return error.InvalidWotsDigits;

    var digits: [wots_chains]u8 = undefined;
    var sum: u32 = 0;
    var chain: u32 = 0;
    while (chain < wots_chains) : (chain += 1) {
        const bit_start = wots_leading_zero_bits + chain * wots_digit_bits;
        const digit = read_bits_msb(&digest, bit_start, wots_digit_bits);
        assert(digit <= wots_max_digit);
        digits[chain] = @intCast(digit);
        sum += digit;
    }
    if (sum != wots_digit_sum) return error.InvalidWotsDigits;
    return digits;
}

fn recover_wots_pk(
    hashes: *const Hashes,
    pos: Position,
    message: Node,
    cursor: *SigCursor,
) Error!Node {
    assert(pos.layer < hypertree_layers);
    const counter = cursor.take_counter();
    const digits = try wots_digits_checked(hashes, pos, message, counter);

    var endpoints: [wots_chains * node_bytes]u8 = undefined;
    var steps_done: u32 = 0;
    var chain: u32 = 0;
    while (chain < wots_chains) : (chain += 1) {
        var value = cursor.take_node();
        var step: u32 = digits[chain];
        assert(step <= wots_max_digit);
        while (step < wots_max_digit) : (step += 1) {
            value = hashes.f(pos.address(.wots_chain, pos.leaf, chain, step), value);
            steps_done += 1;
        }
        @memcpy(endpoints[chain * node_bytes ..][0..node_bytes], &value);
    }
    assert(steps_done == wots_chains * wots_max_digit - wots_digit_sum);
    return hashes.t(pos.address(.wots_public_key, pos.leaf, 0, 0), &endpoints);
}

test "internal: parameter block matches ZIP 274 BLAKE2b-512 fingerprint" {
    var digest: [Blake2b512.digest_length]u8 = undefined;
    Blake2b512.hash(&parameter_block, &digest, .{});
    try std.testing.expectEqual(parameter_block_blake2b, digest);
}

test "internal: pre-compressed seed midstate matches uncached BLAKE2s and BLAKE2b" {
    var seed: Node = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(0x28 + i);
    const hashes = Hashes.init(seed);
    const pos = Position.init(2, 0x0000_abcd);
    const addr = pos.address(.wots_chain, pos.leaf, 17, 4);
    const left: Node = @splat(0x3a);
    const right: Node = @splat(0xc5);

    var ref_f_in: [64 + address_bytes + node_bytes]u8 = @splat(0);
    @memcpy(ref_f_in[0..node_bytes], &seed);
    @memcpy(ref_f_in[64 .. 64 + address_bytes], &addr);
    @memcpy(ref_f_in[64 + address_bytes ..], &left);
    var ref_f_dig: [32]u8 = undefined;
    Blake2s256.hash(&ref_f_in, &ref_f_dig, .{});
    try std.testing.expectEqualSlices(u8, ref_f_dig[0..node_bytes], &hashes.f(addr, left));

    var ref_h_in: [64 + address_bytes + 2 * node_bytes]u8 = @splat(0);
    @memcpy(ref_h_in[0..node_bytes], &seed);
    @memcpy(ref_h_in[64 .. 64 + address_bytes], &addr);
    @memcpy(ref_h_in[64 + address_bytes .. 64 + address_bytes + node_bytes], &left);
    @memcpy(ref_h_in[64 + address_bytes + node_bytes ..], &right);
    var ref_h_dig: [32]u8 = undefined;
    Blake2s256.hash(&ref_h_in, &ref_h_dig, .{});
    try std.testing.expectEqualSlices(u8, ref_h_dig[0..node_bytes], &hashes.h(addr, left, right));

    var nodes: [fors_trees * node_bytes]u8 = undefined;
    for (&nodes, 0..) |*b, i| b.* = @intCast((i * 37 + 11) & 0xff);
    var ref_t_in: [128 + address_bytes + fors_trees * node_bytes]u8 = @splat(0);
    @memcpy(ref_t_in[0..node_bytes], &seed);
    @memcpy(ref_t_in[128 .. 128 + address_bytes], &addr);
    @memcpy(ref_t_in[128 + address_bytes ..], &nodes);
    var ref_t_dig: [64]u8 = undefined;
    Blake2b512.hash(&ref_t_in, &ref_t_dig, .{});
    try std.testing.expectEqualSlices(u8, ref_t_dig[0..node_bytes], &hashes.t(addr, &nodes));
}

test "internal: MSB-first bit reader and Position decomposition boundaries" {
    const bytes = [_]u8{ 0b1011_0100, 0b0110_1001, 0x80, 0x00, 0x00, 0x01 };
    try std.testing.expectEqual(@as(u32, 1), read_bits_msb(&bytes, 0, 1));
    try std.testing.expectEqual(@as(u32, 0b1011010001), read_bits_msb(&bytes, 0, 10));
    try std.testing.expectEqual(@as(u32, 0x8000_0001), read_bits_msb(&bytes, 16, 32));

    const p0 = Position.init(0, 0x8012_3456);
    try std.testing.expectEqual(@as(u32, 0x0080_1234), p0.tree);
    try std.testing.expectEqual(@as(u32, 0x56), p0.leaf);
    const p1 = Position.init(1, p0.tree);
    try std.testing.expectEqual(@as(u32, 0x0000_8012), p1.tree);
    try std.testing.expectEqual(@as(u32, 0x34), p1.leaf);
    const p2 = Position.init(2, p1.tree);
    try std.testing.expectEqual(@as(u32, 0), p2.tree);
    try std.testing.expectEqual(@as(u32, 0x8012), p2.leaf);
}

test {
    _ = @import("bonsai_test.zig");
}
