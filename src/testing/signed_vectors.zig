//! Deterministic synthetic secp256k1 test signing and transparent transaction
//! vector builders for Zcash v4 (ZIP 243) and v5/v6 (ZIP 244 / ZIP 229).
//!
//! Test-only utility: derives ephemeral keys strictly from in-process labels via
//! SHA-256 and Zig ECDSA with public fixture scalars. Zero heap, zero IO.
//!
//! Provenance and licenses:
//! - Standard transparent scripts (P2PKH, P2SH, M-of-N CHECKMULTISIG, BIP 66
//!   strict DER, low-S): Bitcoin Core / Zcash Protocol Spec (MIT / CC-BY-SA-4.0).
//! - Zcash v4/v5/v6 wire encoding and sighash rules: ZIP 243, ZIP 244, ZIP 229
//!   (MIT License), aligned with local `src/chain/transaction.zig`,
//!   `src/consensus/transparent/sighash.zig`,
//!   `src/consensus/transparent/script.zig`, and `src/crypto/secp256k1.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const digest = @import("../chain/root.zig").digest;
const sighash = @import("../consensus/root.zig").sighash;
const script = @import("../consensus/root.zig").script;
const secp = @import("../crypto/root.zig").secp256k1;
const block_tx = @import("../consensus/root.zig").block_transaction;

const Sha256 = std.crypto.hash.sha2.Sha256;
const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(FixtureCurve, Sha256);
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Op = script.Op;

pub const Error = c.Error || tx.Error || sighash.Error || block.Error || error{
    InvalidKey,
    InvalidMultisig,
    InvalidSpec,
    OutputNotFound,
    SignatureFailed,
};

pub const max_inputs: u32 = 8;
pub const max_outputs: u32 = 8;
pub const max_multisig_keys: u8 = 3;
pub const p2pkh_lock_len: u32 = 25;
pub const p2sh_lock_len: u32 = 23;
pub const max_sig_len: u32 = 73;
pub const max_redeem_len: u32 = 105;
pub const max_script_sig_len: u32 = 260;

const secp_order: u256 = Secp256k1.scalar.field_order;
const secp_half_order: u256 = secp_order >> 1;
const key_domain = "zakura-zig-test-key-v1:";

// Preserve the standard library's deterministic labels, nonce derivation, and signing equation.
// The test keys and nonces are public. Use the same portable multiplication for both of them.
const FixtureCurve = struct {
    inner: Secp256k1,
    pub const scalar = Secp256k1.scalar;
    pub const Fe = Secp256k1.Fe;
    pub const basePoint = Base{};

    const Base = struct {
        pub fn mul(
            _: Base,
            bytes: [32]u8,
            endian: std.builtin.Endian,
        ) std.crypto.errors.IdentityElementError!FixtureCurve {
            if (std.mem.allEqual(u8, &bytes, 0)) return error.IdentityElement;
            const p = @import("../sim/root.zig").secp_fixture.point(bytes, endian);
            assert(!p.z.isZero());
            return .{ .inner = p };
        }
    };

    pub fn toCompressedSec1(self: FixtureCurve) [33]u8 {
        const bytes = self.inner.toCompressedSec1();
        assert(bytes[0] == 2 or bytes[0] == 3);
        return bytes;
    }

    pub fn affineCoordinates(self: FixtureCurve) @TypeOf(Secp256k1.basePoint.affineCoordinates()) {
        assert(!self.inner.z.isZero());
        return self.inner.affineCoordinates();
    }
};

comptime {
    if (!@import("builtin").is_test) @compileError("public test signatures only");
    assert(p2pkh_lock_len == 25 and p2sh_lock_len == 23);
    assert(max_sig_len == 72 + 1);
    assert(max_redeem_len == 1 + max_multisig_keys * 34 + 2);
    assert(max_script_sig_len >= 1 + 2 * (1 + max_sig_len) + 2 + max_redeem_len);
    assert(secp_half_order * 2 == secp_order - 1);
}

/// Deterministic in-process secp256k1 test keypair (compressed pubkey + HASH160).
pub const Key = struct {
    secret: [32]u8,
    pubkey: [33]u8,
    pubkey_hash: [20]u8,

    /// Derives a synthetic test keypair deterministically from `label`.
    pub fn derive(label: []const u8) Error!Key {
        if (label.len == 0) return error.InvalidKey;
        var hasher = Sha256.init(.{});
        hasher.update(key_domain);
        hasher.update(label);
        var seed: [32]u8 = undefined;
        hasher.final(&seed);
        const kp = Ecdsa.KeyPair.generateDeterministic(seed) catch return error.InvalidKey;
        const pubkey = kp.public_key.toCompressedSec1();
        const key: Key = .{
            .secret = kp.secret_key.toBytes(),
            .pubkey = pubkey,
            .pubkey_hash = secp.hash160(&pubkey),
        };
        assert(key.pubkey[0] == 0x02 or key.pubkey[0] == 0x03);
        assert(key.pubkey_hash.len == 20);
        return key;
    }

    /// Produces a deterministic low-S, strict BIP 66 DER signature + `hash_type`.
    pub fn sign_der(
        self: *const Key,
        hash: c.Hash,
        hash_type: u8,
        out: *[max_sig_len]u8,
    ) Error![]const u8 {
        const sk = Ecdsa.SecretKey.fromBytes(self.secret) catch return error.InvalidKey;
        const kp = Ecdsa.KeyPair.fromSecretKey(sk) catch return error.InvalidKey;
        const raw = kp.signPrehashed(hash, null) catch return error.SignatureFailed;
        var s_bytes = raw.s;
        const s_val = std.mem.readInt(u256, &s_bytes, .big);
        if (s_val == 0 or s_val >= secp_order) return error.SignatureFailed;
        if (s_val > secp_half_order) {
            std.mem.writeInt(u256, &s_bytes, secp_order - s_val, .big);
        }
        const der = try encode_bip66_der(raw.r, s_bytes, out[0..72]);
        out[der.len] = hash_type;
        const full = out[0 .. der.len + 1];
        assert(full.len >= 9 and full.len <= max_sig_len);
        assert(secp.verify_digest(hash, der, &self.pubkey));
        return full;
    }
};

fn encode_bip66_der(r: [32]u8, s: [32]u8, out: *[72]u8) Error![]const u8 {
    var r_buf: [35]u8 = undefined;
    var s_buf: [35]u8 = undefined;
    const r_enc = try encode_der_int(r, &r_buf);
    const s_enc = try encode_der_int(s, &s_buf);
    const seq_len: usize = r_enc.len + s_enc.len;
    assert(seq_len <= 70);
    out[0] = 0x30;
    out[1] = @intCast(seq_len);
    @memcpy(out[2..][0..r_enc.len], r_enc);
    @memcpy(out[2 + r_enc.len ..][0..s_enc.len], s_enc);
    assert(2 + seq_len >= 8 and 2 + seq_len <= 72);
    return out[0 .. 2 + seq_len];
}

fn encode_der_int(val: [32]u8, out: *[35]u8) Error![]const u8 {
    var start: usize = 0;
    while (start < 32 and val[start] == 0) : (start += 1) {}
    if (start == 32) return error.SignatureFailed;
    const mag = val[start..];
    const pad: usize = if (mag[0] & 0x80 != 0) 1 else 0;
    const len = mag.len + pad;
    assert(len >= 1 and len <= 33);
    out[0] = 0x02;
    out[1] = @intCast(len);
    if (pad == 1) out[2] = 0x00;
    @memcpy(out[2 + pad ..][0..mag.len], mag);
    assert(out[2] & 0x80 == 0);
    return out[0 .. 2 + len];
}

/// Standard P2PKH locking script (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`).
pub fn p2pkh_lock(pubkey_hash: [20]u8) [p2pkh_lock_len]u8 {
    var out: [p2pkh_lock_len]u8 = undefined;
    out[0] = Op.dup;
    out[1] = Op.hash160;
    out[2] = 20;
    @memcpy(out[3..23], &pubkey_hash);
    out[23] = Op.equalverify;
    out[24] = Op.checksig;
    assert(out[0] == 0x76 and out[24] == 0xac);
    assert(out.len == p2pkh_lock_len);
    return out;
}

/// Standard P2SH locking script (`OP_HASH160 <20> OP_EQUAL`).
pub fn p2sh_lock(redeem: []const u8) [p2sh_lock_len]u8 {
    assert(redeem.len > 0 and redeem.len <= script.max_element_size);
    const h = secp.hash160(redeem);
    var out: [p2sh_lock_len]u8 = undefined;
    out[0] = Op.hash160;
    out[1] = 20;
    @memcpy(out[2..22], &h);
    out[22] = Op.equal;
    assert(out[0] == 0xa9 and out[22] == 0x87);
    return out;
}

/// Standard bare M-of-N multisig redeem script (`OP_m <pk1>...<pkn> OP_n OP_CHECKMULTISIG`).
pub fn multisig_redeem(
    threshold: u8,
    keys: []const Key,
    out: *[max_redeem_len]u8,
) Error![]const u8 {
    if (keys.len == 0 or keys.len > max_multisig_keys) return error.InvalidMultisig;
    if (threshold == 0 or threshold > keys.len) return error.InvalidMultisig;
    var w: c.Writer = .{ .bytes = out };
    try w.int(u8, Op.one + threshold - 1);
    for (keys) |key| try push_data(&w, &key.pubkey);
    try w.int(u8, Op.one + @as(u8, @intCast(keys.len)) - 1);
    try w.int(u8, Op.checkmultisig);
    const written = w.written();
    assert(written.len == 1 + keys.len * 34 + 2);
    assert(written[written.len - 1] == Op.checkmultisig);
    return written;
}

/// Canonical minimal push-data encoding for classic transparent scripts.
pub fn push_data(w: *c.Writer, data: []const u8) Error!void {
    if (data.len > script.max_element_size) return error.Limit;
    const before = w.pos;
    if (data.len == 0) {
        try w.int(u8, Op.zero);
    } else if (data.len <= 75) {
        try w.int(u8, @intCast(data.len));
        try w.put(data);
    } else if (data.len <= 255) {
        try w.int(u8, Op.pushdata1);
        try w.int(u8, @intCast(data.len));
        try w.put(data);
    } else {
        try w.int(u8, Op.pushdata2);
        try w.int(u16, @intCast(data.len));
        try w.put(data);
    }
    assert(w.pos > before);
    assert(w.pos - before >= data.len + 1);
}

/// Standard P2PKH unlocking script (`<sig> <pubkey>`).
pub fn p2pkh_unlock(
    sig: []const u8,
    pubkey: [33]u8,
    out: *[max_script_sig_len]u8,
) Error![]const u8 {
    if (sig.len < 9 or sig.len > max_sig_len) return error.SignatureFailed;
    var w: c.Writer = .{ .bytes = out };
    try push_data(&w, sig);
    try push_data(&w, &pubkey);
    const written = w.written();
    assert(written.len == 1 + sig.len + 1 + pubkey.len);
    assert(written.len <= max_script_sig_len);
    return written;
}

/// Standard P2SH M-of-N multisig unlocking script (`OP_0 <sig1>...<sigm> <redeem>`).
pub fn p2sh_multisig_unlock(
    sigs: []const []const u8,
    redeem: []const u8,
    out: *[max_script_sig_len]u8,
) Error![]const u8 {
    if (sigs.len == 0 or sigs.len > max_multisig_keys) return error.InvalidMultisig;
    if (redeem.len == 0 or redeem.len > max_redeem_len) return error.InvalidMultisig;
    var w: c.Writer = .{ .bytes = out };
    try w.int(u8, Op.zero);
    for (sigs) |sig| {
        if (sig.len < 9 or sig.len > max_sig_len) return error.SignatureFailed;
        try push_data(&w, sig);
    }
    try push_data(&w, redeem);
    const written = w.written();
    assert(written[0] == Op.zero);
    assert(written.len <= max_script_sig_len);
    return written;
}

pub const Signer = union(enum) {
    p2pkh: *const Key,
    p2sh_multisig: struct { keys: []const *const Key, redeem: []const u8 },
};

pub const InputSpec = struct {
    prev: tx.OutPoint,
    coin: sighash.Coin,
    signer: Signer,
    sequence: u32 = script.sequence_final,
    hash_type: u8 = sighash.all,
    signing_coin_value: ?i64 = null,
};

pub const OutputSpec = struct { value: i64, script: []const u8 };

pub const TxSpec = struct {
    version: u32,
    branch: u32,
    signing_branch: ?u32 = null,
    lock_time: u32 = 0,
    expiry: u32 = 0,
    inputs: []const InputSpec,
    outputs: []const OutputSpec,
};

/// Encodes and signs a transparent v4 (ZIP 243), v5 (ZIP 244), or v6 (ZIP 244/229) tx.
pub fn build_signed_tx(spec: *const TxSpec, out: []u8) Error![]const u8 {
    try validate_spec(spec);
    const n_in = spec.inputs.len;
    const empty_scripts = [_][]const u8{&.{}} ** max_inputs;
    const sign_branch = spec.signing_branch orelse spec.branch;

    // Encode skeleton with sign_branch so v5/v6 Prepared.init matches sign_branch.
    const skel_raw = try encode_tx(spec, sign_branch, empty_scripts[0..n_in], out);
    const skeleton = try tx.Tx.decode(skel_raw);
    var coins: [max_inputs]sighash.Coin = undefined;
    for (spec.inputs, 0..) |inp, i| {
        coins[i] = .{
            .value = inp.signing_coin_value orelse inp.coin.value,
            .script = inp.coin.script,
        };
    }
    const prepared = try sighash.Prepared.init(&skeleton, sign_branch, coins[0..n_in]);
    var script_bufs: [max_inputs][max_script_sig_len]u8 = undefined;
    var scripts: [max_inputs][]const u8 = undefined;
    for (spec.inputs, 0..) |inp, i| {
        const idx: u32 = @intCast(i);
        scripts[i] = try sign_input(
            &prepared,
            &skeleton,
            coins[0..n_in],
            inp,
            idx,
            &script_bufs[i],
        );
    }
    const signed = try encode_tx(spec, spec.branch, scripts[0..n_in], out);
    const check = try tx.Tx.decode(signed);
    assert(check.version == spec.version);
    assert(check.input_count == n_in);
    return signed;
}

fn validate_spec(spec: *const TxSpec) Error!void {
    if (spec.version < 4 or spec.version > 6 or spec.branch == 0) return error.InvalidSpec;
    if (spec.inputs.len == 0 or spec.inputs.len > max_inputs) return error.InvalidSpec;
    if (spec.outputs.len == 0 or spec.outputs.len > max_outputs) return error.InvalidSpec;
    for (spec.outputs) |out| {
        if (out.value < 0 or out.value > c.max_money) return error.Money;
    }
    assert(spec.version >= 4 and spec.version <= 6);
    assert(spec.inputs.len >= 1 and spec.outputs.len >= 1);
}

fn sign_input(
    prepared: *const sighash.Prepared,
    skeleton: *const tx.Tx,
    coins: []const sighash.Coin,
    inp: InputSpec,
    index: u32,
    dst: *[max_script_sig_len]u8,
) Error![]const u8 {
    assert(index < coins.len);
    const code = switch (inp.signer) {
        .p2pkh => inp.coin.script,
        .p2sh_multisig => |m| m.redeem,
    };
    const hash = try prepared.compute(skeleton, coins, .{
        .index = index,
        .script_code = code,
        .hash_type = inp.hash_type,
    });
    const res = switch (inp.signer) {
        .p2pkh => |key| blk: {
            var sig_buf: [max_sig_len]u8 = undefined;
            const sig = try key.sign_der(hash, inp.hash_type, &sig_buf);
            break :blk try p2pkh_unlock(sig, key.pubkey, dst);
        },
        .p2sh_multisig => |m| blk: {
            if (m.keys.len == 0 or m.keys.len > max_multisig_keys) return error.InvalidMultisig;
            var sig_bufs: [max_multisig_keys][max_sig_len]u8 = undefined;
            var sigs: [max_multisig_keys][]const u8 = undefined;
            for (m.keys, 0..) |key, k| {
                sigs[k] = try key.sign_der(hash, inp.hash_type, &sig_bufs[k]);
            }
            break :blk try p2sh_multisig_unlock(sigs[0..m.keys.len], m.redeem, dst);
        },
    };
    assert(res.len > 0 and res.len <= max_script_sig_len);
    return res;
}

fn encode_tx(
    spec: *const TxSpec,
    header_branch: u32,
    scripts: []const []const u8,
    out: []u8,
) Error![]const u8 {
    assert(spec.version >= 4 and spec.version <= 6);
    assert(scripts.len == spec.inputs.len);
    var w: c.Writer = .{ .bytes = out };
    try w.int(u32, 0x8000_0000 | spec.version);
    try w.int(u32, tx.groups[spec.version]);
    if (spec.version >= 5) {
        try w.int(u32, header_branch);
        try w.int(u32, spec.lock_time);
        try w.int(u32, spec.expiry);
    }
    try w.compact(spec.inputs.len);
    for (spec.inputs, scripts) |inp, sig_script| {
        try w.put(&inp.prev.hash);
        try w.int(u32, inp.prev.index);
        try w.compact(sig_script.len);
        try w.put(sig_script);
        try w.int(u32, inp.sequence);
    }
    try w.compact(spec.outputs.len);
    for (spec.outputs) |o| {
        try w.int(i64, o.value);
        try w.compact(o.script.len);
        try w.put(o.script);
    }
    if (spec.version == 4) {
        try w.int(u32, spec.lock_time);
        try w.int(u32, spec.expiry);
        try w.int(i64, 0);
        try w.put(&.{ 0, 0, 0 });
    } else if (spec.version == 5) {
        try w.put(&.{ 0, 0, 0 });
    } else {
        try w.put(&.{ 0, 0, 0, 0 });
    }
    return w.written();
}

pub const FoundOutput = struct { prev: tx.OutPoint, coin: sighash.Coin };

/// Locates the first non-zero transparent coinbase output matching `expected_script`
/// across v4, v6, and NU8 v7 coinbases.
pub fn find_coinbase_output(
    raw_block: []const u8,
    network: rules.Network,
    expected_script: []const u8,
) Error!FoundOutput {
    const parsed = try block.Parsed.parse(raw_block, network);
    var r = try c.Reader.init(parsed.transactions);
    const cb = try block_tx.BlockTx.read(&r);
    const view = cb.standard_tx();
    assert(view.output_count > 0);
    const found = try find_matching_output(
        cb.ids().txid,
        view.output_count,
        view.outputs,
        expected_script,
    );
    assert(found.coin.value > 0);
    return found;
}

/// Locates the first non-zero transparent output matching `expected_script` in a v1..v6 tx.
pub fn find_tx_output(raw_tx: []const u8, expected_script: []const u8) Error!FoundOutput {
    const decoded = try tx.Tx.decode(raw_tx);
    assert(decoded.output_count > 0);
    const found = try find_matching_output(
        digest.ids(&decoded).txid,
        decoded.output_count,
        decoded.outputs,
        expected_script,
    );
    assert(found.coin.value > 0);
    return found;
}

fn find_matching_output(
    txid: c.Hash,
    output_count: u32,
    outputs_bytes: []const u8,
    expected_script: []const u8,
) Error!FoundOutput {
    var r = try c.Reader.init(outputs_bytes);
    for (0..output_count) |idx| {
        const out = try tx.Output.read(&r);
        if (out.value > 0 and std.mem.eql(u8, out.script, expected_script)) {
            assert(std.mem.eql(u8, out.script, expected_script));
            return .{
                .prev = .{ .hash = txid, .index = @intCast(idx) },
                .coin = .{ .value = out.value, .script = expected_script },
            };
        }
    }
    assert(r.left() == 0);
    return error.OutputNotFound;
}

test {
    _ = @import("signed_vectors_test.zig");
}
