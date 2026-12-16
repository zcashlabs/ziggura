//! ZIP 248 / ZIP 280 / ZIP 273 v7 support for NU8 and draft NU9 Ironwood delivery.
//! Zero-copy views over bounded codec.Reader bytes; keeps v7 semantics distinct from v5/v6.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const envelope_mod = @import("envelope.zig");
const bundles_mod = @import("bundles.zig");
const digest_mod = @import("digest.zig");
const rules_mod = @import("rules.zig");

// Finalized NU8 / ZIP 248 / ZIP 280 / ZIP 273 protocol constants.
pub const tx_version = envelope_mod.tx_version;
pub const header_word = envelope_mod.header_word;
pub const version_group_id = envelope_mod.version_group_id;
pub const nu8_branch_id = envelope_mod.nu8_branch_id;
pub const nu9_branch_id = envelope_mod.nu9_branch_id;
pub const max_delivery_len = envelope_mod.max_delivery_len;
pub const Delivery = bundles_mod.Delivery;
pub const delivery_entry_digest = digest_mod.delivery_entry_digest;
pub const ironwood_delivery_digest = digest_mod.ironwood_delivery_digest;
pub const check_registered = rules_mod.check_registered;
pub const nu8_mainnet_activation = envelope_mod.nu8_mainnet_activation;
pub const nu8_testnet_activation = envelope_mod.nu8_testnet_activation;
pub const header_len = envelope_mod.header_len;
pub const max_bundle_id = envelope_mod.max_bundle_id;
pub const max_input_count = envelope_mod.max_input_count;
pub const max_expiry_height = envelope_mod.max_expiry_height;
pub const max_coinbase_data = envelope_mod.max_coinbase_data;
pub const max_pq_input_script = envelope_mod.max_pq_input_script;
pub const pq_format_0 = envelope_mod.pq_format_0;
pub const pq_scheme_bonsai = envelope_mod.pq_scheme_bonsai;
pub const sighash_variant_0 = envelope_mod.sighash_variant_0;
pub const sighash_all = digest_mod.sighash_all;
pub const orchard_flag_mask = envelope_mod.orchard_flag_mask;
pub const ironwood_flag_mask = envelope_mod.ironwood_flag_mask;
pub const halo2_proof_base = envelope_mod.halo2_proof_base;
pub const halo2_proof_per_action = envelope_mod.halo2_proof_per_action;

pub const bundle_transparent = envelope_mod.bundle_transparent;
pub const bundle_coinbase = envelope_mod.bundle_coinbase;
pub const bundle_sapling = envelope_mod.bundle_sapling;
pub const bundle_orchard = envelope_mod.bundle_orchard;
pub const bundle_ironwood = envelope_mod.bundle_ironwood;
pub const bundle_fee = envelope_mod.bundle_fee;
pub const bundle_nsm = envelope_mod.bundle_nsm;
pub const lockbox_deferred = envelope_mod.lockbox_deferred;
pub const lockbox_fdldf = envelope_mod.lockbox_fdldf;

// Core types.
pub const Error = envelope_mod.Error;
pub const Ids = envelope_mod.Ids;
pub const BundleId = envelope_mod.BundleId;
pub const DeltaEntry = envelope_mod.DeltaEntry;
pub const BundleEntry = envelope_mod.BundleEntry;
pub const DeltaIter = envelope_mod.DeltaIter;
pub const BundleIter = envelope_mod.BundleIter;
pub const Envelope = envelope_mod.Envelope;

pub const OutPoint = bundles_mod.OutPoint;
pub const LegacyInput = bundles_mod.LegacyInput;
pub const LegacyOutput = bundles_mod.LegacyOutput;
pub const PqOutput = bundles_mod.PqOutput;
pub const SighashSlice = bundles_mod.SighashSlice;
pub const InputAuth = bundles_mod.InputAuth;
pub const Deltas = bundles_mod.Deltas;
pub const Transparent = bundles_mod.Transparent;
pub const Coinbase = bundles_mod.Coinbase;
pub const Sapling = bundles_mod.Sapling;
pub const Actions = bundles_mod.Actions;
pub const View = bundles_mod.View;

pub const OpaqueDigest = digest_mod.OpaqueDigest;
pub const Components = digest_mod.Components;
pub const LegacySpent = digest_mod.LegacySpent;
pub const PqSpent = digest_mod.PqSpent;
pub const ShieldedPool = digest_mod.ShieldedPool;
pub const ShieldedSigner = digest_mod.ShieldedSigner;
pub const SighashPrefix = digest_mod.SighashPrefix;

// Envelope and transaction decoding.
pub const read_envelope = envelope_mod.read_envelope;
pub const decode_envelope = envelope_mod.decode_envelope;
pub const read_bundle_id = envelope_mod.read_bundle_id;
pub const read = bundles_mod.read;
pub const decode = bundles_mod.decode;
pub const read_sighash_info = bundles_mod.read_sighash_info;
pub const read_legacy_output = bundles_mod.read_legacy_output;
pub const read_input_auth = bundles_mod.read_input_auth;

// Digests and Variant 0 signature hashes.
pub const ids = digest_mod.ids;
pub const ids_with_opaque = digest_mod.ids_with_opaque;
pub const envelope_ids = digest_mod.envelope_ids;
pub const components = digest_mod.components;
pub const components_with_opaque = digest_mod.components_with_opaque;
pub const pq_spent_outputs_digest = digest_mod.pq_spent_outputs_digest;
pub const sighash_prefix = digest_mod.sighash_prefix;
pub const sighash_legacy = digest_mod.sighash_legacy;
pub const sighash_pq = digest_mod.sighash_pq;
pub const sighash_shielded = digest_mod.sighash_shielded;

// Bundle validation and helpers.
pub const nsm_fee_contribution = rules_mod.nsm_fee_contribution;
pub const pq_output_index = rules_mod.pq_output_index;
pub const check_nu8 = rules_mod.check_nu8;
pub const check_block_context = rules_mod.check_block_context;
pub const check_unique_prevouts = rules_mod.check_unique_prevouts;

// Peek whether the next four bytes of a Reader start a v7 transaction without consuming bytes.
pub fn is_v7_prefix(r: *const c.Reader) bool {
    assert(r.pos <= r.bytes.len);
    if (r.left() < 4) return false;
    const word = std.mem.readInt(u32, r.bytes[r.pos..][0..4], .little);
    assert(header_word == 0x8000_0007);
    return word == header_word;
}

test "v7 facade smoke check and reference test suite" {
    _ = @import("transactions_test.zig");
    const minimal_cb = @embedFile("../../testdata/v7/v7-vec-4.bin");
    var reader = try c.Reader.init(minimal_cb);
    try std.testing.expect(is_v7_prefix(&reader));
    const view = try read(&reader);
    try std.testing.expectEqual(@as(u32, 0), reader.left());
    try std.testing.expectEqual(tx_version, view.version);
    try std.testing.expectEqual(nu8_branch_id, view.branch);
    try std.testing.expect(view.is_coinbase());
    try std.testing.expectEqual(@as(u32, 0), view.lock_time);
    try std.testing.expect(!view.has_lock_time);
    try std.testing.expectEqual(@as(i64, 0), view.fee);
    try check_nu8(&view);
    const id = try ids(&view);
    var expected_txid: c.Hash = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_txid,
        "3e3161920559d92d85435638e7b8e86bbe256022678f0dc63c6021fcdf385d08",
    );
    try std.testing.expectEqual(expected_txid, id.txid);
}
