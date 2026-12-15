//! Historical Zcash consensus, subsidy, funding stream, lockbox, and epoch-transition
//! audit vectors across all Mainnet and Testnet network upgrades (Genesis through NU8).
//!
//! Provenance and licenses:
//! - Consensus schedule, target spacing, averaging windows, branch IDs, slow-start subsidy,
//!   Founders Reward, funding streams, lockbox rules, and NSM equations:
//!   Zcash Protocol Specification §3.9, §4.11, §4.14, §4.20.3, §5.3, §7.1, §7.5–§7.10;
//!   ZIP 200, 203, 205, 207, 208, 211, 212, 213, 214, 215, 218, 219, 221, 229, 233, 234,
//!   235, 236, 244, 248, 250–255, 259, 271, 280, 1014, 1015, 1016, 1018, 2008 (MIT License).
//! - Real public Mainnet and Testnet blocks in `src/testdata/main-*.bin`, `test-0.bin`, and
//!   `epoch-*.bin`, plus independent `zcashd z_gettreestate` Sprout/Sapling/Orchard final
//!   roots: public Zcash blockchain data collected in `../zakura/crates/zakura-test/src/vectors/`
//!   (dual-licensed MIT OR Apache-2.0, originally captured via `zcash-cli getblock`).
//! - Mainnet NU6.3 -> NU7 differential recording `fixtures/nu7.zref` (`src/audit/reference.zig`,
//!   loaded at runtime in tests only): public Zcash Mainnet blocks 3,543,291..3,543,691.
//!
//! Integrity discipline:
//! - Every expected value in `mainnet_epochs`, `testnet_epochs`, `subsidy_boundaries`, and
//!   `real_blocks` carries an explicit `Provenance` tag identifying its independent source
//!   (`protocol_spec`, `zip_spec`, `zcashd_fixture`, or `zref_fixture`). Expected values are
//!   never derived by invoking local `ziggura` functions.
//! - Zero heap allocation, zero I/O, zero recursion, zero floats in core; bounded buffers and
//!   explicit fail-closed error sets throughout.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const difficulty = @import("../consensus/root.zig").difficulty;
const headers = @import("../consensus/root.zig").headers;
const history = @import("../consensus/root.zig").history;
const subsidy = @import("../consensus/root.zig").subsidy;
const funding = @import("../consensus/root.zig").funding;
const sprout = @import("../consensus/root.zig").sprout;
const bctv14 = @import("../consensus/root.zig").bctv14;
const groth16 = @import("../consensus/root.zig").groth16;
const sapling_auth = @import("../consensus/root.zig").sapling_auth;
const sapling_recovery = @import("../consensus/root.zig").sapling_recovery;
const sighash = @import("../consensus/root.zig").sighash;
const v7 = @import("../chain/root.zig").v7;

/// Independent source of an expected consensus value or fixture assertion.
pub const Provenance = enum(u8) {
    protocol_spec,
    zip_spec,
    zcashd_fixture,
    zref_fixture,
};

/// Semantics of the 32-byte `hashBlockCommitments` / `hashFinalSaplingRoot` header field.
pub const CommitmentKind = enum(u8) {
    pre_sapling_reserved,
    sapling_root,
    heartwood_history,
    nu5_block_commit,
};

/// Whether a real block's coinbase carries a Sapling shielded output and which ZIP 212 rule
/// applies to its note plaintext lead byte.
pub const ShieldedCoinbase = enum(u8) {
    none,
    before_zip212,
    after_zip212,
};

/// Independent per-epoch schedule specification from Zcash Protocol Spec & ZIPs.
pub const EpochSpec = struct {
    network: rules.Network,
    epoch: rules.Epoch,
    activation_height: u32,
    branch_id: u32,
    target_spacing_s: u32,
    averaging_window: u32,
    min_tx_version: u32,
    max_tx_version: u32,
    history_version: ?history.Version,
    provenance: Provenance,
};

/// Independent subsidy, Founders Reward, funding stream, and lockbox boundary vector.
pub const SubsidyBoundary = struct {
    label: []const u8,
    network: funding.Network,
    height: u32,
    epoch: rules.Epoch,
    expected_subsidy: u64,
    expected_miner: u64,
    expected_founders: u64,
    expected_ecc: u64,
    expected_zf: u64,
    expected_mg: u64,
    expected_deferred_deposit: u64,
    expected_deferred_disbursement: u64,
    expected_stream_era: subsidy.StreamEra,
    provenance: Provenance,
};

/// Real public Zcash block vector with independent expected consensus facts.
pub const RealBlockVector = struct {
    label: []const u8,
    network: rules.Network,
    height: u32,
    epoch: rules.Epoch,
    bytes: []const u8,
    expected_hash_display: ?*const [64]u8,
    expected_subsidy: u64,
    block_fees: u64,
    commitment_kind: CommitmentKind,
    shielded_coinbase: ShieldedCoinbase,
    expected_sprout_root_display: ?*const [64]u8,
    expected_sapling_root_display: ?*const [64]u8,
    expected_orchard_root_display: ?*const [64]u8,
    provenance: Provenance,
};

/// Summary returned by `audit_real_block` after verifying PoW, framing, rules, and coinbase.
pub const AuditSummary = struct {
    height: u32,
    epoch: rules.Epoch,
    header_hash: c.Hash,
    tx_count: u32,
    total_subsidy: u64,
    miner_share: u64,
    founders_reward: u64,
    deferred_delta: i64,
    recovered_sapling_coinbase: u64,
};

/// Transparent output descriptor used by synthetic boundary coinbase builders.
pub const ExtraOutput = struct {
    value: u64,
    script: []const u8,
};

pub const Error = block.Error || headers.Error || funding.Error || sapling_recovery.Error ||
    sprout.Error || bctv14.Error || groth16.Error || sapling_auth.Error || sighash.Error ||
    error{
        InvalidHex,
        HashMismatch,
        EpochMismatch,
        SubsidyMismatch,
        RootMismatch,
        CommitmentMismatch,
        BufferTooSmall,
        UnsupportedFixture,
        MissingJoinSplit,
    };

/// Independent `zcashd` empty Sprout note tree root (display order; Protocol Spec §4.14).
pub const sprout_empty_root_display: [64]u8 =
    "59d2cde5e65c1414c32ba54f0fe4bdb3d67618125286e6a191317917c812c6d7".*;

/// Independent `zcashd` empty Sapling note tree root (display order; Protocol Spec §4.14).
pub const sapling_empty_root_display: [64]u8 =
    "3e49b5f954aa9d3545bc6c37744661eea48d7c34e3000d82b7f0010c30f4c2fb".*;

/// Independent Mainnet activation schedule (Protocol Spec §7.6 + ZIPs 200..259).
pub const mainnet_epochs = [_]EpochSpec{
    .{
        .network = .mainnet,
        .epoch = .sprout,
        .activation_height = 0,
        .branch_id = 0,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 1,
        .max_tx_version = 2,
        .history_version = null,
        .provenance = .protocol_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .overwinter,
        .activation_height = 347_500,
        .branch_id = 0x5ba8_1b19,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 3,
        .max_tx_version = 3,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .sapling,
        .activation_height = 419_200,
        .branch_id = 0x76b8_09bb,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .blossom,
        .activation_height = 653_600,
        .branch_id = 0x2bb4_0e60,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .heartwood,
        .activation_height = 903_000,
        .branch_id = 0xf5b9_230b,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = .v1,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .canopy,
        .activation_height = 1_046_400,
        .branch_id = 0xe9ff_75a6,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = .v1,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu5,
        .activation_height = 1_687_104,
        .branch_id = 0xc2d6_d0b4,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu6,
        .activation_height = 2_726_400,
        .branch_id = 0xc8e7_1055,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu6_1,
        .activation_height = 3_146_400,
        .branch_id = 0x4dec_4df0,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu6_2,
        .activation_height = 3_364_600,
        .branch_id = 0x5437_f330,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu6_3,
        .activation_height = 3_428_143,
        .branch_id = 0x37a5_165b,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 6,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu7,
        .activation_height = 3_543_405,
        .branch_id = 0x7719_0ad9,
        .target_spacing_s = 25,
        .averaging_window = 102,
        .min_tx_version = 5,
        .max_tx_version = 6,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
    .{
        .network = .mainnet,
        .epoch = .nu8,
        .activation_height = 3_685_000,
        .branch_id = 0x42e1_3092,
        .target_spacing_s = 25,
        .averaging_window = 102,
        .min_tx_version = 5,
        .max_tx_version = 7,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
};

/// Independent Testnet activation schedule (Protocol Spec §7.6 + ZIPs 200..280).
pub const testnet_epochs = [_]EpochSpec{
    .{
        .network = .testnet,
        .epoch = .sprout,
        .activation_height = 0,
        .branch_id = 0,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 1,
        .max_tx_version = 2,
        .history_version = null,
        .provenance = .protocol_spec,
    },
    .{
        .network = .testnet,
        .epoch = .overwinter,
        .activation_height = 207_500,
        .branch_id = 0x5ba8_1b19,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 3,
        .max_tx_version = 3,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .sapling,
        .activation_height = 280_000,
        .branch_id = 0x76b8_09bb,
        .target_spacing_s = 150,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .blossom,
        .activation_height = 584_000,
        .branch_id = 0x2bb4_0e60,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = null,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .heartwood,
        .activation_height = 903_800,
        .branch_id = 0xf5b9_230b,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = .v1,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .canopy,
        .activation_height = 1_028_500,
        .branch_id = 0xe9ff_75a6,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 4,
        .history_version = .v1,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu5,
        .activation_height = 1_842_420,
        .branch_id = 0xc2d6_d0b4,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu6,
        .activation_height = 2_976_000,
        .branch_id = 0xc8e7_1055,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu6_1,
        .activation_height = 3_536_500,
        .branch_id = 0x4dec_4df0,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu6_2,
        .activation_height = 4_052_000,
        .branch_id = 0x5437_f330,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 5,
        .history_version = .v2,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu6_3,
        .activation_height = 4_134_000,
        .branch_id = 0x37a5_165b,
        .target_spacing_s = 75,
        .averaging_window = 17,
        .min_tx_version = 4,
        .max_tx_version = 6,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu7,
        .activation_height = 4_465_026,
        .branch_id = 0x7719_0ad9,
        .target_spacing_s = 25,
        .averaging_window = 102,
        .min_tx_version = 5,
        .max_tx_version = 6,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
    .{
        .network = .testnet,
        .epoch = .nu8,
        .activation_height = 4_726_000,
        .branch_id = 0x42e1_3092,
        .target_spacing_s = 25,
        .averaging_window = 102,
        .min_tx_version = 5,
        .max_tx_version = 7,
        .history_version = .v3,
        .provenance = .zip_spec,
    },
};

/// Independent subsidy, Founders Reward, funding stream, and lockbox boundary table
/// (Protocol Spec §7.8–§7.10, ZIP 207, 208, 214, 218, 271, 1014–1016).
pub const subsidy_boundaries = [_]SubsidyBoundary{
    // Mainnet slow start (§7.8: SlowStartRate = 62,500 zat, SlowStartShift = 10,000).
    .{
        .label = "main-0-genesis",
        .network = .mainnet,
        .height = 0,
        .epoch = .sprout,
        .expected_subsidy = 0,
        .expected_miner = 0,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    .{
        .label = "main-1-slow-start",
        .network = .mainnet,
        .height = 1,
        .epoch = .sprout,
        .expected_subsidy = 62_500,
        .expected_miner = 50_000,
        .expected_founders = 12_500,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    .{
        .label = "main-9999-pre-shift",
        .network = .mainnet,
        .height = 9_999,
        .epoch = .sprout,
        .expected_subsidy = 624_937_500,
        .expected_miner = 499_950_000,
        .expected_founders = 124_987_500,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    .{
        .label = "main-10000-shift-skip",
        .network = .mainnet,
        .height = 10_000,
        .epoch = .sprout,
        .expected_subsidy = 625_062_500,
        .expected_miner = 500_050_000,
        .expected_founders = 125_012_500,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    .{
        .label = "main-19999-last-slow-start",
        .network = .mainnet,
        .height = 19_999,
        .epoch = .sprout,
        .expected_subsidy = 1_250_000_000,
        .expected_miner = 1_000_000_000,
        .expected_founders = 250_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    // Mainnet Blossom spacing halving (ZIP 208).
    .{
        .label = "main-653599-pre-blossom",
        .network = .mainnet,
        .height = 653_599,
        .epoch = .sapling,
        .expected_subsidy = 1_250_000_000,
        .expected_miner = 1_000_000_000,
        .expected_founders = 250_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-653600-blossom",
        .network = .mainnet,
        .height = 653_600,
        .epoch = .blossom,
        .expected_subsidy = 625_000_000,
        .expected_miner = 500_000_000,
        .expected_founders = 125_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    // Mainnet Canopy + 1st halving (ZIP 1014 / ZIP 214 Rev 0: 7% ECC, 5% ZF, 8% MG).
    .{
        .label = "main-1046399-last-fr",
        .network = .mainnet,
        .height = 1_046_399,
        .epoch = .heartwood,
        .expected_subsidy = 625_000_000,
        .expected_miner = 500_000_000,
        .expected_founders = 125_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-1046400-canopy-halving1",
        .network = .mainnet,
        .height = 1_046_400,
        .epoch = .canopy,
        .expected_subsidy = 312_500_000,
        .expected_miner = 250_000_000,
        .expected_founders = 0,
        .expected_ecc = 21_875_000,
        .expected_zf = 15_625_000,
        .expected_mg = 25_000_000,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .zip214_rev0,
        .provenance = .zip_spec,
    },
    // Mainnet NU6 + 2nd halving (ZIP 1015: 8% FPF/MG, 12% Deferred Lockbox).
    .{
        .label = "main-2726399-last-rev0",
        .network = .mainnet,
        .height = 2_726_399,
        .epoch = .nu5,
        .expected_subsidy = 312_500_000,
        .expected_miner = 250_000_000,
        .expected_founders = 0,
        .expected_ecc = 21_875_000,
        .expected_zf = 15_625_000,
        .expected_mg = 25_000_000,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .zip214_rev0,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-2726400-nu6-halving2",
        .network = .mainnet,
        .height = 2_726_400,
        .epoch = .nu6,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_zip1015,
        .provenance = .zip_spec,
    },
    // Mainnet NU6.1 one-time 78,750 ZEC lockbox disbursement (ZIP 271 + ZIP 1016).
    .{
        .label = "main-3146400-nu6-1-disbursement",
        .network = .mainnet,
        .height = 3_146_400,
        .epoch = .nu6_1,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 7_875_000_000_000,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-3146401-post-disbursement",
        .network = .mainnet,
        .height = 3_146_401,
        .epoch = .nu6_1,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    // Mainnet NU6.3 -> NU7 spacing/subsidy 1/3 reduction & moved 3rd halving (ZIP 218).
    .{
        .label = "main-3543404-last-nu6-3",
        .network = .mainnet,
        .height = 3_543_404,
        .epoch = .nu6_3,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-3543405-nu7-activation",
        .network = .mainnet,
        .height = 3_543_405,
        .epoch = .nu7,
        .expected_subsidy = 52_083_333,
        .expected_miner = 41_666_668,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 4_166_666,
        .expected_deferred_deposit = 6_249_999,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-3685000-nu8-activation",
        .network = .mainnet,
        .height = 3_685_000,
        .epoch = .nu8,
        .expected_subsidy = 52_083_333,
        .expected_miner = 41_666_668,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 4_166_666,
        .expected_deferred_deposit = 6_249_999,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-6132389-pre-halving3",
        .network = .mainnet,
        .height = 6_132_389,
        .epoch = .nu8,
        .expected_subsidy = 52_083_333,
        .expected_miner = 41_666_668,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 4_166_666,
        .expected_deferred_deposit = 6_249_999,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "main-6132390-nu8-halving3",
        .network = .mainnet,
        .height = 6_132_390,
        .epoch = .nu8,
        .expected_subsidy = 26_041_666,
        .expected_miner = 26_041_666,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    // Testnet slow start, Blossom, decoupled Canopy vs 1st halving, gaps, NU6/NU6.1/NU7/NU8.
    .{
        .label = "test-0-genesis",
        .network = .testnet,
        .height = 0,
        .epoch = .sprout,
        .expected_subsidy = 0,
        .expected_miner = 0,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .protocol_spec,
    },
    .{
        .label = "test-583999-pre-blossom",
        .network = .testnet,
        .height = 583_999,
        .epoch = .sapling,
        .expected_subsidy = 1_250_000_000,
        .expected_miner = 1_000_000_000,
        .expected_founders = 250_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-584000-blossom",
        .network = .testnet,
        .height = 584_000,
        .epoch = .blossom,
        .expected_subsidy = 625_000_000,
        .expected_miner = 500_000_000,
        .expected_founders = 125_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    // Testnet Canopy activates at 1,028,500 BEFORE 1st halving at 1,116,000 (ZIP 214).
    .{
        .label = "test-1028499-last-fr",
        .network = .testnet,
        .height = 1_028_499,
        .epoch = .heartwood,
        .expected_subsidy = 625_000_000,
        .expected_miner = 500_000_000,
        .expected_founders = 125_000_000,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-1028500-canopy-pre-halving",
        .network = .testnet,
        .height = 1_028_500,
        .epoch = .canopy,
        .expected_subsidy = 625_000_000,
        .expected_miner = 500_000_000,
        .expected_founders = 0,
        .expected_ecc = 43_750_000,
        .expected_zf = 31_250_000,
        .expected_mg = 50_000_000,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .zip214_rev0,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-1116000-halving1",
        .network = .testnet,
        .height = 1_116_000,
        .epoch = .canopy,
        .expected_subsidy = 312_500_000,
        .expected_miner = 250_000_000,
        .expected_founders = 0,
        .expected_ecc = 21_875_000,
        .expected_zf = 15_625_000,
        .expected_mg = 25_000_000,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .zip214_rev0,
        .provenance = .zip_spec,
    },
    // Testnet Rev 0 ends at 2nd halving (2,796,000), leaving a streamless gap until NU6.
    .{
        .label = "test-2796000-halving2-gap",
        .network = .testnet,
        .height = 2_796_000,
        .epoch = .nu5,
        .expected_subsidy = 156_250_000,
        .expected_miner = 156_250_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-2976000-nu6-streams-resume",
        .network = .testnet,
        .height = 2_976_000,
        .epoch = .nu6,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_zip1015,
        .provenance = .zip_spec,
    },
    // Testnet NU6 streams expire after 420,000 blocks (3,396,000), gap until NU6.1 (3,536,500).
    .{
        .label = "test-3396000-post-nu6-gap",
        .network = .testnet,
        .height = 3_396_000,
        .epoch = .nu6,
        .expected_subsidy = 156_250_000,
        .expected_miner = 156_250_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-3536500-nu6-1-disbursement",
        .network = .testnet,
        .height = 3_536_500,
        .epoch = .nu6_1,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 7_875_000_000_000,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-4465025-last-nu6-3",
        .network = .testnet,
        .height = 4_465_025,
        .epoch = .nu6_3,
        .expected_subsidy = 156_250_000,
        .expected_miner = 125_000_000,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 12_500_000,
        .expected_deferred_deposit = 18_750_000,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-4465026-nu7-activation",
        .network = .testnet,
        .height = 4_465_026,
        .epoch = .nu7,
        .expected_subsidy = 52_083_333,
        .expected_miner = 41_666_668,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 4_166_666,
        .expected_deferred_deposit = 6_249_999,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .nu6_1_zip1016,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-4497948-nu7-halving3",
        .network = .testnet,
        .height = 4_497_948,
        .epoch = .nu7,
        .expected_subsidy = 26_041_666,
        .expected_miner = 26_041_666,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
    .{
        .label = "test-4726000-nu8-activation",
        .network = .testnet,
        .height = 4_726_000,
        .epoch = .nu8,
        .expected_subsidy = 26_041_666,
        .expected_miner = 26_041_666,
        .expected_founders = 0,
        .expected_ecc = 0,
        .expected_zf = 0,
        .expected_mg = 0,
        .expected_deferred_deposit = 0,
        .expected_deferred_disbursement = 0,
        .expected_stream_era = .none,
        .provenance = .zip_spec,
    },
};

/// Real public Zcash Mainnet and Testnet blocks spanning Genesis through NU7.
/// Hashes and note-tree roots are independent `zcashd` / `zakura-test` fixtures (MIT/Apache-2.0).
pub const real_blocks = [_]RealBlockVector{
    // --- Mainnet historical blocks ---
    .{
        .label = "main-0-genesis",
        .network = .mainnet,
        .height = 0,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/mainnet/main-0.bin"),
        .expected_hash_display = "00040fe8ec8471911baa1db1266ea15d" ++
            "d06b4a8a5c453883c000b031973dce08",
        .expected_subsidy = 0,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = &sprout_empty_root_display,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-1-slow-start",
        .network = .mainnet,
        .height = 1,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/mainnet/main-1.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 62_500,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-10-slow-start",
        .network = .mainnet,
        .height = 10,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/mainnet/main-10.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 625_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-202-bip34-sign-pad",
        .network = .mainnet,
        .height = 202,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/mainnet/epoch-main-202.bin"),
        .expected_hash_display = "0000178e7e991f6f4c787cab18325c6a" ++
            "9a2933cffd4d2d65f7e615dc79ecd46d",
        .expected_subsidy = 12_625_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-396-first-joinsplit",
        .network = .mainnet,
        .height = 396,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/mainnet/epoch-main-396.bin"),
        .expected_hash_display = "000000e869e3a0fa79858a51b4b1d09a" ++
            "6480dcdb37bae63653fcb11a718abf3f",
        .expected_subsidy = 24_750_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = "6a5710d1ca7d079baf1ce6ed1ea1b075" ++
            "6e219e9f3ebb9c0ec5b8ca1ff81c8f06",
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-347500-overwinter",
        .network = .mainnet,
        .height = 347_500,
        .epoch = .overwinter,
        .bytes = @embedFile("../testdata/mainnet/main-347500.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-419200-sapling",
        .network = .mainnet,
        .height = 419_200,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/mainnet/main-419200.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = &sapling_empty_root_display,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-434873-hdr-v0x20000000",
        .network = .mainnet,
        .height = 434_873,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/epochs/mainnet/epoch-main-434873.bin"),
        .expected_hash_display = "00000000020081c4c720666cce3a674f" ++
            "355c562db7021be19fbaea4d1ffc1e82",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 109_741,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "56e33199bc41d146cb24d24a65db3510" ++
            "1248a1d12fff33affef56f90081a9517",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-653600-blossom",
        .network = .mainnet,
        .height = 653_600,
        .epoch = .blossom,
        .bytes = @embedFile("../testdata/epochs/mainnet/epoch-main-653600.bin"),
        .expected_hash_display = "00000000020bebb33c1b34b67a982a32" ++
            "8ab212a206dacbe561a7cc94aab3e9bb",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "3d532d101b9171769423a9f45a65b631" ++
            "2e28e7aa92b627cb81810f7a6fe21c6a",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-902999-pre-heartwood",
        .network = .mainnet,
        .height = 902_999,
        .epoch = .blossom,
        .bytes = @embedFile("../testdata/mainnet/main-902999.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "49df1a6e62458b0226b9d6c0c28fb7e9" ++
            "4d9ca840582878b10d0117fd028b4e91",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-949496-shielded-cb",
        .network = .mainnet,
        .height = 949_496,
        .epoch = .heartwood,
        .bytes = @embedFile("../testdata/epochs/mainnet/epoch-main-949496.bin"),
        .expected_hash_display = "00000000007789e77350e49331122e6c" ++
            "585a4ed34f6c268881ea94d9dc972347",
        .expected_subsidy = 625_000_000,
        .block_fees = 18_759,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .before_zip212,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "4db238913a86284f5bddb9bcfe76f96a" ++
            "46d097ec681aad1da846cc276bfa7263",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-1046400-canopy",
        .network = .mainnet,
        .height = 1_046_400,
        .epoch = .canopy,
        .bytes = @embedFile("../testdata/mainnet/main-1046400.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 312_500_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "0f12c92f737e84142792bddc82e36481" ++
            "de4a7679d5778a27389793933c8742e1",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-1687106-nu5",
        .network = .mainnet,
        .height = 1_687_106,
        .epoch = .nu5,
        .bytes = @embedFile("../testdata/mainnet/main-1687106.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 312_500_000,
        .block_fees = 4_000,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-1687108-nu5",
        .network = .mainnet,
        .height = 1_687_108,
        .epoch = .nu5,
        .bytes = @embedFile("../testdata/mainnet/main-1687108.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 312_500_000,
        .block_fees = 21_876,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-1687121-nu5",
        .network = .mainnet,
        .height = 1_687_121,
        .epoch = .nu5,
        .bytes = @embedFile("../testdata/mainnet/main-1687121.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 312_500_000,
        .block_fees = 1_007_800,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "main-3543338-nu6-3",
        .network = .mainnet,
        .height = 3_543_338,
        .epoch = .nu6_3,
        .bytes = @embedFile("../testdata/mainnet/main-3543338.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 156_250_000,
        .block_fees = 761_662,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zref_fixture,
    },
    .{
        .label = "main-3543405-nu7-activation",
        .network = .mainnet,
        .height = 3_543_405,
        .epoch = .nu7,
        .bytes = @embedFile("../testdata/mainnet/main-3543405.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 52_083_333,
        .block_fees = 300_000,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zref_fixture,
    },
    .{
        .label = "main-3543406-nu7",
        .network = .mainnet,
        .height = 3_543_406,
        .epoch = .nu7,
        .bytes = @embedFile("../testdata/mainnet/main-3543406.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 52_083_333,
        .block_fees = 0,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zref_fixture,
    },
    .{
        .label = "main-3543691-nu7",
        .network = .mainnet,
        .height = 3_543_691,
        .epoch = .nu7,
        .bytes = @embedFile("../testdata/mainnet/main-3543691.bin"),
        .expected_hash_display = null,
        .expected_subsidy = 52_083_333,
        .block_fees = 29_000,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zref_fixture,
    },
    // --- Public Testnet historical blocks (Genesis through NU5) ---
    .{
        .label = "test-0-genesis",
        .network = .testnet,
        .height = 0,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/testnet/test-0.bin"),
        .expected_hash_display = "05a60a92d99d85997cce3b87616c089f" ++
            "6124d7342af37106edc76126334a2c38",
        .expected_subsidy = 0,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = &sprout_empty_root_display,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1-slow-start",
        .network = .testnet,
        .height = 1,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1.bin"),
        .expected_hash_display = "025579869bcf52a989337342f5f57a84" ++
            "f3a28b968f7d6a8307902b065a668d23",
        .expected_subsidy = 62_500,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-5-slow-start",
        .network = .testnet,
        .height = 5,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-5.bin"),
        .expected_hash_display = "00666e008318e8e44108bb318b23b549" ++
            "417aba1f0f835c4a2569ea4a05ae2f1e",
        .expected_subsidy = 312_500,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-2259-first-joinsplit",
        .network = .testnet,
        .height = 2_259,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-2259.bin"),
        .expected_hash_display = "00002b2342c69ff269e4f9b016842479" ++
            "9e223b597b26ed9c9fa5d3faedb88d17",
        .expected_subsidy = 141_187_500,
        .block_fees = 10_000,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = "2985231c8b3fb5624299fd7289c33667" ++
            "b0270a3fcde420c9047a6bad41f07733",
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-207499-pre-overwinter",
        .network = .testnet,
        .height = 207_499,
        .epoch = .sprout,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-207499.bin"),
        .expected_hash_display = "000122a32179a95c7fbea428e7f324b0" ++
            "5800a809161b63d5eeee40bd34658ef9",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-207500-overwinter",
        .network = .testnet,
        .height = 207_500,
        .epoch = .overwinter,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-207500.bin"),
        .expected_hash_display = "0000257c4331b098045023fcfbfa2474" ++
            "681f4564ab483f84e4e1ad078e4acf44",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 615,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-279999-pre-sapling",
        .network = .testnet,
        .height = 279_999,
        .epoch = .overwinter,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-279999.bin"),
        .expected_hash_display = "0010b4e61d54d6e353e23b4524ca9224" ++
            "ce0181c463ef9c68d86b842e16891640",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .pre_sapling_reserved,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = null,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-280000-sapling",
        .network = .testnet,
        .height = 280_000,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-280000.bin"),
        .expected_hash_display = "000420e7fcc3a49d729479fb0b560dd7" ++
            "b8617b178a08e9e389620a9d1dd6361a",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = &sapling_empty_root_display,
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-299187-pre-min-diff",
        .network = .testnet,
        .height = 299_187,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-299187.bin"),
        .expected_hash_display = "000001198d61f47868170a4aca6a10e7" ++
            "a1bfc80e316b9caa2cbaa12e3a8bf14f",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "6815df99f9f7ec9486a0b3a4e992ff93" ++
            "48dba7101c2ac91be41ceab392aa5521",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-299188-zip205-min-diff",
        .network = .testnet,
        .height = 299_188,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-299188.bin"),
        .expected_hash_display = "00ed878caf43a083e012e2f663ee6fac" ++
            "5365634daa77103f9c91a3ae3aba38c3",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "6815df99f9f7ec9486a0b3a4e992ff93" ++
            "48dba7101c2ac91be41ceab392aa5521",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-583999-pre-blossom",
        .network = .testnet,
        .height = 583_999,
        .epoch = .sapling,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-583999.bin"),
        .expected_hash_display = "005af289dd98d61e7152c3b29f2d59d3" ++
            "7fdc0ed3b83823f88e69fe093bd24773",
        .expected_subsidy = 1_250_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "13746c0c426cdddd05f85d86231f8bc6" ++
            "47f5b024277c606c309ef707d85fd652",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-584000-blossom",
        .network = .testnet,
        .height = 584_000,
        .epoch = .blossom,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-584000.bin"),
        .expected_hash_display = "00367515ef2e781b8c9358b443b63295" ++
            "72599edd02c59e8af67db9785122f298",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "13746c0c426cdddd05f85d86231f8bc6" ++
            "47f5b024277c606c309ef707d85fd652",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-903799-pre-heartwood",
        .network = .testnet,
        .height = 903_799,
        .epoch = .blossom,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-903799.bin"),
        .expected_hash_display = "001296b0b05b3818f58d87bc6b24fe7a" ++
            "247771c9fd59c656a49163e94d7ec1fb",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .sapling_root,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "626444395cd5963d3dba2652ee5bd73e" ++
            "f57555cca4d9f0d52e887a3bf44488e2",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-903800-heartwood",
        .network = .testnet,
        .height = 903_800,
        .epoch = .heartwood,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-903800.bin"),
        .expected_hash_display = "05688d8a0e9ff7c04f6f05e6d695dc5a" ++
            "b43b9c4803342d77ae360b2b27d2468e",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "626444395cd5963d3dba2652ee5bd73e" ++
            "f57555cca4d9f0d52e887a3bf44488e2",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-914678-shielded-cb-v1",
        .network = .testnet,
        .height = 914_678,
        .epoch = .heartwood,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-914678.bin"),
        .expected_hash_display = "000657c1c10c47dc64f50ed9c6559fa1" ++
            "852083ca964536d4b98d01352d9f7d28",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .before_zip212,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "0ba286a3fb00d8a63b6ea52064bcc58f" ++
            "fb859aaa881745157d9a67d20afd7a8d",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1028499-pre-canopy",
        .network = .testnet,
        .height = 1_028_499,
        .epoch = .heartwood,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1028499.bin"),
        .expected_hash_display = "002fd5c770a4e34b871d27416a4701ee" ++
            "a4ebe96c728d8a3ad7e0e94048a2a680",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "580adc0253cd0545250039267b7b4944" ++
            "5ca0550df735920b7466bba1a64f7cf7",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1028500-canopy",
        .network = .testnet,
        .height = 1_028_500,
        .epoch = .canopy,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1028500.bin"),
        .expected_hash_display = "01a4d7c6aada30c87762c1bf33fff5df" ++
            "7266b1fd7616bfdb5227fa59bd79e7a2",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "580adc0253cd0545250039267b7b4944" ++
            "5ca0550df735920b7466bba1a64f7cf7",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1101629-shielded-cb-zip212",
        .network = .testnet,
        .height = 1_101_629,
        .epoch = .canopy,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1101629.bin"),
        .expected_hash_display = "0000622ba5c90b11ba093ab894d62de6" ++
            "177f8c99f57394446dc5b408012d32f0",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .after_zip212,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "14c7c827cd05c73c052c2a9faa6d7fc7" ++
            "b45ec2e386d8894eb65c420175c43745",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1115999-pre-halving1",
        .network = .testnet,
        .height = 1_115_999,
        .epoch = .canopy,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1115999.bin"),
        .expected_hash_display = "00003cd208c5eb8d29d1b510dcc6c701" ++
            "f8cc006a191a50e03d9cba5bdeff7f8f",
        .expected_subsidy = 625_000_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "14b41a6dd7cd3c113d98f72543c4f57f" ++
            "f4e444bd5995366e0da420169c861f37",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1116000-halving1",
        .network = .testnet,
        .height = 1_116_000,
        .epoch = .canopy,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1116000.bin"),
        .expected_hash_display = "000004ab91cb6ced0189e34febb28706" ++
            "c55c1dd9599eed0c5de421b576573495",
        .expected_subsidy = 312_500_000,
        .block_fees = 0,
        .commitment_kind = .heartwood_history,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "14b41a6dd7cd3c113d98f72543c4f57f" ++
            "f4e444bd5995366e0da420169c861f37",
        .expected_orchard_root_display = null,
        .provenance = .zcashd_fixture,
    },
    .{
        .label = "test-1842421-nu5",
        .network = .testnet,
        .height = 1_842_421,
        .epoch = .nu5,
        .bytes = @embedFile("../testdata/epochs/testnet/epoch-test-1842421.bin"),
        .expected_hash_display = "06d4a68dbd21f273e0dc1cb0f4cca962" ++
            "5f3ba0097e5b561831464fcc03c76a5e",
        .expected_subsidy = 312_500_000,
        .block_fees = 0,
        .commitment_kind = .nu5_block_commit,
        .shielded_coinbase = .none,
        .expected_sprout_root_display = null,
        .expected_sapling_root_display = "5cad695f17ae06cc165e01938fe95cac" ++
            "3ea0fbd236dc9c806f3411e0929309a6",
        .expected_orchard_root_display = "28dfaa94b74670863beb1088ee3d97b3" ++
            "8960c6c297c9dcf3d57d5a9259616523",
        .provenance = .zcashd_fixture,
    },
};

comptime {
    assert(mainnet_epochs.len == 13);
    assert(testnet_epochs.len == 13);
    assert(subsidy_boundaries.len == 32);
    assert(real_blocks.len == 40);
}

/// Converts a 64-character display-order (big-endian) hex hash from `zcashd` / `zakura-test`
/// into internal Zcash little-endian 32-byte order.
pub fn parse_display_hash(hex: *const [64]u8) Error!c.Hash {
    var display: c.Hash = undefined;
    _ = std.fmt.hexToBytes(&display, hex) catch return error.InvalidHex;
    var internal: c.Hash = undefined;
    for (0..32) |i| {
        internal[i] = display[31 - i];
    }
    assert(internal[0] == display[31]);
    assert(internal[31] == display[0]);
    return internal;
}

/// Converts `rules.Network` to `funding.Network`.
pub fn funding_network(network: rules.Network) funding.Network {
    const out: funding.Network = switch (network) {
        .mainnet => .mainnet,
        .testnet => .testnet,
        .regtest => .regtest,
    };
    assert(@intFromEnum(out) == @intFromEnum(network));
    assert(out == .mainnet or out == .testnet or out == .regtest);
    return out;
}

/// Converts `rules.Network` to `difficulty.Network`.
pub fn difficulty_network(network: rules.Network) difficulty.Network {
    const out: difficulty.Network = switch (network) {
        .mainnet => .mainnet,
        .testnet => .testnet,
        .regtest => .regtest,
    };
    assert(@intFromEnum(out) == @intFromEnum(network));
    assert(out == .mainnet or out == .testnet or out == .regtest);
    return out;
}

fn check_real_header_commitment(v: *const RealBlockVector, header: *const block.Header) Error!void {
    assert(v.height <= subsidy.max_height);
    assert(header.raw.len >= 140);
    switch (v.commitment_kind) {
        .pre_sapling_reserved => {},
        .sapling_root => {
            if (v.expected_sapling_root_display) |root_hex| {
                const expected_root = try parse_display_hash(root_hex);
                if (!std.mem.eql(u8, &header.commitment, &expected_root)) {
                    return error.CommitmentMismatch;
                }
            }
        },
        .heartwood_history => {
            // Heartwood activation block commits to all-zero previous MMR root (ZIP 221).
            const p = subsidy.params(funding_network(v.network));
            if (v.height == p.heartwood and !std.mem.eql(u8, &header.commitment, &c.zero)) {
                return error.CommitmentMismatch;
            }
        },
        .nu5_block_commit => {},
    }
}

/// Audits one real public Zcash block directly through `block.Parsed`, `headers.check_pow`,
/// `Parsed.inspect`, `funding.validate_coinbase`, header commitment rules, and ZIP 212/213
/// Sapling coinbase recovery.
pub fn audit_real_block(v: *const RealBlockVector) Error!AuditSummary {
    assert(v.bytes.len > 140);
    assert(v.bytes.len <= c.max_block);

    const parsed = try block.Parsed.parse(v.bytes, v.network);
    if (v.expected_hash_display) |hex| {
        const expected = try parse_display_hash(hex);
        if (!std.mem.eql(u8, &parsed.header.hash, &expected)) return error.HashMismatch;
    }

    const work = try headers.check_pow(v.network, &parsed.header);
    assert(work > 0);

    const active = rules.epoch(v.network, v.height);
    if (active != v.epoch) return error.EpochMismatch;

    const report = try parsed.inspect(.{ .network = v.network, .height = v.height });
    assert(report.inputs > 0 or report.v7_tx > 0);

    var reader = try c.Reader.init(parsed.transactions);
    const coinbase = try tx.Tx.read(&reader);
    if (!coinbase.is_coinbase()) return error.NotCoinbase;

    const fnet = funding_network(v.network);
    const parent_reserve: ?funding.ReserveState = if (active.at_least(.nu7))
        funding.ReserveState.seed(fnet)
    else
        null;
    const cb = try funding.validate_coinbase(
        fnet,
        v.height,
        &coinbase,
        v.block_fees,
        parent_reserve,
    );
    if (cb.split.total_subsidy != v.expected_subsidy) return error.SubsidyMismatch;

    try check_real_header_commitment(v, &parsed.header);

    var recovered: u64 = 0;
    if (v.shielded_coinbase != .none) {
        const rule: sapling_recovery.Rule = if (v.shielded_coinbase == .after_zip212)
            .after_zip212
        else
            .before_zip212;
        recovered = try sapling_recovery.verify(&coinbase, rule);
        assert(recovered > 0);
    }

    return .{
        .height = v.height,
        .epoch = active,
        .header_hash = parsed.header.hash,
        .tx_count = parsed.count,
        .total_subsidy = cb.split.total_subsidy,
        .miner_share = cb.split.miner,
        .founders_reward = cb.split.founders_reward,
        .deferred_delta = cb.split.deferred_delta,
        .recovered_sapling_coinbase = recovered,
    };
}

/// Verifies a real historical Sprout block containing V2 BCTV14 JoinSplits:
/// checks PoW, block rules, JoinSplit Ed25519 signature, full BN254 BCTV14 proof, and
/// exact final Sprout note commitment tree root against an independent `zcashd` root.
pub fn audit_sprout_block(
    bytes: []const u8,
    network: rules.Network,
    height: u32,
    expected_root_display: *const [64]u8,
    bctv_keys: *const bctv14.Keys,
) Error!c.Hash {
    assert(bctv_keys.initialized);
    assert(bytes.len > 140 and bytes.len <= c.max_block);

    const parsed = try block.Parsed.parse(bytes, network);
    _ = try headers.check_pow(network, &parsed.header);
    const active = rules.epoch(network, height);
    _ = try parsed.inspect(.{ .network = network, .height = height });

    var tree = sprout.Tree.init();
    var reader = try c.Reader.init(parsed.transactions);
    var js_found: u32 = 0;

    for (0..parsed.count) |i| {
        const t = try tx.Tx.read(&reader);
        if (i == 0 or t.joinsplits.len == 0) continue;
        const bundle = (try sprout.Bundle.from_tx(&t)) orelse return error.MalformedBundle;
        _ = try bundle.summarize(active);
        try sprout.verify_signature(&t, active);
        try bctv14.verify_sprout(bctv_keys, &t);

        for (0..bundle.count) |j| {
            const js = try bundle.get(@intCast(j));
            if (!std.mem.eql(u8, &js.anchor, &tree.root())) return error.RootMismatch;
            try tree.append(js.commitments[0]);
            try tree.append(js.commitments[1]);
            js_found += 1;
        }
    }
    if (js_found == 0) return error.MissingJoinSplit;

    const final_root = tree.root();
    const expected_root = try parse_display_hash(expected_root_display);
    if (!std.mem.eql(u8, &final_root, &expected_root)) return error.RootMismatch;
    return final_root;
}

/// Cryptographically verifies a real block's shielded Sapling coinbase: Groth16 output proofs,
/// RedJubjub binding signature over the consensus sighash, and ZIP 212/213 zero-OVK recovery.
pub fn audit_shielded_coinbase_crypto(
    bytes: []const u8,
    network: rules.Network,
    height: u32,
    rule: sapling_recovery.Rule,
    groth_keys: *const groth16.Keys,
) Error!u64 {
    assert(groth_keys.initialized);
    assert(bytes.len > 140 and bytes.len <= c.max_block);

    const parsed = try block.Parsed.parse(bytes, network);
    const active = rules.epoch(network, height);
    var reader = try c.Reader.init(parsed.transactions);
    const coinbase = try tx.Tx.read(&reader);
    if (!coinbase.is_coinbase()) return error.NotCoinbase;

    const prepared = try sighash.Prepared.init(&coinbase, active.branch(), &.{});
    const hash = try prepared.compute(&coinbase, &.{}, null);
    try sapling_auth.verify(&coinbase, hash);
    try groth16.verify_sapling(groth_keys, &coinbase);
    const recovered = try sapling_recovery.verify(&coinbase, rule);
    assert(recovered > 0);
    return recovered;
}

fn write_coinbase_prefix(w: *c.Writer, height: u32) c.Error!void {
    var height_buf: [6]u8 = undefined;
    const hbytes = rules.height_script(height, &height_buf);
    const pad_len: usize = if (hbytes.len < 2) 2 - hbytes.len else 0;
    assert(hbytes.len + pad_len >= 2);
    assert(hbytes.len + pad_len <= 100);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(hbytes.len + pad_len);
    try w.put(hbytes);
    for (0..pad_len) |_| try w.int(u8, 0);
    try w.int(u32, 0xffff_ffff);
}

fn write_output(w: *c.Writer, value: u64, script: []const u8) c.Error!void {
    assert(value <= subsidy.max_money);
    assert(script.len <= 10_000);
    try w.int(u64, value);
    try w.compact(script.len);
    try w.put(script);
}

/// Builds a synthetic transparent coinbase transaction for any historical or modern epoch
/// (`v1..v6`) paying the miner plus all required Founders Reward / funding stream / NU6.1
/// lockbox disbursement outputs. Used to test activation boundaries without public fixtures.
pub fn build_coinbase_tx(
    network: funding.Network,
    height: u32,
    version: u32,
    branch_id: u32,
    expiry: u32,
    block_fees: u64,
    parent_reserve: ?funding.ReserveState,
    include_disbursement: bool,
    out: []u8,
) Error![]const u8 {
    assert(version >= 1 and version <= 6);
    assert(height <= subsidy.max_height);

    const split_val = try subsidy.split(network, height, parent_reserve);
    const fee_val = try subsidy.fee_split(network, height, block_fees);
    const req = try funding.required_payments(network, height, parent_reserve);
    const req_slice = req.slice();

    var out_count: u32 = 1;
    for (req_slice) |payment| {
        if (payment.receiver == .lockbox_disbursement and !include_disbursement) continue;
        out_count += payment.count;
    }

    var w = c.Writer{ .bytes = out };
    const header_ver: u32 = if (version >= 3) (0x8000_0000 | version) else version;
    w.int(u32, header_ver) catch return error.BufferTooSmall;
    if (version >= 3) w.int(u32, tx.groups[version]) catch return error.BufferTooSmall;
    if (version >= 5) {
        w.int(u32, branch_id) catch return error.BufferTooSmall;
        w.int(u32, 0) catch return error.BufferTooSmall;
        w.int(u32, expiry) catch return error.BufferTooSmall;
    }
    write_coinbase_prefix(&w, height) catch return error.BufferTooSmall;
    w.compact(out_count) catch return error.BufferTooSmall;

    const miner_script = funding.Script.from_p2pkh(@splat(0x42));
    write_output(&w, split_val.miner + fee_val.miner, miner_script.slice()) catch
        return error.BufferTooSmall;
    for (req_slice) |payment| {
        if (payment.receiver == .lockbox_disbursement and !include_disbursement) continue;
        for (0..payment.count) |_| {
            write_output(&w, payment.amount, payment.script.slice()) catch
                return error.BufferTooSmall;
        }
    }
    if (version <= 4) {
        w.int(u32, 0) catch return error.BufferTooSmall;
        if (version >= 3) w.int(u32, expiry) catch return error.BufferTooSmall;
        if (version == 4) {
            w.int(i64, 0) catch return error.BufferTooSmall;
            w.compact(0) catch return error.BufferTooSmall;
            w.compact(0) catch return error.BufferTooSmall;
        }
        if (version >= 2) w.compact(0) catch return error.BufferTooSmall;
    } else {
        w.compact(0) catch return error.BufferTooSmall;
        w.compact(0) catch return error.BufferTooSmall;
        w.compact(0) catch return error.BufferTooSmall;
        if (version == 6) w.compact(0) catch return error.BufferTooSmall;
    }
    assert(w.pos > 0 and w.pos <= out.len);
    return w.written();
}

fn put_v7_delta(w: *c.Writer, kind: u32, value: i64) c.Error!void {
    assert(value != 0);
    assert(kind <= v7.bundle_nsm);
    try w.compact(kind);
    try w.compact(0);
    try w.int(i64, value);
}

fn put_v7_bundle(w: *c.Writer, kind: u32, payload: []const u8) c.Error!void {
    assert(payload.len > 0);
    assert(kind <= v7.bundle_coinbase);
    try w.compact(kind);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
}

fn encode_v7_transparent_bundle(
    miner_value: u64,
    miner_script: []const u8,
    extra_outputs: []const ExtraOutput,
    buf: *[512]u8,
) Error![]const u8 {
    assert(miner_script.len > 0 and miner_script.len <= 100);
    assert(extra_outputs.len <= 8);
    var tw = c.Writer{ .bytes = buf };
    tw.compact(0) catch return error.BufferTooSmall;
    tw.compact(1 + extra_outputs.len) catch return error.BufferTooSmall;
    write_output(&tw, miner_value, miner_script) catch return error.BufferTooSmall;
    for (extra_outputs) |item| {
        write_output(&tw, item.value, item.script) catch return error.BufferTooSmall;
    }
    tw.put(&.{ 0, 0 }) catch return error.BufferTooSmall;
    return tw.written();
}

fn encode_v7_coinbase_bundle(
    height: u32,
    subsidy_amount: u64,
    deferred_deposit: u64,
    fdldf_deposit: u64,
    buf: *[64]u8,
) Error![]const u8 {
    assert(height <= subsidy.max_height);
    assert(subsidy_amount <= subsidy.max_money);
    var cw = c.Writer{ .bytes = buf };
    cw.int(u32, height) catch return error.BufferTooSmall;
    cw.int(u64, subsidy_amount) catch return error.BufferTooSmall;
    const lb_count: u32 = @as(u32, @intFromBool(deferred_deposit > 0)) +
        @as(u32, @intFromBool(fdldf_deposit > 0));
    cw.compact(lb_count) catch return error.BufferTooSmall;
    if (deferred_deposit > 0) {
        cw.compact(v7.lockbox_deferred) catch return error.BufferTooSmall;
        cw.int(u64, deferred_deposit) catch return error.BufferTooSmall;
    }
    if (fdldf_deposit > 0) {
        cw.compact(v7.lockbox_fdldf) catch return error.BufferTooSmall;
        cw.int(u64, fdldf_deposit) catch return error.BufferTooSmall;
    }
    cw.put(&.{ 0, 0 }) catch return error.BufferTooSmall;
    return cw.written();
}

/// Builds a synthetic ZIP 248 v7 NU8 coinbase transaction for public Testnet NU8 audit.
pub fn build_v7_nu8_coinbase(
    height: u32,
    subsidy_amount: u64,
    fees: u64,
    deferred_deposit: u64,
    fdldf_deposit: u64,
    miner_script: []const u8,
    extra_outputs: []const ExtraOutput,
    out: []u8,
) Error![]const u8 {
    assert(miner_script.len > 0 and miner_script.len <= 100);
    assert(subsidy_amount <= subsidy.max_money);

    const fee_removed = v7.nsm_fee_contribution(fees);
    const miner_fees = fees - fee_removed;
    var extra_sum: u64 = 0;
    for (extra_outputs) |item| extra_sum += item.value;
    const total_lockbox = deferred_deposit + fdldf_deposit;
    const miner_value = subsidy_amount + miner_fees - total_lockbox - extra_sum;
    const total_out = miner_value + extra_sum;
    const cb_delta: i64 = @intCast(
        @as(i128, subsidy_amount) - @as(i128, total_lockbox) - @as(i128, fee_removed),
    );

    var t_buf: [512]u8 = undefined;
    const t_payload = try encode_v7_transparent_bundle(
        miner_value,
        miner_script,
        extra_outputs,
        &t_buf,
    );
    var cb_buf: [64]u8 = undefined;
    const cb_payload = try encode_v7_coinbase_bundle(
        height,
        subsidy_amount,
        deferred_deposit,
        fdldf_deposit,
        &cb_buf,
    );

    var w = c.Writer{ .bytes = out };
    w.int(u32, v7.header_word) catch return error.BufferTooSmall;
    w.int(u32, v7.version_group_id) catch return error.BufferTooSmall;
    w.int(u32, v7.nu8_branch_id) catch return error.BufferTooSmall;
    w.int(u32, height) catch return error.BufferTooSmall;
    const dcount: u32 = @as(u32, @intFromBool(total_out != 0)) +
        @as(u32, @intFromBool(cb_delta != 0)) +
        @as(u32, @intFromBool(fees != 0));
    w.compact(dcount) catch return error.BufferTooSmall;
    if (total_out != 0) {
        put_v7_delta(&w, v7.bundle_transparent, -@as(i64, @intCast(total_out))) catch
            return error.BufferTooSmall;
    }
    if (cb_delta != 0) {
        put_v7_delta(&w, v7.bundle_coinbase, cb_delta) catch return error.BufferTooSmall;
    }
    if (fees != 0) {
        put_v7_delta(&w, v7.bundle_fee, @intCast(fees)) catch return error.BufferTooSmall;
    }
    w.compact(2) catch return error.BufferTooSmall;
    put_v7_bundle(&w, v7.bundle_transparent, t_payload) catch return error.BufferTooSmall;
    put_v7_bundle(&w, v7.bundle_coinbase, cb_payload) catch return error.BufferTooSmall;
    w.compact(0) catch return error.BufferTooSmall;
    assert(w.pos > 0 and w.pos <= out.len);
    return w.written();
}

/// Builds a structurally well-formed v5/v6 transaction carrying 1 synthetic Orchard action
/// with canonical post-NU6.3 proof length (`4992` bytes) for NU6.3 rule audit reproducers.
pub fn build_minimal_orchard_tx(
    version: u32,
    branch_id: u32,
    expiry: u32,
    orchard_balance: i64,
    is_coinbase: bool,
    height: u32,
    out: []u8,
) Error![]const u8 {
    assert(version == 5 or version == 6);
    assert(out.len >= 6200);

    var w = c.Writer{ .bytes = out };
    w.int(u32, 0x8000_0000 | version) catch return error.BufferTooSmall;
    w.int(u32, tx.groups[version]) catch return error.BufferTooSmall;
    w.int(u32, branch_id) catch return error.BufferTooSmall;
    w.int(u32, 0) catch return error.BufferTooSmall;
    w.int(u32, expiry) catch return error.BufferTooSmall;
    if (is_coinbase) {
        write_coinbase_prefix(&w, height) catch return error.BufferTooSmall;
    } else {
        w.compact(1) catch return error.BufferTooSmall;
        const prev_id: c.Hash = @splat(0x11);
        w.put(&prev_id) catch return error.BufferTooSmall;
        w.int(u32, 0) catch return error.BufferTooSmall;
        w.compact(0) catch return error.BufferTooSmall;
        w.int(u32, 0xffff_ffff) catch return error.BufferTooSmall;
    }
    w.compact(0) catch return error.BufferTooSmall; // t_out
    w.compact(0) catch return error.BufferTooSmall; // s_spend
    w.compact(0) catch return error.BufferTooSmall; // s_out

    // 1 Orchard action (820B) + flags (outputs enabled = 2) + balance + anchor + 4992B proof
    // + 64B spend_auth_sig + 64B binding_sig.
    w.compact(1) catch return error.BufferTooSmall;
    const action: [820]u8 = @splat(0);
    w.put(&action) catch return error.BufferTooSmall;
    const flags: u8 = if (is_coinbase) 2 else 3;
    w.int(u8, flags) catch return error.BufferTooSmall;
    w.int(i64, orchard_balance) catch return error.BufferTooSmall;
    w.put(&c.zero) catch return error.BufferTooSmall;
    const proof_len: u32 = 2720 + 2272;
    w.compact(proof_len) catch return error.BufferTooSmall;
    for (0..proof_len) |_| w.int(u8, 0) catch return error.BufferTooSmall;
    const sig64: [64]u8 = @splat(0);
    w.put(&sig64) catch return error.BufferTooSmall;
    w.put(&sig64) catch return error.BufferTooSmall;
    if (version == 6) w.compact(0) catch return error.BufferTooSmall;
    assert(w.pos <= out.len);
    return w.written();
}

/// Builds a structurally well-formed v5/v6 transaction carrying 1 synthetic Sapling output
/// (no spends) for NU8 ZIP 219 Sapling deprecation audit reproducers.
pub fn build_minimal_sapling_tx(
    version: u32,
    branch_id: u32,
    expiry: u32,
    sapling_balance: i64,
    is_coinbase: bool,
    height: u32,
    out: []u8,
) Error![]const u8 {
    assert(version == 5 or version == 6);
    assert(out.len >= 1200);

    var w = c.Writer{ .bytes = out };
    w.int(u32, 0x8000_0000 | version) catch return error.BufferTooSmall;
    w.int(u32, tx.groups[version]) catch return error.BufferTooSmall;
    w.int(u32, branch_id) catch return error.BufferTooSmall;
    w.int(u32, 0) catch return error.BufferTooSmall;
    w.int(u32, expiry) catch return error.BufferTooSmall;
    if (is_coinbase) {
        write_coinbase_prefix(&w, height) catch return error.BufferTooSmall;
    } else {
        w.compact(1) catch return error.BufferTooSmall;
        const prev_id: c.Hash = @splat(0x22);
        w.put(&prev_id) catch return error.BufferTooSmall;
        w.int(u32, 0) catch return error.BufferTooSmall;
        w.compact(0) catch return error.BufferTooSmall;
        w.int(u32, 0xffff_ffff) catch return error.BufferTooSmall;
    }
    w.compact(0) catch return error.BufferTooSmall; // t_out
    w.compact(0) catch return error.BufferTooSmall; // s_spend
    w.compact(1) catch return error.BufferTooSmall; // s_out

    // 1 v5/v6 Sapling output description (756B) + value_balance (8B) + proof (192B) + bsig (64B).
    const desc: [756]u8 = @splat(0);
    w.put(&desc) catch return error.BufferTooSmall;
    w.int(i64, sapling_balance) catch return error.BufferTooSmall;
    const proof: [192]u8 = @splat(0);
    w.put(&proof) catch return error.BufferTooSmall;
    const bsig: [64]u8 = @splat(0);
    w.put(&bsig) catch return error.BufferTooSmall;

    w.compact(0) catch return error.BufferTooSmall; // orchard
    if (version == 6) w.compact(0) catch return error.BufferTooSmall; // ironwood
    assert(w.pos <= out.len);
    return w.written();
}

test {
    _ = @import("epoch_vectors_test.zig");
}
