//! Read-only Rust Zakura differential consensus oracle for `tools/fuzz/diff_zakura.py`.
//!
//! Reads `<height>\t<block_path>` lines from stdin (or `<height> <block_path>` CLI args),
//! validates each raw Mainnet block using `zakura-chain` + `zakura-header-chain`
//! (deserialization, size limit, trailing bytes, genesis check, compact target, PoWLimit,
//! hash filter, Equihash (200, 9), Merkle root, duplicate txids, coinbase position/height,
//! epoch version & consensus branch ID, expiry, locktime, inputs/outputs, and NU7
//! shielded budgets), and prints `<OK|ERR>\t<display_hash>\t<tx_count>\t<reason>`.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use zakura_chain::block::{self, Block, Height, MAX_BLOCK_BYTES};
use zakura_chain::parameters::{
    Network, NetworkUpgrade, GLOBAL_SHIELDED_BUDGET, ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT,
    SAPLING_BLOCK_IO_LIMIT, SPROUT_BLOCK_JOINSPLIT_LIMIT,
};
use zakura_chain::serialization::{ZcashDeserialize, ZcashSerialize};
use zakura_chain::transaction::{LockTime, ShieldedActionCounts, Transaction};
use zakura_header_chain::{validate_compact_target, validate_hash_filter, PowPolicy};

fn tx_version_permitted(nu: NetworkUpgrade, version: u32) -> bool {
    match version {
        1 | 2 => matches!(nu, NetworkUpgrade::Genesis | NetworkUpgrade::BeforeOverwinter),
        3 => nu == NetworkUpgrade::Overwinter,
        4 => nu >= NetworkUpgrade::Sapling && nu < NetworkUpgrade::Nu7,
        5 => nu >= NetworkUpgrade::Nu5,
        6 => nu >= NetworkUpgrade::Nu6_3,
        7 => nu >= NetworkUpgrade::Nu8,
        _ => false,
    }
}

fn check_locktime(tx: &Transaction, height: Height, block_time: chrono::DateTime<chrono::Utc>) -> Result<(), &'static str> {
    match tx.lock_time() {
        Some(LockTime::Height(unlock_h)) => {
            if height > unlock_h {
                Ok(())
            } else {
                Err("locked_height")
            }
        }
        Some(LockTime::Time(unlock_t)) => {
            if block_time > unlock_t {
                Ok(())
            } else {
                Err("locked_time")
            }
        }
        None => Ok(()),
    }
}

fn check_tx_rules(
    tx: &Transaction,
    nu: NetworkUpgrade,
    height: Height,
    block_time: chrono::DateTime<chrono::Utc>,
    is_first: bool,
) -> Result<(), &'static str> {
    if !tx_version_permitted(nu, tx.version()) {
        return Err("wrong_tx_version");
    }
    if tx.version() >= 5 && tx.network_upgrade() != Some(nu) {
        return Err("wrong_branch_id");
    }
    if is_first {
        if !tx.is_coinbase() {
            return Err("first_not_coinbase");
        }
        if height > Height(0) {
            match tx.coinbase_height() {
                Some(cb_h) if cb_h == height => {}
                _ => return Err("coinbase_height_mismatch"),
            }
        }
        if tx.has_sprout_joinsplit_data() || tx.sapling_spends_per_anchor().next().is_some() {
            return Err("coinbase_has_spends");
        }
        if nu < NetworkUpgrade::Heartwood && tx.sapling_outputs().next().is_some() {
            return Err("coinbase_sapling_pre_heartwood");
        }
        if nu >= NetworkUpgrade::Nu5 && tx.expiry_height() != Some(height) {
            return Err("coinbase_expiry_mismatch");
        }
    } else {
        if !tx.is_valid_non_coinbase() {
            return Err("coinbase_after_first");
        }
        if let Some(exp) = tx.expiry_height() {
            if exp != Height(0) && height > exp {
                return Err("tx_expired");
            }
        }
    }
    if !tx.has_transparent_or_shielded_inputs() && tx.v7_coinbase().is_none() {
        return Err("missing_inputs");
    }
    let zip233_pos = tx
        .v7_fields()
        .is_some_and(|f| i64::from(f.value_deltas.nsm) < 0);
    if !tx.has_transparent_or_shielded_outputs() && !zip233_pos {
        return Err("missing_outputs");
    }
    check_locktime(tx, height, block_time)?;
    Ok(())
}

fn check_shielded_limits(block: &Block, height: Height, network: &Network) -> Result<(), &'static str> {
    if !NetworkUpgrade::is_nu7_active(network, height) {
        return Ok(());
    }
    let totals = block
        .transactions()
        .map(|tx| tx.shielded_action_counts())
        .fold(ShieldedActionCounts::default(), ShieldedActionCounts::saturating_add);
    if totals.orchard_actions > ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT {
        return Err("orchard_limit");
    }
    if totals.ironwood_actions > ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT {
        return Err("ironwood_limit");
    }
    if totals.sapling_ios > SAPLING_BLOCK_IO_LIMIT {
        return Err("sapling_limit");
    }
    if totals.sprout_joinsplits > SPROUT_BLOCK_JOINSPLIT_LIMIT {
        return Err("sprout_limit");
    }
    if totals.cost() > GLOBAL_SHIELDED_BUDGET {
        return Err("shielded_budget");
    }
    Ok(())
}

fn check_block(height_u32: u32, raw: &[u8]) -> Result<(String, usize), String> {
    if (raw.len() as u64) > MAX_BLOCK_BYTES {
        return Err("exceeds_max_block_bytes".to_string());
    }
    let network = Network::Mainnet;
    let height = Height(height_u32);

    if height_u32 == 0 {
        let genesis = block::genesis::mainnet_genesis_block();
        let genesis_bytes = genesis
            .zcash_serialize_to_vec()
            .map_err(|e| format!("genesis_ser:{e}"))?;
        if raw != genesis_bytes.as_slice() {
            return Err("wrong_genesis".to_string());
        }
    }

    let mut cursor = io::Cursor::new(raw);
    let blk = Block::zcash_deserialize(&mut cursor).map_err(|e| format!("deserialize:{e}"))?;
    if (cursor.position() as usize) != raw.len() {
        return Err("trailing_bytes".to_string());
    }
    if blk.transactions.is_empty() {
        return Err("empty_block".to_string());
    }

    // Header PoW + Equihash (200, 9)
    let target = validate_compact_target(blk.header(), &network)
        .map_err(|e| format!("compact_target:{e}"))?;
    let hash = blk.hash();
    validate_hash_filter(hash, target).map_err(|e| format!("hash_filter:{e}"))?;
    PowPolicy::validating(&network)
        .validate_solution(blk.header())
        .map_err(|e| format!("equihash:{e}"))?;

    // Merkle root & duplicate tx check
    let tx_hashes = blk.transaction_hashes();
    let computed_root: block::merkle::Root = tx_hashes.iter().cloned().collect();
    if blk.header().merkle_root != computed_root {
        return Err("bad_merkle_root".to_string());
    }
    if tx_hashes.len() != tx_hashes.iter().collect::<HashSet<_>>().len() {
        return Err("duplicate_tx".to_string());
    }

    // Structural & epoch transaction checks
    let nu = NetworkUpgrade::current(&network, height);
    let block_time = blk.header().time;
    for (idx, tx) in blk.transactions().enumerate() {
        check_tx_rules(tx, nu, height, block_time, idx == 0).map_err(|s| s.to_string())?;
    }
    check_shielded_limits(&blk, height, &network).map_err(|s| s.to_string())?;

    Ok((hash.to_string(), blk.transactions.len()))
}

fn eval_one(height: u32, path: &Path) -> String {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return format!("ERR\t-\t0\tio:{e}"),
    };
    match check_block(height, &raw) {
        Ok((hash, tx_count)) => format!("OK\t{hash}\t{tx_count}\tok"),
        Err(reason) => {
            let clean = reason.replace(['\t', '\n', '\r'], " ");
            format!("ERR\t-\t0\t{clean}")
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 {
        let h: u32 = args[1].parse().expect("valid u32 height");
        println!("{}", eval_one(h, Path::new(&args[2])));
        return;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin line");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '\t');
        let h_str = parts.next().expect("height field");
        let p_str = parts.next().expect("path field");
        let h: u32 = h_str.parse().expect("valid u32 height");
        writeln!(out, "{}", eval_one(h, Path::new(p_str))).expect("write stdout");
    }
    out.flush().expect("flush stdout");
}
