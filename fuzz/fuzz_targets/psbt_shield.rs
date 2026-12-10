#![no_main]

use std::collections::HashMap;

use bitcoin::absolute::LockTime;
use bitcoin::taproot::{ControlBlock, LeafVersion};
use bitcoin::transaction::Version;
use bitcoin::{Amount, Psbt, ScriptBuf, Transaction, TxIn, TxOut};
use libfuzzer_sys::fuzz_target;
use zinc_core::ordinals::shield::{
    analyze_psbt_with_context, audit_psbt, KnownRareSats, KnownRunes, ShieldContext,
};
use zinc_core::ordinals::types::RareSatLocation;
use zinc_core::{derive_external_signing_requirements_v2, Network};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let mode = data[0];
    let psbt_bytes = &data[1..];
    analyze_as_leaf_script(mode, psbt_bytes);
    let Ok(psbt) = Psbt::deserialize(psbt_bytes) else {
        return;
    };

    let network = if mode & 1 == 0 {
        Network::Bitcoin
    } else {
        Network::Regtest
    };

    let mut known_inscriptions = HashMap::new();
    let mut known_runes: KnownRunes = HashMap::new();
    let mut known_rare_sats: KnownRareSats = HashMap::new();
    let mut mint_terms = HashMap::new();

    // Populate synthetic asset holdings on the first few inputs when requested
    // by fuzz bits so both clean and asset-bearing shield paths are exercised.
    if mode & 2 != 0 {
        for (idx, txin) in psbt.unsigned_tx.input.iter().take(4).enumerate() {
            let key = (txin.previous_output.txid, txin.previous_output.vout);
            let offset = u64::from(mode.wrapping_add(idx as u8));
            known_inscriptions.insert(key, vec![(format!("{:064x}i{idx}", idx + 1), offset)]);
            known_runes.insert(key, vec![("1:1".to_string(), u128::from(mode) + 1)]);
            known_rare_sats.insert(
                key,
                vec![RareSatLocation {
                    number: 2_099_999_997_690_000u64.saturating_sub(offset),
                    offset,
                    rarity: "uncommon".to_string(),
                }],
            );
        }
        mint_terms.insert("1:1".to_string(), 1_000);
    }

    let single_scope = [0usize];
    let scope = if (mode & 4 != 0) && !psbt.inputs.is_empty() {
        Some(&single_scope[..])
    } else {
        None
    };

    let ctx = ShieldContext {
        known_inscriptions: &known_inscriptions,
        known_runes: &known_runes,
        known_rare_sats: &known_rare_sats,
        input_scope: scope,
        network,
        mint_terms: &mint_terms,
        assets_verified: mode & 8 != 0,
    };

    let _ = analyze_psbt_with_context(&psbt, &ctx);
    let _ = audit_psbt(&psbt, &known_inscriptions, scope, network);
    let _ = derive_external_signing_requirements_v2(&psbt, scope);
});

/// Run the Shield on a PSBT whose one input reveals `bytes` as a Taproot leaf
/// script, optionally behind an inscription envelope header. Mutations then
/// reach the envelope parser without first having to assemble a valid PSBT.
fn analyze_as_leaf_script(mode: u8, bytes: &[u8]) {
    const INTERNAL_KEY: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];
    const ENVELOPE_HEADER: [u8; 6] = [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64];

    let mut leaf = Vec::with_capacity(bytes.len() + ENVELOPE_HEADER.len());
    if mode & 16 != 0 {
        leaf.extend_from_slice(&ENVELOPE_HEADER);
    }
    leaf.extend_from_slice(bytes);

    let control = [&[0xc0][..], &INTERNAL_KEY].concat();
    let control = ControlBlock::decode(&control).expect("a fixed, valid control block");
    let prevout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &INTERNAL_KEY].concat()),
    };
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: prevout.script_pubkey.clone(),
        }],
    })
    .expect("an unsigned transaction");
    psbt.inputs[0].witness_utxo = Some(prevout);
    psbt.inputs[0].tap_scripts.insert(
        control,
        (ScriptBuf::from_bytes(leaf), LeafVersion::TapScript),
    );

    let _ = audit_psbt(&psbt, &HashMap::new(), None, Network::Regtest);
}
