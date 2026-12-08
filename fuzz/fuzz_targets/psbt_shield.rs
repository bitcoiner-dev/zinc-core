#![no_main]

use std::collections::HashMap;

use bitcoin::Psbt;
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
