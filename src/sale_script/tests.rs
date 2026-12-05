use super::*;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::TaprootBuilder;
use bitcoin::{Amount, OutPoint, TapNodeHash, Transaction, TxIn, TxOut, Txid};

fn fixture(add: bool) -> (Psbt, SaleLeaf, Vec<Keypair>) {
    let secp = Secp256k1::new();
    let keys: Vec<_> = [3, 4]
        .map(|b| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap()))
        .into();
    let mut bytes = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        bytes.push(32);
        bytes.extend_from_slice(&key.x_only_public_key().0.serialize());
        bytes.push(if add {
            if i == 0 {
                0xac
            } else {
                0xba
            }
        } else if i == 0 {
            0xad
        } else {
            0xac
        });
    }
    if add {
        bytes.extend_from_slice(&[0x52, 0x9c]);
    }
    let script = ScriptBuf::from_bytes(bytes);
    let internal = keys[0].x_only_public_key().0;
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&secp, internal)
        .unwrap();
    let txout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::new_p2tr(&secp, internal, None),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(txout);
    psbt.inputs[0].tap_internal_key = Some(internal);
    psbt.inputs[0].tap_merkle_root = tree.merkle_root();
    psbt.inputs[0].tap_scripts.insert(
        tree.control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script.clone(), LeafVersion::TapScript),
    );
    let leaf = SaleLeaf::resolve(
        &psbt,
        0,
        TapLeafHash::from_script(&script, LeafVersion::TapScript),
    )
    .unwrap();
    (psbt, leaf, keys)
}
fn sign(
    psbt: &Psbt,
    leaf: &SaleLeaf,
    key: &Keypair,
    mode: TapSighashType,
) -> bitcoin::taproot::Signature {
    let prevouts = [psbt.spend_utxo(0).unwrap()];
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&prevouts), leaf.hash, mode)
        .unwrap();
    bitcoin::taproot::Signature {
        signature: Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), key),
        sighash_type: mode,
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn mandatory_two_key_modes_verify_and_finalize_in_execution_order() {
    for add in [false, true] {
        let (mut psbt, leaf, keys) = fixture(add);
        let modes = [TapSighashType::SinglePlusAnyoneCanPay, TapSighashType::All];
        leaf.validate_modes(
            &keys
                .iter()
                .zip(modes)
                .map(|(k, m)| (k.x_only_public_key().0, m))
                .collect::<Vec<_>>(),
            None,
        )
        .unwrap();
        for (key, mode) in keys.iter().zip(modes) {
            let sig = sign(&psbt, &leaf, key, mode);
            leaf.verify_signature(&psbt, 0, key.x_only_public_key().0, &sig)
                .unwrap();
            psbt.inputs[0]
                .tap_script_sigs
                .insert((key.x_only_public_key().0, leaf.hash), sig);
        }
        leaf.finalize(&mut psbt, 0).unwrap();
        let stack = psbt.inputs[0]
            .final_script_witness
            .as_ref()
            .unwrap()
            .to_vec();
        assert_eq!(stack.len(), 4);
        assert_eq!(stack[0].len(), 65);
        assert_eq!(stack[1][64], 0x83);
        assert!(psbt.inputs[0].sighash_type.is_none());
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn acp_is_never_released_without_mandatory_distinct_wallet_all_operation() {
    let (psbt, leaf, keys) = fixture(false);
    let a = keys[0].x_only_public_key().0;
    let b = keys[1].x_only_public_key().0;
    for ops in [
        vec![(a, TapSighashType::SinglePlusAnyoneCanPay)],
        vec![
            (a, TapSighashType::SinglePlusAnyoneCanPay),
            (b, TapSighashType::SinglePlusAnyoneCanPay),
        ],
    ] {
        assert_eq!(
            leaf.validate_modes(&ops, None).unwrap_err(),
            "signing.commitment_insufficient"
        );
    }
    let ops = [
        (a, TapSighashType::SinglePlusAnyoneCanPay),
        (b, TapSighashType::Default),
    ];
    for value in [0, 1, 0x83] {
        assert_eq!(
            leaf.validate_modes(&ops, Some(bitcoin::psbt::PsbtSighashType::from_u32(value)))
                .unwrap_err(),
            "signing.conflicting_sighash"
        );
    }
    assert!(leaf
        .validate_modes(
            &[(a, TapSighashType::All), (a, TapSighashType::Default)],
            None
        )
        .is_err());
    assert_eq!(
        leaf.finalize(&mut psbt.clone(), 0).unwrap_err(),
        "signing.incomplete_script_satisfaction"
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn indispensable_signature_rejects_every_material_completion_change() {
    let (psbt, leaf, keys) = fixture(false);
    let all = sign(&psbt, &leaf, &keys[1], TapSighashType::All);
    let key = keys[1].x_only_public_key().0;
    let mut variants = Vec::new();
    let mut p = psbt.clone();
    p.unsigned_tx.output[0].value = Amount::from_sat(8_999);
    variants.push(p);
    let mut p = psbt.clone();
    p.unsigned_tx.input[0].sequence = bitcoin::Sequence(1);
    variants.push(p);
    let mut p = psbt.clone();
    p.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
    variants.push(p);
    let mut p = psbt.clone();
    p.unsigned_tx.input[0].previous_output.vout = 1;
    variants.push(p);
    let mut p = psbt.clone();
    p.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(10_001);
    variants.push(p);
    let mut p = psbt.clone();
    p.unsigned_tx.output.push(p.unsigned_tx.output[0].clone());
    variants.push(p);
    for p in variants {
        assert!(leaf.verify_signature(&p, 0, key, &all).is_err());
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_script_parser_rejects_branch_success_and_key_occurrence_tricks() {
    let (_, leaf, keys) = fixture(false);
    let raw = leaf.script.as_bytes();
    for mut bytes in [raw.to_vec(), raw.to_vec(), raw.to_vec()] {
        bytes.push(0x61);
        assert!(SaleLeaf::parse(&ScriptBuf::from_bytes(bytes)).is_err());
    }
    for op in [0x63, 0x67, 0x50, 0xab, 0x75, 0xac] {
        let mut bytes = raw.to_vec();
        bytes[33] = op;
        assert!(SaleLeaf::parse(&ScriptBuf::from_bytes(bytes)).is_err());
    }
    let key = keys[0].x_only_public_key().0;
    let mut duplicate = vec![32];
    duplicate.extend_from_slice(&key.serialize());
    duplicate.push(0xad);
    duplicate.push(32);
    duplicate.extend_from_slice(&key.serialize());
    duplicate.push(0xac);
    assert_eq!(
        SaleLeaf::parse(&ScriptBuf::from_bytes(duplicate)).unwrap_err(),
        "signing.duplicate_key"
    );
    let mut single = vec![32];
    single.extend_from_slice(&key.serialize());
    single.push(0xac);
    assert_eq!(
        SaleLeaf::parse(&ScriptBuf::from_bytes(single)).unwrap(),
        vec![key]
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn leaf_root_parity_internal_key_and_prevout_are_verified() {
    let (psbt, leaf, keys) = fixture(true);
    let mut variants = Vec::new();
    let mut p = psbt.clone();
    p.inputs[0].tap_internal_key = Some(keys[1].x_only_public_key().0);
    variants.push(p);
    let mut p = psbt.clone();
    p.inputs[0].tap_merkle_root = Some(TapNodeHash::from_byte_array([0; 32]));
    variants.push(p);
    let mut p = psbt.clone();
    let (mut control, script) = p.inputs[0].tap_scripts.pop_first().unwrap();
    control.output_key_parity = if control.output_key_parity == bitcoin::secp256k1::Parity::Even {
        bitcoin::secp256k1::Parity::Odd
    } else {
        bitcoin::secp256k1::Parity::Even
    };
    p.inputs[0].tap_scripts.insert(control, script);
    variants.push(p);
    let mut p = psbt.clone();
    p.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey =
        ScriptBuf::new_p2tr_tweaked(keys[1].tap_tweak(&Secp256k1::new(), None).public_parts().0);
    variants.push(p);
    for p in variants {
        assert!(SaleLeaf::resolve(&p, 0, leaf.hash).is_err());
    }
    assert!(SaleLeaf::resolve(&psbt, 0, TapLeafHash::from_byte_array([1; 32])).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ordinary_async_fixed_payout_can_burn_postage_at_an_ordinary_fee() {
    // A real single-leaf seller/coordinator 2-of-2 condition. The foreign
    // coordinator can replace its own signature; it is not an indispensable
    // wallet ALL key. Fixed payout alone says nothing about preceding totals.
    let (mut original, leaf, keys) = fixture(false);
    let seller = original.inputs[0].witness_utxo.clone().unwrap();
    let prefix = TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: original.unsigned_tx.output[0].script_pubkey.clone(),
    };
    let tail = TxOut {
        value: Amount::from_sat(30_000),
        script_pubkey: prefix.script_pubkey.clone(),
    };
    original.unsigned_tx.input = vec![
        TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
            ..Default::default()
        },
        original.unsigned_tx.input[0].clone(),
        TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            ..Default::default()
        },
    ];
    let seller_input = original.inputs[0].clone();
    original.inputs = vec![Default::default(), seller_input, Default::default()];
    original.inputs[0].witness_utxo = Some(prefix);
    original.inputs[2].witness_utxo = Some(tail);
    original.unsigned_tx.output = vec![
        TxOut {
            value: Amount::from_sat(11_000),
            script_pubkey: original.unsigned_tx.output[0].script_pubkey.clone(),
        },
        TxOut {
            value: Amount::from_sat(29_000),
            script_pubkey: original.unsigned_tx.output[0].script_pubkey.clone(),
        },
    ];
    original.outputs = vec![Default::default(); 2];
    let prevouts = (0..3)
        .map(|i| original.spend_utxo(i).unwrap())
        .collect::<Vec<_>>();
    let hash = SighashCache::new(&original.unsigned_tx)
        .taproot_script_spend_signature_hash(
            1,
            &Prevouts::All(&prevouts),
            leaf.hash,
            TapSighashType::SinglePlusAnyoneCanPay,
        )
        .unwrap();
    let sig = bitcoin::taproot::Signature {
        signature: Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &keys[0]),
        sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
    };
    leaf.verify_signature(&original, 1, keys[0].x_only_public_key().0, &sig)
        .unwrap();
    let mut completion = original.clone();
    completion.unsigned_tx.input.pop();
    completion.inputs.pop();
    // This is a different, larger funded prefix UTXO, not a false amount
    // assertion for the original outpoint. ACP leaves this replacement free.
    completion.unsigned_tx.input[0].previous_output =
        OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    completion.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(40_000);
    leaf.verify_signature(&completion, 1, keys[0].x_only_public_key().0, &sig)
        .unwrap();
    // The coordinator can replace its ALL signature on either completion.
    // Both scripts have valid seller+coordinator signatures, yet the second
    // completion pays every seller postage sat to fees.
    for transaction in [&original, &completion] {
        let prevouts = (0..transaction.inputs.len())
            .map(|i| transaction.spend_utxo(i).unwrap())
            .collect::<Vec<_>>();
        let hash = SighashCache::new(&transaction.unsigned_tx)
            .taproot_script_spend_signature_hash(
                1,
                &Prevouts::All(&prevouts),
                leaf.hash,
                TapSighashType::All,
            )
            .unwrap();
        let coordinator = bitcoin::taproot::Signature {
            signature: Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &keys[1]),
            sighash_type: TapSighashType::All,
        };
        leaf.verify_signature(transaction, 1, keys[1].x_only_public_key().0, &coordinator)
            .unwrap();
    }
    let output_total: u64 = completion
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let prefix_value = completion.spend_utxo(0).unwrap().value.to_sat();
    assert_eq!(prefix_value, output_total); // Every seller postage sat is in fees.
    assert_eq!(seller.value.to_sat(), 10_000);
    let fee = (0..2)
        .map(|i| completion.spend_utxo(i).unwrap().value.to_sat())
        .sum::<u64>()
        - output_total;
    assert_eq!(fee, 10_000);
    let mut settled = completion.unsigned_tx.clone();
    settled.input[0].witness = bitcoin::Witness::from_slice(&[vec![0; 64]]);
    settled.input[1].witness = bitcoin::Witness::from_slice(&[
        vec![0; 64],
        sig.to_vec(),
        leaf.script.as_bytes().to_vec(),
        leaf.control.serialize(),
    ]);
    assert!(fee / settled.vsize() as u64 <= 100); // Actual witness size; ordinary fee rate.
    assert_eq!(
        original.unsigned_tx.output[1],
        completion.unsigned_tx.output[1]
    );
    assert_eq!(
        leaf.validate_modes(
            &[(
                keys[0].x_only_public_key().0,
                TapSighashType::SinglePlusAnyoneCanPay
            )],
            None
        )
        .unwrap_err(),
        "signing.commitment_insufficient"
    );
}

fn scripted(template: &str) -> (Psbt, SaleLeaf, Vec<Keypair>) {
    let (mut psbt, old, mut keys) = fixture(false);
    keys.push(Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[5; 32]).unwrap(),
    ));
    let mut expression = template.to_string();
    for (i, key) in keys.iter().enumerate() {
        expression = expression.replace(&format!("K{i}"), &key.x_only_public_key().0.to_string());
    }
    let ms: Miniscript<XOnlyPublicKey, Tap> = expression.parse().unwrap();
    let script = ms.encode();
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&Secp256k1::new(), old.control.internal_key)
        .unwrap();
    psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey =
        ScriptBuf::new_p2tr_tweaked(tree.output_key());
    psbt.inputs[0].tap_merkle_root = tree.merkle_root();
    psbt.inputs[0].tap_scripts.clear();
    psbt.inputs[0].tap_scripts.insert(
        tree.control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script.clone(), LeafVersion::TapScript),
    );
    let leaf = SaleLeaf::resolve(
        &psbt,
        0,
        TapLeafHash::from_script(&script, LeafVersion::TapScript),
    )
    .unwrap();
    (psbt, leaf, keys)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn threshold_partial_signatures_do_not_invent_finalization() {
    for k in 1..=3 {
        let (mut psbt, leaf, keys) = scripted(&format!("multi_a({k},K0,K1,K2)"));
        let op = (keys[0].x_only_public_key().0, TapSighashType::All);
        leaf.validate_modes(&[op], None).unwrap();
        assert_eq!(leaf.preflight_finalization(&psbt, 0, &[op]).is_ok(), k == 1);
        for (i, key) in keys.iter().take(k).enumerate() {
            let sig = sign(&psbt, &leaf, key, TapSighashType::All);
            psbt.inputs[0]
                .tap_script_sigs
                .insert((key.x_only_public_key().0, leaf.hash), sig);
            assert_eq!(leaf.finalize(&mut psbt.clone(), 0).is_ok(), i + 1 == k);
        }
        leaf.finalize(&mut psbt, 0).unwrap();
        let witness = psbt.inputs[0]
            .final_script_witness
            .as_ref()
            .unwrap()
            .to_vec();
        assert_eq!(witness.len(), 5);
        assert_eq!(witness[..3].iter().filter(|v| !v.is_empty()).count(), k);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn partial_modes_need_an_indispensable_same_leaf_exact_signature() {
    for template in [
        "multi_a(2,K0,K1,K2)",
        "multi_a(3,K0,K1,K2)",
        "and_v(v:pk(K0),multi_a(1,K1,K2))",
    ] {
        let (_, leaf, keys) = scripted(template);
        for mode in [
            TapSighashType::Single,
            TapSighashType::AllPlusAnyoneCanPay,
            TapSighashType::SinglePlusAnyoneCanPay,
        ] {
            let ops = [
                (keys[0].x_only_public_key().0, TapSighashType::All),
                (keys[1].x_only_public_key().0, mode),
            ];
            assert_eq!(
                leaf.validate_modes(&ops, None).is_ok(),
                template != "multi_a(2,K0,K1,K2)"
            );
            assert!(leaf
                .validate_modes(&ops, Some(bitcoin::psbt::PsbtSighashType::from_u32(1)))
                .is_err());
            assert!(leaf.validate_modes(&[ops[1]], None).is_err());
        }
        for mode in [TapSighashType::None, TapSighashType::NonePlusAnyoneCanPay] {
            assert!(leaf
                .validate_modes(&[(keys[0].x_only_public_key().0, mode)], None)
                .is_err());
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn hashlock_preimages_and_locktime_conditions_are_checked_by_the_vetted_satisfier() {
    let preimage = [0x50; 32]; // OP_SUCCESS byte values in pushed data have no opcode authority.
    let hash = sha256::Hash::hash(&preimage);
    let (mut psbt, leaf, keys) = scripted(&format!(
        "and_v(v:sha256({hash}),and_v(v:after(123),pk(K0)))"
    ));
    let key = keys[0].x_only_public_key().0;
    let ops = [(key, TapSighashType::All)];
    assert!(leaf.preflight_finalization(&psbt, 0, &ops).is_err());
    psbt.inputs[0]
        .sha256_preimages
        .insert(hash, preimage.to_vec());
    psbt.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(123);
    assert!(leaf.preflight_finalization(&psbt, 0, &ops).is_err()); // final sequence disables CLTV
    psbt.unsigned_tx.input[0].sequence = bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF;
    leaf.preflight_finalization(&psbt, 0, &ops).unwrap();
    assert!(leaf
        .conditions()
        .unwrap()
        .contains(&"absolute-lock:123".to_string()));
    let signature = sign(&psbt, &leaf, &keys[0], TapSighashType::All);
    psbt.inputs[0]
        .tap_script_sigs
        .insert((key, leaf.hash), signature);
    leaf.finalize(&mut psbt.clone(), 0).unwrap();
    psbt.inputs[0].sha256_preimages.insert(hash, vec![0; 32]);
    assert_eq!(
        leaf.finalize(&mut psbt, 0).unwrap_err(),
        "signing.invalid_preimage"
    );
    for (version, sequence, ok) in [
        (2, 5, true),
        (1, 5, false),
        (2, 4, false),
        (2, 1 << 31, false),
        (2, (1 << 22) | 5, false),
    ] {
        let (mut p, l, k) = scripted("and_v(v:older(5),pk(K0))");
        p.unsigned_tx.version = bitcoin::transaction::Version(version);
        p.unsigned_tx.input[0].sequence = bitcoin::Sequence(sequence);
        assert_eq!(
            l.preflight_finalization(&p, 0, &[(k[0].x_only_public_key().0, TapSighashType::All)])
                .is_ok(),
            ok
        );
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn qualified_scripts_keep_bounds_and_deny_unreviewed_alternative_execution() {
    let (_, old, keys) = fixture(false);
    let a = keys[0].x_only_public_key().0;
    let b = keys[1].x_only_public_key().0;
    for expression in [
        format!("or_i(pk({a}),pk({b}))"),
        format!("and_v(v:hash160({}),pk({a}))", "00".repeat(20)),
    ] {
        let ms: Miniscript<XOnlyPublicKey, Tap> = expression.parse().unwrap();
        assert!(SaleLeaf::parse(&ms.encode()).is_err());
    }
    assert_eq!(
        SaleLeaf::parse(&ScriptBuf::from_bytes(vec![0; 2049])).unwrap_err(),
        "signing.script_resource_bound"
    );
    let mut bytes = old.script.as_bytes().to_vec();
    bytes.push(0xab);
    assert!(SaleLeaf::parse(&ScriptBuf::from_bytes(bytes)).is_err());
}
