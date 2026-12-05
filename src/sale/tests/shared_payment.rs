//! Proofs of signature composition, not authorization to sign a live request.
//! Reuses the repository's public test scalar bytes; contains no recovery phrase.
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{
    absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction,
    TxIn, TxOut, Txid, Witness,
};

const CARRIER: u64 = 330;
const PAYMENT: u64 = 99_330;

fn fixture_key(byte: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[byte; 32]).unwrap(),
    )
    .tap_tweak(&Secp256k1::new(), None)
    .to_keypair()
}
fn script(byte: u8) -> ScriptBuf {
    let (key, _) = fixture_key(byte).x_only_public_key();
    ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
        key,
    ))
}
fn coin(value: u64, byte: u8) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script(byte),
    }
}
fn input(byte: u8) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array([byte; 32]), 0),
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    }
}
fn tx(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs,
        output: outputs,
    }
}
fn message(tx: &Transaction, index: usize, coins: &[TxOut], mode: TapSighashType) -> Message {
    Message::from_digest(
        SighashCache::new(tx)
            .taproot_key_spend_signature_hash(index, &Prevouts::All(coins), mode)
            .unwrap()
            .to_byte_array(),
    )
}
fn sign(
    tx: &Transaction,
    coins: &[TxOut],
    index: usize,
    mode: TapSighashType,
) -> bitcoin::secp256k1::schnorr::Signature {
    Secp256k1::new().sign_schnorr_no_aux_rand(&message(tx, index, coins, mode), &fixture_key(1))
}
fn verifies(
    signature: &bitcoin::secp256k1::schnorr::Signature,
    tx: &Transaction,
    coins: &[TxOut],
    index: usize,
    mode: TapSighashType,
) -> bool {
    Secp256k1::verification_only()
        .verify_schnorr(
            signature,
            &message(tx, index, coins, mode),
            &fixture_key(1).x_only_public_key().0,
        )
        .is_ok()
}
fn return_tx(byte: u8) -> Transaction {
    tx(vec![input(byte)], vec![coin(CARRIER, 2)])
}

#[test]
fn shared_payment_recovery_signatures_combine_and_consume_wallet_btc() {
    for count in [2usize, 3, 8] {
        let mode = TapSighashType::AllPlusAnyoneCanPay;
        let originals: Vec<_> = (0..count)
            .map(|i| return_tx(u8::try_from(50 + i).unwrap()))
            .collect();
        let prevouts = vec![coin(CARRIER, 1); count];
        let signatures: Vec<_> = originals
            .iter()
            .map(|t| sign(t, &prevouts[..1], 0, mode))
            .collect();
        let completed = tx(
            originals.iter().map(|t| t.input[0].clone()).collect(),
            vec![coin(CARRIER, 2)],
        );
        for (index, signature) in signatures.iter().enumerate() {
            assert!(verifies(
                signature,
                &originals[index],
                &prevouts[..1],
                0,
                mode
            ));
            assert!(verifies(signature, &completed, &prevouts, index, mode));
        }
        assert_eq!(completed.output, originals[0].output);
        let wallet_debit =
            CARRIER * u64::try_from(count).unwrap() - completed.output[0].value.to_sat();
        assert_eq!(wallet_debit, CARRIER * u64::try_from(count - 1).unwrap());
        // Every standalone full-value return passes its local amount equality.
        assert!(originals
            .iter()
            .all(|t| t.output[0].value == prevouts[0].value));
    }
}

#[test]
fn shared_payment_input_order_can_choose_which_inscription_burns() {
    use crate::ordinals::shield::analyze_psbt;
    use std::collections::HashMap;
    let originals = [return_tx(50), return_tx(51)];
    let coins = vec![coin(CARRIER, 1); 2];
    let mode = TapSighashType::AllPlusAnyoneCanPay;
    let sigs = originals.each_ref().map(|t| sign(t, &coins[..1], 0, mode));
    let ids = [
        format!("{}i0", "50".repeat(32)),
        format!("{}i0", "51".repeat(32)),
    ];
    let known = HashMap::from([
        (
            (originals[0].input[0].previous_output.txid, 0),
            vec![(ids[0].clone(), 0)],
        ),
        (
            (originals[1].input[0].previous_output.txid, 0),
            vec![(ids[1].clone(), 0)],
        ),
    ]);
    for order in [[0, 1], [1, 0]] {
        let completed = tx(
            order
                .iter()
                .map(|i| originals[*i].input[0].clone())
                .collect(),
            vec![coin(CARRIER, 2)],
        );
        for (index, source) in order.iter().enumerate() {
            assert!(verifies(&sigs[*source], &completed, &coins, index, mode));
        }
        let mut psbt = bitcoin::Psbt::from_unsigned_tx(completed).unwrap();
        for input in &mut psbt.inputs {
            input.witness_utxo = Some(coin(CARRIER, 1));
        }
        let analysis = analyze_psbt(&psbt, &known, bitcoin::Network::Regtest).unwrap();
        assert_eq!(
            analysis.inscription_destinations[&ids[order[0]]].vout,
            Some(0)
        );
        assert_eq!(analysis.inscription_destinations[&ids[order[1]]].vout, None);
    }
}

#[test]
fn shared_payment_all_and_default_negative_controls_reject_added_inputs() {
    let original = return_tx(50);
    let coins = vec![coin(CARRIER, 1); 2];
    let completed = tx(vec![input(50), input(51)], original.output.clone());
    for mode in [TapSighashType::All, TapSighashType::Default] {
        assert!(!verifies(
            &sign(&original, &coins[..1], 0, mode),
            &completed,
            &coins,
            0,
            mode
        ));
    }
}

#[test]
fn shared_payment_recovery_still_commits_to_every_output() {
    let original = return_tx(50);
    let coins = vec![coin(CARRIER, 1)];
    let mode = TapSighashType::AllPlusAnyoneCanPay;
    let signature = sign(&original, &coins, 0, mode);
    for mutation in 0..4 {
        let mut changed = original.clone();
        match mutation {
            0 => changed.output[0].value = Amount::from_sat(CARRIER - 1),
            1 => changed.output[0].script_pubkey = script(3),
            2 => changed.output.push(coin(1, 2)),
            _ => changed.output.clear(),
        }
        assert!(!verifies(&signature, &changed, &coins, 0, mode));
    }
}

#[test]
fn shared_payment_distinct_return_scripts_prevent_one_output_reuse() {
    let original_a = return_tx(50);
    let mut original_b = return_tx(51);
    original_b.output[0].script_pubkey = script(3);
    let coins = vec![coin(CARRIER, 1); 2];
    let mode = TapSighashType::AllPlusAnyoneCanPay;
    let a = sign(&original_a, &coins[..1], 0, mode);
    let b = sign(&original_b, &coins[..1], 0, mode);
    for outputs in [
        original_a.output.clone(),
        original_b.output.clone(),
        vec![original_a.output[0].clone(), original_b.output[0].clone()],
    ] {
        let completed = tx(vec![input(50), input(51)], outputs);
        assert!(
            !(verifies(&a, &completed, &coins, 0, mode)
                && verifies(&b, &completed, &coins, 1, mode))
        );
    }
}

#[test]
fn shared_payment_distinct_transaction_version_or_locktime_prevents_composition() {
    let original = return_tx(50);
    let coins = vec![coin(CARRIER, 1)];
    let mode = TapSighashType::AllPlusAnyoneCanPay;
    let signature = sign(&original, &coins, 0, mode);
    for mutation in 0..2 {
        let mut changed = original.clone();
        if mutation == 0 {
            changed.version = transaction::Version::ONE;
        } else {
            changed.lock_time = absolute::LockTime::from_consensus(1);
        }
        assert!(!verifies(&signature, &changed, &coins, 0, mode));
    }
}

#[test]
fn shared_payment_single_acp_requires_a_separate_payout_for_each_input() {
    let mode = TapSighashType::SinglePlusAnyoneCanPay;
    let originals = [
        tx(vec![input(50)], vec![coin(PAYMENT, 2)]),
        tx(vec![input(51)], vec![coin(PAYMENT, 2)]),
    ];
    let coins = vec![coin(CARRIER, 1), coin(CARRIER, 1), coin(198_500, 3)];
    let signatures = originals.map(|t| sign(&t, &coins[..1], 0, mode));
    let completed = tx(
        vec![input(50), input(51), input(52)],
        vec![coin(PAYMENT, 2), coin(PAYMENT, 2)],
    );
    for (index, signature) in signatures.iter().enumerate() {
        assert!(verifies(signature, &completed, &coins, index, mode));
    }
    assert_eq!(
        coins.iter().map(|c| c.value.to_sat()).sum::<u64>()
            - completed
                .output
                .iter()
                .map(|c| c.value.to_sat())
                .sum::<u64>(),
        500
    );
    let insufficient = tx(completed.input.clone(), vec![coin(PAYMENT, 2)]);
    assert!(SighashCache::new(&insufficient)
        .taproot_key_spend_signature_hash(1, &Prevouts::All(&coins), mode)
        .is_err());
}

#[test]
fn shared_payment_existing_package_authority_does_not_bind_separate_releases() {
    use crate::builder::AddressScheme;
    let (mut wallet, mut first, first_assets) = super::return_authorization_package(true);
    let mut second = first.clone();
    let (_, roots, _) = crate::tests::scoped_signing::setup(AddressScheme::Unified);
    let root = roots.inputs[2].non_witness_utxo.clone().unwrap();
    let source = OutPoint::new(root.compute_txid(), 0);
    let mut parent = super::decode(&second.entries[0].psbt);
    assert_ne!(parent.unsigned_tx.input[0].previous_output, source);
    parent.unsigned_tx.input[0].previous_output = source;
    parent.inputs[0] = roots.inputs[2].clone();
    parent.inputs[0].tap_key_sig = None;
    parent.inputs[0].sighash_type = None;
    second.entries[0].psbt = super::encode(&parent);
    let second_assets: Vec<_> = first_assets
        .iter()
        .enumerate()
        .map(|(index, asset)| {
            let mut asset = asset.clone();
            asset.id = format!("{}i0", format!("{:02x}", 71 + index).repeat(32));
            asset.satpoint.outpoint = source;
            asset
        })
        .collect();
    for entry in &mut second.entries {
        entry.sale.as_mut().unwrap().inscription_ids =
            second_assets.iter().map(|a| a.id.clone()).collect();
    }
    for entry in &mut second.entries[1..] {
        let mut child = super::decode(&entry.psbt);
        child.unsigned_tx.input[0].previous_output =
            OutPoint::new(parent.unsigned_tx.compute_txid(), 0);
        child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
        entry.psbt = super::encode(&child);
    }
    wallet.inscriptions = first_assets.iter().chain(&second_assets).cloned().collect();
    wallet.inscribed_utxos = wallet
        .inscriptions
        .iter()
        .map(|a| a.satpoint.outpoint)
        .collect();
    super::ready_utxos(&mut wallet);
    let first_review = super::authorize(&mut wallet, &mut first, first_assets);
    let first_return = &first_review.entries[2];
    assert_eq!(
        first_return.analysis.warning_level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    assert_eq!(
        first_return
            .action
            .conditional_recovery
            .as_ref()
            .unwrap()
            .payment_reuse,
        "possible-across-authorizations"
    );
    let signed_a = wallet.sign_psbt_batch(&first).unwrap();
    // A second approval clears/replaces local review state, not the first
    // Bitcoin signature. Both requests have independently valid package graphs.
    let second_review = super::authorize(&mut wallet, &mut second, second_assets);
    assert_eq!(
        second_review.entries[2]
            .action
            .conditional_recovery
            .as_ref()
            .unwrap()
            .payment_reuse,
        "possible-across-authorizations"
    );
    let signed_b = wallet.sign_psbt_batch(&second).unwrap();
    let a = super::decode(&signed_a[2].psbt);
    let b = super::decode(&signed_b[2].psbt);
    assert_eq!(a.unsigned_tx.output, b.unsigned_tx.output);
    let completed = tx(
        vec![
            a.unsigned_tx.input[0].clone(),
            b.unsigned_tx.input[0].clone(),
        ],
        a.unsigned_tx.output.clone(),
    );
    let coins = [
        a.spend_utxo(0).unwrap().clone(),
        b.spend_utxo(0).unwrap().clone(),
    ];
    for (index, psbt) in [&a, &b].into_iter().enumerate() {
        let signature = psbt.inputs[0].tap_key_sig.unwrap();
        let public_key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(
            &coins[index].script_pubkey.as_bytes()[2..],
        )
        .unwrap();
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature.signature,
                &message(&completed, index, &coins, signature.sighash_type),
                &public_key,
            )
            .unwrap();
    }
    assert_eq!(
        coins.iter().map(|c| c.value.to_sat()).sum::<u64>() - completed.output[0].value.to_sat(),
        20_000
    );
}

#[test]
fn shared_payment_sale_and_recovery_can_also_reuse_one_owned_payment() {
    let sale = tx(vec![input(50)], vec![coin(PAYMENT, 2)]);
    let recovery = tx(vec![input(51)], vec![coin(PAYMENT, 2)]);
    let coins = [coin(CARRIER, 1), coin(PAYMENT, 1)];
    let sale_mode = TapSighashType::SinglePlusAnyoneCanPay;
    let return_mode = TapSighashType::AllPlusAnyoneCanPay;
    let sale_signature = sign(&sale, &coins[..1], 0, sale_mode);
    let return_signature = sign(&recovery, &coins[1..], 0, return_mode);
    let completed = tx(vec![input(50), input(51)], vec![coin(PAYMENT, 2)]);
    assert!(verifies(&sale_signature, &completed, &coins, 0, sale_mode));
    assert!(verifies(
        &return_signature,
        &completed,
        &coins,
        1,
        return_mode
    ));
    // The paired sale output is paid, but the separately authorized recovery
    // input funds it. Counting that output twice invents net sale proceeds.
    assert_eq!(
        coins.iter().map(|c| c.value.to_sat()).sum::<u64>() - completed.output[0].value.to_sat(),
        CARRIER
    );
    assert_eq!(sale.output, recovery.output);
}
