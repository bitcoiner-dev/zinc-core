//! Prevout authenticity at the software, hardware-preparation and review boundaries.

use crate::builder::{AddressScheme, Seed64, SignOptions, WalletBuilder, ZincWallet};
use crate::ordinals::types::{Inscription, Satpoint};
use base64::Engine;
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bdk_wallet::KeychainKind;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};

fn encoded(psbt: &Psbt) -> String {
    base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
}

fn funding(value: u64, script_pubkey: ScriptBuf, tag: u8) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey,
        }],
    }
}

fn mixed(scheme: AddressScheme) -> (ZincWallet, Psbt, Transaction) {
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([71; 64]))
        .with_scheme(scheme)
        .build()
        .unwrap();
    let branch = wallet
        .payment_wallet
        .as_mut()
        .unwrap_or(&mut wallet.vault_wallet);
    let own = branch
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let own_funding = funding(10_000, own.clone(), 72);
    let own_outpoint = OutPoint::new(own_funding.compute_txid(), 0);
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(own_funding.clone());
    let _ = graph.insert_anchor(
        own_funding.compute_txid(),
        ConfirmationBlockTime {
            block_id: BlockId {
                height: 100,
                hash: BlockHash::all_zeros(),
            },
            confirmation_time: 1_000,
        },
    );
    branch
        .apply_update(bdk_wallet::Update {
            tx_update: graph.into(),
            chain: Default::default(),
            last_active_indices: [(KeychainKind::External, 0)].into_iter().collect(),
        })
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    wallet.inscribed_utxos.insert(own_outpoint);
    wallet.inscriptions.push(Inscription {
        id: format!("{}i0", "ab".repeat(32)),
        number: 1,
        satpoint: Satpoint {
            outpoint: own_outpoint,
            offset: 0,
        },
        content_type: Some("text/plain".into()),
        value: Some(10_000),
        content_length: Some(1),
        timestamp: Some(1),
    });
    let foreign_script = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([73; 64]))
        .with_scheme(AddressScheme::Unified)
        .build()
        .unwrap()
        .peek_taproot_address(0)
        .script_pubkey();
    let foreign = funding(2_000, foreign_script.clone(), 74);
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: [OutPoint::new(foreign.compute_txid(), 0), own_outpoint]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(1_500),
                script_pubkey: own,
            },
            TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: foreign_script,
            },
        ],
    })
    .unwrap();
    psbt.inputs[0].witness_utxo = Some(foreign.output[0].clone());
    // A finalized foreign input is not selected for signing, but its amount still
    // determines the position of the following wallet inscription.
    psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&[&[1u8][..]]));
    psbt.inputs[1].witness_utxo = Some(own_funding.output[0].clone());
    psbt.inputs[1].non_witness_utxo = Some(own_funding);
    (wallet, psbt, foreign)
}

fn options() -> SignOptions {
    SignOptions {
        signing_addresses: None,
        sign_inputs: Some(vec![1]),
        sighash: None,
        finalize: false,
    }
}

fn assert_rejected(wallet: &mut ZincWallet, psbt: &Psbt, message: &str) {
    let payload = encoded(psbt);
    let software = wallet
        .sign_psbt(&payload, Some(options()))
        .expect_err("software must reject untrusted prevouts");
    let external = wallet
        .prepare_external_sign_psbt(&payload, Some(options()))
        .expect_err("external preparation must reject untrusted prevouts");
    assert!(software.contains(message), "{software}");
    assert!(external.contains(message), "{external}");
}

#[test]
fn non_taproot_signing_rejects_unproven_finalized_foreign_amount() {
    for finalized in [false, true] {
        let (mut wallet, mut psbt, _) = mixed(AddressScheme::Dual);
        psbt.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1_000);
        if !finalized {
            psbt.inputs[0].final_script_witness = None;
        }
        assert_rejected(&mut wallet, &psbt, "previous transaction");
    }
}

#[test]
fn supplied_foreign_proof_must_match_txid_vout_amount_and_script() {
    for case in 0..4 {
        let (mut wallet, mut psbt, foreign) = mixed(AddressScheme::Dual);
        psbt.inputs[0].non_witness_utxo = Some(foreign);
        match case {
            0 => psbt.unsigned_tx.input[0].previous_output.txid = Txid::from_byte_array([75; 32]),
            1 => psbt.unsigned_tx.input[0].previous_output.vout = 1,
            2 => psbt.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1_000),
            _ => psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = ScriptBuf::new(),
        }
        assert_rejected(&mut wallet, &psbt, "previous transaction");
        assert!(
            wallet.analyze_psbt(&encoded(&psbt)).is_err(),
            "review must reject contradictory metadata"
        );
    }
}

#[test]
fn truthful_multiparty_non_taproot_signing_accepts_both_proof_encodings() {
    for full_only in [false, true] {
        let (mut wallet, mut psbt, foreign) = mixed(AddressScheme::Dual);
        psbt.inputs[0].non_witness_utxo = Some(foreign);
        if full_only {
            psbt.inputs[0].witness_utxo = None;
        }
        let payload = encoded(&psbt);
        let result = wallet
            .sign_psbt(&payload, Some(options()))
            .expect("truthful multiparty signing");
        let signed = Psbt::deserialize(
            &base64::engine::general_purpose::STANDARD
                .decode(result)
                .unwrap(),
        )
        .unwrap();
        assert!(!signed.inputs[1].partial_sigs.is_empty());
        assert!(wallet
            .prepare_external_sign_psbt(&payload, Some(options()))
            .is_ok());
        assert!(wallet.analyze_psbt(&payload).is_ok());
    }
}

#[test]
fn taproot_only_wallet_signing_preserves_witness_only_foreign_support() {
    let (mut wallet, psbt, _) = mixed(AddressScheme::Unified);
    let payload = encoded(&psbt);
    let result = wallet
        .sign_psbt(&payload, Some(options()))
        .expect("Taproot binds all prevout amounts");
    let signed = Psbt::deserialize(
        &base64::engine::general_purpose::STANDARD
            .decode(result)
            .unwrap(),
    )
    .unwrap();
    assert!(signed.inputs[1].tap_key_sig.is_some());
    assert!(wallet
        .prepare_external_sign_psbt(&payload, Some(options()))
        .is_ok());
}

#[test]
fn unselected_wallet_taproot_input_cannot_exempt_non_taproot_signing() {
    let (mut wallet, mut psbt, _) = mixed(AddressScheme::Dual);
    let script = wallet
        .vault_wallet
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let previous = funding(5_000, script, 76);
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(previous.clone());
    let _ = graph.insert_anchor(
        previous.compute_txid(),
        ConfirmationBlockTime {
            block_id: BlockId {
                height: 100,
                hash: BlockHash::all_zeros(),
            },
            confirmation_time: 1_000,
        },
    );
    wallet
        .vault_wallet
        .apply_update(bdk_wallet::Update {
            tx_update: graph.into(),
            chain: Default::default(),
            last_active_indices: [(KeychainKind::External, 0)].into_iter().collect(),
        })
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    let mut input = psbt.unsigned_tx.input[1].clone();
    input.previous_output = OutPoint::new(previous.compute_txid(), 0);
    psbt.unsigned_tx.input.push(input);
    psbt.inputs.push(bitcoin::psbt::Input {
        witness_utxo: Some(previous.output[0].clone()),
        ..Default::default()
    });
    // Selecting only the payment input must still require proof for the foreign input.
    assert_rejected(&mut wallet, &psbt, "previous transaction");
    // Selecting only Taproot must retain the existing witness-only multiparty behavior,
    // even though an owned non-Taproot input is present but deliberately not signed.
    let taproot_only = Some(SignOptions {
        signing_addresses: None,
        sign_inputs: Some(vec![2]),
        sighash: None,
        finalize: false,
    });
    let payload = encoded(&psbt);
    assert!(wallet.analyze_psbt(&payload).is_ok());
    let result = wallet.sign_psbt(&payload, taproot_only.clone()).unwrap();
    let signed = Psbt::deserialize(
        &base64::engine::general_purpose::STANDARD
            .decode(result)
            .unwrap(),
    )
    .unwrap();
    assert!(signed.inputs[1].partial_sigs.is_empty());
    assert!(signed.inputs[2].tap_key_sig.is_some());
    assert!(wallet
        .prepare_external_sign_psbt(&payload, taproot_only)
        .is_ok());
}
