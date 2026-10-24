//! Public-signature return checks shared by native and actual WASM tests.
//! These deterministic keys are protocol fixtures, not wallet recovery phrases.
//! A verifier success grants no signing authority; callers still need Core preflight.
#![allow(clippy::unwrap_used)]
use crate::builder::WalletBuilder;
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{
    absolute, transaction, Amount, EcdsaSighashType, Network, OutPoint, Psbt, PublicKey, ScriptBuf,
    Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};

#[derive(Clone, Copy, Debug)]
enum Family {
    Taproot,
    NativeSegwit,
    NestedSegwit,
}
fn original(family: Family, requested: Option<u32>) -> Psbt {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let key = PublicKey::new(secret.public_key(&secp));
    let internal = Keypair::from_secret_key(&secp, &secret)
        .x_only_public_key()
        .0;
    let wpkh = ScriptBuf::new_p2wpkh(&key.wpubkey_hash().unwrap());
    let script = match family {
        Family::Taproot => ScriptBuf::new_p2tr(&secp, internal, None),
        Family::NativeSegwit => wpkh.clone(),
        Family::NestedSegwit => wpkh.to_p2sh(),
    };
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: script.clone(),
        }],
    };
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(funding.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(49_000),
            script_pubkey: script,
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(funding.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(funding);
    psbt.inputs[0].sighash_type = requested.map(bitcoin::psbt::PsbtSighashType::from_u32);
    if matches!(family, Family::NestedSegwit) {
        psbt.inputs[0].redeem_script = Some(wpkh);
    }
    if matches!(family, Family::Taproot) {
        psbt.inputs[0].tap_internal_key = Some(internal);
    }
    psbt
}
fn signed(original: &Psbt, family: Family, mode: u32, finalized: bool) -> Psbt {
    let mut result = original.clone();
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    if matches!(family, Family::Taproot) {
        let mode = TapSighashType::from_consensus_u8(u8::try_from(mode).unwrap()).unwrap();
        let prevout = original.inputs[0].witness_utxo.as_ref().unwrap();
        let all = vec![prevout];
        let prevouts = if (mode as u8) & 0x80 == 0 {
            Prevouts::All(&all)
        } else {
            Prevouts::One(0, prevout)
        };
        let hash = SighashCache::new(&original.unsigned_tx)
            .taproot_key_spend_signature_hash(0, &prevouts, mode)
            .unwrap();
        let key = Keypair::from_secret_key(&secp, &secret)
            .tap_tweak(&secp, None)
            .to_keypair();
        let signature = bitcoin::taproot::Signature {
            signature: secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &key),
            sighash_type: mode,
        };
        if finalized {
            result.inputs[0].final_script_witness =
                Some(Witness::from_slice(&[signature.to_vec()]));
        } else {
            result.inputs[0].tap_key_sig = Some(signature);
        }
    } else {
        let mode = EcdsaSighashType::from_standard(mode).unwrap();
        let mut signing = original.clone();
        signing.inputs[0].sighash_type = Some(mode.into());
        let (message, _) = signing
            .sighash_ecdsa(0, &mut SighashCache::new(&original.unsigned_tx))
            .unwrap();
        let signature = bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&message, &secret),
            sighash_type: mode,
        };
        let key = PublicKey::new(secret.public_key(&secp));
        if finalized {
            result.inputs[0].final_script_witness =
                Some(Witness::from_slice(&[signature.to_vec(), key.to_bytes()]));
            if matches!(family, Family::NestedSegwit) {
                result.inputs[0].final_script_sig = Some(nested_script_sig(original));
            }
        } else {
            result.inputs[0].partial_sigs.insert(key, signature);
        }
    }
    result
}
fn nested_script_sig(psbt: &Psbt) -> ScriptBuf {
    let redeem = psbt.inputs[0].redeem_script.as_ref().unwrap();
    bitcoin::script::Builder::new()
        .push_slice(bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec()).unwrap())
        .into_script()
}
fn verify(original: &Psbt, returned: &Psbt) -> Result<String, String> {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let address = bitcoin::Address::p2tr(
        &secp,
        Keypair::from_secret_key(&secp, &secret)
            .x_only_public_key()
            .0,
        None,
        Network::Regtest,
    );
    let wallet = WalletBuilder::from_watch_only(Network::Regtest)
        .with_watch_address(&address.to_string())
        .unwrap()
        .build()
        .unwrap();
    wallet.verify_external_signed_psbt(
        &STANDARD.encode(original.serialize()),
        &STANDARD.encode(returned.serialize()),
        Some(&[0]),
        false,
    )
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_return_accepts_only_the_approved_default_or_explicit_mode() {
    for family in [Family::Taproot, Family::NativeSegwit, Family::NestedSegwit] {
        let modes: &[u32] = if matches!(family, Family::Taproot) {
            &[0, 1, 2, 3, 129, 130, 131]
        } else {
            &[1, 2, 3, 129, 130, 131]
        };
        for finalized in [false, true] {
            for mode in modes {
                let original = original(family, Some(*mode));
                assert!(
                    verify(&original, &signed(&original, family, *mode, finalized)).is_ok(),
                    "{family:?} {mode} {finalized}"
                );
            }
            let default = u32::from(!matches!(family, Family::Taproot));
            let original = original(family, None);
            assert!(verify(&original, &signed(&original, family, default, finalized)).is_ok());
        }
    }
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_return_refuses_a_valid_signature_for_an_unapproved_mode() {
    for family in [Family::Taproot, Family::NativeSegwit, Family::NestedSegwit] {
        let modes: &[u32] = if matches!(family, Family::Taproot) {
            &[0, 1, 2, 3, 129, 130, 131]
        } else {
            &[1, 2, 3, 129, 130, 131]
        };
        for finalized in [false, true] {
            for expected in modes {
                let original = original(family, Some(*expected));
                for actual in modes {
                    if actual == expected {
                        continue;
                    }
                    let mut returned = signed(&original, family, *actual, finalized);
                    returned.inputs[0].sighash_type =
                        Some(bitcoin::psbt::PsbtSighashType::from_u32(*actual));
                    let error = verify(&original, &returned).expect_err(
                        "valid device signatures must not choose a different commitment",
                    );
                    assert!(error.contains("approved sighash"), "{error}");
                }
            }
        }
        let default = u32::from(!matches!(family, Family::Taproot));
        let original = original(family, None);
        for actual in modes {
            if *actual != default {
                assert!(verify(&original, &signed(&original, family, *actual, false)).is_err());
            }
        }
    }
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_return_refuses_an_unapproved_final_script_sig() {
    for family in [Family::Taproot, Family::NativeSegwit, Family::NestedSegwit] {
        let mode = u32::from(!matches!(family, Family::Taproot));
        let original = original(family, None);
        for finalized in [false, true] {
            let mut returned = signed(&original, family, mode, finalized);
            returned.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
            assert!(
                verify(&original, &returned).is_err(),
                "{family:?} finalized={finalized}"
            );
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_return_requires_the_original_nested_redeem_push_when_finalized() {
    let original = original(Family::NestedSegwit, None);
    let valid = signed(&original, Family::NestedSegwit, 1, true);
    assert!(verify(&original, &valid).is_ok());
    for script_sig in [None, Some(ScriptBuf::new())] {
        let mut returned = valid.clone();
        returned.inputs[0].final_script_sig = script_sig;
        assert!(verify(&original, &returned)
            .unwrap_err()
            .contains("missing its redeem script"));
    }
    // A non-minimal push has the same stack item, but is not the canonical
    // BIP141 nested witness form. It must not survive the return boundary.
    let redeem = original.inputs[0].redeem_script.as_ref().unwrap();
    let mut nonminimal = vec![0x4c, u8::try_from(redeem.len()).unwrap()];
    nonminimal.extend_from_slice(redeem.as_bytes());
    let mut returned = valid;
    returned.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(nonminimal));
    assert!(verify(&original, &returned)
        .unwrap_err()
        .contains("changed the approved redeem script"));
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_return_accepts_empty_native_script_sig_and_discards_forged_metadata() {
    for family in [Family::Taproot, Family::NativeSegwit] {
        let mode = u32::from(!matches!(family, Family::Taproot));
        let original = original(family, None);
        let mut returned = signed(&original, family, mode, true);
        returned.inputs[0].final_script_sig = Some(ScriptBuf::new());
        // A device may strip or rewrite public metadata; only the approved
        // original may be used to check and return the actual signature.
        returned.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1);
        returned.inputs[0].non_witness_utxo = None;
        returned.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(131));
        let result = Psbt::deserialize(
            &STANDARD
                .decode(verify(&original, &returned).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            result.inputs[0].witness_utxo,
            original.inputs[0].witness_utxo
        );
        assert_eq!(
            result.inputs[0].non_witness_utxo,
            original.inputs[0].non_witness_utxo
        );
        assert_eq!(
            result.inputs[0].sighash_type,
            original.inputs[0].sighash_type
        );
        assert_eq!(result.unsigned_tx, original.unsigned_tx);
    }
}
