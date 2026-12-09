//! Inscription reveals (taproot script-path spends) in PSBT batches.
use crate::builder::PaymentAddressType;
use crate::builder::{AddressScheme, ZincWallet};
use crate::psbt_batch::PsbtBatchRequestV1;
use crate::tests::scoped_signing::{
    batch_entry, decode, encode, ready_utxos, setup, setup_versioned,
};
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_ENDIF, OP_IF};
use bitcoin::opcodes::OP_FALSE;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut};
use std::str::FromStr;

pub(crate) fn wallet_key(wallet: &ZincWallet) -> XOnlyPublicKey {
    XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(0).unwrap()).unwrap()
}

pub(crate) fn envelope(key: XOnlyPublicKey) -> ScriptBuf {
    bitcoin::script::Builder::new()
        .push_x_only_key(&key)
        .push_opcode(OP_CHECKSIG)
        .push_opcode(OP_FALSE)
        .push_opcode(OP_IF)
        .push_slice(b"ord")
        .push_slice([1u8])
        .push_slice(b"text/plain")
        .push_int(0)
        .push_slice(b"zinc")
        .push_opcode(OP_ENDIF)
        .into_script()
}

/// (commit spk, leaf, control block) for a one-leaf tree under `internal`.
pub(crate) fn taptree(internal: XOnlyPublicKey, leaf: &ScriptBuf) -> (ScriptBuf, ControlBlock) {
    let secp = Secp256k1::verification_only();
    let info = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, internal)
        .unwrap();
    let control = info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    (ScriptBuf::new_p2tr_tweaked(info.output_key()), control)
}

/// A commit spending the fixture's owned input 1 into `commit_spk`, with change.
pub(crate) fn commit_psbt(fixture: &Psbt, commit_spk: ScriptBuf) -> Psbt {
    let own = fixture.spend_utxo(1).unwrap().clone();
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: fixture.unsigned_tx.input[1].previous_output,
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: commit_spk,
            },
            TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: own.script_pubkey.clone(),
            },
        ],
    })
    .unwrap();
    psbt.inputs[0] = fixture.inputs[1].clone();
    psbt
}

/// The commit as it will be broadcast, for the txid its reveal spends: a
/// nested `SegWit` input's scriptSig is a push of its redeem script.
pub(crate) fn signed_shape(commit: &Psbt) -> Transaction {
    let mut tx = commit.unsigned_tx.clone();
    for (txin, input) in tx.input.iter_mut().zip(&commit.inputs) {
        if let Some(redeem) = &input.redeem_script {
            txin.script_sig = bitcoin::script::Builder::new()
                .push_slice(bitcoin::script::PushBytesBuf::try_from(redeem.to_bytes()).unwrap())
                .into_script();
        }
    }
    tx
}

/// The reveal a site builds: spend the commit output through the envelope
/// leaf, carrying the empty-fingerprint origin and no internal key.
pub(crate) fn reveal_psbt(
    commit: &Transaction,
    key: XOnlyPublicKey,
    leaf: &ScriptBuf,
    control: ControlBlock,
    destination: ScriptBuf,
) -> Psbt {
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(commit.compute_txid(), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: destination,
        }],
    })
    .unwrap();
    psbt.inputs[0].witness_utxo = Some(commit.output[0].clone());
    psbt.inputs[0]
        .tap_scripts
        .insert(control, (leaf.clone(), LeafVersion::TapScript));
    psbt.inputs[0].tap_key_origins.insert(
        key,
        (
            vec![TapLeafHash::from_script(leaf, LeafVersion::TapScript)],
            (
                bitcoin::bip32::Fingerprint::default(),
                bitcoin::bip32::DerivationPath::default(),
            ),
        ),
    );
    psbt
}

pub(crate) struct Case {
    pub wallet: ZincWallet,
    pub commit: Psbt,
    pub reveal: Psbt,
}

pub(crate) fn case() -> Case {
    case_for(AddressScheme::Unified, PaymentAddressType::NativeSegwit)
}

/// The same commit and reveal for a wallet of `scheme` whose commit spends
/// its payment coin.
pub(crate) fn case_for(scheme: AddressScheme, payment: PaymentAddressType) -> Case {
    let (mut wallet, fixture, _) =
        setup_versioned(scheme, payment, bitcoin::transaction::Version::TWO, 1_000);
    ready_utxos(&mut wallet);
    let key = wallet_key(&wallet);
    let leaf = envelope(key);
    let (commit_spk, control) = taptree(key, &leaf);
    let mut commit = commit_psbt(&fixture, commit_spk);
    // The shared fixture's nested input declares a redeem script that does
    // not hash to its coin; a real builder declares the wallet's own.
    if commit.inputs[0].redeem_script.is_some() {
        let coin = commit.spend_utxo(0).unwrap().script_pubkey.clone();
        commit.inputs[0].redeem_script = wallet.own_nested_redeem_script(&coin);
    }
    let destination = wallet.peek_taproot_address(0).script_pubkey();
    let reveal = reveal_psbt(&signed_shape(&commit), key, &leaf, control, destination);
    Case {
        wallet,
        commit,
        reveal,
    }
}

fn request(entries: Vec<crate::psbt_batch::PsbtSigningEntryV1>) -> PsbtBatchRequestV1 {
    PsbtBatchRequestV1 {
        version: 1,
        entries,
        review: None,
    }
}

fn commit_and_reveal(commit: &Psbt, reveal: &Psbt) -> PsbtBatchRequestV1 {
    request(vec![
        batch_entry("commit", commit, 0, true),
        batch_entry("reveal", reveal, 0, true),
    ])
}

/// Plan, bind the review, and sign, as a host does after showing the plan.
fn review_and_sign(
    wallet: &mut ZincWallet,
    mut batch: PsbtBatchRequestV1,
) -> Result<
    (
        crate::psbt_batch::PsbtBatchSigningPlanV1,
        Vec<crate::psbt_batch::SignedPsbtEntryV1>,
    ),
    String,
> {
    let plan = wallet.preflight_psbt_batch_plan(&batch)?;
    batch.review = Some(plan.review_binding());
    let signed = wallet.sign_psbt_batch(&batch)?;
    Ok((plan, signed))
}

/// The reveal input carries exactly `[signature, leaf, control block]` and
/// the signature verifies for that leaf against the final transaction.
fn assert_complete_reveal_witness(signed: &Psbt, key: XOnlyPublicKey, leaf: &ScriptBuf) {
    use bitcoin::hashes::Hash;
    use bitcoin::sighash::{Prevouts, SighashCache};
    let input = &signed.inputs[0];
    let witness = input
        .final_script_witness
        .as_ref()
        .expect("finalize completes the script-path witness");
    assert_eq!(witness.len(), 3, "signature, leaf script, control block");
    assert_eq!(witness.nth(1).unwrap(), leaf.as_bytes());
    let control = ControlBlock::decode(witness.nth(2).unwrap()).unwrap();
    let prevout = input.witness_utxo.clone().unwrap();
    assert!(control.verify_taproot_commitment(
        &Secp256k1::verification_only(),
        XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).unwrap(),
        leaf,
    ));
    assert!(input.tap_scripts.is_empty() && input.tap_script_sigs.is_empty());
    let signature = bitcoin::taproot::Signature::from_slice(witness.nth(0).unwrap()).unwrap();
    let tx = signed.clone().extract_tx().expect("the reveal is complete");
    let hash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            signature.sighash_type,
        )
        .unwrap();
    Secp256k1::verification_only()
        .verify_schnorr(
            &signature.signature,
            &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
            &key,
        )
        .expect("the reveal signature verifies for its leaf");
}

#[test]
fn commit_and_reveal_in_one_batch_are_reviewed_signed_and_finalized() {
    let Case {
        mut wallet,
        commit,
        reveal,
    } = case();
    let key = wallet_key(&wallet);
    let batch = commit_and_reveal(&commit, &reveal);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap(), ["reveal"]);
    // Hosts skip the backend review for the reveal: no backend could see a
    // commit that has not been broadcast.
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &batch.entries[..1]).unwrap();

    let (plan, signed) = review_and_sign(&mut wallet, batch).unwrap();
    let operation = &plan.entries[1].operations[0];
    assert_eq!(operation.kind, "p2tr-inscription-reveal");
    assert_eq!(operation.public_key, key.to_string());
    assert_eq!(operation.key_form.as_deref(), Some("raw"));
    assert_eq!(
        operation.leaf_hash,
        Some(TapLeafHash::from_script(&envelope(key), LeafVersion::TapScript).to_string())
    );
    assert!(operation.derivation_path.starts_with("m/86'/1'/"));
    assert_eq!(plan.entries[0].operations[0].kind, "p2tr-key-path");
    assert_ne!(
        plan.entries[1].review_facts.level,
        crate::ordinals::shield::WarningLevel::Danger
    );
    // The review shows what the reveal makes.
    let analysis = wallet.analyze_psbt_with_wallet_context(&reveal).unwrap();
    assert_eq!(analysis.new_inscriptions.len(), 1);
    assert_eq!(analysis.new_inscriptions[0].content_type, "text/plain");

    let commit_signed = decode(&signed[0].psbt);
    assert!(commit_signed.inputs[0].final_script_witness.is_some());
    let commit_tx = commit_signed.extract_tx().unwrap();
    assert_eq!(commit_tx.compute_txid(), commit.unsigned_tx.compute_txid());
    let reveal_signed = decode(&signed[1].psbt);
    assert_eq!(
        reveal_signed.unsigned_tx.input[0].previous_output,
        OutPoint::new(commit_tx.compute_txid(), 0)
    );
    assert_complete_reveal_witness(&reveal_signed, key, &envelope(key));
}

#[test]
fn a_reveal_alone_is_planned_as_an_inscription_reveal_after_its_review() {
    let Case {
        mut wallet,
        commit,
        mut reveal,
    } = case();
    let key = wallet_key(&wallet);
    // A confirmed commit: the backend review authenticates the parent.
    reveal.inputs[0].non_witness_utxo = Some(commit.unsigned_tx.clone());
    let batch = request(vec![batch_entry("reveal", &reveal, 0, true)]);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
    assert!(wallet
        .preflight_psbt_batch_plan(&batch)
        .unwrap_err()
        .contains("review_required"));
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &batch.entries).unwrap();
    let (plan, signed) = review_and_sign(&mut wallet, batch).unwrap();
    assert_eq!(
        plan.entries[0].operations[0].kind,
        "p2tr-inscription-reveal"
    );
    assert_complete_reveal_witness(&decode(&signed[0].psbt), key, &envelope(key));
}

#[test]
fn finalize_completes_a_single_psbt_reveal_and_is_otherwise_unchanged() {
    let Case {
        mut wallet, reveal, ..
    } = case();
    let key = wallet_key(&wallet);
    let sign = |wallet: &mut ZincWallet, finalize: bool| {
        decode(
            &wallet
                .sign_psbt(
                    &encode(&reveal),
                    Some(crate::builder::SignOptions {
                        signing_addresses: None,
                        sign_inputs: None,
                        sighash: None,
                        finalize,
                    }),
                )
                .unwrap(),
        )
    };
    assert_complete_reveal_witness(&sign(&mut wallet, true), key, &envelope(key));
    let unfinalized = sign(&mut wallet, false);
    assert!(unfinalized.inputs[0].final_script_witness.is_none());
    assert_eq!(unfinalized.inputs[0].tap_script_sigs.len(), 1);
}

#[test]
fn finalize_leaves_a_leaf_that_needs_more_than_our_signature() {
    use bitcoin::opcodes::all::OP_CHECKSIGVERIFY;
    let (mut wallet, fixture, _) = setup(AddressScheme::Unified);
    ready_utxos(&mut wallet);
    let key = wallet_key(&wallet);
    let other = XOnlyPublicKey::from_str(
        "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
    )
    .unwrap();
    // Our key, an ord envelope and a commitment: signed, but a second key is
    // required, so one signature is not a complete witness.
    let leaf = bitcoin::script::Builder::new()
        .push_x_only_key(&key)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_x_only_key(&other)
        .push_opcode(OP_CHECKSIG)
        .push_opcode(OP_FALSE)
        .push_opcode(OP_IF)
        .push_slice(b"ord")
        .push_opcode(OP_ENDIF)
        .into_script();
    let (spk, control) = taptree(key, &leaf);
    let commit = commit_psbt(&fixture, spk);
    let destination = wallet.peek_taproot_address(0).script_pubkey();
    let reveal = reveal_psbt(&commit.unsigned_tx, key, &leaf, control, destination);
    let signed = decode(
        &wallet
            .sign_psbt(
                &encode(&reveal),
                Some(crate::builder::SignOptions {
                    signing_addresses: None,
                    sign_inputs: None,
                    sighash: None,
                    finalize: true,
                }),
            )
            .unwrap(),
    );
    assert_eq!(signed.inputs[0].tap_script_sigs.len(), 1);
    assert!(signed.inputs[0].final_script_witness.is_none());
}

/// A reveal variant the batch must refuse: not as a reveal of its sibling
/// commit, not through the script-path gate, and not after a backend review.
/// Nothing is signed in any of them.
fn assert_refused(variant: impl Fn(&mut Case)) {
    let mut case = case();
    variant(&mut case);
    let Case {
        mut wallet,
        commit,
        mut reveal,
    } = case;
    let batch = commit_and_reveal(&commit, &reveal);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &batch.entries[..1]).unwrap();
    assert!(review_and_sign(&mut wallet, batch).is_err());

    let entry = batch_entry("reveal", &reveal, 0, true);
    if let Ok((_, prepared, indices)) = wallet.prepare_selected_psbt(
        &entry.psbt,
        Some(&entry.effective_options().unwrap()),
        false,
    ) {
        assert!(wallet
            .batch_script_path_inputs(&prepared, &indices, false)
            .unwrap()
            .is_empty());
    }

    reveal.inputs[0].non_witness_utxo = Some(commit.unsigned_tx.clone());
    let alone = request(vec![batch_entry("reveal", &reveal, 0, true)]);
    let _ = crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &alone.entries);
    assert!(review_and_sign(&mut wallet, alone).is_err());
}

fn rebuild(case: &mut Case, internal: XOnlyPublicKey, leaf: ScriptBuf, key: XOnlyPublicKey) {
    let (spk, control) = taptree(internal, &leaf);
    case.commit.unsigned_tx.output[0].script_pubkey = spk;
    let destination = case.wallet.peek_taproot_address(0).script_pubkey();
    case.reveal = reveal_psbt(&case.commit.unsigned_tx, key, &leaf, control, destination);
}

fn foreign_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_str("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
        .unwrap()
}

#[test]
fn a_leaf_that_does_not_push_our_key_is_refused() {
    assert_refused(|case| {
        let key = wallet_key(&case.wallet);
        rebuild(case, key, envelope(foreign_key()), key);
    });
}

#[test]
fn a_control_block_the_prevout_does_not_commit_to_is_refused() {
    assert_refused(|case| {
        let key = wallet_key(&case.wallet);
        let leaf = envelope(key);
        let (_, control) = taptree(key, &leaf);
        // The commit pays a different tree; the reveal keeps its own proof.
        let (other_spk, _) = taptree(foreign_key(), &leaf);
        case.commit.unsigned_tx.output[0].script_pubkey = other_spk;
        let destination = case.wallet.peek_taproot_address(0).script_pubkey();
        case.reveal = reveal_psbt(&case.commit.unsigned_tx, key, &leaf, control, destination);
    });
}

#[test]
fn a_leaf_without_an_ord_envelope_is_refused() {
    assert_refused(|case| {
        let key = wallet_key(&case.wallet);
        let leaf = bitcoin::script::Builder::new()
            .push_x_only_key(&key)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        rebuild(case, key, leaf, key);
    });
}

#[test]
fn a_reveal_with_a_second_leaf_is_refused() {
    assert_refused(|case| {
        let key = wallet_key(&case.wallet);
        let leaf = envelope(key);
        let other = bitcoin::script::Builder::new()
            .push_x_only_key(&foreign_key())
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let secp = Secp256k1::verification_only();
        let info = TaprootBuilder::new()
            .add_leaf(1, leaf.clone())
            .unwrap()
            .add_leaf(1, other.clone())
            .unwrap()
            .finalize(&secp, key)
            .unwrap();
        case.commit.unsigned_tx.output[0].script_pubkey =
            ScriptBuf::new_p2tr_tweaked(info.output_key());
        let control = info
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .unwrap();
        let destination = case.wallet.peek_taproot_address(0).script_pubkey();
        case.reveal = reveal_psbt(&case.commit.unsigned_tx, key, &leaf, control, destination);
        let other_control = info
            .control_block(&(other.clone(), LeafVersion::TapScript))
            .unwrap();
        case.reveal.inputs[0]
            .tap_scripts
            .insert(other_control, (other, LeafVersion::TapScript));
    });
}

#[test]
fn a_commit_that_is_not_a_plain_wallet_spend_does_not_vouch_for_its_reveal() {
    // An inscribed commit input could carry that inscription into the reveal.
    let Case {
        mut wallet,
        commit,
        reveal,
    } = case();
    wallet
        .inscribed_utxos
        .insert(commit.unsigned_tx.input[0].previous_output);
    let batch = commit_and_reveal(&commit, &reveal);
    assert_commit_spends_protected_asset(wallet.batch_reveal_entry_ids(&batch).unwrap_err());

    // A reveal that misstates the commit output's value is not its child.
    let Case {
        wallet,
        commit,
        mut reveal,
    } = case();
    reveal.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(10_001);
    let batch = commit_and_reveal(&commit, &reveal);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
    assert!(wallet
        .preflight_psbt_batch_plan(&batch)
        .unwrap_err()
        .contains("review_required"));

    // The same commit twice cannot vouch: the parent must be unambiguous.
    let Case {
        wallet,
        commit,
        reveal,
    } = case();
    let mut batch = commit_and_reveal(&commit, &reveal);
    batch.entries.push(batch_entry("again", &commit, 0, true));
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
}

#[test]
fn an_inscription_reveal_operation_is_accepted_only_in_its_exact_shape() {
    let Case {
        mut wallet,
        commit,
        reveal,
    } = case();
    let batch = commit_and_reveal(&commit, &reveal);
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &batch.entries[..1]).unwrap();
    let plan = wallet.preflight_psbt_batch_plan(&batch).unwrap();
    plan.validate().expect("Core's own reveal plan is valid");
    assert_eq!(plan.entries[1].operations.len(), 1);

    type Tamper = fn(&mut crate::psbt_batch::ResolvedPsbtOperationV1);
    let tampers: [(&str, Tamper); 7] = [
        ("sighash none", |op| op.sighash = 2),
        ("sighash single|acp", |op| op.sighash = 0x83),
        ("anyone can pay", |op| op.sighash = 0x81),
        ("tweaked key form", |op| op.key_form = Some("bip86".into())),
        ("no key form", |op| op.key_form = None),
        ("no leaf", |op| op.leaf_hash = None),
        ("bad leaf", |op| op.leaf_hash = Some("00".into())),
    ];
    for (name, tamper) in tampers {
        let mut tampered = plan.clone();
        tamper(&mut tampered.entries[1].operations[0]);
        assert!(tampered.validate().is_err(), "{name} must be refused");
    }

    // One signature per reveal input: a second operation on the same input
    // is refused even under another leaf.
    let mut doubled = plan.clone();
    let mut second = doubled.entries[1].operations[0].clone();
    second.leaf_hash =
        Some(TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript).to_string());
    doubled.entries[1].operations.push(second);
    assert!(doubled.validate().is_err());

    // A key-path operation cannot borrow the reveal's leaf or key form.
    let mut borrowed = plan.clone();
    borrowed.entries[0].operations[0].leaf_hash = plan.entries[1].operations[0].leaf_hash.clone();
    assert!(borrowed.validate().is_err());
}

fn assert_commit_spends_protected_asset(error: String) {
    let blocked = crate::review_facts::parse_review_blocked_error(&error)
        .expect("a closed review blocker, not a generic refusal");
    assert_eq!(
        blocked.code,
        crate::review_facts::ReviewBlockedCodeV1::CommitSpendsProtectedAsset
    );
    assert_eq!(blocked.input_index, None);
}

#[test]
fn a_commit_funded_by_a_protected_coin_blocks_with_a_closed_code() {
    type Mark = fn(&mut ZincWallet, OutPoint);
    let marks: [(&str, Mark); 3] = [
        ("inscription", |wallet, outpoint| {
            wallet.inscribed_utxos.insert(outpoint);
        }),
        ("rune", |wallet, outpoint| {
            wallet
                .outpoint_runes
                .insert(outpoint, vec![("UNCOMMON•GOODS".into(), 1)]);
        }),
        ("rare sat", |wallet, outpoint| {
            wallet.rare_sat_outpoints.insert(
                outpoint,
                crate::ordinals::client::RareSatSummary {
                    count: 1,
                    highest_rarity: "uncommon".into(),
                    sats: vec![crate::ordinals::client::RareSatLocation {
                        number: 0,
                        offset: 0,
                        rarity: "uncommon".into(),
                    }],
                },
            );
        }),
    ];
    for (name, mark) in marks {
        let Case {
            mut wallet,
            commit,
            reveal,
        } = case();
        mark(&mut wallet, commit.unsigned_tx.input[0].previous_output);
        let batch = commit_and_reveal(&commit, &reveal);
        // Every path a host takes names the same blocker.
        assert_commit_spends_protected_asset(wallet.batch_reveal_entry_ids(&batch).unwrap_err());
        let error = wallet.preflight_psbt_batch_plan(&batch).unwrap_err();
        assert!(
            crate::review_facts::parse_review_blocked_error(&error)
                .is_some_and(|b| b.code
                    == crate::review_facts::ReviewBlockedCodeV1::CommitSpendsProtectedAsset),
            "{name}: {error}"
        );
    }

    // Without current asset state Core cannot say why, so it stays generic.
    let Case {
        mut wallet,
        commit,
        reveal,
    } = case();
    wallet.outpoint_runes.insert(
        commit.unsigned_tx.input[0].previous_output,
        vec![("X".into(), 1)],
    );
    wallet.ordinals_verified = false;
    let batch = commit_and_reveal(&commit, &reveal);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
}

#[test]
fn a_commit_funded_by_an_unclassified_coin_is_not_named_protected() {
    // Sync holds a coin ordinals has not classified yet (an unconfirmed one)
    // as protected without knowing what it carries. Its reveal stays a
    // generic refusal instead of claiming the coin holds assets.
    let Case {
        mut wallet,
        commit,
        reveal,
    } = case();
    let funding = commit.unsigned_tx.input[0].previous_output;
    wallet.classified_outpoints.remove(&funding);
    wallet.inscribed_utxos.insert(funding);
    let batch = commit_and_reveal(&commit, &reveal);
    assert_eq!(wallet.batch_reveal_entry_ids(&batch).unwrap().len(), 0);
}

#[test]
fn a_reveal_is_recognized_for_every_payment_branch_that_funds_its_commit() {
    for (scheme, payment) in [
        (AddressScheme::Unified, PaymentAddressType::NativeSegwit),
        (AddressScheme::Dual, PaymentAddressType::NativeSegwit),
        (AddressScheme::Dual, PaymentAddressType::NestedSegwit),
    ] {
        let Case {
            mut wallet,
            commit,
            reveal,
        } = case_for(scheme, payment);
        let batch = commit_and_reveal(&commit, &reveal);
        assert_eq!(
            wallet.batch_reveal_entry_ids(&batch).unwrap(),
            vec!["reveal".to_string()],
            "{scheme:?} {payment:?}"
        );
        let (plan, signed) = review_and_sign(&mut wallet, batch).expect("plans and signs");
        assert_eq!(
            plan.entries[1].operations[0].kind,
            "p2tr-inscription-reveal"
        );
        // The reveal spends the commit Core actually signed.
        let commit_tx = decode(&signed[0].psbt)
            .extract_tx()
            .expect("complete commit");
        assert_eq!(
            reveal.unsigned_tx.input[0].previous_output.txid,
            commit_tx.compute_txid(),
            "{scheme:?} {payment:?}"
        );
    }
}

#[test]
fn a_reveal_of_a_nested_commit_by_its_unsigned_txid_is_not_vouched_for() {
    // The unsigned txid of a nested SegWit commit is never broadcast: signing
    // adds the redeem script to its scriptSig. A reveal spending it could
    // never confirm, so the batch does not vouch for it.
    let Case {
        wallet,
        commit,
        reveal,
    } = case_for(AddressScheme::Dual, PaymentAddressType::NestedSegwit);
    let mut stale = reveal.clone();
    stale.unsigned_tx.input[0].previous_output.txid = commit.unsigned_tx.compute_txid();
    assert_ne!(
        stale.unsigned_tx.input[0].previous_output,
        reveal.unsigned_tx.input[0].previous_output
    );
    let batch = commit_and_reveal(&commit, &stale);
    assert!(wallet.batch_reveal_entry_ids(&batch).unwrap().is_empty());
}

#[test]
fn a_nested_commit_whose_redeem_script_disagrees_is_not_vouched_for() {
    use bitcoin::hashes::Hash;
    let Case {
        wallet,
        mut commit,
        reveal,
    } = case_for(AddressScheme::Dual, PaymentAddressType::NestedSegwit);
    commit.inputs[0].redeem_script = Some(ScriptBuf::new_p2wpkh(
        &bitcoin::WPubkeyHash::from_byte_array([0; 20]),
    ));
    let batch = commit_and_reveal(&commit, &reveal);
    assert!(wallet.batch_reveal_entry_ids(&batch).unwrap().is_empty());
}
