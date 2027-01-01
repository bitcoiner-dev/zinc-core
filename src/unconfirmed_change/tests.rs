use super::*;
use crate::builder::{AddressScheme, PaymentAddressType, Seed64, SignOptions, WalletBuilder};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_CHECKSIGADD, OP_ENDIF, OP_IF, OP_NUMEQUAL, OP_PUSHNUM_2,
};
use bitcoin::secp256k1::{Message, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
use bitcoin::{
    Address, Amount, EcdsaSighashType, Network, OutPoint, Psbt, ScriptBuf, TapSighashType,
    Transaction, TxIn, TxOut, Txid, Witness,
};
use ordinals::{Edict, RuneId, Runestone};

fn make_dual_wallet(seed_byte: u8) -> ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([seed_byte; 64]))
        .with_scheme(AddressScheme::Dual)
        .with_payment_address_type(PaymentAddressType::default())
        .build()
        .unwrap()
}

fn sign_p2wpkh_input(
    tx: &mut Transaction,
    index: usize,
    prevouts: &[TxOut],
    sk: &SecretKey,
    sighash_type: EcdsaSighashType,
) {
    let secp = Secp256k1::new();
    let pk = bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, sk));
    let redeem = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
    let hash = SighashCache::new(&*tx)
        .p2wpkh_signature_hash(index, &redeem, prevouts[index].value, sighash_type)
        .unwrap();
    let sig = secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), sk);
    let btc_sig = bitcoin::ecdsa::Signature {
        signature: sig,
        sighash_type,
    };
    tx.input[index].witness = Witness::from_slice(&[btc_sig.to_vec(), pk.to_bytes()]);
}

fn sign_p2tr_keypath_input(
    tx: &mut Transaction,
    index: usize,
    prevouts: &[TxOut],
    sk: &SecretKey,
    sighash_type: TapSighashType,
) {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, sk);
    let tweaked = bitcoin::key::TweakedKeypair::dangerous_assume_tweaked(keypair);
    let hash = SighashCache::new(&*tx)
        .taproot_key_spend_signature_hash(index, &Prevouts::All(prevouts), sighash_type)
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(
        &Message::from_digest(hash.to_byte_array()),
        &tweaked.to_keypair(),
    );
    let tap_sig = bitcoin::taproot::Signature {
        signature: sig,
        sighash_type,
    };
    tx.input[index].witness = Witness::from_slice(&[tap_sig.to_vec()]);
}

#[test]
fn witness_policies_enforce_three_distinct_risk_tiers_and_block_ord_pointer_envelopes() {
    let secp = Secp256k1::new();
    let foreign_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let foreign_pubkey = bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(
        &secp,
        &foreign_sk,
    ));
    let foreign_xonly = Keypair::from_secret_key(&secp, &foreign_sk)
        .x_only_public_key()
        .0;
    let peer_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let peer_xonly = Keypair::from_secret_key(&secp, &peer_sk)
        .x_only_public_key()
        .0;

    // 1. Foreign P2WPKH input: refused by Strict, accepted by ObservedSegwitV0 and ObservedForeignWitness.
    let wpkh_spk = ScriptBuf::new_p2wpkh(&foreign_pubkey.wpubkey_hash().unwrap());
    let wpkh_prev = vec![TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: wpkh_spk.clone(),
    }];
    let mut wpkh_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: wpkh_spk,
        }],
    };
    sign_p2wpkh_input(
        &mut wpkh_tx,
        0,
        &wpkh_prev,
        &foreign_sk,
        EcdsaSighashType::All,
    );

    let mut usage = WitnessTierUsage::default();
    assert_eq!(
        verify_foreign_witness_for_policy(
            &wpkh_tx,
            0,
            &wpkh_prev,
            UnconfirmedChangeWitnessPolicy::Strict,
            &mut usage,
        ),
        Err(witness_refusal())
    );
    let mut usage = WitnessTierUsage::default();
    assert!(verify_foreign_witness_for_policy(
        &wpkh_tx,
        0,
        &wpkh_prev,
        UnconfirmedChangeWitnessPolicy::ObservedSegwitV0,
        &mut usage,
    )
    .is_ok());
    assert!(usage.observed_segwit_v0);
    assert!(!usage.observed_taproot_keypath);

    // 2. Foreign P2TR key-path 0x83 input: refused by Strict AND ObservedSegwitV0; accepted by ObservedForeignWitness.
    let p2tr_spk = ScriptBuf::new_p2tr_tweaked(
        bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(foreign_xonly),
    );
    let p2tr_prev = vec![TxOut {
        value: Amount::from_sat(546),
        script_pubkey: p2tr_spk.clone(),
    }];
    let mut p2tr_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2tr_spk,
        }],
    };
    sign_p2tr_keypath_input(
        &mut p2tr_tx,
        0,
        &p2tr_prev,
        &foreign_sk,
        TapSighashType::SinglePlusAnyoneCanPay,
    );

    for denied in [
        UnconfirmedChangeWitnessPolicy::Strict,
        UnconfirmedChangeWitnessPolicy::ObservedSegwitV0,
    ] {
        let mut u = WitnessTierUsage::default();
        assert_eq!(
            verify_foreign_witness_for_policy(&p2tr_tx, 0, &p2tr_prev, denied, &mut u),
            Err(witness_refusal())
        );
    }
    let mut u = WitnessTierUsage::default();
    assert!(verify_foreign_witness_for_policy(
        &p2tr_tx,
        0,
        &p2tr_prev,
        UnconfirmedChangeWitnessPolicy::ObservedForeignWitness,
        &mut u,
    )
    .is_ok());
    assert!(!u.observed_segwit_v0);
    assert!(u.observed_taproot_keypath);

    // 3. Observed Tapscript with an Ord envelope + pointer targeting change MUST fail under ALL policies.
    let pointer_bytes: Vec<u8> = 100_546u64.to_le_bytes().into_iter().take(3).collect();
    let envelope_leaf = bitcoin::blockdata::script::Builder::new()
        .push_slice([])
        .push_opcode(OP_IF)
        .push_slice(b"ord")
        .push_slice([2u8]) // tag 2 = pointer
        .push_slice(bitcoin::script::PushBytesBuf::try_from(pointer_bytes).unwrap())
        .push_slice([1u8]) // tag 1 = content-type
        .push_slice(b"text/plain")
        .push_slice([])
        .push_slice(b"spam")
        .push_opcode(OP_ENDIF)
        .push_x_only_key(&foreign_xonly)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let env_spend = TaprootBuilder::new()
        .add_leaf(0, envelope_leaf.clone())
        .unwrap()
        .finalize(&secp, peer_xonly)
        .unwrap();
    let env_cb = env_spend
        .control_block(&(envelope_leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    let env_prev = vec![TxOut {
        value: Amount::from_sat(546),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(env_spend.output_key()),
    }];
    let mut env_tx = p2tr_tx.clone();
    env_tx.input[0].witness =
        Witness::from_slice(&[vec![0xaa; 64], envelope_leaf.to_bytes(), env_cb.serialize()]);
    for policy in [
        UnconfirmedChangeWitnessPolicy::Strict,
        UnconfirmedChangeWitnessPolicy::ObservedSegwitV0,
        UnconfirmedChangeWitnessPolicy::ObservedForeignWitness,
    ] {
        let mut u = WitnessTierUsage::default();
        assert_eq!(
            verify_foreign_witness_for_policy(&env_tx, 0, &env_prev, policy, &mut u),
            Err(witness_refusal()),
            "ord envelope with pointer must be rejected under {policy:?}"
        );
    }

    // 4. Clean single-leaf 2-of-2 lockbox script-path passes under Strict with zero observed-tier flags.
    let lockbox_leaf = bitcoin::blockdata::script::Builder::new()
        .push_x_only_key(&foreign_xonly)
        .push_opcode(OP_CHECKSIG)
        .push_x_only_key(&peer_xonly)
        .push_opcode(OP_CHECKSIGADD)
        .push_opcode(OP_PUSHNUM_2)
        .push_opcode(OP_NUMEQUAL)
        .into_script();
    let lb_spend = TaprootBuilder::new()
        .add_leaf(0, lockbox_leaf.clone())
        .unwrap()
        .finalize(&secp, foreign_xonly)
        .unwrap();
    let lb_cb = lb_spend
        .control_block(&(lockbox_leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    let lb_prev = vec![TxOut {
        value: Amount::from_sat(546),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(lb_spend.output_key()),
    }];
    let mut lb_tx = p2tr_tx;
    lb_tx.input[0].witness = Witness::from_slice(&[
        vec![0xbb; 64],
        vec![0xcc; 64],
        lockbox_leaf.to_bytes(),
        lb_cb.serialize(),
    ]);
    let mut u = WitnessTierUsage::default();
    assert!(verify_foreign_witness_for_policy(
        &lb_tx,
        0,
        &lb_prev,
        UnconfirmedChangeWitnessPolicy::Strict,
        &mut u,
    )
    .is_ok());
    assert!(!u.observed_segwit_v0);
    assert!(!u.observed_taproot_keypath);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "network"))]
mod network_regression_tests {
    use super::*;
    use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
    use serde_json::json;

    struct PurchaseFixture {
        wallet: ZincWallet,
        seller_funding: Transaction,
        buyer_funding: Transaction,
        purchase_tx: Transaction,
        change_anchor: OutPoint,
        child_psbt_b64: String,
        alt_child_psbt_b64: String,
        seller_sk: SecretKey,
        seller_leaf: Option<(ScriptBuf, bitcoin::taproot::ControlBlock)>,
    }

    fn build_purchase_fixture(
        use_lockbox_seller: bool,
        route_rune_to_change: bool,
    ) -> PurchaseFixture {
        let secp = Secp256k1::new();
        let mut wallet = make_dual_wallet(7);
        let buyer_pay_spk = wallet.peek_payment_address(0).unwrap().script_pubkey();
        let buyer_tap_spk = wallet.peek_taproot_address(0).script_pubkey();

        let seller_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let seller_xonly = Keypair::from_secret_key(&secp, &seller_sk)
            .x_only_public_key()
            .0;
        let site_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
        let site_xonly = Keypair::from_secret_key(&secp, &site_sk)
            .x_only_public_key()
            .0;
        let seller_payout_spk = ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(site_xonly),
        );

        let (seller_script, seller_leaf) = if use_lockbox_seller {
            let leaf = bitcoin::blockdata::script::Builder::new()
                .push_x_only_key(&seller_xonly)
                .push_opcode(OP_CHECKSIG)
                .push_x_only_key(&site_xonly)
                .push_opcode(OP_CHECKSIGADD)
                .push_opcode(OP_PUSHNUM_2)
                .push_opcode(OP_NUMEQUAL)
                .into_script();
            let spend = TaprootBuilder::new()
                .add_leaf(0, leaf.clone())
                .unwrap()
                .finalize(&secp, seller_xonly)
                .unwrap();
            let cb = spend
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .unwrap();
            (
                ScriptBuf::new_p2tr_tweaked(spend.output_key()),
                Some((leaf, cb)),
            )
        } else {
            (
                ScriptBuf::new_p2tr_tweaked(
                    bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(seller_xonly),
                ),
                None,
            )
        };

        let seller_funding = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x51; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(546),
                script_pubkey: seller_script,
            }],
        };

        let buyer_funding = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x52; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: buyer_pay_spk.clone(),
            }],
        };

        // Insert confirmed buyer_funding at height 100 into wallet BDK graph.
        let mut graph = bdk_chain::TxGraph::<bdk_chain::ConfirmationBlockTime>::default();
        let _ = graph.insert_tx(buyer_funding.clone());
        let _ = graph.insert_anchor(
            buyer_funding.compute_txid(),
            bdk_chain::ConfirmationBlockTime {
                block_id: bdk_chain::BlockId {
                    height: 100,
                    hash: bitcoin::BlockHash::all_zeros(),
                },
                confirmation_time: 1,
            },
        );
        let chain = wallet
            .vault_wallet
            .local_chain()
            .tip()
            .clone()
            .insert(bdk_chain::BlockId {
                height: 100,
                hash: bitcoin::BlockHash::all_zeros(),
            });
        let update = bdk_wallet::Update {
            tx_update: graph.into(),
            chain: Some(chain),
            last_active_indices: Default::default(),
        };
        wallet.apply_sync(update.clone(), Some(update)).unwrap();
        wallet.mark_current_wallet_outpoints_classified_for_test();
        wallet.chain_observed_at_unix = Some(wasm_now_secs());

        // Build mempool Rune purchase tx:
        // Input 0: foreign seller Rune UTXO (546 sats)
        // Input 1: buyer's confirmed clean P2WPKH UTXO (1,000,000 sats)
        // Output 0: OP_RETURN Runestone (routes 1000 units of 100:1 to Output 1, OR to Output 3 if route_rune_to_change)
        // Output 1: Buyer Taproot (546 sats, receives bought Runes)
        // Output 2: Seller payout (100,000 sats)
        // Output 3: Buyer BTC change (899,000 sats) -> `change_anchor`
        let rune_id = RuneId { block: 100, tx: 1 };
        let runestone = Runestone {
            edicts: vec![Edict {
                id: rune_id,
                amount: 1_000,
                output: if route_rune_to_change { 3 } else { 1 },
            }],
            ..Default::default()
        };
        let unsigned_purchase = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(seller_funding.compute_txid(), 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(buyer_funding.compute_txid(), 0),
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: runestone.encipher(),
                },
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: buyer_tap_spk,
                },
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: seller_payout_spk.clone(),
                },
                TxOut {
                    value: Amount::from_sat(899_000),
                    script_pubkey: buyer_pay_spk.clone(),
                },
            ],
        };

        // Have the wallet genuinely sign Input 1 (P2WPKH ALL) via Psbt!
        let mut purchase_psbt = Psbt::from_unsigned_tx(unsigned_purchase).unwrap();
        purchase_psbt.inputs[0].witness_utxo = Some(seller_funding.output[0].clone());
        purchase_psbt.inputs[0].non_witness_utxo = Some(seller_funding.clone());
        purchase_psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(0x83));
        purchase_psbt.inputs[1].witness_utxo = Some(buyer_funding.output[0].clone());
        purchase_psbt.inputs[1].non_witness_utxo = Some(buyer_funding.clone());

        let signed_purchase_b64 = wallet
            .sign_psbt(
                &STANDARD.encode(purchase_psbt.serialize()),
                Some(SignOptions {
                    sign_inputs: Some(vec![1]),
                    finalize: true,
                    ..Default::default()
                }),
            )
            .unwrap();
        let signed_purchase_psbt =
            Psbt::deserialize(&STANDARD.decode(signed_purchase_b64).unwrap()).unwrap();
        let mut purchase_tx = signed_purchase_psbt.unsigned_tx.clone();
        purchase_tx.input[1].witness = signed_purchase_psbt.inputs[1]
            .final_script_witness
            .clone()
            .unwrap();

        let prevouts = vec![
            seller_funding.output[0].clone(),
            buyer_funding.output[0].clone(),
        ];
        if let Some((ref leaf, ref cb)) = seller_leaf {
            let leaf_hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
            let sighash = SighashCache::new(&purchase_tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(&prevouts),
                    leaf_hash,
                    TapSighashType::SinglePlusAnyoneCanPay,
                )
                .unwrap();
            let msg = Message::from_digest(sighash.to_byte_array());
            let sig_seller = bitcoin::taproot::Signature {
                signature: secp
                    .sign_schnorr_no_aux_rand(&msg, &Keypair::from_secret_key(&secp, &seller_sk)),
                sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
            };
            let sig_site = bitcoin::taproot::Signature {
                signature: secp
                    .sign_schnorr_no_aux_rand(&msg, &Keypair::from_secret_key(&secp, &site_sk)),
                sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
            };
            purchase_tx.input[0].witness = Witness::from_slice(&[
                sig_site.to_vec(),
                sig_seller.to_vec(),
                leaf.to_bytes(),
                cb.serialize(),
            ]);
        } else {
            sign_p2tr_keypath_input(
                &mut purchase_tx,
                0,
                &prevouts,
                &seller_sk,
                TapSighashType::SinglePlusAnyoneCanPay,
            );
        }

        // Sync the unconfirmed purchase_tx into the wallet (so `change_anchor` is an unconfirmed wallet UTXO).
        let mut graph2 = bdk_chain::TxGraph::<bdk_chain::ConfirmationBlockTime>::default();
        let _ = graph2.insert_tx(purchase_tx.clone());
        let _ = graph2.insert_seen_at(purchase_tx.compute_txid(), wasm_now_secs());
        let update2 = bdk_wallet::Update {
            tx_update: graph2.into(),
            ..Default::default()
        };
        wallet.apply_sync(update2.clone(), Some(update2)).unwrap();
        // Mark current Ord verification fresh WITHOUT classifying the unconfirmed change output!
        wallet
            .apply_verified_ordinals_update(
                Vec::new(),
                HashSet::new(),
                Vec::new(),
                HashSet::new(),
                wallet.chain_state_generation(),
            )
            .unwrap();

        let change_anchor = OutPoint::new(purchase_tx.compute_txid(), 3);
        assert!(!wallet.classified_outpoints.contains(&change_anchor));

        // Build child PSBT A spending `change_anchor` -> 100,000 external + 798,000 change back to buyer_pay_spk.
        let make_child = |external_sats: u64| {
            let tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: change_anchor,
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(external_sats),
                        script_pubkey: seller_payout_spk.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(898_000 - external_sats),
                        script_pubkey: buyer_pay_spk.clone(),
                    },
                ],
            };
            let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
            psbt.inputs[0].witness_utxo = Some(purchase_tx.output[3].clone());
            psbt.inputs[0].non_witness_utxo = Some(purchase_tx.clone());
            STANDARD.encode(psbt.serialize())
        };

        let child_psbt_b64 = make_child(100_000);
        let alt_child_psbt_b64 = make_child(120_000);
        PurchaseFixture {
            wallet,
            seller_funding,
            buyer_funding,
            purchase_tx,
            change_anchor,
            child_psbt_b64,
            alt_child_psbt_b64,
            seller_sk,
            seller_leaf,
        }
    }

    async fn mock_purchase_backends(
        server: &mut mockito::ServerGuard,
        f: &PurchaseFixture,
        buyer_root_inscribed: bool,
    ) {
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest)
            .block_hash()
            .to_string();
        let tip = bitcoin::BlockHash::all_zeros().to_string();
        let seller_txid = f.seller_funding.compute_txid();
        let buyer_txid = f.buyer_funding.compute_txid();
        let purchase_txid = f.purchase_tx.compute_txid();

        let _ = server
            .mock("GET", "/blocks/tip/height")
            .with_body("100")
            .create_async()
            .await;
        let _ = server
            .mock("GET", "/block-height/100")
            .with_body(&tip)
            .create_async()
            .await;
        let _ = server
            .mock("GET", "/block-height/0")
            .with_body(&genesis)
            .create_async()
            .await;
        let _ = server
            .mock("GET", "/blockheight")
            .with_body("100")
            .create_async()
            .await;

        let _ = server
            .mock("GET", format!("/tx/{purchase_txid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(&f.purchase_tx))
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{purchase_txid}/status").as_str())
            .with_body(r#"{"confirmed":false}"#)
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{purchase_txid}/outspend/3").as_str())
            .with_body(r#"{"spent":false}"#)
            .create_async()
            .await;

        let _ = server
            .mock("GET", format!("/tx/{seller_txid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(&f.seller_funding))
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{seller_txid}/status").as_str())
            .with_body(
                json!({"confirmed": true, "block_height": 100, "block_hash": tip}).to_string(),
            )
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{seller_txid}/outspend/0").as_str())
            .with_body(
                json!({"spent": true, "txid": purchase_txid.to_string(), "vin": 0}).to_string(),
            )
            .create_async()
            .await;

        let _ = server
            .mock("GET", format!("/tx/{buyer_txid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(&f.buyer_funding))
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{buyer_txid}/status").as_str())
            .with_body(
                json!({"confirmed": true, "block_height": 100, "block_hash": tip}).to_string(),
            )
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{buyer_txid}/outspend/0").as_str())
            .with_body(
                json!({"spent": true, "txid": purchase_txid.to_string(), "vin": 1}).to_string(),
            )
            .create_async()
            .await;

        let seller_addr =
            Address::from_script(&f.seller_funding.output[0].script_pubkey, Network::Regtest)
                .unwrap()
                .to_string();
        let buyer_addr =
            Address::from_script(&f.buyer_funding.output[0].script_pubkey, Network::Regtest)
                .unwrap()
                .to_string();
        let buyer_ins = if buyer_root_inscribed {
            vec![format!("{buyer_txid}i0")]
        } else {
            vec![]
        };

        let buyer_out = json!({
            "indexed": true,
            "address": buyer_addr,
            "outpoint": format!("{buyer_txid}:0"),
            "transaction": buyer_txid.to_string(),
            "value": 1_000_000,
            "sat_ranges": [[10_000_000_001u64, 10_001_000_001u64]],
            "inscriptions": buyer_ins,
            "spent": true,
            "runes": {}
        });
        let seller_out = json!({
            "indexed": true,
            "address": seller_addr,
            "outpoint": format!("{seller_txid}:0"),
            "transaction": seller_txid.to_string(),
            "value": 546,
            "sat_ranges": [[20_000_000_001u64, 20_000_000_547u64]],
            "inscriptions": [],
            "spent": true,
            "runes": { "TESTRUNE": { "amount": 1000, "divisibility": 0, "symbol": "R" } }
        });

        // Single-outpoint POST /outputs for contributing_roots (`verify_clean_cpfp_roots`).
        let _ = server
            .mock("POST", "/outputs")
            .match_body(mockito::Matcher::Exact(
                json!([format!("{buyer_txid}:0")]).to_string(),
            ))
            .with_body(json!([buyer_out]).to_string())
            .create_async()
            .await;

        // Multi-outpoint POST /outputs for all_confirmed_roots (order depends on BTreeMap<OutPoint>).
        let mut ordered_ops = vec![
            (OutPoint::new(buyer_txid, 0), buyer_out.clone()),
            (OutPoint::new(seller_txid, 0), seller_out.clone()),
        ];
        ordered_ops.sort_by_key(|(op, _)| *op);
        let ordered_keys: Vec<String> = ordered_ops.iter().map(|(op, _)| op.to_string()).collect();
        let ordered_vals: Vec<serde_json::Value> =
            ordered_ops.into_iter().map(|(_, v)| v).collect();
        let _ = server
            .mock("POST", "/outputs")
            .match_body(mockito::Matcher::Exact(json!(ordered_keys).to_string()))
            .with_body(json!(ordered_vals).to_string())
            .create_async()
            .await;

        let _ = server
            .mock("GET", "/rune/TESTRUNE")
            .with_body(
                json!({
                    "id": "100:1",
                    "mintable": false,
                    "entry": {
                        "spaced_rune": "TESTRUNE",
                        "divisibility": 0,
                        "symbol": "R"
                    }
                })
                .to_string(),
            )
            .create_async()
            .await;

        if buyer_root_inscribed {
            let ins_id = format!("{buyer_txid}i0");
            let _ = server
                .mock("GET", format!("/inscription/{ins_id}").as_str())
                .with_body(
                    json!({
                        "id": ins_id,
                        "number": 1,
                        "satpoint": format!("{buyer_txid}:0:0"),
                        "value": 1_000_000,
                        "content_type": "text/plain"
                    })
                    .to_string(),
                )
                .create_async()
                .await;
            let _ = server
                .mock("POST", "/inscriptions")
                .with_body(
                    json!([{
                        "id": format!("{buyer_txid}i0"),
                        "number": 1,
                        "satpoint": format!("{buyer_txid}:0:0"),
                        "value": 1_000_000,
                        "content_type": "text/plain"
                    }])
                    .to_string(),
                )
                .create_async()
                .await;
        }
    }

    #[tokio::test]
    async fn strict_policy_authorizes_lockbox_rune_purchase_change_with_zero_classification_leakage(
    ) {
        let mut f = build_purchase_fixture(true, false);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f, false).await;

        let opts = SignOptions {
            finalize: true,
            ..Default::default()
        };
        let capture = f
            .wallet
            .capture_unconfirmed_change_authorization(
                f.change_anchor,
                &f.child_psbt_b64,
                Some(&opts),
                UnconfirmedChangeWitnessPolicy::Strict,
            )
            .expect("capture lockbox purchase change under Strict");

        let mut auth = capture
            .resolve(&server.url(), &server.url())
            .await
            .expect("resolve lockbox purchase change under Strict");

        assert_eq!(auth.policy(), UnconfirmedChangeWitnessPolicy::Strict);
        assert_eq!(auth.parent_txid(), f.purchase_tx.compute_txid());
        assert_eq!(auth.parent_wtxid(), f.purchase_tx.compute_wtxid());
        assert!(!auth.used_observed_segwit_v0());
        assert!(!auth.used_observed_taproot_keypath());
        assert!(!auth.is_observed_foreign_witness());

        auth.revalidate(&server.url())
            .await
            .expect("live revalidate succeeds");

        let signed = f
            .wallet
            .sign_psbt_with_unconfirmed_change(&f.child_psbt_b64, Some(opts.clone()), vec![auth])
            .expect("one-shot sign succeeds");
        let signed_psbt = Psbt::deserialize(&STANDARD.decode(signed).unwrap()).unwrap();
        assert!(signed_psbt.inputs[0].final_script_witness.is_some());

        // ZERO classification leakage: anchor MUST NOT be in classified_outpoints,
        // and ordinary `sign_psbt` MUST STILL refuse spending `anchor`!
        assert!(!f.wallet.classified_outpoints.contains(&f.change_anchor));
        let ordinary_err = f
            .wallet
            .sign_psbt(&f.child_psbt_b64, Some(opts))
            .expect_err("ordinary sign_psbt must still refuse unclassified unconfirmed change");
        assert!(
            ordinary_err.contains("was not classified by the current Ord snapshot"),
            "unexpected error: {ordinary_err}"
        );
    }

    #[tokio::test]
    async fn keypath_0x83_rune_purchase_requires_observed_foreign_witness_and_detects_same_txid_witness_substitution(
    ) {
        let mut f = build_purchase_fixture(false, false);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f, false).await;

        let opts = SignOptions {
            finalize: true,
            ..Default::default()
        };

        // 1. Strict and ObservedSegwitV0 MUST refuse foreign P2TR key-path 0x83 input.
        for policy in [
            UnconfirmedChangeWitnessPolicy::Strict,
            UnconfirmedChangeWitnessPolicy::ObservedSegwitV0,
        ] {
            let cap = f
                .wallet
                .capture_unconfirmed_change_authorization(
                    f.change_anchor,
                    &f.child_psbt_b64,
                    Some(&opts),
                    policy,
                )
                .unwrap();
            assert_eq!(
                cap.resolve(&server.url(), &server.url()).await.err(),
                Some(witness_refusal()),
                "policy {policy:?} must reject foreign P2TR key-path"
            );
        }

        // 2. ObservedForeignWitness resolves cleanly and reports observed Taproot key-path tier.
        let cap = f
            .wallet
            .capture_unconfirmed_change_authorization(
                f.change_anchor,
                &f.child_psbt_b64,
                Some(&opts),
                UnconfirmedChangeWitnessPolicy::ObservedForeignWitness,
            )
            .unwrap();
        let mut auth = cap
            .resolve(&server.url(), &server.url())
            .await
            .expect("ObservedForeignWitness resolves 0x83 purchase change");
        assert!(auth.used_observed_taproot_keypath());
        assert!(!auth.used_observed_segwit_v0());
        assert!(auth.is_observed_foreign_witness());

        // 3. Same-TXID witness substitution attack: replace Esplora `/tx/<id>/raw`
        // with an identical txid carrying a different witness (different wtxid)!
        let mut substituted = f.purchase_tx.clone();
        substituted.input[0].witness = Witness::from_slice(&[vec![0x99; 65]]);
        assert_eq!(substituted.compute_txid(), f.purchase_tx.compute_txid());
        assert_ne!(substituted.compute_wtxid(), f.purchase_tx.compute_wtxid());

        let mut server_sub = mockito::Server::new_async().await;
        let tip = bitcoin::BlockHash::all_zeros().to_string();
        let ptxid = f.purchase_tx.compute_txid();
        let _ = server_sub
            .mock("GET", "/blocks/tip/height")
            .with_body("100")
            .create_async()
            .await;
        let _ = server_sub
            .mock("GET", "/block-height/100")
            .with_body(&tip)
            .create_async()
            .await;
        let _ = server_sub
            .mock("GET", format!("/tx/{ptxid}/status").as_str())
            .with_body(r#"{"confirmed":false}"#)
            .create_async()
            .await;
        let _ = server_sub
            .mock("GET", format!("/tx/{ptxid}/outspend/3").as_str())
            .with_body(r#"{"spent":false}"#)
            .create_async()
            .await;
        let _ = server_sub
            .mock("GET", format!("/tx/{ptxid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(&substituted))
            .create_async()
            .await;

        assert_eq!(
            auth.revalidate(&server_sub.url()).await,
            Err(witness_changed()),
            "same-TXID witness substitution MUST be rejected on revalidate"
        );

        // 4. Cross-PSBT reuse MUST be rejected.
        assert_eq!(
            f.wallet
                .verify_unconfirmed_change_authorizations_for_child(
                    &f.alt_child_psbt_b64,
                    Some(&opts),
                    std::slice::from_ref(&auth),
                )
                .err(),
            Some(child_mismatch()),
            "cross-PSBT reuse must fail with child_mismatch"
        );

        // 5. Different SignOptions on the same PSBT MUST also be rejected.
        let alt_opts = SignOptions {
            finalize: false,
            ..Default::default()
        };
        assert_eq!(
            f.wallet
                .verify_unconfirmed_change_authorizations_for_child(
                    &f.child_psbt_b64,
                    Some(&alt_opts),
                    std::slice::from_ref(&auth),
                )
                .err(),
            Some(child_mismatch()),
            "SignOptions mismatch must fail with child_mismatch"
        );

        // 6. Stale proof (generation bumped) MUST be rejected.
        f.wallet.invalidate_interoperability_reviews();
        assert_eq!(
            f.wallet
                .sign_psbt_with_unconfirmed_change(&f.child_psbt_b64, Some(opts), vec![auth])
                .err(),
            Some(stale()),
            "stale proof after generation change must fail"
        );
        assert!(!f.wallet.classified_outpoints.contains(&f.change_anchor));
    }

    #[tokio::test]
    async fn rune_routed_to_change_and_protected_contributing_root_are_rejected() {
        // Case A: Runestone routes Runes into the change output -> unconfirmed_change.rune_route!
        let f_rune = build_purchase_fixture(true, true);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f_rune, false).await;

        let cap = f_rune
            .wallet
            .capture_unconfirmed_change_authorization(
                f_rune.change_anchor,
                &f_rune.child_psbt_b64,
                None,
                UnconfirmedChangeWitnessPolicy::Strict,
            )
            .unwrap();
        assert_eq!(
            cap.resolve(&server.url(), &server.url()).await.err(),
            Some(rune_route()),
            "Runes routed into change anchor must fail closed"
        );

        // Case B: Buyer's contributing confirmed root holds an inscription -> unconfirmed_change.protected!
        let f_ins = build_purchase_fixture(true, false);
        let mut server2 = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server2, &f_ins, true).await;

        let cap2 = f_ins
            .wallet
            .capture_unconfirmed_change_authorization(
                f_ins.change_anchor,
                &f_ins.child_psbt_b64,
                None,
                UnconfirmedChangeWitnessPolicy::Strict,
            )
            .unwrap();
        assert_eq!(
            cap2.resolve(&server2.url(), &server2.url()).await.err(),
            Some(protected()),
            "inscribed contributing wallet root must fail closed"
        );
    }

    #[tokio::test]
    async fn batch_signing_with_unconfirmed_change_consumes_authorization_without_leaking_classification(
    ) {
        let mut f = build_purchase_fixture(false, false);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f, false).await;

        let opts = SignOptions {
            finalize: true,
            ..Default::default()
        };
        let cap = f
            .wallet
            .capture_unconfirmed_change_authorization(
                f.change_anchor,
                &f.child_psbt_b64,
                Some(&opts),
                UnconfirmedChangeWitnessPolicy::ObservedForeignWitness,
            )
            .unwrap();
        let auth = cap.resolve(&server.url(), &server.url()).await.unwrap();

        let mut req = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![PsbtSigningEntryV1 {
                id: "spend-change".into(),
                psbt: f.child_psbt_b64.clone(),
                encoding: "base64".into(),
                options: opts.clone(),
                operations: None,
                caption: None,
                purchase: None,
                sale: None,
                parent_evidence: None,
            }],
            review: None,
        };

        // Ordinary preflight without authorization MUST still fail.
        assert!(f.wallet.preflight_psbt_batch_plan(&req).is_err());

        // Scoped preflight + sign_psbt_batch_with_unconfirmed_change succeeds.
        let plan = f
            .wallet
            .preflight_psbt_batch_plan_with_unconfirmed_change(&req, std::slice::from_ref(&auth))
            .expect("batch preflight with unconfirmed change");
        req.review = Some(plan.review_binding());
        let signed = f
            .wallet
            .sign_psbt_batch_with_unconfirmed_change(&req, vec![auth])
            .expect("batch sign with unconfirmed change");
        assert_eq!(signed.len(), 1);
        assert!(!f.wallet.classified_outpoints.contains(&f.change_anchor));
        assert!(f.wallet.preflight_psbt_batch_plan(&req).is_err());
        let _ = (&f.seller_sk, &f.seller_leaf);
    }

    #[tokio::test]
    async fn foreign_input_marketplace_purchase_spending_unconfirmed_change_signs_via_generic_review_without_leakage(
    ) {
        let secp = Secp256k1::new();
        let mut f = build_purchase_fixture(false, false);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f, false).await;

        // Build a second marketplace purchase PSBT:
        // Input 0: foreign seller #2 Rune UTXO (546 sats, 0x83)
        // Input 1: buyer's unconfirmed change `f.change_anchor` (899,000 sats)
        let seller2_sk = SecretKey::from_slice(&[0x66; 32]).unwrap();
        let seller2_xonly = Keypair::from_secret_key(&secp, &seller2_sk)
            .x_only_public_key()
            .0;
        let seller2_script = ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(seller2_xonly),
        );
        let seller2_funding = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(546),
                script_pubkey: seller2_script.clone(),
            }],
        };
        let seller2_txid = seller2_funding.compute_txid();
        let seller2_addr = Address::from_script(&seller2_script, Network::Regtest)
            .unwrap()
            .to_string();
        let tip = bitcoin::BlockHash::all_zeros().to_string();

        let _ = server
            .mock("GET", format!("/tx/{seller2_txid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(&seller2_funding))
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{seller2_txid}/status").as_str())
            .with_body(
                json!({"confirmed": true, "block_height": 100, "block_hash": tip}).to_string(),
            )
            .create_async()
            .await;
        let _ = server
            .mock("GET", format!("/tx/{seller2_txid}/outspend/0").as_str())
            .with_body(r#"{"spent":false}"#)
            .create_async()
            .await;
        let _ = server
            .mock("POST", "/outputs")
            .match_body(mockito::Matcher::Exact(
                json!([format!("{seller2_txid}:0")]).to_string(),
            ))
            .with_body(
                json!([{
                    "indexed": true,
                    "address": seller2_addr,
                    "outpoint": format!("{seller2_txid}:0"),
                    "transaction": seller2_txid.to_string(),
                    "value": 546,
                    "sat_ranges": [[30_000_000_001u64, 30_000_000_547u64]],
                    "inscriptions": [],
                    "spent": false,
                    "runes": { "SECONDRUNE": { "amount": 500, "divisibility": 0, "symbol": "S" } }
                }])
                .to_string(),
            )
            .create_async()
            .await;
        let _ = server
            .mock("GET", "/rune/SECONDRUNE")
            .with_body(
                json!({
                    "id": "100:2",
                    "mintable": false,
                    "entry": {
                        "spaced_rune": "SECONDRUNE",
                        "divisibility": 0,
                        "symbol": "S"
                    }
                })
                .to_string(),
            )
            .create_async()
            .await;

        let buyer_tap_spk = f.wallet.peek_taproot_address(0).script_pubkey();
        let buyer_pay_spk = f.wallet.peek_payment_address(0).unwrap().script_pubkey();
        let runestone2 = Runestone {
            edicts: vec![Edict {
                id: RuneId { block: 100, tx: 2 },
                amount: 500,
                output: 1,
            }],
            ..Default::default()
        };
        let buy2_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(seller2_txid, 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: f.change_anchor,
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: runestone2.encipher(),
                },
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: buyer_tap_spk,
                },
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: seller2_script,
                },
                TxOut {
                    value: Amount::from_sat(798_000),
                    script_pubkey: buyer_pay_spk,
                },
            ],
        };
        let mut buy2_psbt = Psbt::from_unsigned_tx(buy2_tx).unwrap();
        buy2_psbt.inputs[0].witness_utxo = Some(seller2_funding.output[0].clone());
        buy2_psbt.inputs[0].non_witness_utxo = Some(seller2_funding.clone());
        buy2_psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(0x83));
        buy2_psbt.inputs[1].witness_utxo = Some(f.purchase_tx.output[3].clone());
        buy2_psbt.inputs[1].non_witness_utxo = Some(f.purchase_tx.clone());
        let buy2_b64 = STANDARD.encode(buy2_psbt.serialize());

        let opts = SignOptions {
            sign_inputs: Some(vec![1]),
            finalize: false,
            ..Default::default()
        };
        let cap = f
            .wallet
            .capture_unconfirmed_change_authorization(
                f.change_anchor,
                &buy2_b64,
                Some(&opts),
                UnconfirmedChangeWitnessPolicy::ObservedForeignWitness,
            )
            .expect("capture for buy2 spending unconfirmed change");
        let mut auth = cap
            .resolve(&server.url(), &server.url())
            .await
            .expect("resolve for buy2");

        let entry = PsbtSigningEntryV1 {
            id: "buy-2".into(),
            psbt: buy2_b64.clone(),
            encoding: "base64".into(),
            options: opts.clone(),
            operations: None,
            caption: None,
            purchase: None,
            sale: None,
            parent_evidence: None,
        };

        let gen_cap = f
            .wallet
            .capture_generic_psbt_review_with_unconfirmed_change(
                &entry,
                std::slice::from_ref(&auth),
            )
            .expect("generic review capture with unconfirmed change");
        let ord_client = crate::ordinals::OrdClient::new(server.url());
        let resolved_gen = gen_cap
            .resolve(&ord_client, &server.url())
            .await
            .expect("resolve generic foreign review");
        let applied_gen = f
            .wallet
            .apply_generic_psbt_review(resolved_gen)
            .expect("apply generic review");
        assert!(applied_gen.analysis.rune_actions.is_some());

        let mut req = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![entry],
            review: None,
        };
        let plan = f
            .wallet
            .preflight_psbt_batch_plan_with_unconfirmed_change(&req, std::slice::from_ref(&auth))
            .expect("preflight buy2 batch");
        auth.revalidate(&server.url())
            .await
            .expect("revalidate before signing buy2");
        req.review = Some(plan.review_binding());
        let signed = f
            .wallet
            .sign_psbt_batch_with_unconfirmed_change(&req, vec![auth])
            .expect("sign buy2 spending unconfirmed change from buy1");
        assert_eq!(signed.len(), 1);
        let signed_buy2 = Psbt::deserialize(&STANDARD.decode(&signed[0].psbt).unwrap()).unwrap();
        assert_eq!(signed_buy2.inputs[1].partial_sigs.len(), 1);
        assert!(!f.wallet.classified_outpoints.contains(&f.change_anchor));
    }

    #[tokio::test]
    async fn expired_ttl_and_foreign_sat_overlap_are_rejected() {
        let mut f = build_purchase_fixture(true, false);
        let mut server = mockito::Server::new_async().await;
        mock_purchase_backends(&mut server, &f, false).await;

        let opts = SignOptions {
            finalize: true,
            ..Default::default()
        };
        let cap = f
            .wallet
            .capture_unconfirmed_change_authorization(
                f.change_anchor,
                &f.child_psbt_b64,
                Some(&opts),
                UnconfirmedChangeWitnessPolicy::Strict,
            )
            .unwrap();
        let mut auth = cap.resolve(&server.url(), &server.url()).await.unwrap();

        // Force TTL expiry (> LIFETIME = 120s).
        auth.captured_at = auth.captured_at.saturating_sub(LIFETIME + 5);
        assert_eq!(
            auth.revalidate(&server.url()).await,
            Err(stale()),
            "expired TTL must fail revalidate"
        );
        assert_eq!(
            f.wallet
                .sign_psbt_with_unconfirmed_change(&f.child_psbt_b64, Some(opts), vec![auth])
                .err(),
            Some(stale()),
            "expired TTL must fail signing"
        );

        // Foreign sat overlap: Output 1 (`546` sats at offset `[0, 546)`) receives ALL its sats
        // from foreign Input 0 (`546` sats), even though Output 1 is paid to our wallet's Taproot address!
        let overlap_anchor = OutPoint::new(f.purchase_tx.compute_txid(), 1);
        let overlap_child_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: overlap_anchor,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(330),
                script_pubkey: f.wallet.peek_taproot_address(0).script_pubkey(),
            }],
        };
        let mut overlap_psbt = Psbt::from_unsigned_tx(overlap_child_tx).unwrap();
        overlap_psbt.inputs[0].witness_utxo = Some(f.purchase_tx.output[1].clone());
        let overlap_b64 = STANDARD.encode(overlap_psbt.serialize());

        let _ = server
            .mock(
                "GET",
                format!("/tx/{}/outspend/1", f.purchase_tx.compute_txid()).as_str(),
            )
            .with_body(r#"{"spent":false}"#)
            .create_async()
            .await;

        let cap_overlap = f
            .wallet
            .capture_unconfirmed_change_authorization(
                overlap_anchor,
                &overlap_b64,
                None,
                UnconfirmedChangeWitnessPolicy::Strict,
            )
            .unwrap();
        assert_eq!(
            cap_overlap
                .resolve(&server.url(), &server.url())
                .await
                .err(),
            Some(foreign_sats()),
            "wallet output overlapping foreign seller sat interval MUST fail with foreign_sats"
        );
    }
}
