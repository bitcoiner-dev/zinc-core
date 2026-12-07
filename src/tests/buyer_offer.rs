use crate::wallet::{AddressScheme, BuyerOfferPsbtRequest, Seed64, SignOptions, WalletBuilder};
use base64::Engine;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use bdk_wallet::chain::ConfirmationBlockTime;
use bdk_wallet::KeychainKind;
use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;

fn create_dummy_tx(output_value: u64, script_pubkey: ScriptBuf, uid: u8) -> Transaction {
    let mut hash_bytes = [0u8; 32];
    hash_bytes[31] = uid;
    let dummy_txid = Txid::from_byte_array(hash_bytes);

    let dummy_input = bdk_wallet::bitcoin::TxIn {
        previous_output: OutPoint::new(dummy_txid, 0),
        script_sig: bdk_wallet::bitcoin::ScriptBuf::new(),
        sequence: bdk_wallet::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: bdk_wallet::bitcoin::Witness::default(),
    };

    Transaction {
        version: bdk_wallet::bitcoin::transaction::Version::TWO,
        lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
        input: vec![dummy_input],
        output: vec![TxOut {
            value: Amount::from_sat(output_value),
            script_pubkey,
        }],
    }
}

fn funded_unified_wallet(mark_ordinals_verified: bool) -> crate::ZincWallet {
    let seed = [7u8; 64];
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array(seed))
        .with_scheme(AddressScheme::Unified)
        .build()
        .expect("wallet build");

    if mark_ordinals_verified {
        wallet
            .apply_verified_ordinals_update(
                Vec::new(),
                HashSet::new(),
                Vec::new(),
                HashSet::new(),
                wallet.chain_state_generation(),
            )
            .unwrap();
    }

    let receive_script = wallet
        .vault_wallet
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();

    let tx = create_dummy_tx(200_000, receive_script, 19);
    let mut graph = bdk_wallet::chain::TxGraph::default();
    let dummy_block_hash = bdk_wallet::bitcoin::BlockHash::all_zeros();
    let _ = graph.insert_tx(tx.clone());
    let _ = graph.insert_anchor(
        tx.compute_txid(),
        ConfirmationBlockTime {
            block_id: bdk_wallet::chain::BlockId {
                height: 101,
                hash: dummy_block_hash,
            },
            confirmation_time: 1001,
        },
    );

    let mut last_active = BTreeMap::new();
    last_active.insert(KeychainKind::External, 5);
    let update = bdk_wallet::Update {
        tx_update: graph.into(),
        chain: Default::default(),
        last_active_indices: last_active,
    };
    wallet
        .vault_wallet
        .apply_update(update)
        .expect("apply update");
    if mark_ordinals_verified {
        wallet.mark_current_wallet_outpoints_classified_for_test();
    }

    wallet
}

fn sample_request() -> BuyerOfferPsbtRequest {
    let seller_seed = [9u8; 64];
    let mut seller_wallet =
        WalletBuilder::from_seed(Network::Regtest, Seed64::from_array(seller_seed))
            .with_scheme(AddressScheme::Unified)
            .build()
            .expect("seller wallet build");
    let seller_input_address = seller_wallet
        .next_taproot_address()
        .expect("seller address")
        .to_string();
    let seller_payout_address = seller_wallet
        .peek_payment_address(0)
        .expect("seller payment address")
        .to_string();

    let seller_txid =
        Txid::from_str("6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799")
            .expect("txid");
    BuyerOfferPsbtRequest {
        inscription_id: "6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799i0"
            .to_string(),
        seller_outpoint: OutPoint::new(seller_txid, 0),
        seller_input_address,
        seller_payout_address,
        seller_output_value_sats: 330,
        ask_sats: 1_000,
        fee_rate_sat_vb: 1,
    }
}

fn input_has_signature(input: &bdk_wallet::bitcoin::psbt::Input) -> bool {
    input.final_script_sig.is_some()
        || input.final_script_witness.is_some()
        || !input.partial_sigs.is_empty()
        || input.tap_key_sig.is_some()
        || !input.tap_script_sigs.is_empty()
}

fn decode_psbt(base64_psbt: &str) -> Psbt {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(base64_psbt.as_bytes())
        .expect("base64");
    Psbt::deserialize(&bytes).expect("psbt decode")
}

#[test]
fn build_buyer_offer_psbt_signs_nothing_and_preserves_ord_layout() {
    for _ in 0..8 {
        let mut wallet = funded_unified_wallet(true);
        let request = sample_request();

        let buyer_receive_script = wallet
            .vault_wallet
            .peek_address(KeychainKind::External, 0)
            .address
            .script_pubkey();
        let seller_script = request
            .seller_payout_address
            .parse::<bdk_wallet::bitcoin::Address<bdk_wallet::bitcoin::address::NetworkUnchecked>>()
            .expect("seller address parse")
            .require_network(Network::Regtest)
            .expect("seller address network")
            .script_pubkey();

        let built = wallet
            .build_buyer_offer_psbt(&request)
            .expect("offer build");
        let unsigned = decode_psbt(&built.psbt);

        assert!(unsigned
            .inputs
            .iter()
            .all(|input| !input_has_signature(input)));
        assert_eq!(built.seller_input_index, 0);
        assert_eq!(
            unsigned.unsigned_tx.input[0].previous_output,
            request.seller_outpoint
        );
        assert_eq!(
            built.buyer_input_indices,
            (1..unsigned.inputs.len()).collect::<Vec<_>>()
        );
        assert_eq!(built.seller_payout_address, request.seller_payout_address);
        assert_eq!(built.postage_sats, request.seller_output_value_sats);
        assert_eq!(built.ask_sats, request.ask_sats);
        assert_eq!(
            unsigned.unsigned_tx.output[0].value,
            Amount::from_sat(request.seller_output_value_sats)
        );
        assert_eq!(
            unsigned.unsigned_tx.output[0].script_pubkey,
            buyer_receive_script
        );
        assert_eq!(
            unsigned.unsigned_tx.output[1].value,
            Amount::from_sat(request.ask_sats + request.seller_output_value_sats)
        );
        assert_eq!(unsigned.unsigned_tx.output[1].script_pubkey, seller_script);
        assert!(unsigned.unsigned_tx.output.len() > 2);
        for output in unsigned.unsigned_tx.output.iter().skip(2) {
            assert_eq!(output.script_pubkey, buyer_receive_script);
        }
    }
}

#[test]
fn reviewed_buyer_offer_build_can_be_signed_afterwards() {
    let mut wallet = funded_unified_wallet(true);
    let request = sample_request();
    let built = wallet
        .build_buyer_offer_psbt(&request)
        .expect("offer build");
    let reviewed = decode_psbt(&built.psbt);

    let signed = wallet
        .sign_psbt(
            &built.psbt,
            Some(SignOptions {
                signing_addresses: None,
                sign_inputs: Some(built.buyer_input_indices.clone()),
                sighash: None,
                finalize: true,
            }),
        )
        .expect("sign reviewed offer");
    let signed = decode_psbt(&signed);

    assert_eq!(signed.unsigned_tx, reviewed.unsigned_tx);
    assert!(!input_has_signature(
        &signed.inputs[built.seller_input_index]
    ));
    assert!(built
        .buyer_input_indices
        .iter()
        .all(|index| input_has_signature(&signed.inputs[*index])));
}

#[test]
fn build_buyer_offer_psbt_requires_verified_ordinals_and_refuses_self_payout() {
    let mut unverified = funded_unified_wallet(false);
    let request = sample_request();
    let err = unverified
        .build_buyer_offer_psbt(&request)
        .expect_err("must fail");
    assert!(
        err.to_string().to_ascii_lowercase().contains("safety lock"),
        "unexpected error: {err}"
    );

    let mut wallet = funded_unified_wallet(true);
    let mut to_self = sample_request();
    to_self.seller_payout_address = wallet
        .peek_payment_address(0)
        .expect("payment address")
        .to_string();
    let err = wallet
        .build_buyer_offer_psbt(&to_self)
        .expect_err("must fail");
    assert!(
        err.to_string().contains("belongs to the seller"),
        "unexpected error: {err}"
    );
}
