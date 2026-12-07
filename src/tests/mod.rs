pub mod balance;
pub mod bip_vectors;
pub mod bitcoin_transfer;
pub mod builder_depth;
pub mod builder_planning;
pub mod companion_routine;
pub mod constructed_transaction_intent;
pub mod discovery_scan;
pub mod dual_send_signing;
#[cfg(all(test, target_arch = "wasm32"))]
pub mod external_batch_wasm_tests;
pub mod external_operation_tests;
pub mod external_return_tests;
pub mod external_signing;
pub mod external_signing_capabilities;
pub mod fractional_fees;
// Golden-file PSBT tests read/write fixture files, so they are native-only.
#[cfg(not(target_arch = "wasm32"))]
pub mod golden_psbt;
pub mod history;
pub mod layout_spec;
pub mod listing;
pub mod listing_nostr;
pub mod listing_relay;
pub mod offer;
pub mod offer_accept;
pub mod offer_create;
pub mod offer_nostr;
pub mod offer_relay;
pub mod ordinal_shield;
pub mod persistence_scope;
pub mod policy_refusals;
pub mod prevout_authentication;
pub mod profiles;
pub mod purchase_review_path;
pub mod rune_transfer;
pub mod secret_lifetimes;
pub mod sign_intent;
pub mod signing;
pub mod utxo_list;
pub mod vault_keystore;
pub mod wasm_wallet_state;
pub mod watch_and_xpub;

pub mod index_account_scope;

pub mod batch_reveal;
pub mod scoped_signing;
pub mod v3_funding;

#[cfg(not(target_arch = "wasm32"))]
mod supplied_parent_review;

pub mod rune_display;

/// Signs a fixture transaction that spends outputs of `wallet`, as a chain
/// source would deliver it once broadcast. Since `bdk_wallet` 3.2.1, an
/// unconfirmed transaction spending wallet-owned outputs is only applied when
/// those inputs carry valid signatures, so pending-spend fixtures must be
/// signed. Any existing signatures are cleared first, so a modified copy of a
/// signed fixture can be signed again.
pub(crate) fn sign_owned_spend(
    wallet: &crate::builder::ZincWallet,
    mut tx: bitcoin::Transaction,
) -> bitcoin::Transaction {
    for input in &mut tx.input {
        input.script_sig = bitcoin::ScriptBuf::new();
        input.witness = bitcoin::Witness::new();
    }
    let mut psbt = bitcoin::Psbt::from_unsigned_tx(tx).expect("unsigned fixture spend");
    for (input, txin) in psbt.inputs.iter_mut().zip(&psbt.unsigned_tx.input) {
        input.witness_utxo = std::iter::once(&wallet.vault_wallet)
            .chain(wallet.payment_wallet.iter())
            .find_map(|owner| owner.tx_graph().get_txout(txin.previous_output).cloned());
        assert!(
            input.witness_utxo.is_some(),
            "fixture input {} is not a known wallet output",
            txin.previous_output
        );
    }
    let roles: &[bool] = if wallet.payment_wallet.is_some() {
        &[false, true]
    } else {
        &[false]
    };
    for &payment_role in roles {
        wallet
            .sign_role_with_temporary_signers(
                payment_role,
                &mut psbt,
                bdk_wallet::SignOptions {
                    trust_witness_utxo: true,
                    ..Default::default()
                },
            )
            .expect("fixture spend signs");
    }
    assert!(
        psbt.inputs
            .iter()
            .all(|input| input.final_script_witness.is_some() || input.final_script_sig.is_some()),
        "every fixture input must be finalized"
    );
    psbt.extract_tx_unchecked_fee_rate()
}
