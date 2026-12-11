#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::builder::{
        AddressScheme, CreateRuneBatchTransferRequest, RuneBatchTransferItem, Seed64, SignOptions,
        WalletBuilder, WalletKind, ZincWallet, MAX_STANDARD_RUNESTONE_SCRIPT_BYTES,
    };
    use crate::error::ZincError;
    use crate::ordinals::shield::{AnalysisResult, WarningLevel};
    use crate::ordinals::types::{Inscription, Satpoint};
    use base64::Engine;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{
        Address, Amount, BlockHash, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid,
    };
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
    use bdk_wallet::KeychainKind;
    use ordinals::{Artifact, Edict, RuneId, Runestone};
    use std::collections::BTreeMap;

    const DOG: &str = "840000:3";
    const CAT: &str = "840001:1";
    const PUPS: &str = "840002:7";

    fn dummy_tx(value: u64, script_pubkey: ScriptBuf, uid: u8) -> Transaction {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[31] = uid;
        Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(hash_bytes), 0),
                script_sig: ScriptBuf::new(),
                sequence: bdk_wallet::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bdk_wallet::bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey,
            }],
        }
    }

    /// A wallet holding one confirmed coin per entry: its value and the Runes on it.
    fn rune_wallet(coins: &[(u64, &[(&str, u128)])]) -> (ZincWallet, Vec<OutPoint>) {
        let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([0_u8; 64]))
            .with_scheme(AddressScheme::Unified)
            .build()
            .unwrap();
        let address = wallet
            .vault_wallet
            .reveal_next_address(KeychainKind::External)
            .address;
        let mut graph = TxGraph::<ConfirmationBlockTime>::default();
        let mut outpoints = Vec::new();
        for (index, (value, _)) in coins.iter().enumerate() {
            let tx = dummy_tx(
                *value,
                address.script_pubkey(),
                u8::try_from(index + 1).unwrap(),
            );
            let txid = tx.compute_txid();
            let _ = graph.insert_tx(tx);
            let _ = graph.insert_anchor(
                txid,
                ConfirmationBlockTime {
                    block_id: BlockId {
                        height: 100 + u32::try_from(index).unwrap(),
                        hash: BlockHash::all_zeros(),
                    },
                    confirmation_time: 1_000 + u64::try_from(index).unwrap(),
                },
            );
            outpoints.push(OutPoint::new(txid, 0));
        }
        wallet
            .vault_wallet
            .apply_update(bdk_wallet::Update {
                tx_update: graph.into(),
                chain: Default::default(),
                last_active_indices: [(KeychainKind::External, 0)].into_iter().collect(),
            })
            .unwrap();
        wallet.mark_current_wallet_outpoints_classified_for_test();
        for ((_, runes), outpoint) in coins.iter().zip(&outpoints) {
            if runes.is_empty() {
                continue;
            }
            wallet.outpoint_runes.insert(
                *outpoint,
                runes
                    .iter()
                    .map(|(id, amount)| ((*id).to_string(), *amount))
                    .collect(),
            );
            wallet.inscribed_utxos.insert(*outpoint);
        }
        (wallet, outpoints)
    }

    fn address_of(seed: u8) -> Address {
        WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([seed; 64]))
            .with_scheme(AddressScheme::Unified)
            .build()
            .unwrap()
            .peek_taproot_address(0)
    }

    fn recipient() -> Address {
        address_of(1)
    }

    fn attacker() -> Address {
        address_of(2)
    }

    fn items(transfers: &[(&str, &str)]) -> Vec<RuneBatchTransferItem> {
        transfers
            .iter()
            .map(|(rune_id, amount)| RuneBatchTransferItem {
                rune_id: (*rune_id).to_string(),
                amount: (*amount).to_string(),
            })
            .collect()
    }

    fn batch(transfers: &[(&str, &str)]) -> CreateRuneBatchTransferRequest {
        CreateRuneBatchTransferRequest {
            transfers: items(transfers),
            recipient: recipient().to_string(),
            fee_rate_sat_vb: 1.0,
            postage_sats: Some(546),
        }
    }

    fn decode_psbt(encoded: &str) -> Psbt {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        Psbt::deserialize(&bytes).unwrap()
    }

    fn encode_psbt(psbt: &Psbt) -> String {
        base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
    }

    fn edict(rune_id: &str, amount: u128, output: u32) -> Edict {
        Edict {
            id: rune_id.parse::<RuneId>().unwrap(),
            amount,
            output,
        }
    }

    fn with_edicts(psbt: &Psbt, edicts: Vec<Edict>) -> Psbt {
        let mut altered = psbt.clone();
        altered.unsigned_tx.output[0].script_pubkey = Runestone {
            edicts,
            ..Runestone::default()
        }
        .encipher();
        altered
    }

    /// Rune ID to amount on one analyzed output.
    fn runes_on(analysis: &AnalysisResult, vout: usize) -> BTreeMap<String, String> {
        analysis.outputs[vout]
            .runes
            .iter()
            .map(|rune| (rune.rune_id.clone(), rune.amount.clone()))
            .collect()
    }

    fn amounts(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(id, amount)| ((*id).to_string(), (*amount).to_string()))
            .collect()
    }

    fn finalize() -> SignOptions {
        SignOptions {
            finalize: true,
            ..Default::default()
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn whole_balances_go_to_one_output_per_rune_without_rune_change() {
        let (mut wallet, outpoints) = rune_wallet(&[
            (10_000, &[(DOG, 100)]),
            (10_000, &[(CAT, 50)]),
            (50_000, &[]),
        ]);

        // Requested out of order: the engine works in canonical Rune ID order.
        let result = wallet
            .create_rune_batch_transfer(&batch(&[(CAT, "50"), (DOG, "100")]))
            .unwrap();
        let psbt = decode_psbt(&result.psbt);
        let outputs = &psbt.unsigned_tx.output;

        assert_eq!(result.rune_change_vout, None);
        assert_eq!(result.intent.recipient, recipient().to_string());
        let approved: Vec<_> = result
            .intent
            .transfers
            .iter()
            .map(|t| (t.rune_id.as_str(), t.amount.as_str(), t.recipient_vout))
            .collect();
        assert_eq!(approved, vec![(DOG, "100", 1), (CAT, "50", 2)]);

        assert!(outputs[0].script_pubkey.is_op_return());
        for vout in [1, 2] {
            assert_eq!(outputs[vout].script_pubkey, recipient().script_pubkey());
            assert_eq!(outputs[vout].value, Amount::from_sat(546));
        }
        assert_eq!(
            Runestone::decipher(&psbt.unsigned_tx),
            Some(Artifact::Runestone(Runestone {
                edicts: vec![edict(DOG, 100, 1), edict(CAT, 50, 2)],
                ..Runestone::default()
            }))
        );
        assert_eq!(runes_on(&result.analysis, 1), amounts(&[(DOG, "100")]));
        assert_eq!(runes_on(&result.analysis, 2), amounts(&[(CAT, "50")]));
        assert_ne!(result.analysis.warning_level, WarningLevel::Danger);

        let mut rune_inputs = result.rune_input_outpoints.clone();
        rune_inputs.sort();
        let mut expected = vec![outpoints[0].to_string(), outpoints[1].to_string()];
        expected.sort();
        assert_eq!(rune_inputs, expected);
        assert_eq!(
            result.cardinal_input_outpoints,
            vec![outpoints[2].to_string()]
        );

        wallet
            .validate_rune_batch_transfer_psbt(&psbt, &result.intent)
            .unwrap();
        wallet
            .sign_rune_batch_transfer_psbt(&result.psbt, &result.intent, Some(finalize()))
            .unwrap();
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unsent_amounts_and_bystander_runes_return_to_the_wallet() {
        let (mut wallet, _) = rune_wallet(&[
            (10_000, &[(DOG, 100), (PUPS, 9)]),
            (10_000, &[(CAT, 50)]),
            (50_000, &[]),
        ]);

        let result = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "60"), (CAT, "50")]))
            .unwrap();
        let psbt = decode_psbt(&result.psbt);

        assert_eq!(result.rune_change_vout, Some(1));
        assert!(wallet
            .vault_wallet
            .is_mine(psbt.unsigned_tx.output[1].script_pubkey.clone()));
        let vouts: Vec<_> = result
            .intent
            .transfers
            .iter()
            .map(|t| t.recipient_vout)
            .collect();
        assert_eq!(vouts, vec![2, 3]);
        assert_eq!(
            runes_on(&result.analysis, 1),
            amounts(&[(DOG, "40"), (PUPS, "9")])
        );
        assert_eq!(runes_on(&result.analysis, 2), amounts(&[(DOG, "60")]));
        assert_eq!(runes_on(&result.analysis, 3), amounts(&[(CAT, "50")]));

        wallet
            .sign_rune_batch_transfer_psbt(&result.psbt, &result.intent, Some(finalize()))
            .unwrap();
    }

    #[test]
    fn one_coin_holding_both_runes_is_spent_once() {
        let (wallet, outpoints) = rune_wallet(&[(10_000, &[(DOG, 100), (CAT, 50)]), (50_000, &[])]);

        let result = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "50")]))
            .unwrap();

        assert_eq!(result.rune_input_outpoints, vec![outpoints[0].to_string()]);
        assert_eq!(result.rune_change_vout, None);
        assert_eq!(runes_on(&result.analysis, 1), amounts(&[(DOG, "100")]));
        assert_eq!(runes_on(&result.analysis, 2), amounts(&[(CAT, "50")]));
    }

    #[test]
    fn rune_postage_never_funds_the_fee() {
        let (wallet, outpoints) = rune_wallet(&[
            (10_000, &[(DOG, 100)]),
            (10_000, &[(CAT, 50)]),
            (50_000, &[]),
        ]);
        let result = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "50")]))
            .unwrap();
        let psbt = decode_psbt(&result.psbt);

        let output_sats: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|output| output.value.to_sat())
            .sum();
        let mut end = 0;
        for (input, prevout) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
            end += prevout.witness_utxo.as_ref().unwrap().value.to_sat();
            if input.previous_output != outpoints[2] {
                assert!(end <= output_sats, "a Rune input's sats reached the fee");
            }
        }

        // Without a cardinal coin the excess postage on the Rune coins is not spent on fees.
        let (unfunded, _) = rune_wallet(&[(10_000, &[(DOG, 100)]), (10_000, &[(CAT, 50)])]);
        assert!(matches!(
            unfunded.create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "50")])),
            Err(ZincError::WalletError(message)) if message.contains("cardinal BTC")
        ));
    }

    #[test]
    fn malformed_requests_are_refused() {
        let (mut wallet, _) = rune_wallet(&[
            (10_000, &[(DOG, 100)]),
            (10_000, &[(CAT, 50)]),
            (50_000, &[]),
        ]);
        for (transfers, expected) in [
            (&[(DOG, "100")][..], "at least two Runes"),
            (&[(DOG, "60"), (DOG, "40")][..], "more than once"),
            (&[(DOG, "100"), (CAT, "0")][..], "greater than zero"),
            (&[(DOG, "100"), (CAT, "-1")][..], "Invalid Rune amount"),
            (&[(DOG, "100"), ("cat", "50")][..], "Invalid Rune ID"),
            (
                &[(DOG, "101"), (CAT, "50")][..],
                "Insufficient Rune balance",
            ),
            (
                &[(DOG, "100"), (PUPS, "1")][..],
                "Insufficient Rune balance",
            ),
        ] {
            let error = wallet
                .create_rune_batch_transfer(&batch(transfers))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }

        let mut mainnet = batch(&[(DOG, "100"), (CAT, "50")]);
        mainnet.recipient =
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr".to_string();
        assert!(wallet
            .create_rune_batch_transfer(&mainnet)
            .unwrap_err()
            .to_string()
            .contains("network mismatch"));

        wallet.signer.set_kind_for_test(WalletKind::Hardware {
            fingerprint: [0; 4],
            taproot_external: "test-descriptor".to_string(),
            payment_external: None,
        });
        assert!(matches!(
            wallet.create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "50")])),
            Err(ZincError::CapabilityMissing)
        ));
    }

    #[test]
    fn coins_holding_an_inscription_or_a_rare_sat_are_never_spent() {
        let (mut wallet, outpoints) = rune_wallet(&[
            (10_000, &[(DOG, 100)]),
            (10_000, &[(DOG, 30)]),
            (10_000, &[(CAT, 50)]),
            (10_000, &[(CAT, 5)]),
            (50_000, &[]),
        ]);
        wallet.inscriptions.push(Inscription {
            id: format!("{}i0", "ab".repeat(32)),
            number: 1,
            satpoint: Satpoint {
                outpoint: outpoints[1],
                offset: 0,
            },
            content_type: Some("text/plain".into()),
            value: Some(10_000),
            content_length: Some(1),
            timestamp: Some(1),
        });
        wallet.rare_sat_outpoints.insert(
            outpoints[3],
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

        let balances = wallet.rune_sendable_balances().unwrap();
        let split: Vec<_> = balances
            .iter()
            .map(|b| {
                (
                    b.rune_id.as_str(),
                    b.total.as_str(),
                    b.sendable.as_str(),
                    b.held_with_inscriptions.as_str(),
                    b.held_with_rare_sats.as_str(),
                )
            })
            .collect();
        assert_eq!(
            split,
            vec![(DOG, "130", "100", "30", "0"), (CAT, "55", "50", "0", "5")]
        );

        // The sendable amounts build, and leave the protected coins alone.
        let result = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "50")]))
            .unwrap();
        for protected in [outpoints[1], outpoints[3]] {
            assert!(!result.rune_input_outpoints.contains(&protected.to_string()));
        }

        // One unit more would need a protected coin.
        let inscription_held = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "101"), (CAT, "50")]))
            .unwrap_err()
            .to_string();
        assert!(
            inscription_held.contains("have 100, need 101"),
            "{inscription_held}"
        );
        let rare_held = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "100"), (CAT, "51")]))
            .unwrap_err()
            .to_string();
        assert!(rare_held.contains("Rare sats are protected"), "{rare_held}");
    }

    #[test]
    fn a_batch_must_fit_one_standard_runestone() {
        // Six ordinary edicts fit the 83-byte script.
        let small: Vec<(String, String)> = (1..=6)
            .map(|tx| (format!("840000:{tx}"), "100000".to_string()))
            .collect();
        let small: Vec<(&str, &str)> = small
            .iter()
            .map(|(id, amount)| (id.as_str(), amount.as_str()))
            .collect();
        assert_eq!(
            ZincWallet::rune_batch_transfer_capacity(&items(&small)).unwrap(),
            6
        );

        // Large amounts and distant IDs take more bytes per edict.
        let large: Vec<(String, String)> = (1..=8_u32)
            .map(|n| {
                (
                    format!("{}:{}", 840_000 + n * 1_000, n * 500),
                    "100000000000000000000000000000".to_string(),
                )
            })
            .collect();
        let large: Vec<(&str, &str)> = large
            .iter()
            .map(|(id, amount)| (id.as_str(), amount.as_str()))
            .collect();
        let capacity = ZincWallet::rune_batch_transfer_capacity(&items(&large)).unwrap();
        assert!((2..8).contains(&capacity), "capacity {capacity}");

        let fitting: Vec<Edict> = large[..capacity]
            .iter()
            .zip(2..)
            .map(|((id, amount), output)| edict(id, amount.parse().unwrap(), output))
            .collect();
        let script_len = |edicts: Vec<Edict>| {
            Runestone {
                edicts,
                ..Runestone::default()
            }
            .encipher()
            .len()
        };
        assert!(script_len(fitting.clone()) <= MAX_STANDARD_RUNESTONE_SCRIPT_BYTES);
        let mut one_more = fitting;
        let (id, amount) = large[capacity];
        one_more.push(edict(id, amount.parse().unwrap(), 2));
        assert!(script_len(one_more) > MAX_STANDARD_RUNESTONE_SCRIPT_BYTES);

        let (wallet, _) = rune_wallet(&[(50_000, &[])]);
        let error = wallet
            .create_rune_batch_transfer(&batch(&large))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("{capacity} of 8 fit in one transaction")),
            "{error}"
        );
    }

    #[test]
    fn a_changed_transaction_or_intent_is_refused_before_signing() {
        let (mut wallet, _) = rune_wallet(&[
            (10_000, &[(DOG, 100), (PUPS, 9)]),
            (10_000, &[(CAT, 50)]),
            (50_000, &[]),
        ]);
        let result = wallet
            .create_rune_batch_transfer(&batch(&[(DOG, "60"), (CAT, "50")]))
            .unwrap();
        let original = decode_psbt(&result.psbt);
        // Outputs: 0 runestone, 1 wallet Rune change, 2 DOG, 3 CAT, 4 BTC change.
        assert_eq!(original.unsigned_tx.output.len(), 5);
        let attacker_script = attacker().script_pubkey();

        let more_than_approved = with_edicts(&original, vec![edict(DOG, 61, 2), edict(CAT, 50, 3)]);
        let runes_swapped = with_edicts(&original, vec![edict(DOG, 60, 3), edict(CAT, 50, 2)]);
        let edict_dropped = with_edicts(&original, vec![edict(DOG, 60, 2)]);
        let extra_edict = with_edicts(
            &original,
            vec![edict(DOG, 60, 2), edict(CAT, 50, 3), edict(PUPS, 9, 3)],
        );

        let mut recipient_replaced = original.clone();
        recipient_replaced.unsigned_tx.output[2].script_pubkey = attacker_script.clone();
        let mut change_stolen = original.clone();
        change_stolen.unsigned_tx.output[1].script_pubkey = attacker_script.clone();
        let mut btc_change_stolen = original.clone();
        btc_change_stolen.unsigned_tx.output[4].script_pubkey = attacker_script.clone();
        let mut payment_added = original.clone();
        payment_added.unsigned_tx.output[4].value -= Amount::from_sat(1_000);
        payment_added.unsigned_tx.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: attacker_script,
        });
        payment_added.outputs.push(Default::default());
        let mut second_data_output = original.clone();
        second_data_output.unsigned_tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([0_u8; 4]),
        });
        second_data_output.outputs.push(Default::default());
        let mut reordered = original.clone();
        let last = reordered.unsigned_tx.input.len() - 1;
        reordered.unsigned_tx.input.swap(0, last);
        reordered.inputs.swap(0, last);

        for (altered, expected) in [
            (more_than_approved, "amount mismatch"),
            (runes_swapped, "unapproved Rune"),
            (edict_dropped, "exactly one edict per Rune"),
            (extra_edict, "exactly one edict per Rune"),
            (recipient_replaced, "does not match the approved address"),
            (change_stolen, "neither approved nor owned"),
            (btc_change_stolen, "neither approved nor owned"),
            (payment_added, "neither approved nor owned"),
            (second_data_output, "exactly one runestone output"),
            (reordered, "postage"),
        ] {
            let error = wallet
                .validate_rune_batch_transfer_psbt(&altered, &result.intent)
                .unwrap_err();
            assert!(error.contains(expected), "expected `{expected}`: {error}");
            let signing = wallet
                .sign_rune_batch_transfer_psbt(&encode_psbt(&altered), &result.intent, None)
                .unwrap_err();
            assert!(signing.contains("Security Violation"), "{signing}");
            assert!(signing.contains(expected), "{signing}");
        }

        let mut one_rune = result.intent.clone();
        one_rune.transfers.truncate(1);
        let mut rune_twice = result.intent.clone();
        rune_twice.transfers[1].rune_id = DOG.to_string();
        let mut output_twice = result.intent.clone();
        output_twice.transfers[1].recipient_vout = 2;
        let mut change_as_recipient = result.intent.clone();
        change_as_recipient.transfers[0].recipient_vout = 1;
        let mut larger_amount = result.intent.clone();
        larger_amount.transfers[0].amount = "61".to_string();
        let mut other_recipient = result.intent.clone();
        other_recipient.recipient = attacker().to_string();

        for (intent, expected) in [
            (one_rune, "at least two Runes"),
            (rune_twice, "a Rune more than once"),
            (output_twice, "one output more than once"),
            (change_as_recipient, "does not match the approved address"),
            (larger_amount, "amount mismatch"),
            (other_recipient, "does not match the approved address"),
        ] {
            let error = wallet
                .validate_rune_batch_transfer_psbt(&original, &intent)
                .unwrap_err();
            assert!(error.contains(expected), "expected `{expected}`: {error}");
            assert!(wallet
                .sign_rune_batch_transfer_psbt(&result.psbt, &intent, None)
                .unwrap_err()
                .contains(expected));
        }

        // The untouched transaction still signs.
        wallet
            .sign_rune_batch_transfer_psbt(&result.psbt, &result.intent, Some(finalize()))
            .unwrap();
    }
}
