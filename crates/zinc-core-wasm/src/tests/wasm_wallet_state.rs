#[cfg(test)]
mod tests {
    use crate::ZincWasmWallet;
    #[cfg(target_arch = "wasm32")]
    use crate::{AddressScheme, Network, WalletBuilder, ZincMnemonic};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen::JsValue;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    const TEST_PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn create_wallet() -> ZincWasmWallet {
        ZincWasmWallet::new(
            "regtest",
            TEST_PHRASE,
            Some("unified".to_string()),
            None,
            Some(0),
            None,
            None,
            None,
        )
        .expect("wallet should initialize")
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn test_account_snapshot_restore_keeps_graph_and_retires_authority() {
        let wallet = create_wallet();
        let original_address = wallet.inner.borrow().peek_taproot_address(0);
        {
            let mut core = wallet.inner.borrow_mut();
            for _ in 0..7 {
                core.next_taproot_address().expect("reveal");
            }
            let chain_gen = core.chain_state_generation();
            core.apply_verified_ordinals_update(
                Vec::new(),
                std::collections::HashSet::new(),
                Vec::new(),
                std::collections::HashSet::new(),
                chain_gen,
            )
            .expect("ordinals update");
        }
        let mut persisted: serde_json::Value =
            serde_json::from_str(&wallet.export_changeset().expect("snapshot")).expect("json");
        persisted["current_state"] = serde_json::json!({
            "identity": wallet.inner.borrow().current_state_identity(),
            "outputs": {},
            "active_scripts": []
        });
        let persistence = persisted.to_string();
        let old_generation = wallet.inner.borrow().account_generation();
        assert!(!wallet
            .set_active_account_with_persistence(1, None)
            .expect("switch"));
        assert_ne!(
            wallet.inner.borrow().peek_taproot_address(0),
            original_address
        );
        assert_eq!(
            wallet.inner.borrow().account_generation(),
            old_generation + 1
        );
        assert!(wallet
            .set_active_account_with_persistence(0, Some(persistence))
            .expect("restore"));
        let core = wallet.inner.borrow();
        assert_eq!(core.peek_taproot_address(0), original_address);
        assert_eq!(
            core.get_revealed_addresses(bdk_wallet::KeychainKind::External)
                .len(),
            8
        );
        assert_eq!(core.account_generation(), old_generation + 2);
        assert!(!core.ordinals_verified());
        assert!(!core.ordinals_metadata_complete());
        assert!(core.has_current_state());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn test_account_snapshot_restore_ignores_foreign_identity_and_noops_stably() {
        let wallet = create_wallet();
        let mut persisted: serde_json::Value =
            serde_json::from_str(&wallet.export_changeset().expect("snapshot")).expect("json");
        persisted["current_state"] = serde_json::json!({
            "identity": wallet.inner.borrow().current_state_identity(),
            "outputs": {},
            "active_scripts": []
        });
        let foreign = persisted.to_string();
        assert!(!wallet
            .set_active_account_with_persistence(1, Some(foreign))
            .expect("switch"));
        assert!(!wallet.inner.borrow().has_current_state());
        let generation = wallet.inner.borrow().account_generation();
        assert!(!wallet
            .set_active_account_with_persistence(1, Some("invalid noop snapshot".into()))
            .expect("noop"));
        assert_eq!(wallet.inner.borrow().account_generation(), generation);
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_account_snapshot_restore_errors_are_atomic_and_lock_is_final() {
        let mut wallet = create_wallet();
        let generation = wallet.inner.borrow().account_generation();
        let address = wallet.inner.borrow().peek_taproot_address(0);
        assert!(wallet
            .set_active_account_with_persistence(1, Some("not json".into()))
            .is_err());
        assert_eq!(wallet.inner.borrow().account_generation(), generation);
        assert_eq!(wallet.inner.borrow().peek_taproot_address(0), address);
        let foreign_network = ZincWasmWallet::new(
            "signet",
            TEST_PHRASE,
            Some("unified".into()),
            None,
            Some(1),
            None,
            None,
            None,
        )
        .expect("foreign network fixture");
        assert!(wallet
            .set_active_account_with_persistence(
                1,
                Some(foreign_network.export_changeset().expect("snapshot")),
            )
            .is_err());
        assert_eq!(wallet.inner.borrow().account_generation(), generation);
        {
            let _borrow = wallet.inner.borrow_mut();
            assert!(wallet.set_active_account_with_persistence(1, None).is_err());
        }
        let shared = std::rc::Rc::clone(&wallet.inner);
        wallet
            .set_active_account_with_persistence(1, None)
            .expect("switch");
        assert!(ZincWasmWallet::generation_mismatch_error(&shared, generation, "stale").is_some());
        wallet.lock_private_material().expect("lock");
        assert!(wallet.set_active_account_with_persistence(0, None).is_err());
    }

    #[cfg(target_arch = "wasm32")]
    fn regtest_taproot_watch_address() -> String {
        let mnemonic = ZincMnemonic::parse(TEST_PHRASE).expect("mnemonic");
        WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .with_scheme(AddressScheme::Unified)
            .build()
            .expect("seed wallet")
            .peek_taproot_address(0)
            .to_string()
    }

    #[cfg(target_arch = "wasm32")]
    fn regtest_non_taproot_payment_address() -> String {
        let mnemonic = ZincMnemonic::parse(TEST_PHRASE).expect("mnemonic");
        WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .with_scheme(AddressScheme::Dual)
            .build()
            .expect("seed wallet")
            .peek_payment_address(0)
            .expect("payment address")
            .to_string()
    }

    #[cfg(target_arch = "wasm32")]
    fn err_text(err: JsValue) -> String {
        err.as_string()
            .unwrap_or_else(|| format!("non-string JsValue error: {err:?}"))
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_wallet_busy_paths_return_wallet_busy_errors() {
        let wallet = create_wallet();
        let _guard = wallet
            .inner
            .try_borrow_mut()
            .expect("test should hold a mutable borrow");

        let err = wallet
            .set_network("signet")
            .expect_err("set_network should return busy while borrowed");
        assert!(err_text(err).contains("Wallet busy (set_network):"));

        let err = wallet
            .set_active_account(1)
            .expect_err("set_active_account should return busy while borrowed");
        assert!(err_text(err).contains("Wallet busy (set_active_account):"));

        let err = wallet
            .set_scheme("dual")
            .expect_err("set_scheme should return busy while borrowed");
        assert!(err_text(err).contains("Wallet busy (set_scheme):"));

        let err = wallet
            .sign_psbt("not-a-valid-psbt", JsValue::NULL)
            .expect_err("sign_psbt should return busy while borrowed");
        assert!(err_text(err).contains("Wallet busy (sign_psbt):"));
    }

    #[test]
    fn test_wasm_wallet_generation_bumps_and_noops_are_stable() {
        let wallet = create_wallet();

        let initial_generation = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();

        wallet.set_scheme("dual").expect("set_scheme should work");
        let after_scheme = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_scheme, initial_generation.wrapping_add(1));

        wallet
            .set_scheme("dual")
            .expect("set_scheme noop should still succeed");
        let after_scheme_noop = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_scheme_noop, after_scheme);

        wallet
            .set_active_account(1)
            .expect("set_active_account should work");
        let after_account = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_account, after_scheme.wrapping_add(1));

        wallet
            .set_active_account(1)
            .expect("set_active_account noop should still succeed");
        let after_account_noop = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_account_noop, after_account);

        wallet
            .set_network("signet")
            .expect("set_network should work");
        let after_network = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_network, after_account.wrapping_add(1));

        wallet
            .set_network("signet")
            .expect("set_network noop should still succeed");
        let after_network_noop = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work")
            .account_generation();
        assert_eq!(after_network_noop, after_network);
    }

    #[test]
    fn test_wasm_wallet_mutators_work_with_shared_receiver() {
        let wallet = create_wallet();

        wallet.set_scheme("dual").expect("set_scheme should work");
        wallet
            .set_active_account(1)
            .expect("set_active_account should work");
        wallet
            .set_network("signet")
            .expect("set_network should work");
        let state = wallet.state.get();
        assert_eq!(state.account_index, 1);
        assert_eq!(state.network, crate::Network::Signet);
        assert_eq!(state.scheme, crate::AddressScheme::Dual);
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn taproot_watch_tracks_exact_output_across_reopen_and_removal() {
        use bdk_wallet::{
            chain::{BlockId, CheckPoint, ConfirmationBlockTime},
            KeychainKind, Update,
        };
        use bitcoin::{hashes::Hash, Amount, BlockHash, OutPoint, Transaction, TxIn, TxOut};
        use zinc_core::{current_state::CurrentStateUpdate, SyncRequestType};
        let source = create_wallet();
        let addr = source.inner.borrow().peek_taproot_address(0);
        let open = |saved| {
            ZincWasmWallet::new_watch_address("regtest", &addr.to_string(), saved, Some(0)).unwrap()
        };
        let watched = open(None);
        let script = addr.script_pubkey();
        let mut scan = match watched.inner.borrow().prepare_requests(false).taproot {
            SyncRequestType::Full(r) => r,
            _ => panic!("expected full scan"),
        };
        assert_eq!(
            scan.next_spk(KeychainKind::External),
            Some((0, script.clone()))
        );
        assert!(scan.next_spk(KeychainKind::External).is_none());
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([9; 32]), 1),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(42_000),
                    script_pubkey: script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(90_000),
                    script_pubkey: source
                        .inner
                        .borrow()
                        .peek_taproot_address(1)
                        .script_pubkey(),
                },
            ],
        };
        let apply = |wallet: &ZincWasmWallet, live: bool| {
            let genesis = BlockId {
                height: 0,
                hash: bitcoin::blockdata::constants::genesis_block(Network::Regtest).block_hash(),
            };
            let block = BlockId {
                height: 202,
                hash: BlockHash::from_byte_array([42; 32]),
            };
            let mut update = Update {
                chain: Some(CheckPoint::new(genesis).push(block).unwrap()),
                ..Default::default()
            };
            update.tx_update.txs.push(tx.clone().into());
            update.tx_update.anchors.insert((
                ConfirmationBlockTime {
                    block_id: block,
                    confirmation_time: 2000,
                },
                tx.compute_txid(),
            ));
            let outputs = live
                .then(|| (OutPoint::new(tx.compute_txid(), 0), tx.output[0].clone()))
                .into_iter()
                .collect();
            let read =
                CurrentStateUpdate::from_complete_read(update, outputs, [script.clone()].into())
                    .unwrap();
            wallet
                .inner
                .borrow_mut()
                .apply_current_state(read, None)
                .unwrap();
        };
        apply(&watched, true);
        let reopened = open(Some(watched.export_changeset().unwrap()));
        for wallet in [&watched, &reopened] {
            let balance: serde_json::Value =
                serde_wasm_bindgen::from_value(wallet.get_balance().unwrap()).unwrap();
            assert_eq!(balance["total"]["confirmed"], 42_000);
            let outputs: serde_json::Value =
                serde_wasm_bindgen::from_value(wallet.get_utxos().unwrap()).unwrap();
            assert_eq!(outputs.as_array().unwrap().len(), 1);
            assert_eq!(outputs[0]["address"], addr.to_string());
            let SyncRequestType::Incremental(mut req) =
                wallet.inner.borrow().prepare_requests(false).taproot
            else {
                panic!("expected incremental sync")
            };
            assert_eq!(
                req.iter_spks_with_expected_txids()
                    .map(|x| x.spk)
                    .collect::<Vec<_>>(),
                [script.clone()]
            );
            assert!(wallet.sign_message(&addr.to_string(), "test").is_err());
        }
        // Exercise the JS-facing indexes before and after a spend, including
        // a second open without any saved Ord display data.
        let op = OutPoint::new(tx.compute_txid(), 0);
        let item = zinc_core::ordinals::Inscription {
            id: format!("{}i0", op.txid),
            number: 1,
            satpoint: zinc_core::ordinals::Satpoint {
                outpoint: op,
                offset: 17,
            },
            content_type: None,
            value: Some(42_000),
            content_length: None,
            timestamp: None,
        };
        let generation = reopened.inner.borrow().chain_state_generation();
        reopened
            .inner
            .borrow_mut()
            .apply_verified_ordinals_update(
                vec![item.clone()],
                [op].into(),
                vec![],
                [op].into(),
                generation,
            )
            .unwrap();
        let candidate = |wallet: &ZincWasmWallet| {
            let rows: Vec<serde_json::Value> = serde_wasm_bindgen::from_value(
                wallet.get_dapp_address_candidates(Some(2)).unwrap(),
            )
            .unwrap();
            assert_eq!(rows.len(), 1);
            rows.into_iter().next().unwrap()
        };
        let outputs: serde_json::Value =
            serde_wasm_bindgen::from_value(reopened.get_utxos().unwrap()).unwrap();
        assert_eq!(outputs[0]["inscriptionIds"][0], item.id);
        assert_eq!(outputs[0]["inscriptionOffsets"][0], 17);
        let row = candidate(&reopened);
        assert_eq!(row["protectedAssetCount"], 1);
        assert_eq!(row["inscriptionIds"][0], item.id);
        assert_eq!(row["cleanBtcSats"], 0);
        apply(&reopened, false);
        let spent = open(Some(reopened.export_changeset().unwrap()));
        for wallet in [&reopened, &spent] {
            let row = candidate(wallet);
            assert_eq!(row["protectedAssetCount"], 0);
            assert_eq!(row["inscriptionIds"], serde_json::json!([]));
            assert_eq!(wallet.inner.borrow().get_raw_balance().total().to_sat(), 0);
            assert!(wallet.inner.borrow().list_utxos().is_empty());
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_watch_address_constructor_accepts_matching_network() {
        let watch_address = regtest_taproot_watch_address();
        let wallet = ZincWasmWallet::new_watch_address("regtest", &watch_address, None, Some(0))
            .expect("watch wallet should initialize");

        let inner = wallet
            .inner
            .try_borrow()
            .expect("wallet borrow should work");
        assert_eq!(inner.peek_taproot_address(0).to_string(), watch_address);
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_watch_address_rejects_network_mismatch() {
        let watch_address = regtest_taproot_watch_address();
        let err = match ZincWasmWallet::new_watch_address("mainnet", &watch_address, None, Some(0))
        {
            Ok(_) => panic!("network mismatch should fail"),
            Err(err) => err,
        };
        let text = err
            .as_string()
            .unwrap_or_else(|| format!("non-string error: {err:?}"));
        assert!(text.starts_with("Network mismatch:"));
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_watch_address_rejects_non_taproot() {
        let non_taproot = regtest_non_taproot_payment_address();
        let err = match ZincWasmWallet::new_watch_address("regtest", &non_taproot, None, Some(0)) {
            Ok(_) => panic!("non-taproot should fail"),
            Err(err) => err,
        };
        let text = err
            .as_string()
            .unwrap_or_else(|| format!("non-string error: {err:?}"));
        assert!(text.contains("taproot"));
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_watch_address_cannot_sign() {
        let watch_address = regtest_taproot_watch_address();
        let wallet = ZincWasmWallet::new_watch_address("regtest", &watch_address, None, Some(0))
            .expect("watch wallet should initialize");

        let err = wallet
            .sign_message(&watch_address, "watch cannot sign")
            .expect_err("watch mode should not sign");
        let text = err
            .as_string()
            .unwrap_or_else(|| format!("non-string error: {err:?}"));
        assert!(text.contains("Capability missing"));
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test]
    fn test_wasm_watch_address_enforces_account_zero() {
        let watch_address = regtest_taproot_watch_address();
        let wallet = ZincWasmWallet::new_watch_address("regtest", &watch_address, None, Some(0))
            .expect("watch wallet should initialize");

        let err = wallet
            .set_active_account(1)
            .expect_err("watch mode should reject account index != 0");
        let text = err
            .as_string()
            .unwrap_or_else(|| format!("non-string error: {err:?}"));
        assert!(text.contains("account index 0 only"));
        assert_eq!(wallet.state_snapshot().account_index, 0);
        assert_eq!(
            wallet.inner.borrow().peek_taproot_address(0).to_string(),
            watch_address
        );

        let legacy = ZincWasmWallet::new_watch_address("regtest", &watch_address, None, Some(1))
            .expect("existing watch profile should reopen");
        assert!(legacy.set_active_account(2).is_err());
        legacy.set_active_account(0).unwrap();
        assert_eq!(legacy.state_snapshot().account_index, 0);
        assert_eq!(
            legacy.inner.borrow().peek_taproot_address(0).to_string(),
            watch_address
        );
    }

    mod passphrase {
        use crate::ZincWasmWallet;
        use zinc_core::{Network, WalletBuilder, ZincMnemonic};

        const PHRASE: &str = super::TEST_PHRASE;

        fn core_address(passphrase: &str, account: u32) -> String {
            let mnemonic = ZincMnemonic::parse(PHRASE).unwrap();
            WalletBuilder::from_mnemonic_with_passphrase(Network::Regtest, &mnemonic, passphrase)
                .unwrap()
                .with_account_index(account)
                .build()
                .unwrap()
                .peek_taproot_address(0)
                .to_string()
        }

        fn wasm_wallet(passphrase: Option<&str>) -> ZincWasmWallet {
            ZincWasmWallet::new(
                "regtest",
                PHRASE,
                Some("unified".to_string()),
                None,
                Some(0),
                None,
                None,
                passphrase.map(str::to_string),
            )
            .unwrap()
        }

        fn address(wallet: &ZincWasmWallet) -> String {
            wallet.inner.borrow().peek_taproot_address(0).to_string()
        }

        #[test]
        fn omitted_and_empty_passphrase_build_the_plain_wallet() {
            assert_eq!(address(&wasm_wallet(None)), core_address("", 0));
            assert_eq!(address(&wasm_wallet(Some(""))), core_address("", 0));
        }

        #[test]
        fn passphrase_builds_the_passphrase_wallet_on_every_account() {
            let wallet = wasm_wallet(Some("TREZOR"));
            assert_eq!(address(&wallet), core_address("TREZOR", 0));
            assert_ne!(address(&wallet), core_address("", 0));
            wallet.set_active_account_with_persistence(1, None).unwrap();
            assert_eq!(address(&wallet), core_address("TREZOR", 1));
            wallet.set_active_account(2).unwrap();
            assert_eq!(address(&wallet), core_address("TREZOR", 2));
        }

        #[test]
        fn seed_used_by_discovery_carries_the_passphrase() {
            let mnemonic = ZincMnemonic::parse(PHRASE).unwrap();
            let expected = mnemonic.to_seed_with_passphrase("TREZOR").unwrap();
            let seed = wasm_wallet(Some("TREZOR")).seed().unwrap();
            assert_eq!(seed.as_ref(), &expected[..]);
            let plain = wasm_wallet(None).seed().unwrap();
            assert_ne!(plain.as_ref(), &expected[..]);
        }

        #[test]
        fn passphrase_vault_unlocks_the_passphrase_wallet() {
            let key = zinc_core::generate_vault_key_hex();
            let vault = crate::encrypt_wallet_secret_with_key(PHRASE, "TREZOR", &key).unwrap();
            let wallet = ZincWasmWallet::new_encrypted_with_key(
                "regtest",
                &vault,
                &key,
                Some("unified".to_string()),
                None,
                Some(0),
                None,
                None,
            )
            .unwrap();
            assert_eq!(address(&wallet), core_address("TREZOR", 0));
            wallet.set_active_account(1).unwrap();
            assert_eq!(address(&wallet), core_address("TREZOR", 1));
        }

        #[test]
        fn passphrase_bound_is_exposed() {
            // The refusing constructor path builds a JsValue, so it is covered by the
            // wasm32 contract suite; native tests check the shared predicate.
            let long = "a".repeat(zinc_core::MAX_BIP39_PASSPHRASE_BYTES + 1);
            assert!(!crate::validate_bip39_passphrase(&long));
            assert!(crate::validate_bip39_passphrase(" spaced "));
        }
    }
}
