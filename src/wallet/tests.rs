use super::sync::broadcast_esplora_transaction;
use super::*;
use bitcoin::{Network, Transaction};

#[test]
fn test_seed64_debug_redacts_bytes() {
    let seed = Seed64::from_array([0x42; 64]);
    assert_eq!(format!("{seed:?}"), "Seed64([REDACTED])");
}

#[test]
fn test_wallet_kind_debug_redacts_master_xprv() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
    let kind = WalletKind::Seed { master_xprv };
    assert!(format!("{kind:?}").contains("master_xprv: \"[REDACTED]\""));
}

#[test]
fn asset_data_generation_tracks_only_material_complete_ord_publications() {
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([0x31; 64]))
        .build()
        .expect("wallet");
    let chain_generation = wallet.chain_state_generation();
    let initial_generation = wallet.asset_data_generation();

    let apply = |wallet: &mut ZincWallet, rune_balances| {
        wallet
            .apply_complete_verified_ordinals_update_with_rare_sats(
                Vec::new(),
                std::collections::HashSet::new(),
                rune_balances,
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
                std::collections::HashSet::new(),
                chain_generation,
            )
            .expect("matching Ord snapshot")
    };

    apply(&mut wallet, Vec::new());
    let verified_generation = wallet.asset_data_generation();
    assert_eq!(verified_generation, initial_generation.wrapping_add(1));

    apply(&mut wallet, Vec::new());
    assert_eq!(
        wallet.asset_data_generation(),
        verified_generation,
        "an identical verified refresh must not republish assets"
    );

    apply(
        &mut wallet,
        vec![crate::ordinals::types::RuneBalance {
            rune: "TEST•RUNE".to_string(),
            amount: "1".to_string(),
            divisibility: Some(0),
            symbol: None,
            id: Some("1:0".to_string()),
        }],
    );
    assert_eq!(
        wallet.asset_data_generation(),
        verified_generation.wrapping_add(1),
        "same-chain metadata corrections must republish assets"
    );
}

#[test]
fn hardware_debug_redacts_descriptor_material() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let xprv = Xpriv::new_master(Network::Signet, &[0x42; 32]).unwrap();
    let descriptor = format!("tr({xprv}/86'/1'/0'/0/*)");
    let kind = WalletKind::Hardware {
        fingerprint: [0; 4],
        taproot_external: descriptor.clone(),
        payment_external: None,
    };

    let debug = format!("{kind:?}");
    assert!(!debug.contains(&xprv.to_string()));
    assert!(!debug.contains(&descriptor));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn hardware_builders_reject_private_descriptors_and_accept_public_descriptors() {
    use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;

    let secp = Secp256k1::new();
    let xprv = Xpriv::new_master(Network::Signet, &[0x24; 32]).unwrap();
    let xpub = Xpub::from_priv(&secp, &xprv);
    let private_external = format!("tr({xprv}/86'/1'/0'/0/*)");
    let private_internal = format!("tr({xprv}/86'/1'/0'/1/*)");

    let error = WalletBuilder::new(Network::Signet)
        .build_hardware(
            "00000000",
            private_external.clone(),
            private_internal.clone(),
            None,
            None,
        )
        .err()
        .expect("hardware builder must reject private descriptors");
    assert!(error.contains("public keys only"));
    assert!(!error.contains(&xprv.to_string()));

    let direct_error = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Hardware {
            fingerprint: [0; 4],
            taproot_external: private_external,
            payment_external: None,
        })
        .build()
        .err()
        .expect("generic builder must not bypass public-only validation");
    assert!(direct_error.contains("public keys only"));
    assert!(!direct_error.contains(&xprv.to_string()));

    let public_external = format!("tr({xpub}/0/*)");
    let public_internal = format!("tr({xpub}/1/*)");
    let wif = bitcoin::PrivateKey::new(xprv.private_key, Network::Signet).to_wif();
    let payment_error = WalletBuilder::new(Network::Signet)
        .build_hardware(
            "00000000",
            public_external.clone(),
            public_internal.clone(),
            Some(format!("wpkh({wif})")),
            Some(format!("wpkh({wif})")),
        )
        .err()
        .expect("private payment descriptors must also be rejected");
    assert!(payment_error.contains("public keys only"));
    assert!(!payment_error.contains(&wif));

    WalletBuilder::new(Network::Signet)
        .build_hardware("00000000", public_external, public_internal, None, None)
        .expect("public hardware descriptors remain supported");
}

#[test]
fn test_builder_basic() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");

    let wallet = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Seed { master_xprv })
        .build()
        .unwrap();

    assert_eq!(wallet.vault_wallet.network(), Network::Signet);
    assert!(wallet.is_unified());
}

#[test]
fn flexible_full_scan_request_uses_explicit_start_time() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
    let wallet = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Seed { master_xprv })
        .build()
        .unwrap();

    let explicit_start = 1_777_777_777_u64;
    let req = ZincWallet::flexible_full_scan_request(
        &wallet.vault_wallet,
        ScanPolicy::default(),
        explicit_start,
    );
    assert_eq!(req.start_time(), explicit_start);
}

#[test]
fn sync_latch_blocks_live_sync_and_takes_over_stale_one() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
    let mut wallet = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Seed { master_xprv })
        .build()
        .unwrap();

    let t0 = 1_000.0;
    assert!(wallet.try_begin_sync(t0));
    assert!(wallet.is_syncing());

    // A live latch (younger than the stale threshold) blocks a second sync.
    assert!(!wallet.try_begin_sync(t0 + SYNC_LATCH_STALE_MS - 1.0));

    // A latch past the stale threshold is treated as abandoned and taken over.
    assert!(wallet.try_begin_sync(t0 + SYNC_LATCH_STALE_MS));
    assert!(wallet.is_syncing());
}

#[test]
fn account_switch_releases_sync_latch() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
    let mut wallet = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Seed { master_xprv })
        .build()
        .unwrap();

    assert!(wallet.try_begin_sync(1_000.0));
    let generation_before = wallet.account_generation();

    wallet.reset_sync_state().expect("reset succeeds");

    assert!(!wallet.is_syncing());
    assert_eq!(wallet.account_generation(), generation_before + 1);
}

#[test]
fn retiring_inflight_sync_invalidates_late_apply_and_releases_latch() {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    let mnemonic = ZincMnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed("");
    let master_xprv = Xpriv::new_master(Network::Signet, seed.as_ref()).expect("valid seed");
    let mut wallet = WalletBuilder::new(Network::Signet)
        .kind(WalletKind::Seed { master_xprv })
        .build()
        .unwrap();

    assert!(wallet.try_begin_sync(1_000.0));
    let generation_before = wallet.account_generation();
    wallet.retire_inflight_sync();

    assert_eq!(wallet.account_generation(), generation_before + 1);
    assert!(!wallet.is_syncing());
    assert!(wallet.try_begin_sync(1_001.0));
}

#[tokio::test]
async fn configured_esplora_client_revalidates_chain_reads() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let client = configured_esplora_client(&server.url()).expect("client");
    let first = server
        .mock("GET", "/blocks/tip/height")
        .match_header("cache-control", "no-cache")
        .with_header("cache-control", "public, max-age=3600")
        .with_body("100")
        .expect(1)
        .create_async()
        .await;
    assert_eq!(client.get_height().await.unwrap(), 100);
    first.assert_async().await;
    first.remove_async().await;
    let changed = server
        .mock("GET", "/blocks/tip/height")
        .match_header("cache-control", "no-cache")
        .with_header("cache-control", "public, max-age=3600")
        .with_body("101")
        .expect(1)
        .create_async()
        .await;
    assert_eq!(client.get_height().await.unwrap(), 101);
    changed.assert_async().await;
}

#[tokio::test]
async fn configured_esplora_client_never_hides_http_retries() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let tip = server
        .mock("GET", "/blocks/tip/height")
        .with_status(503)
        .with_body("not ready")
        .expect(1)
        .create_async()
        .await;

    assert!(!ZincWallet::check_connection(&server.url()).await);
    tip.assert_async().await;
}

#[tokio::test]
async fn duplicate_esplora_broadcast_returns_the_local_txid() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let broadcast = server
        .mock("POST", "/tx")
        .with_status(400)
        .with_body("txn-already-known")
        .expect(1)
        .create_async()
        .await;
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .expect("client");
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
    };
    let expected_txid = tx.compute_txid();

    assert_eq!(
        broadcast_esplora_transaction(&client, &tx).await,
        Ok(expected_txid)
    );
    broadcast.assert_async().await;
}

#[tokio::test]
async fn ambiguous_esplora_broadcast_reconciles_by_exact_txid_without_rebroadcast() {
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
    };
    let expected_txid = tx.compute_txid();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let broadcast = server
        .mock("POST", "/tx")
        .with_status(503)
        .with_body("temporarily unavailable")
        .expect(1)
        .create_async()
        .await;
    let lookup = server
        .mock("GET", format!("/tx/{expected_txid}/raw").as_str())
        .with_status(200)
        .with_body(bitcoin::consensus::serialize(&tx))
        .expect(1)
        .create_async()
        .await;
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .expect("client");

    assert_eq!(
        broadcast_esplora_transaction(&client, &tx).await,
        Ok(expected_txid)
    );
    broadcast.assert_async().await;
    lookup.assert_async().await;
}
