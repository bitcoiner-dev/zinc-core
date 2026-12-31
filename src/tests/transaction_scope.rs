//! A local checkpoint can be large or stale. Only the selected coins go on
//! the wire and the normal PSBT authorization still has to succeed.
use super::scoped_signing::{batch_entry, decode, ready_utxos, setup};
use crate::{
    builder::{AddressScheme, ZincWallet},
    psbt_batch::PsbtBatchRequestV1,
    OrdClient,
};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bitcoin::{hashes::Hash, Amount, BlockHash, OutPoint, Psbt, ScriptBuf, TapSighashType, TxOut};
use mockito::{Matcher, Mock, Server};
use serde_json::{json, Value};

fn checkpoint(extra: bool) -> (ZincWallet, Psbt) {
    let (mut wallet, psbt, _) = setup(AddressScheme::Unified);
    ready_utxos(&mut wallet);
    if extra {
        // 60 more scripts, 240 unrelated outputs. None may appear in any request.
        let mut tx = psbt.inputs[1].non_witness_utxo.clone().unwrap();
        tx.input[0].previous_output.vout = 7;
        tx.output = (0..60)
            .flat_map(|_| {
                let address = wallet
                    .vault_wallet
                    .reveal_next_address(bdk_wallet::KeychainKind::External);
                std::iter::repeat_n(
                    TxOut {
                        value: Amount::from_sat(10_000),
                        script_pubkey: address.address.script_pubkey(),
                    },
                    4,
                )
            })
            .collect();
        let mut graph = TxGraph::default();
        let _ = graph.insert_anchor(
            tx.compute_txid(),
            ConfirmationBlockTime {
                block_id: BlockId {
                    height: 100,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 1000,
            },
        );
        let _ = graph.insert_tx(tx);
        wallet
            .vault_wallet
            .apply_update(bdk_wallet::Update {
                tx_update: graph.into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(wallet.list_utxos().len(), 242);
    }
    wallet.mark_ordinals_unverified();
    wallet.chain_observed_at_unix = Some(1);
    (wallet, psbt)
}

fn carrier(op: OutPoint) -> String {
    format!("{}i0", op.txid)
}

fn output(op: OutPoint, ids: &[String], start: u64) -> Value {
    json!({"indexed":true,"outpoint":op.to_string(),"transaction":op.txid,
        "value":20_000,"sat_ranges":[[start,start+20_000]],"inscriptions":ids,"runes":{}})
}

fn get(server: &mut Server, path: &str, body: impl AsRef<[u8]>) -> Mock {
    server.mock("GET", path).with_body(body).create()
}

fn reads(server: &mut Server, psbt: &Psbt, fee: Option<OutPoint>, fault: &str) -> Vec<Mock> {
    let op = psbt.unsigned_tx.input[1].previous_output;
    let address = bitcoin::Address::from_script(
        &psbt.spend_utxo(1).unwrap().script_pubkey,
        bitcoin::Network::Regtest,
    )
    .unwrap();
    let id = carrier(op);
    let mut rows = vec![output(op, std::slice::from_ref(&id), 100)];
    let mut selected = vec![op.to_string()];
    let advanced = matches!(fault, "advanced" | "reorg" | "lag");
    let tip = if advanced { "120" } else { "100" };
    let checkpoint_hash = if fault == "reorg" { "22" } else { "00" }.repeat(32);
    let ord_hash = if advanced || fault == "fork" {
        "11"
    } else {
        "00"
    }
    .repeat(32);
    let indexed = if fault == "lag" { "119" } else { tip };
    let mut mocks = vec![
        get(server, "/blocks/tip/height", tip),
        get(server, "/block-height/100", checkpoint_hash),
        get(server, "/blockheight", indexed),
        get(server, &format!("/blockhash/{tip}"), ord_hash),
    ];
    if advanced {
        mocks.push(get(server, "/block-height/120", "11".repeat(32)));
    }
    if let Some(coin) = fee {
        rows.push(output(
            coin,
            &[],
            if fault == "rare-fee" { 0 } else { 30_000 },
        ));
        selected.push(coin.to_string());
        selected.sort();
        let paths = [(op, coin), (coin, op)]
            .map(|(a, b)| Matcher::Exact(format!("/txs/outspends?txids={},{}", a.txid, b.txid)));
        mocks.push(
            server
                .mock("GET", Matcher::AnyOf(paths.into()))
                .with_body(r#"[[{"spent":false}],[{"spent":false}]]"#)
                .create(),
        );
    } else {
        mocks.push(
            server
                .mock("GET", format!("/tx/{}/outspend/0", op.txid).as_str())
                .with_body(json!({"spent":fault == "spent"}).to_string())
                .create(),
        );
    }
    for row in &mut rows {
        row["address"] = json!(address.to_string());
        row["spent"] = json!(false);
    }
    if fault == "missing-ranges" {
        rows[0]["sat_ranges"] = Value::Null;
    }
    if fault == "extra" {
        rows[0]["inscriptions"] = json!([id, format!("{}i1", op.txid)]);
    }
    if fault == "rune" {
        rows[0]["runes"] = json!({"TEST":{"amount":1, "divisibility":0}});
    }
    if fault == "value" {
        rows[0]["value"] = json!(19_999);
    }
    mocks.push(
        server
            .mock("POST", "/outputs")
            .match_body(Matcher::Json(json!(selected)))
            .with_body(json!(rows).to_string())
            .create(),
    );
    if matches!(fault, "extra" | "wrong-id" | "rune" | "rare-fee") {
        return mocks;
    }
    mocks.push(
        server
            .mock("POST", "/inscriptions")
            .match_body(Matcher::Json(json!([id])))
            .with_body(
                json!([{"id":id,"satpoint":format!("{op}:7"),"number":1,"value":20_000}])
                    .to_string(),
            )
            .create(),
    );
    mocks
}

#[tokio::test]
async fn batch_cost_depends_only_on_selection_and_evidence_stays_local() {
    for (extra, state) in [(false, ""), (true, ""), (true, "advanced")] {
        let (mut wallet, psbt) = checkpoint(extra);
        let op = psbt.unsigned_tx.input[1].previous_output;
        let fee = psbt.unsigned_tx.input[2].previous_output;
        let mut server = Server::new_with_opts_async(Default::default()).await;
        let mocks = reads(&mut server, &psbt, Some(fee), state);
        let other_get = server.mock("GET", Matcher::Any).expect(0).create();
        let other_post = server.mock("POST", Matcher::Any).expect(0).create();
        let url = server.url();
        let ord = OrdClient::new(url.clone()).with_bulk_inscriptions();
        wallet
            .verify_transaction_scope(&[(op, Some(carrier(op))), (fee, None)], &ord, &url, true)
            .await
            .unwrap();
        assert_eq!(wallet.list_utxos().len(), 2);
        assert_eq!(wallet.inscriptions()[0].id, carrier(op));
        assert_eq!(wallet.inscriptions()[0].satpoint.offset, 7);
        assert!(wallet.transaction_scope_verified());
        let advanced = state == "advanced";
        let expected = if advanced {
            (120, BlockHash::from_byte_array([0x11; 32]))
        } else {
            (100, BlockHash::all_zeros())
        };
        assert_eq!(wallet.transaction_scope_tip(), Some(expected));
        assert_eq!(wallet.chain_tip_height(), 100);
        assert_eq!(
            wallet.list_utxos()[0].confirmations,
            if advanced { 21 } else { 1 }
        );
        let spendable = wallet
            .dapp_cardinal_utxos(&crate::dapp_utxos::DappUtxoRequestV1 {
                version: 1,
                addresses: vec![wallet.list_utxos()[0].address.clone().unwrap()],
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(spendable.utxos.len(), 1);
        assert_eq!(spendable.utxos[0].txid, fee.txid.to_string());
        assert!(!wallet.ordinals_verified());
        assert!(!wallet.ordinals_metadata_complete());
        assert!(wallet.verified_sat_ranges(&url, &url).is_some());
        assert!(wallet
            .verified_sat_ranges(&url, "https://other.test")
            .is_none());
        assert!(wallet
            .verified_sat_ranges("https://other.test", &url)
            .is_none());
        // These two wallet-owned inputs plus a fully signed foreign input
        // would ordinarily be signable. Local scope alone cannot authorize them.
        assert!(wallet
            .sign_psbt(&super::scoped_signing::encode(&psbt), None)
            .is_err());
        if extra {
            assert!(wallet
                .verify_transaction_scope(&[], &ord, &url, true)
                .await
                .is_err());
        } else {
            wallet.mark_ordinals_unverified();
        }
        assert!(!wallet.transaction_scope_verified());
        assert!(wallet.list_utxos().is_empty());
        assert!(wallet.verified_sat_ranges(&url, &url).is_none());
        for mock in mocks {
            mock.assert_async().await;
        }
        other_get.assert_async().await;
        other_post.assert_async().await;
    }
}

#[tokio::test]
async fn no_requests_for_invalid_or_unowned_selection() {
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let get = server.mock("GET", Matcher::Any).expect(0).create();
    let post = server.mock("POST", Matcher::Any).expect(0).create();
    let (_, psbt) = checkpoint(false);
    let foreign = psbt.unsigned_tx.input[0].previous_output;
    let op = psbt.unsigned_tx.input[1].previous_output;
    let ord = OrdClient::new(server.url());
    for inputs in [
        vec![],
        vec![(op, None)],
        vec![(op, Some("bad".to_owned()))],
        vec![(foreign, Some(carrier(foreign)))],
        vec![(op, None), (op, Some(carrier(op)))],
        vec![(op, None); 33],
    ] {
        let (mut wallet, _) = checkpoint(false);
        assert!(wallet
            .verify_transaction_scope(&inputs, &ord, &server.url(), false)
            .await
            .is_err());
    }
    let (mut hardware, _) = checkpoint(false);
    crate::review_authority::use_hardware_profile(&mut hardware);
    assert!(hardware
        .verify_transaction_scope(&[(op, Some(carrier(op)))], &ord, &server.url(), false)
        .await
        .is_err());
    get.assert_async().await;
    post.assert_async().await;
}

#[tokio::test]
async fn stale_or_incomplete_evidence_refuses_the_whole_selection() {
    for fault in [
        "spent",
        "fork",
        "lag",
        "reorg",
        "value",
        "missing-ranges",
        "wrong-id",
        "extra",
        "rune",
        "rare-fee",
    ] {
        let (mut wallet, psbt) = checkpoint(false);
        let op = psbt.unsigned_tx.input[1].previous_output;
        let fee = psbt.unsigned_tx.input[2].previous_output;
        let mut server = Server::new_with_opts_async(Default::default()).await;
        let mut inputs = vec![(
            op,
            Some(carrier(if fault == "wrong-id" { fee } else { op })),
        )];
        if fault == "rare-fee" {
            inputs.push((fee, None));
        }
        let _mocks = reads(
            &mut server,
            &psbt,
            (fault == "rare-fee").then_some(fee),
            fault,
        );
        let no_details = server.mock("POST", "/inscriptions").expect(0).create();
        let no_get = server
            .mock("GET", Matcher::Regex("^/(rune|inscription)/".to_owned()))
            .expect(0)
            .create();
        let ord = OrdClient::new(server.url()).with_bulk_inscriptions();
        assert!(
            wallet
                .verify_transaction_scope(&inputs, &ord, &server.url(), true)
                .await
                .is_err(),
            "{fault}"
        );
        no_details.assert_async().await;
        no_get.assert_async().await;
        assert!(!wallet.transaction_scope_verified());
    }
}

#[tokio::test]
async fn failed_same_parent_batch_never_retries_as_single_reads() {
    for status in [200, 429] {
        let (mut wallet, _) = checkpoint(true);
        let item = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.vout == 1)
            .unwrap();
        let id = item.txid.parse().unwrap();
        let op = OutPoint::new(id, 0);
        let fee = OutPoint::new(id, 1);
        let mut server = Server::new_with_opts_async(Default::default()).await;
        let _guard = crate::backend_pacing::test_scope::isolate(&server.url());
        get(&mut server, "/blocks/tip/height", "100");
        get(&mut server, "/blockheight", "100");
        get(&mut server, "/block-height/100", "00".repeat(32));
        // Two status entries look plausible for the selected outputs but
        // this parent has 240, so the returned batch is incomplete.
        let batch = server
            .mock("GET", format!("/txs/outspends?txids={id}").as_str())
            .with_status(status)
            .with_body(r#"[[{"spent":false},{"spent":false}]]"#)
            .expect(1)
            .create();
        let singles = server
            .mock("GET", Matcher::Regex("^/tx/".to_owned()))
            .expect(0)
            .create();
        let posts = server.mock("POST", Matcher::Any).expect(0).create();
        let ord = OrdClient::new(server.url()).with_bulk_inscriptions();
        let selection = [(op, Some(carrier(op))), (fee, None)];
        assert!(wallet
            .verify_transaction_scope(&selection, &ord, &server.url(), true)
            .await
            .is_err());
        batch.assert_async().await;
        singles.assert_async().await;
        posts.assert_async().await;
    }
}

fn all_anyonecanpay_request(
    wallet: &ZincWallet,
    parent: &Psbt,
    index: usize,
) -> PsbtBatchRequestV1 {
    let mut psbt = parent.clone();
    psbt.unsigned_tx.input = vec![parent.unsigned_tx.input[index].clone()];
    psbt.inputs = vec![parent.inputs[index].clone()];
    psbt.inputs[0].sighash_type = Some(TapSighashType::AllPlusAnyoneCanPay.into());
    psbt.inputs[0].tap_internal_key =
        Some(wallet.get_taproot_public_key(1).unwrap().parse().unwrap());
    psbt.unsigned_tx.output = vec![
        TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([17; 32])),
        },
        TxOut {
            value: Amount::from_sat(30_000),
            script_pubkey: wallet.peek_taproot_address(3).script_pubkey(),
        },
    ];
    psbt.outputs = vec![Default::default(); 2];
    let mut entry = batch_entry("all-acp", &psbt, 0, false);
    entry.options.sighash = Some(0x81);
    PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry],
        review: None,
    }
}

#[tokio::test]
async fn all_anyonecanpay_requires_review_and_binds_the_selected_carrier() {
    let (mut wallet, psbt) = checkpoint(true);
    let op = psbt.unsigned_tx.input[1].previous_output;
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _mocks = reads(&mut server, &psbt, None, "advanced");
    let ord = OrdClient::new(server.url()).with_bulk_inscriptions();
    wallet
        .verify_transaction_scope(&[(op, Some(carrier(op)))], &ord, &server.url(), false)
        .await
        .unwrap();
    assert_eq!(wallet.list_utxos().len(), 1);
    let mut request = all_anyonecanpay_request(&wallet, &psbt, 1);
    let other = all_anyonecanpay_request(&wallet, &psbt, 2);
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    assert!(wallet.sign_psbt_batch(&other).is_err());

    assert!(wallet
        .capture_signature_authorization_review(&other)
        .is_err());
    // Provider changes invalidate capture before either source sees a query.
    let mut changed = Server::new_with_opts_async(Default::default()).await;
    let get = changed.mock("GET", Matcher::Any).expect(0).create();
    let post = changed.mock("POST", Matcher::Any).expect(0).create();
    let other_ord = OrdClient::new(changed.url());
    for (indexer, chain) in [(&other_ord, server.url()), (&ord, changed.url())] {
        let capture = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        assert!(capture.resolve(indexer, &chain).await.is_err());
    }
    get.assert_async().await;
    post.assert_async().await;
    authorize(&mut wallet, &mut server, &ord, &mut request).await;
    assert!(wallet.sign_psbt_batch(&other).is_err());
    wallet.set_account_generation(wallet.account_generation() + 1);
    assert!(!wallet.transaction_scope_verified());
    assert!(wallet.sign_psbt_batch(&request).is_err());
}

#[tokio::test]
async fn exact_review_covers_fee_and_foreign_inputs_and_expires() {
    let (mut wallet, mut psbt) = checkpoint(false);
    let foreign_input = psbt.unsigned_tx.input[0].previous_output;
    let op = psbt.unsigned_tx.input[1].previous_output;
    let fee = psbt.unsigned_tx.input[2].previous_output;
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _mocks = reads(&mut server, &psbt, Some(fee), "");
    let ord = OrdClient::new(server.url()).with_bulk_inscriptions();
    wallet
        .verify_transaction_scope(
            &[(op, Some(carrier(op))), (fee, None)],
            &ord,
            &server.url(),
            true,
        )
        .await
        .unwrap();

    // Put the carrier first so its sats reach the foreign script.
    // The wallet output combines change and incoming value, less the fee.
    let recipient = psbt.spend_utxo(0).unwrap().script_pubkey.clone();
    psbt.inputs[0].sighash_type = None;
    psbt.inputs[0].tap_key_sig = None;
    psbt.inputs.rotate_left(1);
    psbt.unsigned_tx.input.rotate_left(1);
    psbt.unsigned_tx.output = vec![
        TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: recipient,
        },
        TxOut {
            value: Amount::from_sat(39_000),
            script_pubkey: wallet.peek_taproot_address(3).script_pubkey(),
        },
    ];
    psbt.outputs = vec![Default::default(); 2];
    let mut entry = batch_entry("exact", &psbt, 0, false);
    entry.options.sign_inputs = Some(vec![0, 1]);
    let mut request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry],
        review: None,
    };

    let all = server
        .mock("POST", "/outputs")
        .with_body(
            json!([
                output(op, &[carrier(op)], 100),
                output(fee, &[], 30_000),
                output(foreign_input, &[], 60_000)
            ])
            .to_string(),
        )
        .create();
    authorize(&mut wallet, &mut server, &ord, &mut request).await;
    all.assert_async().await;
    wallet.ordinals_observed_at_unix = Some(1);
    assert!(wallet.list_utxos().is_empty());
    assert!(wallet.sign_psbt_batch(&request).is_err());
}

async fn authorize(
    wallet: &mut ZincWallet,
    server: &mut Server,
    ord: &OrdClient,
    request: &mut PsbtBatchRequestV1,
) {
    let psbt = decode(&request.entries[0].psbt);
    let mut checks = Vec::new();
    for input in &psbt.inputs {
        let parent = input.non_witness_utxo.as_ref().unwrap();
        let txid = parent.compute_txid();
        let status = json!({"confirmed":true, "block_height":100,
            "block_hash":"00".repeat(32), "block_time":1000});
        let raw = bitcoin::consensus::serialize(parent);
        checks.push(get(server, &format!("/tx/{txid}/raw"), raw));
        if psbt.inputs.len() == 1 {
            checks.push(get(
                server,
                &format!("/tx/{txid}/outspend/0"),
                r#"{"spent":false}"#,
            ));
        }
        checks.push(get(
            server,
            &format!("/tx/{txid}/status"),
            status.to_string(),
        ));
    }
    if psbt.inputs.len() > 1 {
        let mut ids: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output.txid)
            .collect();
        ids.sort_unstable();
        let query = ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        checks.push(get(
            server,
            &format!("/txs/outspends?txids={query}"),
            serde_json::to_string(&vec![json!([{"spent": false}]); ids.len()]).unwrap(),
        ));
    }
    let review = wallet
        .capture_signature_authorization_review(request)
        .unwrap()
        .resolve(ord, &server.url())
        .await
        .unwrap();
    wallet.apply_signature_authorization_review(review).unwrap();
    for check in checks {
        check.assert_async().await;
    }
    request.review = Some(
        wallet
            .preflight_psbt_batch_plan(request)
            .unwrap()
            .review_binding(),
    );
    let signed = wallet.sign_psbt_batch(request).unwrap();
    let result = decode(&signed[0].psbt);
    assert_eq!(result.unsigned_tx, psbt.unsigned_tx);
    let selected = request.entries[0].options.sign_inputs.as_ref().unwrap();
    for (i, input) in result.inputs.iter().enumerate() {
        assert_eq!(input.tap_key_sig.is_some(), selected.contains(&i));
    }
}
