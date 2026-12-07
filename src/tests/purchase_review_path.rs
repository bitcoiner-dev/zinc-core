//! Isolated unsigned purchase-path controls. No runtime policy changes.
use crate::builder::AddressScheme;
use crate::psbt_batch::PsbtBatchRequestV1;
use crate::tests::scoped_signing::{batch_entry, decode, ready_utxos, setup_versioned};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Psbt, Transaction, TxOut, Txid};

async fn run_case(case: &str) {
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use bitcoin::taproot::{LeafVersion, TaprootBuilder};
    use bitcoin::{ScriptBuf, TxIn};
    let (mut wallet, original, _) = setup_versioned(
        AddressScheme::Dual,
        crate::PaymentAddressType::NestedSegwit,
        bitcoin::transaction::Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let secp = Secp256k1::new();
    let seller = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap())
        .x_only_public_key()
        .0;
    let coordinator = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap())
        .x_only_public_key()
        .0;
    let script = bitcoin::script::Builder::new()
        .push_x_only_key(&seller)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .push_x_only_key(&coordinator)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIGADD)
        .push_int(2)
        .push_opcode(bitcoin::opcodes::all::OP_NUMEQUAL)
        .into_script();
    let spend = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&secp, seller)
        .unwrap();
    let seller_script = ScriptBuf::new_p2tr_tweaked(spend.output_key());
    let anchor_script =
        ScriptBuf::from_bytes(hex::decode(format!("0014{}", "11".repeat(20))).unwrap());
    let parent = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([43; 32]), 0),
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: seller_script,
            },
            TxOut {
                value: Amount::from_sat(600),
                script_pubkey: anchor_script.clone(),
            },
        ],
    };
    let anchor = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([44; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(600),
            script_pubkey: anchor_script.clone(),
        }],
    };
    let points = [
        OutPoint::new(parent.compute_txid(), 1),
        OutPoint::new(anchor.compute_txid(), 0),
        OutPoint::new(parent.compute_txid(), 0),
        original.unsigned_tx.input[1].previous_output,
    ];
    let prevouts = [
        parent.output[1].clone(),
        anchor.output[0].clone(),
        parent.output[0].clone(),
        original.spend_utxo(1).unwrap().clone(),
    ];
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: if case == "confirmed-v3" {
            bitcoin::transaction::Version::non_standard(3)
        } else {
            bitcoin::transaction::Version::TWO
        },
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: points
            .iter()
            .map(|point| TxIn {
                previous_output: *point,
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(11_200),
                script_pubkey: wallet.peek_taproot_address(0).script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: anchor_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: anchor_script,
            },
            TxOut {
                value: Amount::from_sat(8_000),
                script_pubkey: prevouts[3].script_pubkey.clone(),
            },
        ],
    })
    .unwrap();
    if case.starts_with("exact-carrier") {
        psbt.unsigned_tx.output = vec![
            TxOut {
                value: Amount::from_sat(1200),
                script_pubkey: prevouts[0].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(10000),
                script_pubkey: wallet.peek_taproot_address(0).script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(10000),
                script_pubkey: prevouts[1].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: prevouts[1].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(8000),
                script_pubkey: prevouts[3].script_pubkey.clone(),
            },
        ];
        psbt.outputs = vec![Default::default(); psbt.unsigned_tx.output.len()];
    }
    for (input, prevout) in psbt.inputs.iter_mut().zip(&prevouts) {
        input.witness_utxo = Some(prevout.clone());
    }
    if case == "exact-carrier-known-modes" {
        psbt.inputs[0].sighash_type = Some(bitcoin::EcdsaSighashType::All.into());
        psbt.inputs[1].sighash_type = Some(bitcoin::EcdsaSighashType::All.into());
    }
    psbt.inputs[3]
        .redeem_script
        .clone_from(&original.inputs[1].redeem_script);
    psbt.inputs[2].sighash_type = Some(bitcoin::TapSighashType::SinglePlusAnyoneCanPay.into());
    psbt.inputs[2].tap_scripts.insert(
        spend
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script, LeafVersion::TapScript),
    );
    assert!(psbt
        .inputs
        .iter()
        .all(|input| input.non_witness_utxo.is_none()));
    assert!(psbt.inputs[2].tap_script_sigs.is_empty());
    let selected = if case.contains("wrong-selector") {
        2
    } else {
        3
    };
    let entry = batch_entry("four-input-review", &psbt, selected, false);
    let capture = wallet.capture_generic_psbt_review(&entry).unwrap();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    for (route, body) in [
        ("/blocks/tip/height", "100"),
        ("/blockheight", "100"),
        ("/block-height/100", &"00".repeat(32)),
    ] {
        server
            .mock("GET", route)
            .with_body(body)
            .create_async()
            .await;
    }
    server
        .mock("GET", "/block-height/0")
        .with_body(
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_string(),
        )
        .create_async()
        .await;
    for tx in [&parent, &anchor] {
        let is_parent = tx.compute_txid() == parent.compute_txid();
        server
            .mock("GET", format!("/tx/{}/raw", tx.compute_txid()).as_str())
            .with_status(if is_parent && case.contains("raw-missing") {
                404
            } else {
                200
            })
            .with_body(bitcoin::consensus::serialize(tx))
            .create_async()
            .await;
        server.mock("GET",format!("/tx/{}/status",tx.compute_txid()).as_str()).with_body(serde_json::json!({"confirmed":!(is_parent&&case=="unconfirmed"),"block_height":100,"block_hash":"00".repeat(32),"block_time":1}).to_string()).create_async().await;
    }
    for point in &points[..3] {
        server
            .mock(
                "GET",
                format!("/tx/{}/outspend/{}", point.txid, point.vout).as_str(),
            )
            .with_body("{\"spent\":false}")
            .create_async()
            .await;
    }
    let id = format!("{}i0", "ab".repeat(32));
    let outputs:Vec<_>=points[..3].iter().zip(&prevouts[..3]).enumerate().map(|(index,(point,prevout))|serde_json::json!({
            "indexed":true,"outpoint":point.to_string(),"transaction":point.txid.to_string(),"value":prevout.value.to_sat(),
            "sat_ranges":[[100_000+index as u64*20_000,100_000+index as u64*20_000+prevout.value.to_sat()]],
            "address":bitcoin::Address::from_script(&prevout.script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),
            "inscriptions":if index==2 {vec![id.clone()]} else {vec![]},"runes":{}
        })).collect();
    server
        .mock("POST", "/outputs")
        .with_body(serde_json::to_string(&outputs).unwrap())
        .create_async()
        .await;
    server.mock("GET",format!("/inscription/{id}").as_str()).with_body(serde_json::json!({"id":id,"number":1,"satpoint":format!("{}:0",points[2]),"content_type":"image/png","value":10_000}).to_string()).create_async().await;
    let resolved = capture
        .resolve(
            &crate::ordinals::OrdClient::new(server.url()),
            &server.url(),
        )
        .await;
    if case.contains("raw-missing") || case == "unconfirmed" {
        let error = resolved.err().expect(case);
        let reason = crate::review_facts::parse_review_blocked_error(&error).unwrap();
        assert_eq!(
            reason.code.upstream_code(),
            if case == "unconfirmed" {
                // This fixture supplies no ancestry for the pending parent.
                "REVIEW_BACKEND_UNAVAILABLE"
            } else {
                // Its status claims confirmation while its body returns 404.
                // Contradictory evidence must not enter the bounded-spend path.
                "REVIEW_EVIDENCE_INCONSISTENT"
            },
            "{case}"
        );
        assert_eq!(
            reason.input_index,
            Some(2),
            "same parent vout0 reports Input2 before Input0/vout1"
        );
        eprintln!(
            "BUY_PATH_DIAGNOSTIC {case}: {} input={:?}",
            reason.code.upstream_code(),
            reason.input_index
        );
        return;
    }
    let applied = wallet.apply_generic_psbt_review(resolved.unwrap());
    if case == "wrong-selector" {
        let error = applied.expect_err("foreign input selector must fail after parent resolution");
        assert_eq!(
            error,
            "Security Violation: Requested input #2 is not owned by this wallet"
        );
        eprintln!("BUY_PATH_DIAGNOSTIC {case}: late apply blocker={error}");
        return;
    }
    let review = applied.unwrap_or_else(|error| panic!("{case}: apply failed: {error}"));
    assert_eq!(review.evidence_status, "verified");
    assert!(review.analysis.inscription_destinations.contains_key(&id));
    assert_eq!(review.analysis.inscription_destinations.len(), 1);
    assert_eq!(review.analysis.inputs.len(), 4);
    assert_eq!(
        review.analysis.outputs.len(),
        if case.starts_with("exact-carrier") {
            5
        } else {
            4
        }
    );
    assert_eq!(
        review
            .analysis
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(index, input)| input.is_mine.then_some(index))
            .collect::<Vec<_>>(),
        vec![3]
    );
    let request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry.clone()],
        review: None,
    };
    let plan = wallet
        .preflight_psbt_batch_plan(&request)
        .unwrap_or_else(|error| panic!("{case}: preflight failed: {error}"));
    assert_eq!(plan.entries[0].operations.len(), 1);
    assert_eq!(plan.entries[0].operations[0].input_index, 3);
    assert_eq!(
        decode(&entry.psbt),
        psbt,
        "review must not rewrite original caller bytes"
    );
    assert_eq!(
        plan.entries[0].review_facts.level,
        if case == "exact-carrier-known-modes" {
            crate::ordinals::shield::WarningLevel::Safe
        } else {
            crate::ordinals::shield::WarningLevel::Warn
        }
    );
    let summary = serde_json::json!({"case":case,"analysisLevel":review.analysis.warning_level,"reviewLevel":plan.entries[0].review_facts.level,"reviewReasons":plan.entries[0].review_facts.reasons,"inputs":review.analysis.inputs.len(),"outputs":review.analysis.outputs.len(),"inscriptions":review.analysis.inscription_destinations.len(),"ownedInputs":review.analysis.inputs.iter().enumerate().filter_map(|(index,input)|input.is_mine.then_some(index)).collect::<Vec<_>>(),"findings":review.analysis.findings.iter().map(|finding|&finding.code).collect::<Vec<_>>()});
    eprintln!("BUY_PATH_DIAGNOSTIC {summary}; capture/resolve/apply/preflight passed; wallet signing not invoked");
}
#[tokio::test]
async fn buy_path_diagnostic_confirmed() {
    run_case("confirmed").await;
}

#[tokio::test]
async fn buy_path_diagnostic_confirmed_v3() {
    run_case("confirmed-v3").await;
}

#[tokio::test]
async fn buy_path_diagnostic_exact_carrier() {
    run_case("exact-carrier").await;
}

#[tokio::test]
async fn buy_path_diagnostic_exact_carrier_known_modes() {
    run_case("exact-carrier-known-modes").await;
}

#[tokio::test]
async fn buy_path_confirmed_parent_missing_body_is_inconsistent() {
    run_case("raw-missing").await;
}

#[tokio::test]
async fn buy_path_unconfirmed_parent_requires_ancestor_evidence() {
    run_case("unconfirmed").await;
}

#[tokio::test]
async fn buy_path_diagnostic_wrong_selector() {
    run_case("wrong-selector").await;
}

#[tokio::test]
async fn buy_path_inconsistent_parent_is_rejected_before_foreign_selector() {
    run_case("raw-missing-wrong-selector").await;
}
