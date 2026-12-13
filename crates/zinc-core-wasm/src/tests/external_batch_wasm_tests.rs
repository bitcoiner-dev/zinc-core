//! Exercise the real JS class exports, compiled to WASM under Node. Public
//! account roots/SDK returns are the same shared native vectors, not devices.
use crate::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use bdk_wallet::{
    chain::{local_chain::CheckPoint, BlockId, ConfirmationBlockTime, TxGraph},
    KeychainKind,
};
use bitcoin::{hashes::Hash, BlockHash, OutPoint, Psbt, Transaction};
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    str::FromStr,
};
use wasm_bindgen::{closure::Closure, JsCast};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;

fn vectors() -> Vec<Value> {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/native-device-batches-v1.json"
    ))
    .unwrap();
    let cases = v["cases"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 8);
    cases
}
fn tx(encoded: &str) -> Transaction {
    bitcoin::consensus::deserialize(&hex::decode(encoded).unwrap()).unwrap()
}
fn caps() -> String {
    use crate::external_signing::{
        ExternalSignerInputPolicyV2, ExternalSigningInputTypeV1, ExternalSigningOutputTypeV1,
    };
    let mut c = ExternalSignerCapabilitiesV2::deny_all("compiled-wasm-public-sdk");
    c.input_signing_policies = vec![
        ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2wpkh,
            supported_sighash_types: [1].into(),
            default_sighash_type: 1,
        },
        ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2trKeyPath,
            supported_sighash_types: [0].into(),
            default_sighash_type: 0,
        },
    ];
    c.supported_output_types = [
        ExternalSigningOutputTypeV1::P2tr,
        ExternalSigningOutputTypeV1::P2wpkh,
    ]
    .into();
    c.supports_external_inputs = true;
    c.supports_selective_signing = true;
    serde_json::to_string(&c).unwrap()
}
fn handle(case: &Value) -> ZincWasmWallet {
    let fp = case["fingerprint"].as_str().unwrap();
    let logical = case["accountIndex"].as_u64().unwrap() as u32;
    let index = case["mode"] == "index";
    let child = if index { logical } else { 0 };
    let account = if index { 0 } else { logical };
    let tap = case["accountXpubs"]["taproot"].as_str().unwrap();
    let payment = case["accountXpubs"]["payment"].as_str();
    let descriptor = |purpose: u32, chain: u32, key: &str| {
        format!(
            "{}([{fp}/{purpose}'/0'/{account}']{key}/{chain}/{child})",
            if purpose == 86 { "tr" } else { "wpkh" }
        )
    };
    let wallet = ZincWasmWallet::new_hardware(
        "mainnet",
        fp,
        &descriptor(86, 0, tap),
        &descriptor(86, 1, tap),
        payment.map(|p| descriptor(84, 0, p)),
        payment.map(|p| descriptor(84, 1, p)),
        logical,
        None,
        Some(case["mode"].as_str().unwrap().into()),
    )
    .unwrap();
    assert_eq!(
        wallet.state_snapshot().derivation_mode,
        if index {
            DerivationMode::Index
        } else {
            DerivationMode::Account
        }
    );
    assert_eq!(
        wallet.state_snapshot().scheme,
        if payment.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        }
    );
    let mut inner = wallet.inner.borrow_mut();
    let block = BlockId {
        height: 100,
        hash: BlockHash::all_zeros(),
    };
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    for raw in case["ownedFunding"].as_array().unwrap() {
        let tx = tx(raw.as_str().unwrap());
        let id = tx.compute_txid();
        let _ = graph.insert_tx(tx);
        let _ = graph.insert_anchor(
            id,
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1000,
            },
        );
    }
    let update = bdk_wallet::Update {
        tx_update: graph.into(),
        chain: Some(
            CheckPoint::new(BlockId {
                height: 0,
                hash: bitcoin::blockdata::constants::genesis_block(Network::Bitcoin).block_hash(),
            })
            .insert(block),
        ),
        last_active_indices: [(KeychainKind::External, 0)].into(),
    };
    inner
        .apply_sync(update.clone(), payment.map(|_| update))
        .unwrap();
    let classified = inner
        .collect_utxo_outpoints()
        .iter()
        .map(|(p, _)| OutPoint::from_str(p).unwrap())
        .collect::<HashSet<_>>();
    assert_eq!(classified.len(), 2);
    let generation = inner.chain_state_generation();
    inner
        .apply_verified_ordinals_update(vec![], HashSet::new(), vec![], classified, generation)
        .unwrap();
    drop(inner);
    wallet
}
fn call(handle: &JsValue, name: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let function: Function = Reflect::get(handle, &JsValue::from_str(name))?.dyn_into()?;
    let a = Array::new();
    for arg in args {
        a.push(arg);
    }
    function.apply(handle, &a)
}
fn string(value: impl Into<String>) -> JsValue {
    JsValue::from_str(&value.into())
}
fn batch(case: &Value) -> Value {
    json!({"version":1,"entries":case["entries"].as_array().unwrap().iter().map(|e|e["entry"].clone()).collect::<Vec<_>>()})
}
fn bind(handle: &JsValue, request: &mut Value) {
    let plan: Value = serde_json::from_str(
        &call(
            handle,
            "preflightExternalPsbtBatch",
            &[string(request.to_string())],
        )
        .unwrap()
        .as_string()
        .unwrap(),
    )
    .unwrap();
    request["review"] =
        json!({"stateSha256":plan["stateSha256"],"requestSha256":plan["requestSha256"]});
}
fn returned(case: &Value) -> Value {
    json!(case["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| json!({"id":e["entry"]["id"],"signedPasses":e["sdkSignedPassesV2"]}))
        .collect::<Vec<_>>())
}
fn verify_results(case: &Value, result: JsValue) {
    let results: Value = serde_json::from_str(&result.as_string().unwrap()).unwrap();
    assert_eq!(results.as_array().unwrap().len(), 2);
    for (n, entry) in results.as_array().unwrap().iter().enumerate() {
        assert_eq!(entry["id"], case["entries"][n]["entry"]["id"]);
        let actual =
            Psbt::deserialize(&STANDARD.decode(entry["psbt"].as_str().unwrap()).unwrap()).unwrap();
        let canonical = Psbt::deserialize(
            &STANDARD
                .decode(
                    case["entries"][n]["prepared"]["preparedPsbtBase64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(actual.unsigned_tx, canonical.unsigned_tx);
        assert_eq!(actual.outputs, canonical.outputs);
        assert_eq!(actual.xpub, canonical.xpub);
        let operations = case["entries"][n]["prepared"]["operationPlan"]["operations"]
            .as_array()
            .unwrap();
        for (i, (a, b)) in actual.inputs.iter().zip(&canonical.inputs).enumerate() {
            if operations.iter().any(|op| op["inputIndex"] == i) {
                assert_eq!(a.final_script_witness.is_some(), n == 1);
            } else {
                assert_eq!(a, b);
            }
        }
    }
}

#[wasm_bindgen_test]
fn wasm_external_hardware_constructor_actual_js_defaults_and_exact_mode() {
    for case in vectors().into_iter().filter(|c| c["purchase"] == false) {
        let reference: JsValue = handle(&case).into();
        let constructor = Reflect::get(&reference, &string("constructor")).unwrap();
        let logical = case["accountIndex"].as_u64().unwrap() as u32;
        let index = case["mode"] == "index";
        let fp = case["fingerprint"].as_str().unwrap();
        let descriptor = |purpose, chain, key| {
            string(format!(
                "{}([{fp}/{purpose}'/0'/{}']{key}/{chain}/{})",
                if purpose == 86 { "tr" } else { "wpkh" },
                if index { 0 } else { logical },
                if index { logical } else { 0 }
            ))
        };
        let tap = case["accountXpubs"]["taproot"].as_str().unwrap();
        let mut args = vec![
            string("mainnet"),
            string(fp),
            descriptor(86, 0, tap),
            descriptor(86, 1, tap),
            case["accountXpubs"]["payment"]
                .as_str()
                .map_or(JsValue::UNDEFINED, |p| descriptor(84, 0, p)),
            case["accountXpubs"]["payment"]
                .as_str()
                .map_or(JsValue::UNDEFINED, |p| descriptor(84, 1, p)),
            JsValue::from_f64(f64::from(logical)),
            JsValue::UNDEFINED,
        ];
        // Existing eight-argument consumers keep the Account default. Index
        // callers must explicitly supply the new final mode argument.
        if !index {
            let defaulted = call(&constructor, "new_hardware", &args).unwrap();
            assert_eq!(
                call(&defaulted, "get_derivation_mode", &[])
                    .unwrap()
                    .as_string()
                    .as_deref(),
                Some("account")
            );
            call(&defaulted, "lockPrivateMaterial", &[]).unwrap();
        }
        args.push(string(case["mode"].as_str().unwrap()));
        let explicit = call(&constructor, "new_hardware", &args).unwrap();
        assert_eq!(
            call(&explicit, "get_derivation_mode", &[])
                .unwrap()
                .as_string()
                .as_deref(),
            case["mode"].as_str()
        );
        args[8] = string("unknown-mode");
        assert!(call(&constructor, "new_hardware", &args).is_err());
        call(&explicit, "lockPrivateMaterial", &[]).unwrap();
        call(&reference, "lockPrivateMaterial", &[]).unwrap();
    }
}

#[wasm_bindgen_test]
fn wasm_external_batch_actual_js_exports_bind_profiles_and_verify_sdk_results() {
    for case in vectors().into_iter().filter(|c| c["purchase"] == false) {
        let js: JsValue = handle(&case).into();
        let mut request = batch(&case);
        let caps = string(caps());
        assert!(call(
            &js,
            "prepareExternalPsbtBatchSigningRequest",
            &[string(request.to_string()), caps.clone()]
        )
        .is_err());
        bind(&js, &mut request);
        assert!(call(&js, "preflightPsbtBatch", &[string(request.to_string())]).is_err());
        assert!(call(&js, "signPsbtBatch", &[string(request.to_string())]).is_err());
        let prepared: Value = serde_json::from_str(
            &call(
                &js,
                "prepareExternalPsbtBatchSigningRequest",
                &[string(request.to_string()), caps.clone()],
            )
            .unwrap()
            .as_string()
            .unwrap(),
        )
        .unwrap();
        for (a, b) in prepared["entries"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["entries"].as_array().unwrap())
        {
            assert_eq!(a["request"], b["prepared"]);
        }
        let returns = returned(&case);
        let result = call(
            &js,
            "verifyExternalPsbtBatchSigningPasses",
            &[
                string(request.to_string()),
                string(returns.to_string()),
                caps.clone(),
            ],
        )
        .unwrap();
        verify_results(&case, result);
        let mut bad = returns.clone();
        bad[1]["signedPasses"][0] = json!("invalid");
        assert!(call(
            &js,
            "verifyExternalPsbtBatchSigningPasses",
            &[
                string(request.to_string()),
                string(bad.to_string()),
                caps.clone()
            ]
        )
        .is_err());
        let denied = ExternalSignerCapabilitiesV2::deny_all("denied-adapter");
        let error = call(
            &js,
            "prepareExternalPsbtBatchSigningRequest",
            &[
                string(request.to_string()),
                string(serde_json::to_string(&denied).unwrap()),
            ],
        )
        .unwrap_err();
        let typed: crate::external_batch::PrepareExternalPsbtBatchErrorV1 =
            serde_wasm_bindgen::from_value(error).unwrap();
        assert!(matches!(
            typed,
            crate::external_batch::PrepareExternalPsbtBatchErrorV1::EntryRejected { .. }
        ));
        call(&js, "lockPrivateMaterial", &[]).unwrap();
        for method in [
            "preflightExternalPsbtBatch",
            "prepareExternalPsbtBatchSigningRequest",
            "verifyExternalPsbtBatchSigningPasses",
        ] {
            assert!(call(
                &js,
                method,
                &[string(request.to_string()), caps.clone(), caps.clone()]
            )
            .is_err());
        }
    }
}

struct FetchFixture {
    previous: JsValue,
    _callback: Closure<dyn FnMut(JsValue, JsValue) -> Promise>,
    calls: Rc<RefCell<Vec<String>>>,
}
impl FetchFixture {
    fn install(case: &Value, pending: bool, lag: bool) -> Self {
        let foreign = tx(case["foreignFunding"].as_str().unwrap());
        let point = OutPoint::new(foreign.compute_txid(), 0);
        let ids = case["entries"][0]["entry"]["purchase"]["inscriptionIds"]
            .as_array()
            .unwrap();
        let mut routes: BTreeMap<String, JsValue> = BTreeMap::new();
        for(path,body)in [("/blocks/tip/height".into(),"100".into()),("/blockheight".into(),if lag{"99".into()}else{"100".into()}),(format!("/tx/{}/status",point.txid),json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32),"block_time":1000}).to_string()),(format!("/tx/{}/outspend/0",point.txid),json!({"spent":false}).to_string()),("/outputs".into(),json!([{"indexed":true,"outpoint":point.to_string(),"transaction":point.txid.to_string(),"value":20000,"sat_ranges":[[10,20010]],"address":bitcoin::Address::from_script(&foreign.output[0].script_pubkey,Network::Bitcoin).unwrap().to_string(),"inscriptions":ids,"runes":{}}]).to_string())]{routes.insert(path,string(body));}
        // The resolver authenticates both network identity and the observed
        // confirmation block. These are source responses, not trusted captions.
        routes.insert(
            "/block-height/0".into(),
            string(
                bitcoin::blockdata::constants::genesis_block(Network::Bitcoin)
                    .block_hash()
                    .to_string(),
            ),
        );
        routes.insert("/block-height/100".into(), string("00".repeat(32)));
        routes.insert(
            format!("/tx/{}/raw", point.txid),
            Uint8Array::from(bitcoin::consensus::serialize(&foreign).as_slice()).into(),
        );
        for (n, id) in ids.iter().enumerate() {
            routes.insert(format!("/inscription/{}",id.as_str().unwrap()),string(json!({"id":id,"number":n,"satpoint":format!("{point}:{n}"),"content_type":"image/png","value":20000}).to_string()));
        }
        let global = js_sys::global();
        let previous = Reflect::get(&global, &string("fetch")).unwrap();
        let calls = Rc::new(RefCell::new(Vec::new()));
        let called = calls.clone();
        let callback = Closure::wrap(
            Box::new(move |input: JsValue, _options: JsValue| -> Promise {
                let url = input
                    .as_string()
                    .or_else(|| Reflect::get(&input, &string("url")).unwrap().as_string())
                    .unwrap();
                let parsed = reqwest::Url::parse(&url).unwrap();
                assert_eq!(parsed.origin().ascii_serialization(), "https://batch.test");
                let path = parsed.path();
                called.borrow_mut().push(path.to_string());
                if pending {
                    return Promise::new(&mut |_, _| {});
                }
                let ctor: Function = Reflect::get(&js_sys::global(), &string("Response"))
                    .unwrap()
                    .dyn_into()
                    .unwrap();
                let args = Array::new();
                let options = Object::new();
                let headers = Object::new();
                Reflect::set(
                    &headers,
                    &string("Content-Type"),
                    &string("application/json"),
                )
                .unwrap();
                Reflect::set(&options, &string("headers"), &headers).unwrap();
                if let Some(body) = routes.get(path) {
                    args.push(body);
                } else {
                    args.push(&string("missing fixture"));
                    Reflect::set(&options, &string("status"), &JsValue::from_f64(404.0)).unwrap();
                }
                args.push(&options);
                let response: Object = Reflect::construct(&ctor, &args)
                    .unwrap()
                    .dyn_into()
                    .unwrap();
                // Constructed Responses have an empty URL; real fetch Responses
                // retain the resolved request URL consumed by Reqwest.
                let property = Object::new();
                Reflect::set(&property, &string("value"), &string(url)).unwrap();
                Object::define_property(&response, &string("url"), &property);
                Promise::resolve(&JsValue::from(response))
            }) as Box<dyn FnMut(JsValue, JsValue) -> Promise>,
        );
        Reflect::set(&global, &string("fetch"), callback.as_ref()).unwrap();
        Self {
            previous,
            _callback: callback,
            calls,
        }
    }
}
impl Drop for FetchFixture {
    fn drop(&mut self) {
        Reflect::set(&js_sys::global(), &string("fetch"), &self.previous).unwrap();
    }
}

#[wasm_bindgen_test(async)]
async fn wasm_external_purchase_actual_js_promises_use_sources_and_cancel_on_lock() {
    for case in vectors().into_iter().filter(|c| c["purchase"] == true) {
        let fixture = FetchFixture::install(&case, false, false);
        let js: JsValue = handle(&case).into();
        let mut request = batch(&case);
        for entry in request["entries"].as_array_mut().unwrap() {
            let promise: Promise = call(
                &js,
                "prepareExternalPurchaseReview",
                &[
                    string(entry.to_string()),
                    string("https://batch.test"),
                    string("https://batch.test"),
                    JsValue::FALSE,
                ],
            )
            .unwrap()
            .dyn_into()
            .unwrap();
            let review: Value =
                serde_json::from_str(&JsFuture::from(promise).await.unwrap().as_string().unwrap())
                    .unwrap();
            assert_eq!(review["action"]["itemCount"], 2);
            entry["purchase"]["reviewId"] = review["action"]["reviewId"].clone();
            assert!(call(
                &js,
                "getPurchaseReview",
                &[
                    string(entry.to_string()),
                    string("https://other.test"),
                    string("https://batch.test")
                ]
            )
            .is_err());
        }
        bind(&js, &mut request);
        let caps = string(caps());
        let prepared: Value = serde_json::from_str(
            &call(
                &js,
                "prepareExternalPsbtBatchSigningRequest",
                &[string(request.to_string()), caps.clone()],
            )
            .unwrap()
            .as_string()
            .unwrap(),
        )
        .unwrap();
        for (a, b) in prepared["entries"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["entries"].as_array().unwrap())
        {
            assert_eq!(a["request"], b["prepared"]);
        }
        let verified = call(
            &js,
            "verifyExternalPsbtBatchSigningPasses",
            &[
                string(request.to_string()),
                string(returned(&case).to_string()),
                caps,
            ],
        )
        .unwrap();
        verify_results(&case, verified);
        assert!(fixture.calls.borrow().iter().any(|p| p == "/outputs"));
        for expected in ["/block-height/0", "/block-height/100"] {
            assert!(fixture.calls.borrow().iter().any(|path| path == expected));
        }
        call(&js, "lockPrivateMaterial", &[]).unwrap();
        drop(fixture);
    }
    let case = vectors()
        .into_iter()
        .find(|c| c["name"] == "purchase-dual-account")
        .unwrap();
    for pending in [false, true] {
        let fixture = FetchFixture::install(&case, pending, !pending);
        let js: JsValue = handle(&case).into();
        let promise: Promise = call(
            &js,
            "prepareExternalPurchaseReview",
            &[
                string(case["entries"][0]["entry"].to_string()),
                string("https://batch.test"),
                string("https://batch.test"),
                JsValue::FALSE,
            ],
        )
        .unwrap()
        .dyn_into()
        .unwrap();
        if pending {
            JsFuture::from(Promise::resolve(&JsValue::NULL))
                .await
                .unwrap();
            call(&js, "lockPrivateMaterial", &[]).unwrap();
        }
        assert!(JsFuture::from(promise).await.is_err());
        drop(fixture);
    }
}

#[wasm_bindgen_test]
fn wasm_external_batch_actual_js_boundary_bounds_returns_and_rejects_stale_review() {
    let case = vectors()
        .into_iter()
        .find(|c| c["name"] == "standard-dual-account")
        .unwrap();
    let js: JsValue = handle(&case).into();
    let mut request = batch(&case);
    bind(&js, &mut request);
    let caps = string(caps());
    assert!(call(
        &js,
        "prepareExternalPsbtBatchSigningRequest",
        &[string(request.to_string()), string(" ".repeat(65537))]
    )
    .is_err());
    for returned in [
        " ".repeat(16 * 1024 * 1024 + 4097),
        json!(vec![json!({"id":"first","signedPasses":["x"]}); 17]).to_string(),
        json!([{"id":"first","signedPasses":vec!["x";9]}]).to_string(),
    ] {
        assert!(call(
            &js,
            "verifyExternalPsbtBatchSigningPasses",
            &[string(request.to_string()), string(returned), caps.clone()]
        )
        .is_err());
    }
    request["entries"][1]["options"]["finalize"] = json!(false);
    assert!(call(
        &js,
        "prepareExternalPsbtBatchSigningRequest",
        &[string(request.to_string()), caps.clone()]
    )
    .is_err());
    assert!(call(
        &js,
        "prepareExternalPurchaseReview",
        &[
            string("x".repeat(512 * 1024)),
            string("https://batch.test"),
            string("https://batch.test"),
            JsValue::FALSE
        ]
    )
    .is_err());
}

/// Exercise the extension's actual JS build and preparation methods with
/// descriptor-only wallets. The batch spends two Runes on one coin with a separate fee input.
#[wasm_bindgen_test]
fn hardware_rune_builders_preserve_intent_and_require_device_signing() {
    let cases = vectors();
    let recipient_tx = tx(cases[1]["ownedFunding"][0].as_str().unwrap());
    let recipient =
        bitcoin::Address::from_script(&recipient_tx.output[0].script_pubkey, Network::Bitcoin)
            .unwrap()
            .to_string();
    let plain = |value: &Value| js_sys::JSON::parse(&value.to_string()).unwrap();
    let mut capabilities: Value = serde_json::from_str(&caps()).unwrap();
    let unsupported = plain(&capabilities);
    capabilities["supportedOutputTypes"]
        .as_array_mut()
        .unwrap()
        .push(json!("runestone"));
    let supported = plain(&capabilities);

    for (case, batch) in [(&cases[0], false), (&cases[2], true)] {
        let wallet = handle(case);
        let funding = tx(case["ownedFunding"][0].as_str().unwrap());
        let point = OutPoint::new(funding.compute_txid(), 0);
        let mut inner = wallet.inner.borrow_mut();
        let generation = inner.chain_state_generation();
        let classified = inner
            .collect_utxo_outpoints()
            .iter()
            .map(|(p, _)| OutPoint::from_str(p).unwrap())
            .collect();
        let mut holdings = vec![("840000:3".to_owned(), 100)];
        if batch {
            holdings.push(("840001:1".to_owned(), 50));
        }
        inner
            .apply_complete_verified_ordinals_update_with_rare_sats(
                vec![],
                [point].into(),
                vec![],
                Default::default(),
                [(point, holdings)].into(),
                Default::default(),
                classified,
                generation,
            )
            .unwrap();
        drop(inner);
        let state = wallet.inner.clone();
        let js: JsValue = wallet.into();
        let (build, prepare, sign, request) = if batch {
            (
                "createRuneBatchTransfer",
                "prepareExternalRuneBatchTransferSigningRequest",
                "signRuneBatchTransferPsbt",
                json!({"recipient":recipient,"feeRateSatVb":1.0,
                "transfers":[{"runeId":"840000:3","amount":"60"},{"runeId":"840001:1","amount":"50"}]}),
            )
        } else {
            (
                "createRuneTransfer",
                "prepareExternalRuneTransferSigningRequest",
                "signRuneTransferPsbt",
                json!({"recipient":recipient,"feeRateSatVb":1.0,
                "runeId":"840000:3","amount":"100"}),
            )
        };
        let unsigned = call(&js, build, &[plain(&request)]).unwrap();
        let psbt = Reflect::get(&unsigned, &string("psbt")).unwrap();
        let intent = Reflect::get(&unsigned, &string("intent")).unwrap();
        let args = |cap: &JsValue| [psbt.clone(), intent.clone(), plain(&json!({})), cap.clone()];
        let prepared = call(&js, prepare, &args(&supported)).unwrap();
        let plan = Reflect::get(&prepared, &string("operationPlan")).unwrap();
        let ops = Reflect::get(&plan, &string("operations")).unwrap();
        assert_eq!(Array::from(&ops).length(), 2);
        if batch {
            assert!(call(&js, prepare, &args(&unsupported)).is_err());
        }
        assert_eq!(
            call(&js, sign, &args(&supported)[..3])
                .unwrap_err()
                .as_string()
                .unwrap(),
            zinc_core::ZincError::CapabilityMissing.to_string()
        );
        let first = if batch {
            Array::from(&Reflect::get(&intent, &string("transfers")).unwrap()).get(0)
        } else {
            intent.clone()
        };
        assert!(Reflect::set(&first, &string("amount"), &string("1")).unwrap());
        assert!(call(&js, prepare, &args(&supported)).is_err());

        state.borrow_mut().mark_ordinals_unverified();
        assert!(call(&js, build, &[plain(&request)])
            .unwrap_err()
            .as_string()
            .unwrap()
            .contains("safety lock"));
    }
}
