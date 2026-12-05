use super::*;
use crate::builder::{AddressScheme, DerivationMode, PaymentAddressType, Seed64, WalletBuilder};

fn request(address: String, message: &str) -> SimpleMessageRequestV1 {
    SimpleMessageRequestV1 {
        version: 1,
        scheme: SimpleProofScheme::Bip322Simple,
        address,
        message: message.into(),
        encoding: MessageEncoding::Utf8,
        format: SimpleProofFormat::Prefixed,
    }
}
fn wallet(account: u32) -> crate::builder::ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
        .with_scheme(AddressScheme::Dual)
        .with_account_index(account)
        .build()
        .unwrap()
}
fn witness(proof: &str) -> Vec<Vec<u8>> {
    let raw = STANDARD.decode(proof.strip_prefix("smp").unwrap()).unwrap();
    consensus::deserialize::<Witness>(&raw).unwrap().to_vec()
}
fn encode(stack: &[Vec<u8>]) -> String {
    format!(
        "smp{}",
        STANDARD.encode(consensus::serialize(&Witness::from_slice(stack)))
    )
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn official_hashes_and_virtual_transactions() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../assets/bip322/basic.json")).unwrap();
    for v in vectors["tx_hashes"].as_array().unwrap() {
        let req = request(
            v["address"].as_str().unwrap().into(),
            v["message"].as_str().unwrap(),
        );
        let address = req.validate(Network::Bitcoin).unwrap();
        let (spend, sign) = virtual_transactions(&address, &req.message);
        assert_eq!(message_hash(&req.message).to_string(), v["message_hash"]);
        assert_eq!(spend.compute_txid().to_string(), v["to_spend_tx_hash"]);
        assert_eq!(sign.compute_txid().to_string(), v["to_sign_tx_hash"]);
        assert_eq!(sign.input.len(), 1);
        assert_eq!(sign.output.len(), 1);
        assert_eq!(sign.output[0].script_pubkey.as_bytes(), &[0x6a]);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn official_simple_vectors_and_refusals() {
    let mut accepted = 0;
    let mut refused = 0;
    let mut unsupported = 0;
    for contents in [
        include_str!("../../assets/bip322/basic.json"),
        include_str!("../../assets/bip322/generated.json"),
    ] {
        let vectors: serde_json::Value = serde_json::from_str(contents).unwrap();
        for v in vectors["simple"].as_array().unwrap() {
            let mut req = request(
                v["address"].as_str().unwrap().into(),
                v["message"].as_str().unwrap(),
            );
            for signature in v["bip322_signatures"].as_array().unwrap() {
                let proof = signature.as_str().unwrap();
                req.format = if proof.starts_with("smp") {
                    SimpleProofFormat::Prefixed
                } else {
                    SimpleProofFormat::BareBase64
                };
                if v["type"] == "p2wpkh" || v["type"] == "p2tr" {
                    verify_simple(&req, Network::Bitcoin, proof).unwrap();
                    accepted += 1;
                    req.message.push('!');
                    assert!(verify_simple(&req, Network::Bitcoin, proof).is_err());
                    req.message.pop();
                } else {
                    assert_eq!(
                        verify_simple(&req, Network::Bitcoin, proof),
                        Err(MessageSigningError::UnsupportedScript)
                    );
                    unsupported += 1;
                }
            }
        }
        for v in vectors["error"].as_array().unwrap() {
            let mut req = request(
                v["address"].as_str().unwrap().into(),
                v["message"].as_str().unwrap(),
            );
            let signature = v["signature"].as_str().unwrap();
            req.format = if signature.starts_with("smp") {
                SimpleProofFormat::Prefixed
            } else {
                SimpleProofFormat::BareBase64
            };
            assert!(
                verify_simple(&req, Network::Bitcoin, signature).is_err(),
                "{}",
                v["description"]
            );
            refused += 1;
        }
    }
    assert!(accepted >= 7, "must exercise supported external vectors");
    assert_eq!(refused, 36);
    assert_eq!(unsupported, 3);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn wallet_roundtrips_exact_bytes_both_formats_and_scripts() {
    let w = wallet(3);
    let before = serde_json::to_value(w.export_changeset().unwrap()).unwrap();
    for address in [
        w.peek_taproot_address(0),
        w.peek_payment_address(0).unwrap(),
    ] {
        for message in [
            "",
            "Hello World",
            " \n leading and trailing \n ",
            "é",
            "e\u{301}",
            "测试 😄\u{202e}\0",
        ] {
            let mut req = request(address.to_string(), message);
            let proof = w.sign_message_simple(&req).unwrap();
            verify_simple(&req, Network::Regtest, &proof).unwrap();
            req.format = SimpleProofFormat::BareBase64;
            let bare = w.sign_message_simple(&req).unwrap();
            assert_eq!(proof.strip_prefix("smp").unwrap(), bare);
            verify_simple(&req, Network::Regtest, &bare).unwrap();
            assert!(verify_simple(&req, Network::Regtest, &proof).is_err());
            req.format = SimpleProofFormat::Prefixed;
            assert!(verify_simple(&req, Network::Regtest, &bare).is_err());
            req.message.push('!');
            assert!(verify_simple(&req, Network::Regtest, &proof).is_err());
        }
    }
    assert_eq!(
        serde_json::to_value(w.export_changeset().unwrap()).unwrap(),
        before,
        "message proofs cannot mutate wallet state"
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn owned_selection_account_watch_lock_network_and_unsupported_script() {
    let mut w = wallet(2);
    let foreign = wallet(3);
    let req = request(
        foreign.peek_taproot_address(0).to_string(),
        "no sibling authority",
    );
    assert_eq!(
        w.sign_message_simple(&req),
        Err(MessageSigningError::AddressNotOwned)
    );
    let own = request(w.peek_taproot_address(0).to_string(), "owned");
    let watch = WalletBuilder::from_watch_only(Network::Regtest)
        .with_watch_address(&own.address)
        .unwrap()
        .build()
        .unwrap();
    assert!(watch.sign_message_simple(&own).is_err());
    w.lock_private_material();
    assert!(w.sign_message_simple(&own).is_err());
    let mainnet = WalletBuilder::from_seed(Network::Bitcoin, Seed64::from_array([42; 64]))
        .build()
        .unwrap();
    assert_eq!(
        wallet(0).sign_message_simple(&request(
            mainnet.peek_taproot_address(0).to_string(),
            "wrong network"
        )),
        Err(MessageSigningError::InvalidRequest)
    );
    for kind in [PaymentAddressType::Legacy, PaymentAddressType::NestedSegwit] {
        let unsupported = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_payment_address_type(kind)
            .build()
            .unwrap();
        let req = request(
            unsupported.peek_payment_address(0).unwrap().to_string(),
            "explicit simple only",
        );
        assert_eq!(
            unsupported.sign_message_simple(&req),
            Err(MessageSigningError::UnsupportedScript)
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn receive_change_index_and_reloaded_wallet_use_exact_owned_key() {
    for mode in [DerivationMode::Account, DerivationMode::Index] {
        let mut w = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_account_index(7)
            .with_derivation_mode(mode)
            .build()
            .unwrap();
        for payment in [false, true] {
            for chain in [
                bdk_wallet::KeychainKind::External,
                bdk_wallet::KeychainKind::Internal,
            ] {
                let branch = if payment {
                    w.payment_wallet.as_mut().unwrap()
                } else {
                    &mut w.vault_wallet
                };
                branch.reveal_addresses_to(chain, 37).for_each(drop);
                let address = branch.peek_address(chain, 37).address;
                let req = request(address.to_string(), "receive/change proof");
                let proof = w.sign_message_simple(&req).unwrap();
                verify_simple(&req, Network::Regtest, &proof).unwrap();
            }
        }
        let restored = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_account_index(7)
            .with_derivation_mode(mode)
            .persistence(w.export_changeset().unwrap())
            .build()
            .unwrap();
        let req = request(w.peek_taproot_address(0).to_string(), "reloaded");
        assert_eq!(
            w.sign_message_simple(&req).unwrap(),
            restored.sign_message_simple(&req).unwrap()
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn bounded_strict_request_schema_before_key_access() {
    let w = wallet(0);
    let mut req = request(
        w.peek_taproot_address(0).to_string(),
        &"é".repeat(MAX_MESSAGE_BYTES / 2),
    );
    assert!(w.sign_message_simple(&req).is_ok());
    req.message.push('a');
    assert_eq!(
        w.sign_message_simple(&req),
        Err(MessageSigningError::InvalidRequest)
    );
    req.message.clear();
    req.version = 2;
    assert_eq!(
        w.sign_message_simple(&req),
        Err(MessageSigningError::InvalidRequest)
    );
    req.version = 1;
    let v = serde_json::to_value(&req).unwrap();
    for (key, value) in [
        ("isMessage", serde_json::json!(true)),
        ("encoding", serde_json::json!("hex")),
        ("scheme", serde_json::json!("bip322-full")),
        ("format", serde_json::json!("guess")),
        ("version", serde_json::json!(1.5)),
    ] {
        let mut changed = v.clone();
        changed[key] = value;
        assert!(serde_json::from_value::<SimpleMessageRequestV1>(changed).is_err());
    }
    let duplicate = serde_json::to_string(&req)
        .unwrap()
        .replacen('{', "{\"version\":1,", 1);
    assert!(serde_json::from_str::<SimpleMessageRequestV1>(&duplicate).is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn proofs_reject_malformed_encoding_extra_stack_and_forbidden_sighashes() {
    let w = wallet(0);
    for address in [
        w.peek_taproot_address(0),
        w.peek_payment_address(0).unwrap(),
    ] {
        let req = request(address.to_string(), "proof domain");
        let proof = w.sign_message_simple(&req).unwrap();
        for bad in [
            String::new(),
            format!("{proof} "),
            format!("{proof}AA=="),
            proof.replacen("smp", "ful", 1),
            "smp/////w==".into(),
            format!("smp{}", "A".repeat(1000)),
            "smpAA==".into(),
        ] {
            assert!(verify_simple(&req, Network::Regtest, &bad).is_err());
        }
        let original = witness(&proof);
        for hostile in [
            vec![0xfe, 0xff, 0xff, 0x3f, 0],
            vec![1, 0xfe, 0xff, 0xff, 0x3f, 0],
            vec![2, 1, 0, 0xfe, 0xff, 0xff, 0x3f, 0],
        ] {
            assert!(verify_simple(
                &req,
                Network::Regtest,
                &format!("smp{}", STANDARD.encode(hostile))
            )
            .is_err());
        }
        let mut extra = original.clone();
        extra.push(vec![]);
        assert!(verify_simple(&req, Network::Regtest, &encode(&extra)).is_err());
        for flag in [0, 2, 3, 0x81, 0x82, 0x83, 0xff] {
            let mut changed = original.clone();
            if address.script_pubkey().is_p2tr() {
                changed[0].push(flag);
            } else {
                *changed[0].last_mut().unwrap() = flag;
            }
            assert!(verify_simple(&req, Network::Regtest, &encode(&changed)).is_err());
        }
        let mut changed = original;
        changed[0][3] ^= 1;
        assert!(verify_simple(&req, Network::Regtest, &encode(&changed)).is_err());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn taproot_all_proof_is_valid_but_spend_transaction_and_annex_are_not_simple_proofs() {
    let secp = Secp256k1::new();
    let key = TemporarySecret(SecretKey::from_slice(&[1; 32]).unwrap());
    let internal = TemporaryKeypair(Keypair::from_secret_key(&secp, &key.0));
    let (public, _) = internal.0.x_only_public_key();
    let address = Address::p2tr(&secp, public, None, Network::Regtest);
    let req = request(address.to_string(), "ALL proof only");
    let (spend, mut sign) = virtual_transactions(&address, &req.message);
    let hash = SighashCache::new(&sign)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&spend.output), TapSighashType::All)
        .unwrap();
    let tweaked = TemporaryKeypair(internal.0.tap_tweak(&secp, None).to_keypair());
    let signature = bitcoin::taproot::Signature {
        signature: secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &tweaked.0),
        sighash_type: TapSighashType::All,
    };
    let mut stack = vec![signature.to_vec()];
    verify_simple(&req, Network::Regtest, &encode(&stack)).unwrap();
    stack.push(vec![0x50, 1]);
    assert!(verify_simple(&req, Network::Regtest, &encode(&stack)).is_err());
    sign.output.push(TxOut {
        value: Amount::from_sat(1),
        script_pubkey: address.script_pubkey(),
    });
    let transaction_proof = format!("smp{}", STANDARD.encode(consensus::serialize(&sign)));
    assert!(verify_simple(&req, Network::Regtest, &transaction_proof).is_err());
    let mut json = serde_json::to_value(req).unwrap();
    json["psbt"] = serde_json::json!("caller spend");
    assert!(serde_json::from_value::<SimpleMessageRequestV1>(json).is_err());
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn wasm_message_proof_busy_and_watch_handles_fail_without_panicking() {
    let address = wallet(0).peek_taproot_address(0).to_string();
    let w = crate::ZincWasmWallet::new_watch_address("regtest", &address, None, None).unwrap();
    let request = serde_json::to_string(&request(address, "")).unwrap();
    let guard = w.inner.try_borrow_mut().unwrap();
    let error = w
        .sign_message_proof(&request)
        .unwrap_err()
        .as_string()
        .unwrap();
    assert_eq!(error, "Wallet busy (sign_message_proof)");
    drop(guard);
    assert!(
        w.sign_message_proof(&request).is_err(),
        "watch handles cannot sign"
    );
}

fn nested_request(address: String, message: &str) -> SimpleMessageRequestV1 {
    let mut req = request(address, message);
    req.scheme = SimpleProofScheme::Bip322P2shP2wpkh;
    req.format = SimpleProofFormat::BareBase64;
    req
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn nested_compat_external_vector_and_exact_domain() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../assets/bip322/nested-compat.json")).unwrap();
    let mut req = nested_request(
        v["address"].as_str().unwrap().into(),
        v["message"].as_str().unwrap(),
    );
    let proof = v["proof"].as_str().unwrap();
    verify_simple(&req, Network::Bitcoin, proof).unwrap();
    let address = req.validate(Network::Bitcoin).unwrap();
    let (spend, sign) = virtual_transactions(&address, &req.message);
    assert_eq!(spend.compute_txid().to_string(), v["toSpendTxid"]);
    let redeem = ScriptBuf::from_hex(v["redeemScriptHex"].as_str().unwrap()).unwrap();
    let hash = SighashCache::new(&sign)
        .p2wpkh_signature_hash(0, &redeem, Amount::ZERO, EcdsaSighashType::All)
        .unwrap();
    assert_eq!(hash.to_string(), v["sighashHex"]);
    req.message.push('!');
    assert_eq!(
        verify_simple(&req, Network::Bitcoin, proof),
        Err(MessageSigningError::InvalidProof)
    );
    req.message.pop();
    req.scheme = SimpleProofScheme::Bip322Simple;
    assert_eq!(
        verify_simple(&req, Network::Bitcoin, proof),
        Err(MessageSigningError::UnsupportedScript)
    );
    req.scheme = SimpleProofScheme::Bip322P2shP2wpkh;
    req.format = SimpleProofFormat::Prefixed;
    assert_eq!(
        verify_simple(&req, Network::Bitcoin, &format!("smp{proof}")),
        Err(MessageSigningError::InvalidRequest)
    );
    req.format = SimpleProofFormat::BareBase64;
    assert_eq!(
        verify_simple(&req, Network::Regtest, proof),
        Err(MessageSigningError::InvalidRequest)
    );
    req.address = wallet(0).peek_taproot_address(0).to_string();
    assert_eq!(
        verify_simple(&req, Network::Regtest, proof),
        Err(MessageSigningError::UnsupportedScript)
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn nested_compat_owned_accounts_indices_and_no_wallet_mutation() {
    for mode in [DerivationMode::Account, DerivationMode::Index] {
        let mut w = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_payment_address_type(PaymentAddressType::NestedSegwit)
            .with_account_index(7)
            .with_derivation_mode(mode)
            .build()
            .unwrap();
        for chain in [
            bdk_wallet::KeychainKind::External,
            bdk_wallet::KeychainKind::Internal,
        ] {
            w.payment_wallet
                .as_mut()
                .unwrap()
                .reveal_addresses_to(chain, 37)
                .for_each(drop);
            for index in [0, 37] {
                let address = w
                    .payment_wallet
                    .as_ref()
                    .unwrap()
                    .peek_address(chain, index)
                    .address;
                let before = serde_json::to_value(w.export_changeset().unwrap()).unwrap();
                for message in [
                    "",
                    "ORD.NET wallet verification\nexact message",
                    " \n leading and trailing \n ",
                    "é",
                    "e\u{301}",
                    "测试 😄\u{202e}\0",
                ] {
                    let req = nested_request(address.to_string(), message);
                    let proof = w.sign_message_simple(&req).unwrap();
                    verify_simple(&req, Network::Regtest, &proof).unwrap();
                    assert!(!proof.starts_with("smp"));
                }
                assert_eq!(
                    serde_json::to_value(w.export_changeset().unwrap()).unwrap(),
                    before
                );
            }
        }
        let restored = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_payment_address_type(PaymentAddressType::NestedSegwit)
            .with_account_index(7)
            .with_derivation_mode(mode)
            .persistence(w.export_changeset().unwrap())
            .build()
            .unwrap();
        let req = nested_request(w.peek_payment_address(0).unwrap().to_string(), "reload");
        assert_eq!(
            w.sign_message_simple(&req).unwrap(),
            restored.sign_message_simple(&req).unwrap()
        );
        let wrong_account =
            WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(PaymentAddressType::NestedSegwit)
                .with_account_index(8)
                .with_derivation_mode(mode)
                .build()
                .unwrap();
        assert_eq!(
            wrong_account.sign_message_simple(&req),
            Err(MessageSigningError::AddressNotOwned)
        );
        // This profile layout does not admit nested watch addresses at all.
        // It must not acquire a local signer through the compatibility domain.
        assert!(WalletBuilder::from_watch_only(Network::Regtest)
            .with_watch_address(&req.address)
            .is_err());
        w.lock_private_material();
        assert_eq!(
            w.sign_message_simple(&req),
            Err(MessageSigningError::CapabilityMissing)
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn nested_compat_rejects_witness_key_address_sighash_and_encoding_substitution() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../assets/bip322/nested-compat.json")).unwrap();
    let req = nested_request(
        v["address"].as_str().unwrap().into(),
        v["message"].as_str().unwrap(),
    );
    let proof = v["proof"].as_str().unwrap();
    let raw = STANDARD.decode(proof).unwrap();
    let original = consensus::deserialize::<Witness>(&raw).unwrap().to_vec();
    let encode_nested =
        |stack: &[Vec<u8>]| STANDARD.encode(consensus::serialize(&Witness::from_slice(stack)));
    for mutate in 0..7 {
        let mut stack = original.clone();
        match mutate {
            0 => stack[0][10] ^= 1,
            1 => stack[1][10] ^= 1,
            2 => {
                *stack[0].last_mut().unwrap() = 0x81;
            }
            3 => stack.push(vec![]),
            4 => {
                stack.remove(0);
            }
            5 => {
                let public = secp256k1::PublicKey::from_slice(&stack[1]).unwrap();
                stack[1] = public.serialize_uncompressed().to_vec();
            }
            _ => {
                let mut sig = bitcoin::ecdsa::Signature::from_slice(&stack[0]).unwrap();
                let mut compact = sig.signature.serialize_compact();
                let mut borrow = 0_i16;
                for i in (0..32).rev() {
                    let value = i16::from(secp256k1::constants::CURVE_ORDER[i])
                        - i16::from(compact[32 + i])
                        - borrow;
                    compact[32 + i] = u8::try_from(value.rem_euclid(256)).unwrap();
                    borrow = i16::from(value < 0);
                }
                sig.signature = secp256k1::ecdsa::Signature::from_compact(&compact).unwrap();
                stack[0] = sig.to_vec();
            }
        }
        assert_eq!(
            verify_simple(&req, Network::Bitcoin, &encode_nested(&stack)),
            Err(MessageSigningError::InvalidProof)
        );
    }
    for bad in [
        format!("smp{proof}"),
        format!("{proof}\n"),
        format!("{proof}="),
        STANDARD.encode([raw.clone(), vec![0]].concat()),
        STANDARD.encode([253, 255, 255]),
    ] {
        assert_eq!(
            verify_simple(&req, Network::Bitcoin, &bad),
            Err(MessageSigningError::InvalidProof)
        );
    }
    let mut wrong = req.clone();
    let other_nested = WalletBuilder::from_seed(Network::Bitcoin, Seed64::from_array([42; 64]))
        .with_scheme(AddressScheme::Dual)
        .with_payment_address_type(PaymentAddressType::NestedSegwit)
        .build()
        .unwrap();
    wrong.address = other_nested.peek_payment_address(0).unwrap().to_string();
    assert_eq!(
        verify_simple(&wrong, Network::Bitcoin, proof),
        Err(MessageSigningError::InvalidProof)
    );
    let other = wallet(0);
    let public =
        bitcoin::CompressedPublicKey(secp256k1::PublicKey::from_slice(&original[1]).unwrap());
    wrong.address = Address::p2wpkh(&public, Network::Bitcoin).to_string();
    assert_eq!(
        verify_simple(&wrong, Network::Bitcoin, proof),
        Err(MessageSigningError::UnsupportedScript)
    );
    wrong.address = other.peek_taproot_address(0).to_string();
    assert_eq!(
        verify_simple(&wrong, Network::Regtest, proof),
        Err(MessageSigningError::UnsupportedScript)
    );
}
