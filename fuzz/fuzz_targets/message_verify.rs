#![no_main]

use libfuzzer_sys::fuzz_target;
use zinc_core::message_signing::full::{
    self, FullMessageRequestV1, FullProofFormat, FullProofScheme,
};
use zinc_core::message_signing::{
    verify_simple, MessageEncoding, SimpleMessageRequestV1, SimpleProofFormat, SimpleProofScheme,
};
use zinc_core::Network;

// Valid Taproot and P2WPKH addresses on mainnet so verification proceeds past
// address validation into proof decoding and script/witness parsing.
const MAINNET_P2TR: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const MAINNET_P2WPKH: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(req) = serde_json::from_str::<SimpleMessageRequestV1>(text) {
        let _ = verify_simple(&req, Network::Bitcoin, text);
    }

    if let Ok(req) = serde_json::from_str::<FullMessageRequestV1>(text) {
        let _ = full::verify(&req, Network::Bitcoin, text);
    }

    let (msg, proof) = match text.split_once('\n') {
        Some((m, p)) => (m, p),
        None => ("", text),
    };

    for (address, scheme, format) in [
        (
            MAINNET_P2TR,
            SimpleProofScheme::Bip322Simple,
            SimpleProofFormat::Prefixed,
        ),
        (
            MAINNET_P2WPKH,
            SimpleProofScheme::Bip322Simple,
            SimpleProofFormat::BareBase64,
        ),
    ] {
        let req = SimpleMessageRequestV1 {
            version: 1,
            scheme,
            address: address.to_string(),
            message: msg.to_string(),
            encoding: MessageEncoding::Utf8,
            format,
        };
        let _ = verify_simple(&req, Network::Bitcoin, proof);
    }

    let full_req = FullMessageRequestV1 {
        version: 1,
        scheme: FullProofScheme::Bip322Full,
        address: MAINNET_P2TR.to_string(),
        message: msg.to_string(),
        encoding: MessageEncoding::Utf8,
        format: FullProofFormat::Prefixed,
        tx_version: 0,
        lock_time: 0,
        sequence: 0,
        selected_outpoints: None,
        purpose: None,
    };
    let _ = full::verify(&full_req, Network::Bitcoin, proof);

    let pof_req = FullMessageRequestV1 {
        version: 1,
        scheme: FullProofScheme::ProofOfFunds,
        address: MAINNET_P2TR.to_string(),
        message: msg.to_string(),
        encoding: MessageEncoding::Utf8,
        format: FullProofFormat::Prefixed,
        tx_version: 0,
        lock_time: 0,
        sequence: 0,
        selected_outpoints: Some(vec![
            "0000000000000000000000000000000000000000000000000000000000000001:0".to_string(),
        ]),
        purpose: Some("fuzz".to_string()),
    };
    let _ = full::verify(&pof_req, Network::Bitcoin, proof);
});
