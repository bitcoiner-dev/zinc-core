//! Synthetic public proof corpus for an independently pinned verifier.
//! Contains no recovery phrases and does not access persisted wallet state.
use bitcoin::Network;
use zinc_core::{
    builder::{AddressScheme, Seed64, WalletBuilder},
    message_signing::{
        MessageEncoding, SimpleMessageRequestV1, SimpleProofFormat, SimpleProofScheme,
    },
};

fn main() {
    let wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .expect("synthetic wallet");
    let mut corpus = vec![];
    for address in [
        wallet.peek_taproot_address(0),
        wallet.peek_payment_address(0).expect("payment"),
    ] {
        for message in [
            "",
            "Hello World",
            "UTF-8 support: öäüéàè 测试文本 😄",
            " \n ",
            "e\u{301}\u{202e}\0",
        ] {
            let request = SimpleMessageRequestV1 {
                version: 1,
                scheme: SimpleProofScheme::Bip322Simple,
                address: address.to_string(),
                message: message.into(),
                encoding: MessageEncoding::Utf8,
                format: SimpleProofFormat::Prefixed,
            };
            let proof = wallet
                .sign_message_simple(&request)
                .expect("synthetic proof");
            corpus.push(serde_json::json!({"request": request, "proof": proof}));
        }
    }
    println!("{}", serde_json::to_string_pretty(&corpus).expect("JSON"));
}
