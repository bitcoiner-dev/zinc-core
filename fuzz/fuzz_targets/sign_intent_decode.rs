#![no_main]

use bitcoin::ScriptBuf;
use libfuzzer_sys::fuzz_target;
use zinc_core::{
    decode_pairing_ack_envelope_event, decode_signed_pairing_complete_receipt_event,
    decode_signed_sign_intent_event, decode_signed_sign_intent_receipt_event,
    verify_sign_seller_input_scope_json, NostrTransportEventV1,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(event) = serde_json::from_slice::<NostrTransportEventV1>(data) {
        let _ = decode_pairing_ack_envelope_event(&event);
        let _ = decode_signed_pairing_complete_receipt_event(&event);
        let _ = decode_signed_sign_intent_event(&event);
        let _ = decode_signed_sign_intent_receipt_event(&event);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let empty_script = ScriptBuf::new();
        let _ = verify_sign_seller_input_scope_json(text, 1_700_000_000, &empty_script);
    }
});
