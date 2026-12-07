//! Opt-in Linked-Agents `sign-intent` WASM bindings (`--features sign-intent`).

use crate::ZincWasmWallet;
use wasm_bindgen::prelude::*;

/// Validate and verify a signed pairing request payload.
///
/// Returns a compact JSON string:
/// `{ "ok": true, "pairingId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_signed_pairing_request_json(payload_json: &str) -> Result<String, JsValue> {
    let pairing_id = zinc_core::sign_intent::validate_signed_pairing_request_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "pairingId": pairing_id
    })
    .to_string())
}

/// Validate and verify a signed pairing ack payload.
///
/// Returns:
/// `{ "ok": true, "ackId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_signed_pairing_ack_json(payload_json: &str) -> Result<String, JsValue> {
    let ack_id = zinc_core::sign_intent::validate_signed_pairing_ack_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "ackId": ack_id
    })
    .to_string())
}

/// Validate and verify a pairing ack transport envelope payload.
///
/// Returns:
/// `{ "ok": true, "envelopeId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_pairing_ack_envelope_json(payload_json: &str) -> Result<String, JsValue> {
    let envelope_id = zinc_core::sign_intent::validate_pairing_ack_envelope_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "envelopeId": envelope_id
    })
    .to_string())
}

/// Validate and verify a signed pairing-complete receipt payload.
///
/// Returns:
/// `{ "ok": true, "receiptId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_signed_pairing_complete_receipt_json(
    payload_json: &str,
) -> Result<String, JsValue> {
    let receipt_id =
        zinc_core::sign_intent::validate_signed_pairing_complete_receipt_json(payload_json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "receiptId": receipt_id
    })
    .to_string())
}

/// Validate and verify a signed Nostr transport event payload.
///
/// Returns:
/// `{ "ok": true, "eventId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_nostr_transport_event_json(payload_json: &str) -> Result<String, JsValue> {
    let event_id = zinc_core::sign_intent::validate_nostr_transport_event_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "eventId": event_id
    })
    .to_string())
}

/// Validate and verify a signed sign-intent payload.
///
/// Returns:
/// `{ "ok": true, "intentId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_signed_sign_intent_json(payload_json: &str) -> Result<String, JsValue> {
    let intent_id = zinc_core::sign_intent::validate_signed_sign_intent_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "intentId": intent_id
    })
    .to_string())
}

/// Validate and verify a signed sign-intent receipt payload.
///
/// Returns:
/// `{ "ok": true, "receiptId": "<hex>" }`
#[wasm_bindgen]
pub fn validate_signed_sign_intent_receipt_json(payload_json: &str) -> Result<String, JsValue> {
    let receipt_id = zinc_core::sign_intent::validate_signed_sign_intent_receipt_json(payload_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "receiptId": receipt_id
    })
    .to_string())
}

/// Verify a signed pairing request + signed pairing ack bundle at a given unix timestamp.
///
/// Returns:
/// `{ "ok": true, "approval": { ...PairingLinkApprovalV1 } }`
#[wasm_bindgen]
pub fn verify_pairing_approval_json(
    signed_request_json: &str,
    signed_ack_json: &str,
    now_unix: i64,
) -> Result<String, JsValue> {
    let approval = zinc_core::sign_intent::verify_pairing_approval_json(
        signed_request_json,
        signed_ack_json,
        now_unix,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "approval": approval
    })
    .to_string())
}

#[wasm_bindgen]
impl ZincWasmWallet {
    /// Build a signed pairing-ack JSON payload for a validated signed pairing request.
    ///
    /// Uses the active account's first taproot key (`m/86'/coin'/account'/0/0`) as signer.
    #[wasm_bindgen(js_name = build_signed_pairing_ack)]
    pub fn build_signed_pairing_ack(
        &self,
        signed_request_json: &str,
        now_unix: i64,
        ack_ttl_secs: u32,
        granted_capabilities_json: Option<String>,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let wallet_secret_key_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                let signed_request: zinc_core::sign_intent::SignedPairingRequestV1 =
                    serde_json::from_str(signed_request_json).map_err(|e| {
                        JsValue::from_str(&format!("invalid signed pairing request json: {e}"))
                    })?;
                let granted_capabilities = match granted_capabilities_json {
                    Some(raw_json) => {
                        let policy: zinc_core::sign_intent::CapabilityPolicyV1 =
                            serde_json::from_str(&raw_json).map_err(|e| {
                                JsValue::from_str(&format!(
                                    "invalid granted capabilities json: {e}"
                                ))
                            })?;
                        Some(policy)
                    }
                    None => None,
                };

                let signed_ack = zinc_core::sign_intent::build_signed_pairing_ack_with_granted(
                    &signed_request,
                    &wallet_secret_key_hex,
                    now_unix,
                    i64::from(ack_ttl_secs),
                    granted_capabilities,
                )
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

                serde_json::to_string(&signed_ack)
                    .map_err(|e| JsValue::from_str(&format!("failed to serialize signed ack: {e}")))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (build_signed_pairing_ack): {e}"
            ))),
        }
    }

    /// Return the current account pairing transport pubkey (x-only Schnorr).
    #[wasm_bindgen(js_name = get_pairing_pubkey_hex)]
    pub fn get_pairing_pubkey_hex(&self) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let secret_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                zinc_core::sign_intent::pubkey_hex_from_secret_key(&secret_hex)
                    .map_err(|e| JsValue::from_str(&e.to_string()))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_pairing_pubkey_hex): {e}"
            ))),
        }
    }

    /// Build and sign a rejected sign-intent receipt using the account pairing key.
    #[wasm_bindgen(js_name = build_signed_sign_intent_rejection_receipt_json)]
    pub fn build_signed_sign_intent_rejection_receipt_json(
        &self,
        signed_intent_json: &str,
        created_at_unix: i64,
        rejection_reason: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let signed_intent: zinc_core::sign_intent::SignedSignIntentV1 =
            serde_json::from_str(signed_intent_json)
                .map_err(|e| JsValue::from_str(&format!("invalid signed sign intent json: {e}")))?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let secret_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                let signed_receipt =
                    zinc_core::sign_intent::build_signed_sign_intent_rejection_receipt(
                        &signed_intent,
                        &secret_hex,
                        created_at_unix,
                        rejection_reason,
                    )
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_json::to_string(&signed_receipt).map_err(|e| {
                    JsValue::from_str(&format!(
                        "failed to serialize signed sign intent receipt: {e}"
                    ))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (build_signed_sign_intent_rejection_receipt_json): {e}"
            ))),
        }
    }

    /// Build and sign an approved sign-intent receipt using the account pairing key.
    #[wasm_bindgen(js_name = build_signed_sign_intent_approved_receipt_json)]
    pub fn build_signed_sign_intent_approved_receipt_json(
        &self,
        signed_intent_json: &str,
        created_at_unix: i64,
        signed_psbt_base64: Option<String>,
        artifact_json: Option<String>,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let signed_intent: zinc_core::sign_intent::SignedSignIntentV1 =
            serde_json::from_str(signed_intent_json)
                .map_err(|e| JsValue::from_str(&format!("invalid signed sign intent json: {e}")))?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let secret_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                let expected_payout_script = inner
                    .peek_payment_address(0)
                    .map(|address| address.script_pubkey());
                let signed_receipt =
                    zinc_core::sign_intent::build_signed_sign_intent_approved_receipt(
                        &signed_intent,
                        &secret_hex,
                        created_at_unix,
                        signed_psbt_base64.as_deref(),
                        artifact_json.as_deref(),
                        expected_payout_script.as_deref(),
                    )
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_json::to_string(&signed_receipt).map_err(|e| {
                    JsValue::from_str(&format!(
                        "failed to serialize signed sign intent receipt: {e}"
                    ))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (build_signed_sign_intent_approved_receipt_json): {e}"
            ))),
        }
    }

    /// Verify and extract seller signing scope for a signed `SignSellerInput` intent.
    #[wasm_bindgen(js_name = verify_sign_seller_input_scope_json)]
    pub fn verify_sign_seller_input_scope_json(
        &self,
        signed_intent_json: &str,
        now_unix: i64,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let expected_payout_script = self
            .inner
            .try_borrow()
            .map_err(|e| {
                JsValue::from_str(&format!(
                    "Wallet busy (verify_sign_seller_input_scope_json): {e}"
                ))
            })?
            .peek_payment_address(0)
            .ok_or_else(|| JsValue::from_str("Payment wallet missing"))?
            .script_pubkey();
        let plan = zinc_core::sign_intent::verify_sign_seller_input_scope_json(
            signed_intent_json,
            now_unix,
            expected_payout_script.as_script(),
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&plan)
            .map_err(|e| JsValue::from_str(&format!("failed to serialize scope plan: {e}")))
    }

    /// Build a pairing ack envelope JSON payload from a signed pairing ack JSON string.
    #[wasm_bindgen(js_name = build_pairing_ack_envelope_json)]
    pub fn build_pairing_ack_envelope_json(
        &self,
        signed_ack_json: &str,
        created_at_unix: i64,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let signed_ack: zinc_core::sign_intent::SignedPairingAckV1 =
            serde_json::from_str(signed_ack_json)
                .map_err(|e| JsValue::from_str(&format!("invalid signed pairing ack json: {e}")))?;
        let envelope =
            zinc_core::sign_intent::PairingAckEnvelopeV1::new(signed_ack, created_at_unix)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&envelope).map_err(|e| {
            JsValue::from_str(&format!("failed to serialize pairing ack envelope: {e}"))
        })
    }

    /// Build and sign a generic Nostr transport event using the account pairing key.
    #[wasm_bindgen(js_name = build_pairing_transport_event_json)]
    pub fn build_pairing_transport_event_json(
        &self,
        content_json: &str,
        type_tag: &str,
        pairing_id: &str,
        recipient_pubkey_hex: &str,
        created_at_unix: u64,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let secret_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                let event = zinc_core::sign_intent::build_pairing_transport_event(
                    content_json,
                    type_tag,
                    pairing_id,
                    recipient_pubkey_hex,
                    created_at_unix,
                    &secret_hex,
                )
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_json::to_string(&event).map_err(|e| {
                    JsValue::from_str(&format!("failed to serialize pairing transport event: {e}"))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (build_pairing_transport_event_json): {e}"
            ))),
        }
    }

    /// Decode/decrypt pairing transport event content using the account pairing key.
    #[wasm_bindgen(js_name = decode_pairing_transport_event_content_json)]
    pub fn decode_pairing_transport_event_content_json(
        &self,
        event_json: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let event: zinc_core::sign_intent::NostrTransportEventV1 = serde_json::from_str(event_json)
            .map_err(|e| JsValue::from_str(&format!("invalid transport event json: {e}")))?;
        event
            .verify()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

        match self.inner.try_borrow() {
            Ok(inner) => {
                let secret_hex = inner
                    .get_pairing_secret_key_hex()
                    .map_err(|e| JsValue::from_str(&e))?;
                zinc_core::sign_intent::decode_pairing_transport_event_content_with_secret(
                    &event,
                    &secret_hex,
                )
                .map_err(|e| JsValue::from_str(&e.to_string()))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (decode_pairing_transport_event_content_json): {e}"
            ))),
        }
    }
}
