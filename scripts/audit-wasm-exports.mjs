import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const artifact = resolve(process.argv[2] ?? 'pkg/zinc_core_bg.wasm');
const module = new WebAssembly.Module(readFileSync(artifact));
const exports = WebAssembly.Module.exports(module).map((entry) => entry.name);

for (const forbidden of [
  'generate_wallet',
  'encrypt_wallet',
  'decrypt_wallet',
  'encrypt_secret',
  'decrypt_secret',
  'zincwasmwallet_new_encrypted',
  // Legacy decentralized listing/offer exports removed in 0.14.0
  'createListing',
  'prepareListingSaleSignature',
  'signListingSalePsbt',
  'signListingCoordinatorPsbt',
  'finalizeListingSale',
  'createListingPurchase',
  'zincwasmwallet_createListingPurchase',
  // Linked-Agents sign-intent exports are opt-in via `--features sign-intent`
  'validate_signed_pairing_request_json',
  'validate_signed_pairing_ack_json',
  'validate_pairing_ack_envelope_json',
  'validate_signed_pairing_complete_receipt_json',
  'validate_nostr_transport_event_json',
  'validate_signed_sign_intent_json',
  'validate_signed_sign_intent_receipt_json',
  'verify_pairing_approval_json',
  'zincwasmwallet_build_signed_pairing_ack',
  'zincwasmwallet_get_pairing_pubkey_hex',
  'zincwasmwallet_build_signed_sign_intent_rejection_receipt_json',
  'zincwasmwallet_build_signed_sign_intent_approved_receipt_json',
  'zincwasmwallet_verify_sign_seller_input_scope_json',
  'zincwasmwallet_build_pairing_ack_envelope_json',
  'zincwasmwallet_build_pairing_transport_event_json',
  'zincwasmwallet_decode_pairing_transport_event_content_json',
]) {
  if (exports.includes(forbidden)) {
    throw new Error(`production zinc-core WASM must not export ${forbidden}`);
  }
}

console.log('zinc-core WASM export audit passed');
