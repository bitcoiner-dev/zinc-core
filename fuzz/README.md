# Fuzzing `zinc-core`

This standalone `cargo-fuzz` package exercises security-sensitive parsing and
verification boundaries against arbitrary untrusted inputs:

- `psbt_shield` — arbitrary PSBT deserialization, Ordinal Shield sat/rune/rare-sat
  analysis (`analyze_psbt_with_context`, `audit_psbt`), and external-signer
  requirement derivation (`derive_external_signing_requirements_v2`). The same
  input is also analyzed as the Taproot leaf script of a fixed PSBT, with and
  without an inscription envelope header, to reach the envelope parser.
- `message_verify` — simple and full BIP-322 / Proof-of-Funds request parsing and
  verification (`verify_simple`, `message_signing::full::verify`).
- `vault_decrypt` — v3 vault JSON parsing and AEAD decryption
  (`decrypt_wallet_with_key`, `decrypt_secret_with_key`, `decrypt_with_key`).
- `sign_intent_decode` — Nostr transport envelopes and seller-input scope
  verification (`decode_*_event`, `verify_sign_seller_input_scope_json`).

## Running locally

Requires `cargo-fuzz` and a nightly Rust toolchain:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run psbt_shield -- -max_total_time=60
cargo +nightly fuzz run message_verify -- -max_total_time=60
cargo +nightly fuzz run vault_decrypt -- -max_total_time=60
cargo +nightly fuzz run sign_intent_decode -- -max_total_time=60
```

On macOS versions where LLVM AddressSanitizer hits a `dyld` startup deadlock,
pass `--sanitizer=none` (Linux CI runs with AddressSanitizer enabled).
