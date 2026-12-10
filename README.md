<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat-light.svg">
    <img src="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat-light.svg" alt="Zinc" width="120">
  </picture>
</p>

<h1 align="center">zinc-core</h1>

<p align="center">
  Bitcoin, Ordinals and Runes wallet engine, powering
  <a href="https://zincwallet.app">Zinc</a>.
</p>

<p align="center">
  <a href="https://crates.io/crates/zinc-core"><img alt="crates.io" src="https://img.shields.io/crates/v/zinc-core.svg"></a>
  <a href="https://docs.rs/zinc-core"><img alt="docs.rs" src="https://img.shields.io/docsrs/zinc-core"></a>
  <a href="https://github.com/bitcoiner-dev/zinc-core/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bitcoiner-dev/zinc-core/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/bitcoiner-dev/zinc-core/actions/workflows/dependency-audit.yml"><img alt="Dependency audit" src="https://github.com/bitcoiner-dev/zinc-core/actions/workflows/dependency-audit.yml/badge.svg?branch=main"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/bitcoiner-dev/zinc-core"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/bitcoiner-dev/zinc-core/badge"></a>
  <img alt="MSRV 1.88" src="https://img.shields.io/badge/MSRV-1.88-blue.svg">
  <a href="./LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

## Architecture

```mermaid
flowchart LR
  Host["Host App (Native Rust / Tauri / WASM)"]
  Host --> Wallet["wallet\nAccounts, Sync, Tx Builders"]
  Host --> Shield["ordinals::shield\nOrdinal Shield & Runestones"]
  Host --> Review["review\nSealed dApp & Purchase Review"]
  Wallet --> Signing["signing & external_signing\nFail-Closed Sign & HW Capabilities"]
  Review --> Signing
  Shield --> Signing
  Signing --> Keys["keys & vault\nZeroizing Seed, Ephemeral Signer"]
  Wallet --> Backends["BDK + Esplora / Ord / Electrum"]
```

## Features

- **Wallets from a mnemonic, a seed, watch-only addresses or a hardware profile**,
  with deterministic account and key derivation built on BDK.
- **Address schemes**: one unified Taproot branch, or separate Taproot and SegWit
  payment branches.
- **Encryption**: BIP-39 mnemonic generation and validation, with version-3
  key-based wallet and secret encryption.
- **Account discovery**: parallel probing of standard and legacy account paths,
  including from WASM.
- **Sync**: native sync with Esplora, with Ordinals analysis of wallet outputs.
- **Ordinal Shield**: PSBT analysis that refuses the inscription and Rune burns it
  recognises and reports asset movements before signing.
- **External signers**: vendor-neutral capability negotiation, plus preparation and
  verification of hardware signing requests.
- **WASM**: stateless helpers and a stateful wallet handle for browser and
  extension hosts.

## Installation

```toml
[dependencies]
zinc-core = "0.15.2"
```

### Cargo Features

| Feature | Default | Purpose |
| --- | --- | --- |
| `network` | Yes | Async Esplora and Ord HTTP/sync clients, mempool probes, and online review resolvers |
| `vault` | Yes | Version-3 key-based AES-GCM / Argon2 wallet and secret encryption helpers |
| `electrum-notifications` | No | Native read-only Electrum TLS notification observer (`rustls`, `tokio-rustls`) |
| `sign-intent` | No | Opt-in Linked-Agents signed pairing and sign-intent protocol primitives (`nostr` NIP-44) |
| `debug` | No | Extra diagnostic logging |

Offline or air-gapped hosts can disable default features to strip all HTTP, TLS,
async runtime, vault, and Nostr dependencies while retaining wallet state,
derivation, PSBT construction, Ordinal Shield, Runestone simulation, and signing:

```toml
[dependencies]
zinc-core = { version = "0.15.2", default-features = false }
```

Core uses published BDK crates plus the explicitly named `zinc-esplora-client`
and `zinc-bdk-esplora` helpers. Consumers do not need a `[patch.crates-io]` table.
See [release preparation](RELEASING.md) for offline package validation.

## Quick Start (Native Rust)

```rust
use zinc_core::{AddressScheme, Network, WalletBuilder, ZincMnemonic};

fn main() -> Result<(), String> {
    // Example mnemonic for development/testing only.
    let mnemonic = ZincMnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .map_err(|e| e.to_string())?;
    let mut wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
        .with_scheme(AddressScheme::Unified)
        .build()?;

    let taproot = wallet.next_taproot_address()?;
    let payment = wallet.get_payment_address()?; // Unified: same taproot branch family

    println!("taproot: {taproot}");
    println!("payment: {payment}");
    Ok(())
}
```

### Ordinal Shield (PSBT Safety Analysis)

Inspect any untrusted PSBT before signing to detect inscription burns, rare-sat
losses, Runestone cenotaphs, dust outputs, and absurd fees:

```rust
use std::collections::HashMap;
use bitcoin::Psbt;
use zinc_core::ordinals::shield::{analyze_psbt_with_context, ShieldContext};
use zinc_core::Network;

fn inspect_psbt(psbt: &Psbt, known_inscriptions: &HashMap<(bitcoin::Txid, u32), Vec<(String, u64)>>) {
    let known_runes = HashMap::new();
    let known_rare_sats = HashMap::new();
    let mint_terms = HashMap::new();

    let ctx = ShieldContext {
        known_inscriptions,
        known_runes: &known_runes,
        known_rare_sats: &known_rare_sats,
        input_scope: None,
        network: Network::Bitcoin,
        mint_terms: &mint_terms,
        assets_verified: true,
    };

    if let Ok(analysis) = analyze_psbt_with_context(psbt, &ctx) {
        println!("warning_level={:?}, warnings={:?}", analysis.warning_level, analysis.warnings);
    }
}
```

## Address Model

- Canonical public naming uses `taproot*` fields and methods.
- In `Unified` mode, payment role resolves to the same taproot key/address family.
- In `Dual` mode, payment role uses a distinct SegWit payment branch.

## Constructor Model

- `WalletBuilder::from_mnemonic(network, &mnemonic)`
- `WalletBuilder::from_seed(network, seed64)`

## Example Programs

Run from the repository root:

```bash
cargo run -p zinc-core --example wallet_setup
cargo run -p zinc-core --example psbt_sign_audit
cargo run -p zinc-core --example message_proof_vectors
ESPLORA_URL=https://mempool.space/api \
  cargo run -p zinc-core --example sync_and_balance
cargo run -p zinc-core --features electrum-notifications --example notification_observer
```

- `wallet_setup.rs`: deterministic setup + account/address inspection
- `psbt_sign_audit.rs`: Ordinal Shield analysis over a sample PSBT
- `sync_and_balance.rs`: online sync flow and balance retrieval
- `notification_observer.rs`: native read-only Electrum TLS notification observer (`--features electrum-notifications`)
- `message_proof_vectors.rs`: BIP-322 simple/full message proof vectors
- `scan_derivation_evidence.rs`: multi-layout account derivation scan harness

## Specifications & Resources

| Document / Path | Description |
| --- | --- |
| [GENERIC_SIGNING.md](./GENERIC_SIGNING.md) | Sealed dApp PSBT review, asset-preservation rules, and signing authorization policy |
| [LISTING_AUTHORIZATION.md](./LISTING_AUTHORIZATION.md) | Exact-consideration sale and listing authorization contract |
| [MESSAGE_PROOFS.md](./MESSAGE_PROOFS.md) | BIP-322 simple, full, and offline Proof-of-Funds protocol specification |
| [CPFP.md](./CPFP.md) | Authenticated provenance and fee-bump contract for pending CPFP outputs |
| [`crates/zinc-core-wasm`](./crates/zinc-core-wasm/README.md) | Workspace-internal `wasm-bindgen` adapter and production export audit |
| [`test-vectors/`](./test-vectors) | Cross-shell device, review, and witness-invariant unconfirmed-ancestry test vectors |
| [`fuzz/`](./fuzz/README.md) | Standalone `cargo-fuzz` harnesses for PSBTs, BIP-322 proofs, vault decryption, and sign-intent envelopes |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and breaking-change notes |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local verification commands, security review expectations, and PR guidelines |
| [SECURITY.md](./SECURITY.md) | Supported release lines and private vulnerability reporting |
| [RELEASING.md](./RELEASING.md) | Clean-checkout packaging and publication checklist |

## WASM Integration Notes

WebAssembly bindings live in the separate workspace crate
[`crates/zinc-core-wasm`](./crates/zinc-core-wasm/README.md) (`publish = false`),
keeping `zinc-core` itself free of `wasm-bindgen`, `js-sys`, and `web-sys`.
Build the canonical JS/WASM bundle with:

```bash
wasm-pack build crates/zinc-core-wasm --target web --release \
  --out-dir ../../pkg --out-name zinc_core
```

WASM exports include:
- **Stateless helpers**: `validate_mnemonic`, `derive_address`, `generate_vault_key`,
  `encrypt_wallet_with_key`, `decrypt_wallet_with_key`, `encrypt_secret_with_key`,
  `decrypt_secret_with_key`
- **Stateful handles**: `ZincWasmWallet` (supports Mnemonic, Watch, and **Hardware** profiles)
- **Discovery**: `probeHardwareAccounts` for parallel account scanning
- **Hardware Signing**: `prepareExternalSignPsbt` and `verifyExternalSignedPsbt`
- **Capability-Enforced Hardware Signing**: `prepareExternalSigningRequest`
- **Analytics**: `analyzePsbt` for Ordinal Shield analysis
- **Logging**: `set_log_level`, `set_logging_enabled`, `get_log_level`

`init()` installs panic hooks only. Host applications should configure their own log subscriber/sink.

## External Signer Capabilities

Hardware adapters own provider/model/firmware/transport detection and produce an
`ExternalSignerCapabilitiesV2`. `zinc-core` does not contain vendor branches. It
derives `ExternalSigningRequirementsV2` from the exact prepared PSBT and requires
every input type, output type, sighash, signing-scope feature, and device limit to
match before returning a dispatchable request.

Capability sets start deny-all. Adapters add only features proven for the active
device. For example, a stock-firmware Trezor adapter can advertise Taproot
key-path inputs and standard address outputs while omitting
`ExternalSigningOutputTypeV1::Runestone`. An attempted Rune transfer then returns
a typed `output.runestone` rejection before USB/WebUSB device I/O; ordinary BTC
and inscription UTXO transfers remain eligible when their exact PSBT requirements
are supported.

Hosts should use the compatibility report for UI preflight and call
`prepare_external_signing_request` (or `prepareExternalSigningRequest` in WASM)
again at the trusted sign boundary. The existing `verify_external_signed_psbt`
check remains the post-device trust gate.

## Transaction Authorization

Signing and external-signer preparation share one fail-closed authorization
path. Any wallet input must have a complete classification from the current
chain-state generation; a later chain sync invalidates that classification.
The path rejects known inscription burns, Rune burns/cenotaphs, incomplete fee
or sat-flow data for wallet spends, and fees that cross the integer-only absurd
fee ceiling.

First-party ordinary Bitcoin and Rune sends carry an engine-issued intent from
construction to signing. `sign_bitcoin_transfer_psbt` and
`prepare_external_bitcoin_transfer_signing_request` revalidate the exact
recipient, amount, ordered inputs, wallet-owned change, and fee. Generic dapp
PSBTs remain supported, but they receive the same asset, freshness, sighash,
prevout, and fee policy without an intent-specific exception.

## Logging Model

- Default runtime level is `warn`
- Runtime levels accepted by WASM API: `off|error|warn|info|debug|trace`
- Identifier-rich diagnostics (for example tx/output identifiers) are intended for `debug`

## Security and Stability

- This is security-sensitive software. Review release notes before upgrading.
- Avoid logging secret material and mnemonic data.
- Mnemonics, vault keys, decrypted responses, and stateful wallet material use
  zeroizing owners where the Rust/WASM boundary permits it.
- Hosts must call `lock_private_material` (`lockPrivateMaterial` in WASM) before
  releasing an unlocked wallet; it scrubs the master key so later signing fails
  closed. Persistent BDK wallets remain watch-only even while unlocked; software
  signer containers exist only for the duration of an authorized signing call.
- Hardware-wallet constructors reject descriptors containing private keys, and
  sensitive wallet kinds use redacted `Debug` output.
- Reporting process: see [SECURITY.md](./SECURITY.md).
- Discovery APIs are hardened to avoid exposing raw master private keys.

## Development Checks

```bash
cargo fmt --all -- --check
cargo clippy -p zinc-core -p zinc-core-wasm --all-targets --all-features -- -D warnings
cargo test -p zinc-core --locked --all-features
cargo test -p zinc-core-wasm --locked --lib --all-features
cargo check -p zinc-core --locked --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc -p zinc-core --locked --no-deps --all-features
```

## License

Licensed under MIT. See [LICENSE](./LICENSE).
