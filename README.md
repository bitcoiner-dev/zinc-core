<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat-light.svg">
    <img src="https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/main/assets/zinc-mark-flat-light.svg" alt="Zinc" width="120">
  </picture>
</p>

<h1 align="center">zinc-core</h1>

<p align="center">
  An open-source Rust wallet engine for Bitcoin, Ordinals and Runes.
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

Zinc Core powers [Zinc Wallet](https://zincwallet.app/download/) on **iOS** (iPhone
and iPad), **Android**, **macOS**, **Windows**, **Linux** and **Chrome**.
Features and hardware support vary by platform.

The engine is [MIT-licensed](./LICENSE). Developers can use it from Rust or
build the [WebAssembly bindings](#wasm-integration-notes) for a browser wallet.
The [Zinc Wallet](https://zincwallet.app/) apps are currently closed source.
We plan to open the app code after further security testing, including checks
that the transaction a user reviews matches the one sent to Core for signing.

## Building for Ordinals and Runes

A Bitcoin transaction can pay the right amount of BTC and still send an
inscription to the wrong output or burn Runes. Zinc Core helps wallet
developers show users where their assets will go before they sign.

- **Ordinals.** [Ordinal Shield](#ordinal-shield-psbt-safety-analysis) traces
  inscribed sats through a partially signed Bitcoin transaction (PSBT). It
  identifies the destination output and flags detected losses to mining fees.
- **Runes.** Core simulates how a runestone distributes balances across
  outputs. It shows how many units each output would receive and flags
  potential burns, including those caused by malformed runestones (cenotaphs).
- **Fee bumps.** For [supported inscription and Rune transfers](./CPFP.md),
  Core checks whether a wallet can spend separate BTC change to raise the fee
  without spending the inscription's postage or Rune change.

The [Ordinals tests](./tests/ordinals_shield.rs) and
[Rune tests](./tests/ordinals_runes.rs) include examples you can reuse,
from placing a new inscription to reviewing an input that carries both an
inscription and Runes. When asset data is incomplete, an empty list of
movements does not mean an input is safe to spend.

## Community

Join the [Zinc Discord](https://discord.gg/eQTz7fbHt2) to discuss wallet
integrations and share feedback. Follow
[@ZincWalletApp on X](https://x.com/ZincWalletApp) for releases and demos.

For unexpected behaviour, [contribute a synthetic test case](./CONTRIBUTING.md)
that other developers can run. [Report security issues privately](./SECURITY.md).
Keep recovery phrases, private keys and real wallet data out of reports.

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
- **Rune transfers**: Send one or several Runes to one recipient. Each Rune in
  a batch gets its own output. Use decimal strings for raw quantities so large
  balances retain their precision across the JavaScript boundary.
- **External signers**: vendor-neutral capability negotiation, plus preparation and
  verification of hardware signing requests.
- **WASM**: stateless helpers and a stateful wallet handle for browser and
  extension hosts.

### Incremental Esplora sync (unreleased)

`ZincWallet::sync` and the WASM wallet use BDK's local transaction graph
automatically. Native hosts that release the wallet lock during network I/O
can call `prepare_esplora_requests(force_full)`, then pass each role and
`&requests.active_scripts` to `current_state::fetch_esplora_with_known_activity`
or `fetch_esplora_with_policy`. Keep the account and generation checks, apply
both roles together with `apply_current_state`, then reconcile Ord against
the resulting `ord_chain_context`. Electrum continues to use `prepare_requests`.

Each read checks current outputs and spends. A previously current transaction
can supply its body only if all input prevouts are available and the fresh
confirmation height, block hash and time match a unique local chain anchor.
Full scans, pending transactions, coinbase transactions and changed confirmations
use network bodies. Local bodies count toward the same snapshot limits as remote
ones. Over capacity, Core uses the ordinary BDK transport. No wallet-wide or
cross-account cache is added.

Treat failed syncs as errors. A retained balance is the last known value.
Use the existing chain and Ord freshness checks before publishing verified
holdings or spending. Removed inscriptions disappear on Bitcoin refresh.
Rune totals affected by removal are withheld pending Ord reconciliation.

### Session-only sat ranges

After a complete Esplora and Ord reconciliation, a trusted host may read
`ZincWallet::verified_sat_ranges(ord_url, esplora_url)` or the WASM worker method
`verifiedSatRanges(ordUrl, esploraUrl)`. The result is a JSON array of confirmed
`{outpoint, ranges}` records in which each range has an inclusive start and
exclusive end. Preserve the order inside each output to calculate sat offsets.
Unconfirmed outputs remain unclassified and protected.

The wallet requires the current account and providers, matching chain
checkpoint, explicit unspent status, canonical addresses and disjoint ranges.
If any evidence is missing, stale or over the in-memory limit, the method
returns `None` in Rust or `undefined` in JavaScript. Obtain fresh evidence
through a verified read or keep affected coins unavailable. Treat raw ranges
as sensitive. Keep them inside the trusted host, out of application views,
logs and storage. Never use a cached response to authorize a spend.

WASM callers can pair `assetDataGeneration()` with `chainStateGeneration()` to
detect changes to the material asset and chain projections while awaiting a
read. Check account, wallet lifetime, sync status and provider as well.

## Installation

```toml
[dependencies]
zinc-core = "0.17.0"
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
zinc-core = { version = "0.17.0", default-features = false }
```

Core uses published BDK crates plus the explicitly named `zinc-esplora-client`
and `zinc-bdk-esplora` helpers. Consumers do not need a `[patch.crates-io]` table.
See [release preparation](RELEASING.md) for package verification.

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

Use the wallet's current asset information when reviewing a base64 PSBT.
The wallet checks supplied previous outputs and reports the analysis as JSON.

```rust
use zinc_core::ZincWallet;

pub fn inspect_psbt(wallet: &ZincWallet, psbt_base64: &str) -> Result<String, String> {
    wallet.analyze_psbt(psbt_base64)
}
```

Surface analysis errors and warnings to the user. If `assets_verified` is
false, an empty list of detected movements cannot establish that the inputs
are free of assets. Analysis alone does not authorize signing.

If you build a lower-level `ShieldContext` yourself, keep `assets_verified`
false for empty, stale, or unconfirmed caches. Only a completed, current
asset resolution can support a verified result.

## Address Model

- Canonical public naming uses `taproot*` fields and methods.
- In `Unified` mode, payment role resolves to the same taproot key/address family.
- In `Dual` mode, payment role uses a distinct SegWit payment branch.

## Constructor Model

- `WalletBuilder::from_mnemonic(network, &mnemonic)`
- `WalletBuilder::from_mnemonic_with_passphrase(network, &mnemonic, passphrase)`
- `WalletBuilder::from_seed(network, seed64)`

Preserve the passphrase exactly, including whitespace. For passphrase wallets
use `encrypt_wallet_secret_with_key` and `decrypt_wallet_secret_with_key`
to store and recover both parts of the wallet secret. The phrase-only
decryptor rejects passphrase vaults.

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
| [`crates/zinc-core-wasm`](https://github.com/bitcoiner-dev/zinc-core/blob/main/crates/zinc-core-wasm/README.md) | Workspace-internal `wasm-bindgen` adapter and production export audit |
| [`test-vectors/`](./test-vectors) | Cross-shell device, review, and witness-invariant unconfirmed-ancestry test vectors |
| [`fuzz/`](https://github.com/bitcoiner-dev/zinc-core/blob/main/fuzz/README.md) | Standalone `cargo-fuzz` harnesses for PSBTs, BIP-322 proofs, vault decryption, and sign-intent envelopes |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and breaking-change notes |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local verification commands, security review expectations, and PR guidelines |
| [SECURITY.md](./SECURITY.md) | Supported release lines and private vulnerability reporting |
| [RELEASING.md](./RELEASING.md) | Clean-checkout packaging and publication checklist |

## WASM Integration Notes

WebAssembly bindings live in the separate workspace crate
[`crates/zinc-core-wasm`](https://github.com/bitcoiner-dev/zinc-core/blob/main/crates/zinc-core-wasm/README.md) (`publish = false`),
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
- **Rune signing preparation**: `prepareExternalRuneTransferSigningRequest`
  and `prepareExternalRuneBatchTransferSigningRequest` check the PSBT against
  its single or batch transfer intent before deriving device requirements.
- **Analytics**: `analyzePsbt` for Ordinal Shield analysis
- **Logging**: `set_log_level`, `set_logging_enabled`, `get_log_level`

Initialization installs a panic hook and a startup diagnostics bridge. The
bridge emits only when the host supplies a `__zincStartupDiagnostic` callback.

## External Signer Capabilities

Hardware adapters own provider/model/firmware/transport detection and produce an
`ExternalSignerCapabilitiesV2`. `zinc-core` does not contain vendor branches. It
derives `ExternalSigningRequirementsV2` from the exact prepared PSBT and requires
every input type, output type, sighash, signing-scope feature, and device limit to
match before returning a dispatchable request.

Capability sets start deny-all. Adapters add only features proven for the active
device. For example, a stock-firmware Trezor adapter can advertise Taproot
key-path inputs and standard address outputs while omitting
`ExternalSigningOutputTypeV1::Runestone`. A transaction containing a runestone then returns
a typed `output.runestone` rejection before USB/WebUSB device I/O. Ordinary BTC
and inscription UTXO transfers remain eligible when their exact PSBT requirements
are supported.

Use the compatibility report for UI preflight. At the signing boundary,
repeat preparation for the exact PSBT and the active device. For generic
requests use `prepare_external_signing_request` (`prepareExternalSigningRequest`
in WASM). For Rune transfers use the matching Rune preparation method and
the original engine-issued intent. Verify the device response with
`verify_external_signed_psbt` (`verifyExternalSignedPsbt` in WASM).

### Building Rune transfers with hardware profiles

Pass raw Rune quantities as decimal strings. In WASM, use the same builders
for software and hardware profiles. The hardware path uses these Rust methods.

| WASM builder | Native external builder | WASM preparation |
| --- | --- | --- |
| `createRuneTransfer` | `create_external_rune_transfer` | `prepareExternalRuneTransferSigningRequest` |
| `createRuneBatchTransfer` | `create_external_rune_batch_transfer` | `prepareExternalRuneBatchTransferSigningRequest` |

Both builders require current, verified asset data. Keep the returned PSBT
and intent together. Hardware profiles cannot sign locally, and single-address
watch profiles cannot use these builders. A batch always needs runestone
support. A single transfer can omit the runestone when no Rune change is due.

## Transaction Authorization

Signing and external-signer preparation share one fail-closed authorization
path. Any wallet input must have a complete classification from the current
chain-state generation; a change to the spend state invalidates
that classification.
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
