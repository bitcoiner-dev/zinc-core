# zinc-core

## Generic transaction requests (unreleased)

`psbt_batch::PsbtBatchRequestV1` carries ordered, uniquely identified entries,
base64 PSBTs, exact per-entry options and optional descriptor key/path/address
constraints. `preflight_psbt_batch_plan` returns the actual selected keys,
paths, addresses, amounts, sighashes and review binding. Attach that binding
before `sign_psbt_batch`; a changed request or wallet state is refused. Every
entry is preflighted before key access. Ordinary descriptor-key signatures are strictly
ALL/DEFAULT; the separately verified script/package subset below has explicit
per-key rules. Foreign partial input records remain unchanged. These APIs return
signatures only and never submit a transaction or retry signing.

WASM exposes `preflightPsbtBatch`, `signPsbtBatch`, `getDappUtxos`,
`preparePurchaseReview`, `getPurchaseReview` and
`invalidateInteroperabilityReviews` with bounded JSON contracts.
Hardware public profiles have separate `prepareExternalPurchaseReview`,
`preflightExternalPsbtBatch`, `prepareExternalPsbtBatchSigningRequest` and
`verifyExternalPsbtBatchSigningPasses` boundaries. Hosts still own device
orchestration, grants and current-context checks across asynchronous work.
`dapp_cardinal_utxos` returns fresh confirmed cardinal candidates only. The
host must limit addresses to its current connected-origin grant, bind pagination
to that grant and revalidate context before releasing results. A read is not
spend approval or an output reservation; stale/unavailable states are errors.

Purchase declarations are untrusted until Core resolves hash-checked confirmed
prevouts and current inscription/coasset facts through the configured chain
and Ord sources. Sealed evidence is bound to the exact request and current
wallet/source generations. Incoming inscriptions and their full input postage
must stay in owned Ordinals outputs. The review distinguishes item, input-lot
and distinct-sat counts, output value and wallet contribution; seller/platform
allocation stays unknown. A verified purchase request is not proof of broadcast
or settlement. Hosts must show these facts and bind consent to the exact origin,
grant, profile, account, network, request and review state.

This slice supports software descriptor key spends, PSBT v0, transaction
versions 1/2 and confirmed foreign parents. It does not authorize seller partial
signing or hardware batch signing. The verified sale/offer/package path below
has its own narrower script and ancestry rules.

Ordinary generic software entries also accept transaction version 3 within
PSBT v0, using the same selected descriptor keys, ALL/DEFAULT signatures,
authenticated parents, classification and exact approval binding. Zero-fee
parents retain all input-value and asset checks. Version-3 declared purchases,
sales and device batches remain unqualified and are refused. This format support
does not establish TRUC package relay, collection-offer criteria, recovery control
or future settlement. An OP_RETURN payload does not confer output ownership.
See [generic foreign-input reviews](GENERIC_SIGNING.md#generic-foreign-input-reviews).

## Message proofs (unreleased)

`ZincWallet::sign_message_simple` accepts `SimpleMessageRequestV1`. The WASM
equivalent is `sign_message_proof`, taking the same exact JSON schema: version
`1`, scheme `bip322-simple`, encoding `utf8`, an active owned `address`, exact
`message`, and format `prefixed` or `bare-base64`. Messages are bounded to 4096
UTF-8 bytes, including empty messages; bytes are never trimmed or normalized.
The standard representation starts with `smp`; bare base64 must be explicitly
selected for older consumers. Legacy `sign_message` remains a separate API.

Only P2WPKH and BIP86 P2TR key-path proofs are supported here. Other scripts,
full proofs and proofs of funds are refused. Watch-only/hardware wallets gain
no local signing authority. Virtual transactions are constructed internally;
there is no caller PSBT, additional spending input/output or policy bypass.
This API never broadcasts or enumerates UTXOs. Hosts separately bind consent
to the exact origin, grant, profile, account, network, message and proof format,
and revalidate the context before returning a proof.

`message_signing::verify_simple` verifies that qualified subset. Official CC0
vectors and pinned provenance are in `assets/bip322/`. The synthetic
`message_proof_vectors` example emits public proofs for an independent verifier
without reading persisted wallets or adding recovery phrases.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/zinc-mark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/zinc-mark-light.svg">
    <img src="./assets/zinc-mark-light.svg" alt="Zinc" width="180">
  </picture>
</p>

`zinc-core` is a Rust wallet engine for Bitcoin + Ordinals use cases.

Key capabilities:
- **Hardware Signer Safety**: Vendor-neutral capability negotiation plus external signing and verification.
- **Watch-Only Identity**: Track and monitor any Taproot address without requiring private keys.
- **Parallel Account Probing**: High-performance battery-efficient probing of multiple account paths via WASM.
- **Deterministic Derivation**: Robust account/key derivation built on top of BDK.
- **Ordinal Shield Integration**: Integrated PSBT analysis for burn and movement risk detection.
- **Unified & Dual Schemes**: Flexible support for both unified taproot and distinct SegWit payment branches.

## Installation

Version 0.13.0 is an unreleased candidate. Until publication, build this workspace
from source; the registry dependency below describes the intended release.

```toml
[dependencies]
zinc-core = "0.13.0"
```

Core uses published BDK crates plus the explicitly named `zinc-esplora-client`
and `zinc-bdk-esplora` helpers. Consumers do not need a `[patch.crates-io]` table.
See [release preparation](RELEASING.md) for offline package validation.

## What You Get

- BIP-39 mnemonic generation and validation, with version-3 DEK-based
  wallet/secret encryption
- **Hardware Integration**: Support for Ledger and other hardware signatures via PSBT preparation and verification
- **Watch-Only Support**: Initialize wallets from public addresses for tracking-only functionality
- **Discovery Engine**: High-performance parallel probing for accounts across standard and legacy paths
- Taproot descriptor-based wallet construction with unified and dual-account address schemes
- Native sync with Esplora and Ordinals protection/analysis
- Typed surface for PSBT analysis and Ordinal Shield safeguards
- Extensible WASM exports for both stateless helpers and stateful wallet lifecycle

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

## Address Model

- Canonical public naming uses `taproot*` fields and methods.
- In `Unified` mode, payment role resolves to the same taproot key/address family.
- In `Dual` mode, payment role uses a distinct SegWit payment branch.

## Constructor Model

- `WalletBuilder::from_mnemonic(network, &mnemonic)`
- `WalletBuilder::from_seed(network, seed64)`

## Example Programs

Run from the workspace root (`wallet/zinc-core`):

```bash
cargo run -p zinc-core --example wallet_setup
cargo run -p zinc-core --example psbt_sign_audit
ESPLORA_URL=https://mempool.space/api \
  cargo run -p zinc-core --example sync_and_balance
```

- `wallet_setup.rs`: deterministic setup + account/address inspection
- `sync_and_balance.rs`: online sync flow and balance retrieval
- `psbt_sign_audit.rs`: Ordinal Shield analysis over a sample PSBT

## WASM Integration Notes

WASM exports include:
- **Stateless helpers**: `validate_mnemonic`, `derive_address`, `generate_vault_key`,
  `encrypt_wallet_with_key`, `decrypt_wallet_with_key`, `encrypt_secret_with_key`,
  `decrypt_secret_with_key`
- **Stateful handles**: `ZincWasmWallet` (supports Mnemonic, Watch, and **Hardware** profiles)
- **Discovery**: `probeHardwareAccounts` for ultra-fast parallel account scanning
- **Hardware Signing**: `prepareExternalSignPsbt` and `verifyExternalSignedPsbt`
- **Capability-Enforced Hardware Signing**: `prepareExternalSigningRequest`
- **Analytics**: `analyzePsbt` for integrated Ordinal Shield protection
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

Rust `capture_external_purchase_review`, `capture_external_sale_review` and
`preflight_external_psbt_batch_plan` additionally allow hardware public profiles
to obtain the same sealed marketplace facts and exact operation plans as software
profiles. These review APIs do not dispatch devices or enable hardware batches;
standard/purchase preparation and return verification are separate APIs described
in [qualified generic signing](GENERIC_SIGNING.md). Hosts must qualify their device
execution, grants and context checks. Sale/proof device producers remain unfinished.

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
cargo clippy -p zinc-core --all-targets --all-features -- -D warnings
cargo test -p zinc-core --locked
cargo doc -p zinc-core --no-deps
```

## License

Licensed under MIT. See [LICENSE](./LICENSE).

### Private fixed-consideration sale development

The unreleased sale request path builds on the bounded PSBT batch contract.
A `sale` declaration names every inscription in the spent lots, an exact owned
payout, the exact miner fee and a maximum cardinal contribution. Core obtains
complete, current root classification and confirmed/unspent prevouts from the
configured Esplora and Ord sources before retaining a non-deserializable authority proof.
The review binds the complete request and current wallet/account/chain state.
No caller label, supplied parent or key origin creates that authority.

The qualified Taproot script subset uses the existing Rust Miniscript parser and
satisfier: single CHECKSIG, mandatory key conjunctions, `multi_a` thresholds up
to eight distinct keys, and conjunctions with SHA256, CLTV or CSV conditions.
Only those reviewed AST forms are admitted; arbitrary branches, envelopes,
CODESEPARATOR, OP_SUCCESS and unqualified leaf versions remain refused. Explicit
operations select input, key, path, leaf, key form and sighash. Distinct leaf
operations may remain partially signed; multiple selected leaves cannot be
finalized ambiguously. An incomplete threshold is never called finalized.
Raw active-account keys and BIP86-tweaked keys are verified by bounded derivation;
only key families in the active signing layout are searched. Origins must match
when supplied. Missing origins search indices 0–19 of external/internal chains;
explicit valid active-account paths are bounded below index 1000. Fixed-index
profiles resolve only their selected index, using watch-only public descriptors. Sibling
accounts and identity branches are excluded. Signers do not fall back to a key
path, sign other leaves or expose private keys. Temporary signer keypairs are
erased on drop, subject to normal process/compiler memory-copy limitations.

Protected SINGLE, ALL|ANYONECANPAY and SINGLE|ANYONECANPAY operations are refused
as `signing.commitment_insufficient` unless a
recognized condition on the same input and leaf requires a distinct wallet key
using ALL/DEFAULT. Both operations must be explicitly selected and are released
together. Input-wide sighash metadata must be absent for mixed modes. A foreign
coordinator or an additional removable wallet input cannot supply that guarantee.
A fixed payout alone does not preserve postage in later completions.

Explicit package declarations support at most eight exact transactions and
four ancestor edges of depth, including multiple parents and expressly mutually
exclusive branches. Edges come from transaction bytes/outpoints, every ancestor
has a stable SegWit txid, and roots are authenticated confirmed/unspent outputs.
Core propagates complete asset offsets and preserves whole postage. Funding a
custom output requires every committed branch to be disclosed and owned by the
current account, including its internal key; opaque sibling hashes are refused.
Graph/signature validity never establishes relay or v3/TRUC policy acceptance.
Transaction versions 1/2 and PSBT v0 are the enabled subset; v3 remains refused.

Verified exact offer funding, acceptance, different-price counters and refund
reviews require the actual funding/payment/asset legs and an explicit recovery
transaction. A CLTV refund condition is checked separately from the observed-
height approval cutoff: released Bitcoin signatures do not expire. Offer asset
receipts must reach owned Ordinals outputs with full source postage. Future
completions are not authorized by a declared price, counter label or co-signer.
Only ALL/DEFAULT is enabled for offer operations in this slice.

Rune- or rare-sat-bearing roots still require additional asset authorization
and are refused. Hardware signing remains outside this capability. Signing
never broadcasts or proves listing, sale, refund, relay or settlement. Exact
bounds and compatibility limits are in [GENERIC_SIGNING.md](GENERIC_SIGNING.md).

This implementation is still undergoing native/WASM and application qualification.
No release or all-platform runtime qualification is implied by these APIs.
