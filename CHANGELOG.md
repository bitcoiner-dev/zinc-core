# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.17.5] - 2027-01-02

### Added
- Added strictly read-only PSBT inspection API (`review::inspect`: `ZincWallet::capture_psbt_inspection(&self)`, `PsbtInspectionCapture::resolve`, `PsbtInspectionCapture::resolve_local`, `ZincWallet::apply_psbt_inspection(&self)`, and `PsbtInspectionV1`):
  - Shares the exact authenticated Esplora/Ord foreign-input resolver, Shield asset-analysis engine, and foreign inscription postage-preservation checks with signing reviews (`review::generic` and `review::purchase`).
  - Works across all wallet modes (Seed, Watch xpub, WatchAddress, Hardware) and all PSBT states (unsigned, partially signed, and fully finalized).
  - Enforces compile-time separation (`&self` only): never mutates wallet state, `classified_outpoints`, or signing review bindings, and cannot authorize `sign_psbt` or `sign_psbt_batch`.
  - Fails closed on unverifiable evidence (`evidence_status: "unverified"` with explicit `unverified_reason`, `assets_verified: false`, `sat_flow_reliable: false`, suppressed fee/asset claims).

## [0.17.4] - 2027-01-01

### Added
- Added `unconfirmed_change` scoped, one-shot authorizations (`capture_unconfirmed_change_authorization`, `UnconfirmedChangeCapture::resolve`, `VerifiedUnconfirmedChangeAuthorization::revalidate`, `sign_psbt_with_unconfirmed_change`, and batch/generic-review counterparts) for spending proven-clean unconfirmed wallet change outputs (including change from unconfirmed Rune purchases) without promoting them into global `classified_outpoints` or ordinary coin selection.
- Added three explicit `UnconfirmedChangeWitnessPolicy` tiers (`Strict`, `ObservedSegwitV0`, `ObservedForeignWitness`) with exact `(txid, wtxid)` ancestor binding, child-PSBT + `SignOptions` binding, live pre-sign witness/unspent revalidation, FIFO sat-interval isolation, and full `AncestryEvidence::trace_runes` conservation checks.

## [0.17.3] - 2026-12-31

### Added
- Native software signers can verify up to 32 selected inscription carriers and fee inputs against an authenticated local checkpoint, Esplora and Ord. Verification covers only those outpoints. Signing still requires independent PSBT review.

## [0.17.2] - 2026-12-30

### Added
- Native Electrum clients can now reuse verified Ord output data and read ordered sat ranges after a complete wallet refresh. Reuse requires matching wallet, provider and chain evidence. Switching servers or encountering a reorg requires fresh verification.

## [0.17.1] - 2026-12-26

### Added
- Expose the ordered sat ranges from checkpoint-verified confirmed outputs to trusted native and WASM hosts. Reuse eligible ranges in memory without another Ord output request. The WASM worker can also read the material asset generation.

## [0.17.0] - 2026-12-23

### Changed
- Reuse confirmed output classifications after a complete chain refresh when the wallet, providers, outputs and chain checkpoints still match. Fetch only the changed outputs from Ord.
- Recheck previously held transactions by status when the stored transaction body and confirmation anchor remain valid.
- Adapt request pacing for the hosted Esplora service and skip optional probes that cannot fit their deadline. Preserve custom provider limits and overload cooldowns.
- Keep eligible idle checks available after confirmed Activity reads. Pending or changed history still requires reconciliation.

### Added
- Allow native clients to seal verified inscription and Rune details for reuse across sessions. Reopening still requires live output checks and a matching chain checkpoint.

## [0.16.8] - 2026-12-23

### Changed
- Batch hosted Esplora discovery in WASM `discoverImportPath`, `probeChangeActivity`, and `discoverRestorePathBatched` using multi-account 300-address group packing and binary search on active windows, eliminating 400-840 GET scan cliffs while preserving strict fail-closed error handling.
- Linearize multi-UTXO coin-control and companion transfer builders (`plan_salvage_tx`, `plan_consolidate_tx`, `plan_send_with_salvage_tx`, and inscription transfer input resolution) from `O(K * (T + U + I))` to `O(T + U + I + K)` via single-pass `OutPoint` and inscription indexes.

### Fixed
- Guard `validate_sat_ranges` and `classify_rare_sats` against OOM/DoS on giant late-epoch sat ranges (such as Epoch 32 ranges with subsidy 1 sat/block) by failing closed once rare-sat count exceeds `MAX_RARE_SAT_LOCATIONS_PER_OUTPUT` (10,000) before allocating location vectors, and make `OutputResponse::has_protected_assets` allocation-free.

## [0.16.7] - 2026-12-22

### Fixed
- Propagate backend and deadline errors from concurrent dual-role probes in WASM `discover_accounts` and `probe_change_activity` instead of swallowing a failed vault/role probe when the peer role returns activity.

## [0.16.6] - 2026-12-22

### Changed
- Core now uses `zinc-esplora-client` and `zinc-bdk-esplora` 0.1.2.
- Indexed `from_complete_read` transactions by txid (`O(U+T)` instead of `O(U*T)`), raised confirmed funding hint reuse from 512 to 16,384 (keeping the byte budget), and aborted `idle_refresh` probes immediately on tip change.
- Raised Esplora `/txs/outspends` batching from 8 to 50 txids per request, prefetched confirmed funding bodies via bounded `/scripthash/{h}/txs/chain` pages (16 MiB cap), and shared tip/block-height reads across dual-wallet roles (`SharedChainReads`) on native and WASM.
- Raised bulk Ord `POST /inscriptions` batch size from 32 to 100 and added a checkpoint-verified in-memory `InscriptionCache` for unchanged refreshes.
- Parallelized PSBT ancestry, purchase anchor, and sale root verification with operation-local block-hash deduplication and hosted `/txs/outspends` batching while preserving all signing, ancestor, and byte-budget invariants.
- Exposed bounded Argon2id key derivation (`derive_argon2id_key`) in `zinc-core-wasm` with zeroized key buffers.
- Batched hosted mainnet WASM `discover_accounts` lookups via `restore_group_has_activity` (with per-address fallback), removed the legacy 250 ms inter-batch sleep, and parallelized dual-role discovery probes.

## [0.16.5] - 2026-12-21

### Fixed
- Native and WASM Esplora sync now reject inconsistent script summaries and
  unspent outputs before replacing wallet balances or retiring inscriptions.
  A new tip alone cannot erase confirmed history while its funding block
  remains on the chain.
- Wallet sync rechecks script totals after a tip change and when a previously
  held outpoint disappears. These reads share a 200 ms delay per affected
  wallet role. Unchanged refreshes at the same tip need no extra requests.
  Split-phase hosts should use `prepare_esplora_requests` to include prior
  outpoints in the consistency checks.

## [0.16.4] - 2026-12-21

### Fixed
- Native and WASM Esplora sync now stage funding transactions directly in
  the BDK update. Large fan-out transactions no longer force the whole
  wallet to repeat funding reads and switch to individual spend checks.
  Every current output still requires fresh unspent evidence.
- Single-address Taproot watches now sync the imported output script on
  native and WASM. Older watch snapshots are discarded on open so the next
  sync can rebuild balances, transaction history and Ord ownership.

### Changed
- Core now uses `zinc-esplora-client` and `zinc-bdk-esplora` 0.1.1. Applications
  passing concrete Esplora client types to Core should update both helpers.
- Native and WASM wallet refreshes reuse verified rune etchings within the
  open wallet when BDK retains the checkpoint and Ord agrees on the tip hash.
  Holdings and inscription locations are still read on every scan. Reopening
  the wallet or changing providers requires fresh rune lookups. Cached rune
  metadata never establishes mint eligibility.
- Native and WASM sync can overlap independent outspend batches, historical
  block hash lookups and bulk inscription reads. Each group is limited to
  four concurrent requests. Standard native clients reuse HTTP connections.
- Ord reconciliation reuses validated rare sat summaries within a read.
  UTXO and dApp address views group inscriptions by output on each call.
- Native and WASM incremental Esplora syncs can reuse confirmed funding
  transactions from BDK after checking fresh confirmation and spend data.
  Split-phase hosts can opt in with `prepare_esplora_requests`.
- A successful Bitcoin refresh removes inscriptions on retired outputs
  immediately. Delayed display caches cannot replace verified holdings.
  Affected aggregate rune balances await a new Ord reconciliation.

## [0.16.3] - 2026-12-17

### Fixed
- Speed Up now verifies separate BTC change for eligible direct Rune
  batches. Core traces every input balance, checks the exact amount and
  destination of each delivery, and requires any remainder to return to the
  wallet. The child cannot spend Rune change or protected postage.

## [0.16.2] - 2026-12-16

### Fixed
- Speed Up can now use separate BTC change from eligible unconfirmed
  single-Rune transfers and full-postage inscription transfers. Core verifies
  the parent, the asset destinations and the proposed child transaction.
  It refuses change that overlaps protected postage or lacks sufficient
  evidence. Transfers without eligible BTC change remain unavailable.
- Rust callers can use `capture_rune_cpfp_anchor` and
  `capture_inscription_cpfp_anchor`. The internal WASM adapter accepts
  optional child PSBT and inscription arguments on `refreshCpfpAnchor`.
  See [CPFP.md](CPFP.md) for the supported layouts and proof requirements.

## [0.16.1] - 2026-12-13

### Added
- WASM: `prepareExternalRuneTransferSigningRequest` and
  `prepareExternalRuneBatchTransferSigningRequest` expose the existing
  intent-checked hardware preparation to browser hosts. Core checks the PSBT
  against the exact one-Rune or batch intent before it derives device
  requirements, as the native `prepare_external_rune_*_signing_request`
  methods already do.
- Rust: `create_external_rune_transfer` builds an unsigned single-Rune
  transaction and its intent for external signing, alongside the existing
  `create_external_rune_batch_transfer`.

### Fixed
- WASM: `createRuneTransfer` and `createRuneBatchTransfer` now use the
  external builders for hardware profiles. Hardware signing still requires
  device preparation and verification. Address-only profiles remain excluded.
- WASM: a single watched address can no longer switch to a different nonzero
  account. Existing profiles can reopen at their saved index and return to zero.
- Rune amounts wider than `u64` from an Ord server are now kept exactly. Ord
  sends `u128` rune quantities as bare JSON numbers, which `serde_json` rounded
  to floats (`2.1e+23`). The rune was then dropped, so Ord sync failed with
  `invalid_response` for any wallet holding such a balance (for example a
  divisibility-16 rune), the unchecked output paths lost it from balances and
  `outpoint_runes`, and `RuneInfo::terms_amount`/`terms_cap` held a float
  string. Core now preserves wide integers as decimal strings and rejects
  malformed numbers and unquoted numeric keys. `terms_amount` and `terms_cap`
  contain decimal digits or `None`.

## [0.16.0] - 2026-12-11

### Restore evidence
- `ZincWallet::peek_change_addresses` peeks the change (internal-keychain)
  addresses at an index for every owned branch.
- WASM: opt-in `probeChangeActivity(esploraUrl, depth, timeoutMs)` reports the
  first change index of hardened account 0 with history, or null. It uses the
  wallet's seed with its passphrase. A deadline or backend failure rejects; it
  is never reported as an empty change chain. Restore uses it to tell wallets
  that send change back to the paying address from ones that rotate addresses.

### BIP-39 passphrase
- `ZincMnemonic::to_seed_with_passphrase` derives the seed for an optional
  BIP-39 passphrase. The passphrase is used exactly as given (never trimmed),
  NFKD-normalized as BIP-39 requires, into zeroizing memory, and bounded by
  `MAX_BIP39_PASSPHRASE_BYTES` (1024). `validate_bip39_passphrase` checks it.
- `WalletBuilder::from_mnemonic_with_passphrase` builds the passphrase wallet.
  An empty passphrase builds exactly what `from_mnemonic` builds.
- Version-3 vaults can carry the passphrase with the phrase:
  `encrypt_wallet_secret_with_key` and `decrypt_wallet_secret_with_key`, which
  returns the new `WalletSecret`. A vault without a passphrase is byte-for-byte
  the same as before. A vault with one starts its plaintext with
  `zinc-wallet-secret-v1`, so earlier releases refuse it instead of opening the
  passphrase-less wallet.
- `decrypt_wallet_with_key` now fails closed on a vault that holds a
  passphrase, so no caller can rebuild that wallet from the phrase alone.
- WASM: `ZincWasmWallet` takes an optional trailing `passphrase` argument,
  keeps it with the phrase for account switching, discovery and restore
  lookups, and `new_encrypted_with_key` reads it from the vault. New bindings
  `encrypt_wallet_secret_with_key`, `decrypt_wallet_secret_with_key` (returns
  `passphrase` and `hasPassphrase`) and `validate_bip39_passphrase`.

### Ordinal Shield
- Each `new_inscriptions` entry now carries two optional fields, so a review
  can show delegates and reinscriptions accurately:
  - `delegate`: the inscription named by the envelope's delegate field
    (tag 11), as `<txid>i<index>`, decoded as `ord`'s
    `InscriptionId::from_value` decodes it. Omitted when absent or invalid.
  - `destination`: `{ vout, offset }` where `ord` puts the new inscription's
    sat. The envelope's pointer (tag 2) counts when it is below the total
    output value; otherwise the inscription takes the first sat of the input
    that reveals it. `vout: null` means the fee or an `OP_RETURN` output.
    Omitted when `sat_flow_reliable` is false. A new inscription whose
    destination equals an entry of `inscription_destinations` is a
    reinscription.
- The envelope parser keeps the first value of a repeated pointer or delegate
  field, as `ord` does.
- Breaking for Rust callers that build `NewInscription` with a struct
  literal: it has two more fields. The JSON contract only gains optional
  fields.

### Runes
- **Batch Rune transfer.** `create_rune_batch_transfer` builds one transaction
  that sends two or more Runes to one recipient. Each Rune goes to its own
  recipient output, named by its own edict. Amounts not sent, and any other Rune
  on the spent coins, return to a wallet-owned output. Coins that also hold an
  inscription or a protected rare sat are never spent, and Rune postage never
  funds the fee, as in the single-Rune transfer.
- `validate_rune_batch_transfer_psbt` and `sign_rune_batch_transfer_psbt` check
  the transaction against the returned `RuneBatchTransferIntent` before signing:
  every approved Rune must arrive alone and in the approved amount on its
  approved output, every other output must be the runestone or belong to the
  wallet, and nothing may be burned.
- Hardware wallets: `create_external_rune_batch_transfer` builds the same
  transaction for a wallet whose keys live on an external signer, and
  `prepare_external_rune_batch_transfer_signing_request` runs the same check
  before the PSBT may reach the device. A wallet that only watches one address
  is refused. The Companion protocol has no batch operation yet.
- A batch must fit a runestone script of at most
  `MAX_STANDARD_RUNESTONE_SCRIPT_BYTES` (83). A larger request is refused with
  the number that fits; `rune_batch_transfer_capacity` returns that number so a
  caller can split a selection.
- A batch larger than 100,000 vB, the default relay limit, is refused.
- `rune_sendable_balances` reports, per Rune, the total, the amount a transfer
  can move now, and the amounts held with inscriptions or with rare sats.
- WASM: `createRuneBatchTransfer`, `signRuneBatchTransferPsbt`,
  `runeBatchTransferCapacity` and `runeSendableBalances`.
- The single-Rune transfer and its validator are unchanged.

## [0.15.2] - 2026-12-10

### Ordinal Shield
- New inscriptions are now read from decoded script instructions with the
  envelope rules of `ord`, in the new private module `ordinals::envelope`.
  Parsing always terminates and is linear in the script length. What
  `new_inscriptions` reports changes where the old parser disagreed with `ord`:
  - Now reported: envelopes without a body, tags and values pushed with
    `OP_1NEGATE` or `OP_1` to `OP_16`, and pushes made with `OP_PUSHDATA4`.
  - No longer reported: header bytes inside a data push, an envelope with no
    `OP_ENDIF`, an envelope holding an opcode that is not a push, and any
    envelope in a script that does not decode.
- The `psbt_shield` fuzz target also runs its input as a Taproot leaf script,
  with and without an envelope header.

## [0.15.1] - 2026-12-09

### Dependency security
- The faster-hex 0.10.1 security floor is now optional and enabled by
  `sign-intent`, the only feature that reaches faster-hex (through nostr).
  Builds without `sign-intent` no longer compile faster-hex or heapless 0.8,
  which has unsoundness advisories (RUSTSEC-2026-0574 to 0582). With
  `sign-intent`, nostr 0.45 still requires faster-hex 0.10 and heapless 0.8;
  no nostr release uses the fixed faster-hex 2.

## [0.15.0] - 2026-12-09

### Breaking
- `ReviewBlockedCodeV1` gains the variant `CommitSpendsProtectedAsset`. The
  enum is exhaustive, so a downstream `match` on it needs the new arm.

### Generic signing interoperability
- Plan an approved inscription-reveal input as its own operation kind,
  `p2tr-inscription-reveal`, instead of `p2tr-script-path`. Hosts can accept a
  reveal without a sale while still refusing every other script path outside
  one. The plan validator accepts the kind only with sighash `DEFAULT` or
  `ALL`, the `raw` key form, a leaf hash, and one operation per input. Sale
  script paths keep `p2tr-script-path`.
- Add the review blocker `commit_spends_protected_asset`
  (`REVIEW_COMMIT_SPENDS_PROTECTED_ASSET`): a batch whose reveal spends a
  sibling commit funded by a wallet coin holding an inscription, runes or rare
  sats is refused with this code, from `batchRevealEntryIds` and batch
  planning alike, instead of a generic refusal of the reveal. Without current
  asset state the reveal is still left to backend review.
  A coin ordinals has not classified yet, such as unconfirmed change, is held
  as protected without being known to hold anything, so it never names this
  cause.
- Link a batch reveal to its commit, and a staged purchase to its prep
  transaction, by the txid the earlier entry will have once the wallet signs
  it. A nested SegWit (P2SH-P2WPKH) input's scriptSig carries its redeem
  script, so its signed txid differs from the unsigned one: reveals funded by
  a nested SegWit payment coin were refused, and a reveal spending the
  unsigned txid, which can never confirm, was vouched for. The redeem script
  comes from the wallet's own descriptor; a declared one that disagrees, a
  legacy input or a foreign P2SH input leaves the entry unlinked.
- A `fund-offer` entry's funding outpoint must now name the txid the funding
  transaction will have once the wallet signs it, not its unsigned txid. For
  taproot and native SegWit funding the two are the same and nothing changes.
  Offers funded by a nested SegWit coin are still refused: sale packages link
  entries by unsigned txid and refuse a parent whose txid signing changes
  (`sale.unstable_parent_txid`), so such an offer never reaches this check.

### Maintenance
- Move the lockfile to serde, serde_core and serde_derive 1.0.230; 1.0.229
  was yanked.

## [0.14.0] - 2026-12-08

### Architecture & Crate Organization
- **Verified rare-sat and rune delivery through unconfirmed/unpublished ancestors (#201):**
  Purchase and generic PSBT reviews now trace confirmed non-common sats
  (`uncommon`..`mythic`) and confirmed runes through unconfirmed/unpublished
  parent transactions using witness-independent sat-offset and topological
  pure-transfer runestone proofs (`AncestryEvidence::trace_runes`), bounded to
  128 rare sats / 128 distinct rune IDs / 256 edicts per ancestor / 1,024 DAG
  entries. Every unconfirmed ancestor is unconditionally inspected for
  runestones, failing closed on cenotaphs, etchings, mints, burns, and `u128`
  overflow; checkout delivery enforces non-dust `vault_wallet` destinations,
  explicit runestones for external splits, zero wallet-rune mixing, and exact
  `UnconfirmedDeliveryV1.runes` attribution.
- **Hardened rune signature authorizations:** Exact (`ALL`/`DEFAULT`)
  authorizations now admit co-located runes with pure-transfer runestones
  (still refusing cenotaphs, burns, etchings, mints, and any runestone on
  partial `ANYONECANPAY` authorizations), and two-step rune split-then-list
  batches are permitted when every rune-carrying output of the `ALL`/`DEFAULT`
  split parent lands in non-dust `vault_wallet` outputs with exact `u128`
  conservation.
- **PSBT interoperability for multi-inscription splits, exact V3 authorizations and staged batches:**
  - Generic PSBT review now allows splitting a multi-inscription foreign lot
    input across multiple non-dust `vault_wallet` outputs when every sat of the
    source lot interval is preserved with zero leakage to fees or other
    recipients.
  - Exact (`ALL`/`DEFAULT`) software signature authorizations now support V3
    (TRUC) transactions (keeping V3 partial `ANYONECANPAY` strictly refused) and
    verify unconfirmed plain-BTC counterparty funding parents supplied via
    `parent_evidence` through `AncestryEvidence::resolve` (refusing wallet
    roots, assets, cenotaphs, etchings, mints, or burns).
  - Multi-entry software batches (`prep` → `purchase` → `transfer`) now allow
    later entries to spend wallet-owned outputs of a verified plain
    confirmed-coin-prep sibling entry in the same batch (zero protected assets,
    no runestone, enforced at batch preflight and signing).
- **Workspace split (`crates/zinc-core-wasm`):** Moved all `wasm-bindgen`
  exports, `ZincWasmWallet`, browser/extension discovery helpers, and WASM
  integration tests into the workspace-internal `crates/zinc-core-wasm` crate
  (`publish = false`). Native `zinc-core` is now a pure-Rust `rlib` crate with
  zero `wasm-bindgen`, `js-sys`, `web-sys`, `serde-wasm-bindgen`, or
  `console_error_panic_hook` dependencies and `#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]`.
  Build WASM bundles with
  `wasm-pack build crates/zinc-core-wasm --target web --release --out-name zinc_core`.
- **Module decomposition & signer encapsulation:**
  - Replaced monolithic `src/builder.rs` with domain modules under `src/wallet/`
    (`builder`, `accounts`, `companion`, `sync`, `tx/{bitcoin,buyer_offer,coin_control,fees,intents,runes}`)
    and `src/signing/` (`psbt`, `external_ops`, `message_ops`). `pub use wallet as builder;`
    remains available for ergonomic migration.
  - Split `src/purchase.rs` into `src/review/{purchase,generic}` and extracted
    large inline test suites into sibling `tests.rs` files.
  - Isolated private-key custody behind `keys::signer::WalletSigner` (`src/keys/signer.rs`)
    so no other module can read `master_xprv` directly; `keys` and `vault`
    promote clean native names (`generate_wallet`, `validate_mnemonic`,
    `derive_address`, `generate_vault_key_hex`, `encrypt_wallet_with_key`,
    `decrypt_wallet_with_key`, `encrypt_secret_with_key`, `decrypt_secret_with_key`,
    `create_password_verifier`, `verify_password`) without `_internal` suffixes.
  - Decoupled `startup_diagnostics` via a pure-Rust `OnceLock` sink and broke
    the `idle_refresh` ↔ `electrum_notifications` circular dependency via
    `wallet_watch_scope::WatchScope`.
  - Unified UNIX timestamp acquisition via `web_time::SystemTime` and removed
    unused `log`, `tracing-wasm`, `web-sys`, and `tokio-tungstenite` dependencies.

### Cargo Features (Breaking for optional surfaces)
- Added granular Cargo features to `zinc-core` (default: `["network", "vault"]`):
  - `network` (default): async Esplora/Ord clients, mempool probes, and online
    review resolvers. Disabling default features yields an offline/air-gapped
    core with zero HTTP, TLS, or async runtime dependencies.
  - `vault` (default): version-3 AES-GCM / Argon2 encryption helpers.
  - `electrum-notifications` (opt-in): native read-only Electrum TLS (`ssl://`,
    local `tcp://`) and WebSocket (`wss://`, local `ws://`) notification observer
    (`rustls`, `tokio-rustls`, zero-dependency RFC 6455 client).
  - `sign-intent` (opt-in): Linked-Agents signed pairing and sign-intent
    protocol primitives (`nostr` NIP-44). Also opt-in in `crates/zinc-core-wasm`,
    keeping the canonical production WASM build free of `nostr` and Linked-Agents
    exports. `ZincWallet::get_pairing_secret_key_hex` remains available in core
    without requiring `sign-intent`.

### Removed (Breaking)
- Removed the unwired legacy decentralized Nostr listing and offer stack
  (`listing`, `listing_nostr`, `listing_relay`, `offer`, `offer_accept`,
  `offer_create`, `offer_nostr`, `offer_relay`, `tokio-tungstenite`, and the 6
  unused WASM listing exports: `createListing`, `prepareListingSaleSignature`,
  `signListingSalePsbt`, `signListingCoordinatorPsbt`, `finalizeListingSale`,
  `createListingPurchase`). These removed exports and opt-in `sign-intent`
  exports are enforced as absent in default production WASM builds by
  `scripts/audit-wasm-exports.mjs`.
- Preserved and streamlined the unsigned ord-compatible buyer-offer PSBT builder
  as `ZincWallet::build_buyer_offer_psbt(&BuyerOfferPsbtRequest) -> Result<OfferBuildResultV1, ZincError>`
  (under `wallet::tx::buyer_offer`).

### Documentation
- Use absolute image URLs for the README logo. crates.io rewrites only the
  `<img>` fallback of a `<picture>`, so the relative `<source>` paths showed a
  broken image on the 0.13.0 crate page.

## [0.13.0] - 2026-12-04

### Offers, CPFP and restore
- Add `build_offer_psbt` (and `ZincWallet::build_offer_psbt`), which builds the
  buyer offer transaction without signing it, so a host can review it and
  obtain approval before any signature exists. `create_offer` is unchanged and
  now builds through the same code.
- Resolve pending CPFP provenance inside Core with sealed context-bound proofs,
  bounded reads, authenticated roots and conservative witness/rune restrictions.
  Remove the host-authored clean-anchor range API; see `CPFP.md`.
- Make proof-model witness alternatives and mutation controls affect pass/fail.
- Add a separate restore-only `discoverRestorePathBatched` WASM export and
  `restore_batch` group lookup for reviewed hosted `mempool/electrs` backends.
  `discoverImportPath`, pacing and other chain reads are unchanged.

### Generic signing interoperability
- Sign inscription reveals in PSBT batches: one approved reveal leaf per input,
  using the reveal signer's existing approval, planned as a script-path
  operation and finalized. A reveal of a plain commit in the same batch is
  reviewed from the wallet's own classification; `batchRevealEntryIds` names
  those entries. Every other script path stays refused, and device batches,
  purchases and sales still refuse script paths.
- Return versioned Core-owned review facts and typed findings for exact batch
  entries; classify informational incoming postage from authenticated sat flow
  and actual commitments independently of warning text or site names.
  Expose specific bounded resolver blockers while retaining existing confirmed
  parent, authority, asset-preservation and final-signing requirements.
- Expose separate WASM hardware purchase review, batch planning, preparation and
  original-request return verification with bounded JSON transport and lock
  cancellation. Preserve Account defaults for existing hardware constructor calls
  and accept explicit fixed-index mode; record the actual Unified/Dual scheme.
  Shared public SDK vectors exercise the real compiled JavaScript exports. Host
  orchestration and advanced sale/proof device domains require separate work.
- Add Rust-only standard/purchase external batch preparation and original-request
  return verification. Preflight all entries before dispatch; preserve per-entry
  selection/finalization, canonical foreign records and sealed purchase amount
  proofs; refuse incomplete, reordered or invalid late returns without a partial
  callback result. Sale/proof device policies and host orchestration remain separate.
- Add explicit Rust-only purchase/sale capture and batch planning for hardware
  public profiles. Bind review authority to signer kind, network, derivation mode,
  logical index and all installed public descriptors. Preserve current-source,
  postage and exact-commitment checks and refuse hardware software-signing calls.
  These review APIs do not enable device signing or proofs for those operations.
- Give standard external signers exact per-policy ephemeral PSBT copies, including
  lossless fixed-transaction v2 encoding for the Ledger SDK. Verify complete
  device returns against original transaction fields and metadata, preserving
  canonical foreign records and existing signatures. Public dapp input stays v0.
- Bind standard external-signing preparation to exact script-matching key
  operations, purpose/network paths, selected inputs, sighashes and canonical
  PSBT/transaction hashes. Default device selection uses wallet ownership;
  foreign output origins do not establish device change. Preserve canonical
  foreign metadata and require separate qualification for other domains.
- Sign only selected owned inputs with ALL/DEFAULT, retaining foreign partial
  sighashes, signatures, witnesses and metadata. Scope finalization and external
  result verification to approved inputs; authenticate all input amounts.
- Add bounded versioned batches with per-entry input/key/path constraints,
  Core-derived signing plans, exact request/state review binding and full
  preflight before signing. No broadcast or partial result callback.
- Add current, confirmed cardinal candidate pages for explicitly supplied owned
  addresses. Hosts must enforce current connected-origin grants; these reads
  neither reserve an output nor approve spending it.
- Add sealed purchase evidence from configured Esplora and Ord sources, preserving
  incoming inscription identity, coassets and complete foreign-input postage.
  Expose exact item/lot/same-sat counts and mark payment roles unknown.
- The current subset is standard descriptor key spends, PSBT v0, transaction
  versions 1/2 and confirmed foreign parents. Generic scripts, unconfirmed
  packages, seller partial signing and hardware batches are outside this slice.

### Experimental
These APIs are public in 0.13.0 but are still being qualified across native,
WASM and application hosts; their contracts may change in a minor release.
- PSBT batch requests: `PsbtBatchRequestV1`, `preflight_psbt_batch_plan`,
  `sign_psbt_batch` and their WASM exports (described above).
- Add BIP-322 simple message proofs: `ZincWallet::sign_message_simple` and
  `message_signing::verify_simple`, with WASM `sign_message_proof`. Only P2WPKH
  and BIP86 P2TR key-path proofs are supported; official CC0 vectors are in
  `assets/bip322/`. The legacy `sign_message` API is unchanged.
- Add fixed-consideration sale and offer request reviews on the batch contract,
  bound to current classification and confirmed, unspent prevouts from the
  configured Esplora and Ord sources. Signing never broadcasts or proves
  settlement.

### Signing security
- Authenticate supplied previous transactions against their outpoints and declared
  outputs, including foreign, finalized and unselected inputs. Selected non-Taproot
  wallet signing now requires authenticated amounts for every transaction input,
  with the same policy used for external-signing preparation.
- Reject contradictory supplied proofs during wallet review while preserving
  witness-only multiparty requests when only Taproot wallet inputs are signed.

### Dependency security
- Require ctutils 0.4.4 or newer for the constant-time mask and 32-bit u128
  comparison fixes, including consumers with their own lockfiles.
- Require Tokio 1.53.3 or newer for its I/O-safety API correction. Existing
  transport behavior and wallet/vault formats remain unchanged.
- Raise the Rustls security floor to 0.23.46 for the October 14 advisories.
- Resolve patched Rustls, Quinn Proto and Faster-Hex versions.
- Enforce their minimum safe versions in dependency manifests as well as the
  repository lockfile, so downstream consumers cannot retain affected versions
  in their own lockfiles. The Quinn floor does not enable HTTP/3.
- Require BDK Wallet 3.2.1. Unconfirmed transactions that spend wallet-owned
  outputs are applied only when those inputs' signatures verify, so a chain
  source cannot forge a pending spend of the wallet's coins. It also brings
  BDK's signing fixes for PSBTs that mix Taproot and non-Taproot inputs and for
  foreign UTXO amounts. Core already signs with temporary signer containers;
  wallet-held keymaps, now deprecated, are only cleared on lock.
- Require Quinn Proto 0.11.19 and lock Quinn UDP 0.5.16, Url 2.5.9 and Rustix
  1.1.6 for current RustSec advisories; replace yanked Nostr and
  Pin-Project-Lite releases. Refresh the other locked dependencies to their
  latest compatible releases, including Rustls 0.23.48 and Tokio 1.54.1. Core
  keeps the Ring TLS provider, which Rustls 0.23.48 deprecates.
- Accept, with recorded reasons in `.cargo/audit.toml`, the advisories that
  cannot be fixed within the Rust 1.88 MSRV: unmaintained `chrono` (locked,
  never built) and the `heapless` 0.8 warnings from code that Faster-Hex 0.10
  compiles out when `alloc` is on.

### Packaging
- Replace workspace-only Esplora overrides with explicit `zinc-esplora-client`
  and `zinc-bdk-esplora` packages, both initially version 0.1.0. Consumers no
  longer need to reproduce hidden `[patch]` entries. These are Zinc-maintained
  forks with upstream notices retained, not official upstream releases.
- Both helpers are async-only. Upstream's blocking Esplora client, BDK's
  blocking `EsploraExt` and their Minreq HTTP backend are not included; Core
  never used them.
- Use published BDK Chain 0.23.4 and Core 0.6.4 for the reorg-eviction and full
  revealed-range scan fixes. The adapter derives from BDK Esplora 0.22.3.
- The helper packages are published before Core 0.13.0, which depends on their
  exact versions.

### Build checks
- Restore clean formatting and strict Clippy checks; keep native Tokio/mock-server
  test helpers out of the WASM test build. Wallet policy remains unchanged.

### Compatibility
- Direct consumers of Core's Esplora-typed APIs must use `zinc-esplora-client`
  instead of the upstream `esplora-client` package; their Rust types differ.
  Ordinary consumers of Core's wallet API need only the Core dependency.
- Hosts that build their own updates for `CurrentStateUpdate::from_complete_read`
  must include the prevouts of foreign inputs (`TxUpdate::txouts`). Otherwise a
  pending Taproot spend with foreign inputs, such as a purchase, cannot be
  verified and is not shown until it confirms. Core's Esplora reads already
  include them.

### Added
- Add `BackendFailureV1`, a versioned data-only schema for Esplora and Ord
  dependency, operation, category, status/code, and bounded retry-delay data.

### Changed
- Preserve typed Esplora and Ord failures across native and WASM boundaries
  without exposing response bodies, URLs, or upstream prose.
- Treat an exact duplicate transaction broadcast as success and reconcile an
  ambiguous Esplora result by its locally computed txid before returning an
  error; reconciliation never issues a second broadcast.
- Disable hidden Esplora HTTP retries, apply an explicit request timeout, and
  expose generation retirement so hosts can safely discard late WASM scans.
- Return versioned base-chain/Ord sync receipts for host-owned dependency health.

## [0.12.0] - 2026-08-08

### Security
- Keep every persistent BDK wallet watch-only, including while a seed profile is
  unlocked. Authorized signing operations now derive short-lived BDK signer
  containers from the master key, pass them explicitly to BDK, and drop them
  before returning; persisted changesets contain public descriptors only.
- Locking a seed wallet erases the master Xpriv and invalidates signing without
  relying on mutation of retained BDK signer maps. Even a BDK signer handle
  captured before lock is empty and cannot retain signing capability.
- External-sign preparation now enriches PSBT descriptor metadata with an
  explicitly empty signer set, so preparation cannot accidentally add a
  software signature.

### Changed
- **Breaking:** upgrade BDK Wallet from 2.4 to 3.1 and migrate software signing
  to `Wallet::sign_with_signers`. Seed descriptors exposed to the live wallet,
  persistence, and sync layers are public-only.
- Remove `Clone` from master-key-owning wallet and discovery types and erase the
  master Xpriv when its owning `WalletKind` is dropped.
- Prepare the crate as version 0.12.0. The MSRV remains Rust 1.88: BDK Wallet
  3.1 requires Rust 1.85, while Zinc's already-maintained dependency graph still
  determines the higher floor.

## [0.11.0] - 2026-08-08

### Added
- Weekly and change-triggered dependency policy checks with `cargo-deny`, plus
  grouped weekly Dependabot updates and CI enforcement for formatting, Clippy,
  and the declared minimum Rust version.

### Security
- Refresh the compatible dependency graph to remove all currently reported
  RustSec vulnerabilities, including fixes in `quinn-proto`, `rustls-webpki`,
  `rand`, and `time`.
- Upgrade AES-GCM from 0.10 to 0.11 with its zeroization support enabled, while
  keeping nonce generation on zinc-core's existing browser-compatible entropy
  boundary.
- Upgrade Nostr from 0.44 to 0.45, replacing its unmaintained `instant` timing
  dependency. NIP-44 encryption continues to source browser-compatible nonce
  entropy through zinc-core's audited `getrandom` boundary.

### Changed
- **Breaking:** raise the minimum supported Rust version from 1.80 to 1.88 so
  the dependency graph can use maintained, advisory-free releases.
- Update compatible releases across the BDK, Bitcoin, Tokio, Reqwest,
  wasm-bindgen, and supporting dependency families; BDK Wallet moves from 2.3
  to 2.4 and Bitcoin from 0.32.8 to 0.32.102.
- Upgrade Tokio-Tungstenite from 0.24 to 0.30 for current WebSocket protocol,
  validation, memory-layout, and I/O behavior.

## [0.10.0] - 2026-08-08

### Added
- Versioned, vendor-neutral external-signer capability negotiation. Zinc now
  derives input, output, sighash, signing-scope, and device-limit requirements
  from the exact prepared PSBT and compares them with adapter-supplied effective
  capabilities.
- Typed compatibility reports and rejection codes for native and WASM hosts,
  including stable capability keys such as `output.runestone`.
- `prepare_external_signing_request` / `prepareExternalSigningRequest`, which
  combines the existing PSBT safety preparation with mandatory capability
  enforcement before a transaction can be dispatched to a device.

### Security
- Runestone outputs are detected from their exact `OP_RETURN OP_13` script
  prefix and kept distinct from ordinary push-data `OP_RETURN` outputs. A signer
  must explicitly advertise Runestone representation support; otherwise the
  request is rejected before device I/O.
- Hardware-wallet construction rejects descriptors containing extended or WIF
  private keys, and sensitive wallet kinds use redacted `Debug` implementations.
- Mnemonics, vault keys, decrypted responses, and stateful wallet material use
  zeroizing owners where their Rust/WASM representations permit it. Explicit
  wallet lock now scrubs the master private key and consumes live BDK signer
  handles so the locked object cannot continue signing.
- Vault-key parsing no longer creates ordinary intermediate decoded buffers, and
  the retained version-3 encryption/decryption paths keep plaintext and key
  owners zeroizing through parsing and serialization boundaries.

### Changed
- **Breaking:** remove the deprecated positional Rust/WASM `create_psbt` APIs;
  hosts must use the typed `createPsbt(request)` contract.
- **Breaking:** remove the retired `vault` / `vaultPublicKey` address aliases and
  `vaultAddress` / `vaultPublicKey` account-input aliases.
- **Breaking:** stop emitting and accepting the non-standard Nostr `expires` tag;
  offer and listing events use NIP-40 `expiration` exclusively.
- **Breaking:** remove password-derived v1/v2 vault encryption and decryption,
  including the `encrypt_wallet`, `decrypt_wallet`, `encrypt_secret`,
  `decrypt_secret`, and `ZincWasmWallet.new_encrypted` WASM interfaces. Persisted
  secret material must use a random version-3 DEK held by platform secure storage.
- Add version-3 generic-secret encryption and direct encrypted-wallet construction
  through `encrypt_secret_with_key`, `decrypt_secret_with_key`, and
  `ZincWasmWallet.new_encrypted_with_key`.
- Remove the crates.io public-API SemVer compatibility gate while Zinc remains
  pre-release and has no external consumers.

## [0.9.0] - 2026-08-03

### Security
- **Breaking:** remove the `generate_wallet` WebAssembly export. Wallet shells must
  use their dedicated, auditable seed-generation boundary instead of asking the
  broad wallet engine to generate a mnemonic.
- **Breaking:** remove the unused native `sign_bip322_simple_hex` helper and its
  `bip322` dependency. BIP-322 signing should be introduced through an explicit
  wallet-signer boundary when a supported application flow requires it.

## [0.8.0] - 2026-07-23

### Added
- **Breaking:** fractional fee rates — `f64` sat/vB end-to-end (transport,
  planners, analysis, wasm surface) with kwu-precision fee math, so sub-1 sat/vB
  regimes are representable exactly. Integer-only call sites must switch to
  floats; serialized shapes accept both.
- Version-3 hardware-keystore vault format: the seed is encrypted under a random
  256-bit data-encryption key used directly as the AES-256-GCM key — no
  password derivation — so the DEK can live in the platform hardware keystore
  (Secure Enclave / Android Keystore) and a leaked vault blob cannot be
  brute-forced offline. New wasm seam: `generate_vault_key`,
  `encrypt_wallet_with_key`, `decrypt_wallet_with_key`. v1/v2 vaults remain
  readable; v3 and v1/v2 refuse to decrypt each other's blobs.
- Golden-file PSBT determinism tests for the deterministic planners, and
  BIP-32/39/86 known-answer vectors with a taproot differential check pinning
  key derivation to the published specs.

### Changed
- **Breaking:** shield analysis surfaces `ordinals_verified` as
  `assets_verified` (it now covers runes as well as inscriptions).
- **Breaking:** `prepare_offer_acceptance` takes the accepting wallet's expected
  payout scriptPubKey (see Security).
- `layout::BranchSpec` drops its redundant `purpose` field; rune edict/output
  amount handling reworked.

### Security
- Taproot script-path signing binds every leaf to the prevout being spent: the
  control block must commit to the prevout's taproot output key. Previously
  `sign_inscription_script_paths` signed every `tap_scripts` leaf without
  checking the control block — a blind script-path signing oracle reachable
  through a dapp's `signPsbt`. Regression-tested (mutation-verified).
- Shield analysis accumulates ordinal sat offsets across **all** inputs, not
  just the scoped ones, so a partial-sign (`signInputs: [n]`) analysis can no
  longer report a burned inscription as safe. Regression-tested
  (mutation-verified).
- Declared prevouts are verified instead of blanket-trusted: a PSBT
  `witness_utxo`/`non_witness_utxo` that contradicts our own chain data is
  refused, non-taproot inputs require full prevout proof (legacy sighash does
  not commit to amounts — fee-inflation defense), and
  `trust_witness_utxo` is computed per PSBT instead of hardcoded on.
- Offer flow: `create_offer` routes the seller payout to the seller instead of
  back to the buyer (the previous rule was exactly inverted), and offer
  acceptance binds the payout output to the accepting wallet's own script so a
  hostile offer cannot redirect it.
- The Nostr pairing identity now derives from a non-spending branch
  (`m/86'/coin'/account'/2/0`) instead of the primary spending key, so an
  observer of pairing traffic can no longer derive the wallet's funded address
  and read its balance/history. The secret is `Zeroizing` on drop.
  **Migration:** previously-paired agents hold the old identity and must
  re-pair.

## [0.7.0] - 2026-07-23

### Added
- Runes protocol support for the Ordinal Shield: runestone/cenotaph decoding via
  the canonical `ordinals` crate and rune allocation simulation matching ord's
  `RuneUpdater` semantics (`ordinals::runes` module).
- `analyze_psbt_with_context` + `ShieldContext`/`KnownRunes`: rune-aware PSBT
  analysis with per-input/per-output `RuneAmount` annotations, a `RuneActions`
  summary (etch/mint/edicts/cenotaph/burns), warning escalation (rune burns and
  cenotaphs are `Danger`), fee-rate estimation (`fee_rate_sat_vb`), and dust
  flags. The placeholder rune id `"0:0"` denotes the rune being etched by the
  analyzed transaction.
- `OrdClient::get_rune_info` (`/rune/<id-or-name>`) and per-outpoint rune
  holdings on `ResolvedAssets` (`outpoint_runes`, `rune_infos`), joined
  name→ID at sync time and failing closed when a rune id cannot be resolved.
- Wallet: `apply_outpoint_rune_holdings`, `rune_info`/`cache_rune_infos`,
  `UtxoItem.runes`; `analyze_psbt` now runs with full rune context and applies
  descriptor-true `is_mine`/`is_change` plus rune display metadata.
- WASM: `resolveRuneInfo(ordUrl, ids)` returning `{ resolved, failed }`;
  `syncOrdinals` threads rune holdings through.
- `RuneBalance` gains an optional canonical `id`.
- Derivation-layout module (`layout::BranchSpec`,
  `WalletBuilder::with_layout`) so wallet shells can describe account-discovery
  layouts explicitly.
- `enrich_psbt_key_origins` on the builder: key-origin metadata for external
  (hardware) signers.
- Safe, ord-compatible rune transfer planning.
- `chain_tip_height` and `mark_ordinals_unverified` accessors.

### Changed
- **Breaking (struct literals):** `AnalysisResult`, `InputInfo`, `OutputInfo`,
  `RuneBalance`, `ResolvedAssets`, and `UtxoItem` gained fields; struct-literal
  construction must be updated. Serialized wire shapes remain backward
  compatible (new fields are optional/defaulted).
- MSRV raised from 1.77 to 1.80 (required by the `ordinals` dependency).

### Fixed
- Sync: primary-address script pubkeys are always revealed at wallet
  construction/reset, so incremental syncs discover funds and inscriptions sent
  to the primary address; per-network changeset scoping prevents cross-network
  cache wipes; verified-empty guards stop transient ord outages from
  unverifying held assets.
- `plan_consolidate_tx` engages the ordinals safety lock.
- Repaired pre-existing wasm-test breakage.

## [0.6.0] - 2026-07-06

### Added
- Address-level dApp role candidates for Sparrow / `ord` wallet profiles, including
  clean BTC sats, protected asset counts, inscription ids, derivation details, and
  core-owned payment/ordinals eligibility.
- WASM APIs `getDappAddressCandidates` and `confirmDappAddressSelection` for safe
  dApp connect flows that bind explicit BTC and collectibles addresses.

### Changed
- Extended wallet address scanning/classification so Sparrow / `ord` profiles can
  distinguish clean spendable BTC, inscription-only taproot addresses, empty taproot
  addresses, and mixed unsafe addresses.

## [0.5.0] - 2026-06-28

### Added
- CPFP anchor output support for listing purchases.
- `next_unused_taproot_address` for Sparrow / `ord` receive workflows.

### Changed
- **Breaking:** `ZincWallet::prepare_requests` now takes a `force_full: bool` argument.
- **Breaking:** `FinalizeListingPurchaseRequest` gains an `anchor_output` field and
  `FinalizeListingPurchaseResultV1` gains an `anchor_output_index` field; struct-literal
  construction of these types must be updated.

### Fixed
- **Security:** hardened BIP-32 child-key derivation so out-of-range derivation indices
  return an error instead of panicking and aborting the WASM runtime; added safe handling
  of taproot signature parsing and Ordinal-Shield output-index conversion.
- Corrected multi-inscription salvage sat-tracking.

### Performance
- Replaced the hand-rolled hex encoder with `hex::encode`; pre-sized inscription lookup maps.

## [0.3.0] - 2026-04-17

### Added
- Ledger Hardware Wallet integration including `prepareExternalSignPsbt` and `verifyExternalSignedPsbt` WASM APIs.
- Watch-only address support via `new_watch_address`, enabling monitoring of any Taproot address without private keys.
- High-performance parallel account probing WASM API (`probeHardwareAccounts`) for rapid hardware wallet discovery.
- Support for "Dual" address schemes and comprehensive legacy path discovery.

### Fixed
- Resolved hardware wallet hydration and descriptor parsing inconsistencies.
- Fixed dual payment signing descriptors for Segwit applications.
- Eliminated various compilation warnings related to dead code and unnecessary mutability.
- Gated architecture-specific test imports to resolve unused import warnings.

### Changed
- Unified internal wallet material handling across Seed, Watch, and Hardware profiles.
- Upgraded core BDK dependencies to improve PSBT enrichment and derivation handling.

## [0.2.0] - 2026-04-07

### Added
- High-integrity Sign-Intent system for hardened wallet pairing and signing transport.
- Initial Runes protocol support including read operations and parser updates.
- Enhanced WASM bindings including `discoverImportPath` and granular derivation controls.

### Fixed
- Resolved Ordinal Shield panic risks and enforced stricter "main-address" scan policies.

### Changed
- Refined core APIs to support explicit derivation mode and payment address type controls.


## [0.1.2] - 2026-03-27

### Fixed
- Improved deep account discovery reliability by scanning receive addresses beyond index 0, reducing false negatives during wallet restore.

### Changed
- `discoverAccounts` now accepts optional `address_scan_depth` and `timeout_ms` controls with safe defaults.
- Added batched receive-scan coverage tests for account discovery behavior.

## [0.1.1] - 2026-03-26

### Changed
- Bumped crate version to `0.1.1` for release alignment.

## [0.1.0] - 2026-03-16

### Added
- Initial public release of `zinc-core`.
- Explicit-network constructors:
  - `WalletBuilder::from_seed(network, seed64)`
  - `WalletBuilder::from_mnemonic(network, mnemonic)`
- Typed core request/error surface for PSBT construction:
  - `CreatePsbtRequest`
  - `ZincWallet::create_psbt_tx(&CreatePsbtRequest) -> Result<Psbt, ZincError>`
- Discovery-context APIs that avoid exposing raw master private keys.
- Public open-source documentation and policy files.

### Changed
- Canonical public naming uses `taproot*` across public Rust and WASM surfaces.
- Unified mode payment role maps to the same taproot address/public-key family (not unsupported).
- WASM payloads are canonicalized to `taproot*` fields.
- Wallet internals were narrowed to reduce external mutation surface.
- Wallet discovery APIs hardened to avoid raw `Xpriv` exposure.
- Crate metadata and package include/exclude lists updated for `crates.io` readiness.
