# Qualified generic signing (unreleased)

Core owns authority, classification and verified action facts. Site labels,
parents, keys, origins and offer terms are declarations to check. Hosts bind
approval to the exact request, Core plan, origin/account/network/session and
current configured sources, and revalidate before releasing signatures.

## Transaction-scoped input verification

With the `network` feature, call `ZincWallet::verify_transaction_scope` on
a **disposable software wallet** restored from an authenticated checkpoint
for the owning account. Keep the active wallet separate. Discard the
disposable wallet after the action, including on cancellation or failure.
The call invalidates prior reviews and asset verification. Failure or expiry
does not restore account-wide access to this signer.

Supply 1–32 distinct outpoints, including at least one inscription carrier.
Pair each carrier with `Some(inscription_id)` for its sole inscription and
each additional fee input with `None`. Inscription IDs must be unique.
Each selected output must already be confirmed and owned in the checkpoint.
Core checks the chain checkpoint and live outspends with Esplora and asks
Ord for just those outputs and their metadata. Enable batched outspends only
for a provider that supports them. A failed or incomplete batch stops the
check without retrying each outpoint. A missing checkpoint, a spent input,
incomplete evidence, an unexpected inscription, a Rune or a rare sat blocks
the selection. Refresh discovery separately when a coin is missing locally.

Use `transaction_scope_tip()` to check the observed tip against the host's
current chain view. While `transaction_scope_verified()` is true,
`list_utxos()` and `verified_sat_ranges()` cover the selection only.
Both account-wide Ord verification flags remain false. After invalidation
or expiry, `list_utxos()` returns no outputs.

While the evidence is current, call `capture_signature_authorization_review`,
resolve against the same sources and apply the review before preflight and
signing. This independent review checks the actual transaction, including
counterparty inputs. Each PSBT must request a signature for a selected
carrier. Every wallet input must be in scope. Discard expired evidence
and require a new review if the selection changes.

## Supported operations

| Dimension | Enabled subset |
|---|---|
| Encodings | Canonical base64 PSBT v0; transaction v1/v2 |
| Script context | BIP342 TapScript, exact proven leaf and control block; no annex |
| Conditions | CHECKSIG, key conjunctions, `multi_a`, SHA256, CLTV/CSV conjunctions |
| Limits | 2,048 script bytes, eight distinct keys, AST depth 12, sixteen condition facts; eight disclosed leaves, control depth eight |
| Exact operations | ALL/DEFAULT on an owned selected key/leaf |
| Partial commitments | SINGLE, ALL-ACP, SINGLE-ACP only with an indispensable distinct selected wallet ALL/DEFAULT key in the same executed leaf; release together |
| Named-carrier listing | Separate typed `authorize-sale`: one classified carrier, one owned paired payout, indispensable selected SINGLE-ACP key, complete wallet-controlled tree, no other wallet input; minimum proceeds subtract carrier value |
| Input-wide mode | Must agree with every new signature; absent for mixed modes |
| Finalization | Existing Miniscript satisfier, checked foreign signatures/preimages/lock fields; incomplete thresholds remain partial; one final leaf per input |
| Graph | Eight entries, ancestor depth four, exact topological parents, declared symmetric alternatives, stable SegWit ancestor txids, 32 confirmed classified roots |
| Offers | Wallet-funded exact acceptance/counter and script-locked refund, verified consideration/asset/postage/contribution; ALL/DEFAULT only |

A threshold key occurrence is not an indispensable key: a `k<n` threshold cannot
make a selected ALL key mandatory merely because it appears in the leaf. A
separate mandatory conjunction can establish that constraint. A foreign ALL
signature, another removable input or another leaf cannot do so.

Public derivation retains active-account key families, missing-origin indices
0–19 on external/internal chains, explicit account paths below index 1000,
and the exact selected index in fixed-index profiles. Distinct keys/leaves on
one input are explicit operations; identical identities and conflicting aliases
are refused. Persistent wallets remain watch-only. Temporary keys stay Rust-owned.

Every root is independently hash/amount/script/unspent/confirmation checked using
configured sources and completely classified by the indexer. All resolved custom
inputs participate in policy and fees. No caller clean-asset stamp is accepted.
Whole input postage, co-located inscriptions and exact propagated offsets remain
protected outside the explicitly approved named-carrier disposal domain described
in LISTING_AUTHORIZATION.md. Rune/rare-sat roots remain outside this subset.

Newly funded custom scripts require complete disclosure of the committed tree
and ownership of every leaf key and the internal key. Recovery timing describes
the supplied script/transaction, not an exclusive deadline disabling acceptance.
An observed-height approval cutoff prevents new local authority after expiry;
released Bitcoin signatures remain valid. Unknown future transactions, recipients,
fees or completions are not granted verified offer semantics.

Package reviews distinguish dependency edges and alternatives. Only compatible
complete outcomes contribute to the planned fee range. Signatures do not prove
mempool admission, replacement acceptance, confirmation or v3/TRUC support. An
ancestor becoming spent/replaced/confirmed requires a new current-source request;
old captures cannot manufacture fresh authority. Standalone refund requests may
spend authenticated confirmed funding without reviving an expired acceptance.

Arbitrary Script, branching Miniscript, generic reveal envelopes, undefined/NONE
modes and unbound protected partial signatures remain refused. Version-3
declared sale/purchase and device batches remain refused; the ordinary generic
software exception is described below.
Existing first-party/reveal/BIP322 paths are unchanged. Native/WASM and actual
browser/mobile qualification are separate evidence, not implied by this document.

## Supplied parent evidence (private pending qualification)

Software reviews may prove delivery of an already-confirmed, indexed inscription
through a bounded set of pending ancestors. Direct parents may be included in
standard PSBT `non_witness_utxo` fields. An ordinary generic or explicit purchase
entry may also supply `parentEvidence: { version: 1, transactions: [{ txid,
rawTxHex }] }` for deeper ancestry. Hex must be lowercase and canonical. No URLs,
asset assertions or signing instructions are accepted in this object. At most
25 sidecar transactions and 128 KiB combined raw sidecar bytes are admitted per
batch; existing PSBT/batch byte limits still apply. Sale declarations cannot use it.

Supplied bytes are untrusted. Core recomputes every txid, authenticates prevouts
and complete ancestry, checks current confirmed/indexed roots and refuses
conflicts, unused evidence and resource overruns. A supplied unpublished child
may spend a currently unspent confirmed root; it cannot override a different
observed spender. This proves conditional sat movement, not signatures, consensus
validity, mempool admission or confirmation. The check is independent of the requesting site.

The resulting `unconfirmedDelivery` report is bound to the exact Core review and
plan. It names proven inscription delivery while `assets_verified` remains false:
alternative ancestor witnesses may add other assets. Preserve the entire purchase
input carrier in wallet Ordinals outputs; wallet funding must be confirmed.
Pending outputs remain protected. New reveals, wallet-owned ancestry roots and
pending hardware signing are outside this initial capability. Existing confirmed
hardware review and independent clean-CPFP proof rules remain unchanged.

## Standard external-signing operation contract

`prepare_external_signing_request` and its WASM binding add an
`operationPlan` (schema 1) to the existing schema-2 prepared request. This
standard-policy producer names the transaction domain, network, SHA256 of the
canonical prepared PSBT and serialized unsigned transaction, explicit selected
input/key/path/sighash operations, BIP86 tweak and actual Taproot output key,
and the requested finalization mode. It does not grant policy registration.
Proof, registered-policy and custom-leaf operations require separate preparers
and device qualification; they cannot be relabeled as standard transactions.

With no explicit selection, the wallet selects its own eligible inputs before
deriving capabilities. Foreign inputs never become requested device operations.
Each origin key must reproduce the actual spent standard script, with the
appropriate five-component purpose/coin/account/chain/index path. Arbitrary
origin-map order is not a key-selection rule. A standard transport change hint
also requires actual wallet ownership, beyond the PSBT's public origin record.
Canonical foreign PSBT metadata remains intact. The shared public vector in
`test-vectors/external-operation-plan-v1.json` is generated by the actual wallet
preparer and exercised by native, WASM and host-contract tests.

Optional `SignOptions.signingAddresses` binds each selected input index to a
network-checked address reproducing its actual prevout script. If supplied,
constraints must cover every selected input exactly once. Mismatched addresses,
duplicate or foreign indices, wrong networks and incomplete groups refuse
before software signing or device preparation. These constraints narrow wallet
ownership; they cannot confer it.

The prepared request also includes `deviceSigningPasses`: at most eight exact
standard account policies and 16 MiB combined encoded payload. Each contains an
ephemeral origin-scoped v0 copy and a fixed-transaction BIP370 copy for the
Ledger SDK, with independent hashes and the canonical parent hash. Global
xpubs, unselected key origins and unrelated output hints are absent from these
copies. Scripts, amounts, existing signatures and opaque metadata remain.
The canonical prepared PSBT retains all original records.

`verify_external_signing_passes` / `verifyExternalSigningPasses` rederive the
expected passes from that canonical PSBT and selected owned inputs. They require
complete ordered coverage, compare every v2 transaction field, reject duplicate
or malformed fields and transaction-edit permissions, then verify signatures
against the original facts. Per-input locktime negotiation is outside this
fixed-transaction transport. Existing SINGLE pairing constraints are retained.
Only verified selected signatures are merged into the canonical result. A
failed pass returns no partial result; this does not undo signatures already
computed by a device. Foreign records and existing signatures survive unchanged.

This private device encoding does not enable public dapp PSBT v2 or other signing
domains. `test-vectors/external-device-passes-v1.json` includes actual Core
preparation and captured Ledger SDK returns for mixed policies and unselected
same-address/foreign inputs. Native and WASM tests verify those returns.

## External PSBT review with public wallet profiles

The Rust APIs `capture_external_purchase_review`, `capture_external_sale_review`
and `preflight_external_psbt_batch_plan` permit the existing sealed current-source
review and exact operation planning for hardware profiles. They use installed
public account descriptors with consistent external/internal roots and origins;
they do not consult a seed or software signing layout. Script-key lookup retains
the same active-account, bounded-index, raw/BIP86 and exact-leaf constraints.

Each captured authority binds software versus hardware, network, derivation mode,
logical index and every installed public descriptor. Apply and subsequent use
recheck that authority as well as the existing source/generation/expiry checks.
Batch state hashes include this authority, so a software review binding cannot
be reused as a hardware review of the same transaction.

These three Rust methods are review-only. WASM exposes the purchase capture as
`prepareExternalPurchaseReview` and batch planning as `preflightExternalPsbtBatch`.
They do not themselves dispatch devices or broaden the standard transaction
producer. Sale/proof policy registration, preparation, execution and
return verification remain separate unfinished work. Hardware profiles remain
refused by software batch signing.

## Generic foreign-input reviews

Ordinary site batches with foreign inputs require a sealed generic
review before preflight. They do not need a purchase or sale declaration. Call
`capture_generic_psbt_review` (or `capture_external_generic_psbt_review` for a
public hardware profile), resolve its opaque capture outside the wallet guard,
and apply with `apply_generic_psbt_review`. WASM provides the corresponding
`prepareGenericPsbtReview` and `prepareExternalGenericPsbtReview` asynchronous
methods. All-owned entries return `generic.not_required` before network access
or cache changes. `generic_psbt_review_for_sources` / `getGenericPsbtReview`
rechecks the exact entry and configured sources before consuming displayed facts.

The resolver authenticates full foreign parents, values, scripts, confirmed
block membership, unspent status and indexed assets. It checks network genesis,
the captured local chain tip and a stable backend height/hash across the lookup.
A sealed review binds original PSBT bytes, per-entry controls, profile, network,
source URLs, wallet/read/chain/asset generations and a five-minute expiry. Generic
proof IDs also enter the batch state binding: refreshing identical entry bytes
retires an earlier approved plan. Final signing and external-return verification
revalidate the proof and original approved plan. Stale or contradictory evidence
fails closed. A missing foreign parent may use only the narrower software review
below; it cannot establish asset identity or an exact fee.

The returned analysis includes independently resolved foreign assets and exact
sat flow; `ownedOutputIndices` identifies descriptor-confirmed output ownership,
including external receive addresses. Core does not infer participant roles or
action semantics. Existing selected-input, sighash, burn and wallet
asset-preservation rules still apply. Foreign inscription postage must remain
together in its actual destination.
Authenticated missing parent fields are internal or bounded device copies. Site
PSBT records and unsigned transaction bytes are preserved in returned results.

### Withheld foreign parents (private pending qualification)

Only an ordinary generic entry without a sidecar can request a limited review
when its parent body is unavailable. Core authenticates every own input from the
fresh wallet UTXO set: confirmed, classified clean BTC, all selected, with
ALL/DEFAULT. Initial scope is software Taproot key-path, native SegWit and nested
SegWit. Protected inputs, legacy/arbitrary scripts, hardware, incomplete own
selection, and declared purchases/sales cannot borrow this authority.

`walletBound` binds own input/output totals and maximum wallet debit to the exact
review/plan. The entire possible debit is conservatively capped at 1,000,000 sats,
the existing absolute fee threshold. This may refuse larger legitimate payments.
It does not claim a verified total fee, fee rate, foreign value, sat path,
inscription identity, delivery or transaction validity. `evidenceStatus` is
`wallet-bounded`, assets/flow stay unverified and Core retains a Warn floor.
`fee_sats: 0` is suppressed data, not a zero-fee claim; consumers must display
unverified. Unknown received/change outputs remain protected until confirmed and
indexed. Final software signing rechecks the sealed context, exact foreign
records, selected scope and independently authenticated clean wallet funding.

Input `confirmation` and plan `inputConfirmations` separately distinguish
confirmed, recently observed unconfirmed, and unknown direct parents. Supplied
unpublished bodies and failed/missing reads are unknown. This metadata does not
change risk or confer signing/asset authority.

Ordinary generic software entries accept transaction versions 1, 2 and 3 in
PSBT v0. Version 3 uses the existing standard descriptor-key ALL/DEFAULT subset;
it does not enable custom selected scripts, declared sale/purchase operations
or device batches. A zero-fee parent still authenticates every input amount and
retains the same asset, sighash, fee and exact-request authority checks.

Version 3 opts into [TRUC relay policy](https://bips.dev/431/); accepting its
transaction format does not prove mempool admission, a valid parent/child
package or its future total fee. The generic review displays the exact supplied
transaction. It cannot identify a future collection inscription or establish
criteria, expiry, recovery or settlement from a site caption or OP_RETURN bytes.
Unknown outputs remain unknown; they are not descriptor-owned change simply
because a commitment names an apparent internal key or merkle root.

## Standard and purchase device batches

`prepare_external_psbt_batch_signing_request` requires the exact approved batch
binding and a hardware public profile. It preflights every entry and checks its
standard-policy device capabilities before returning any dispatchable envelope.
Each entry retains its own selected inputs and finalization. Its exact device
operations must agree with the reviewed batch plan. Missing foreign parents for
purchases and ordinary generic entries are materialized only from that entry's current sealed source proof;
supplied records remain subject to the original prevout checks. The exact added
PSBT field sizes are checked before cloning parents, retaining the existing
4 MiB device-PSBT decoder limit.

`verify_external_psbt_batch_signing_passes` takes the original approved request,
ordered entry IDs and ordered device passes. It recreates preparation from
current facts instead of accepting a caller's prepared envelope as authority.
Existing standard pass verification checks the original transaction, metadata,
keys, sighashes and signatures, preserves foreign records, and finalizes only
each entry's approved inputs. Missing, extra, reordered or invalid late results
return no batch result. Already-computed device signatures are not rolled back.
Combined prepared/returned device payloads are bounded to 16 MiB; returned
canonical result JSON is bounded to 2 MiB.

WASM exposes `prepareExternalPsbtBatchSigningRequest` and
`verifyExternalPsbtBatchSigningPasses` with JSON strings for the original request,
capabilities and ordered returned entries (`id`, `signedPasses`). Transport parsing
limits capability JSON to 64 KiB, returned JSON to 16 MiB plus bounded envelope
overhead, sixteen entries and eight passes per entry. Core retains its tighter
payload, coverage and result bounds. A capability rejection is a typed error;
neither parser grants signing authority. Purchase resolution is cancellable on
lock and applies only against the current captured public profile.

`ZincWasmWallet.new_hardware` accepts an optional final `derivation_mode` argument
(`account` or `index`, default `account` for existing eight-argument callers).
Public descriptor families and the chosen mode must agree; fixed-index profiles
retain their exact selected child, rather than applying the logical index twice.
The handle records its actual Unified/Dual scheme.

This producer rejects sale entries, including verified sales: their script and
disposal policy cannot be relabeled as an ordinary transfer. Separate qualified
sale/proof producers, registered policy contracts, host grant/session/source
checks across awaits and device orchestration remain unfinished.
Captured Ledger SDK vectors and a simulated purchase signer test the actual Core
verifier; they do not establish physical device or transport support.

The shared public `test-vectors/native-device-batches-v1.json` covers standard and
purchase batches across Account/Index and Unified/Dual profiles. It contains public
roots, transactions, prepared requests and actual Ledger SDK PSBT v2 returns;
no recovery phrase or private key is included. Compiled WASM tests call the real
JavaScript class methods, verify those returns, and exercise source, lock, bound
and late-return refusals. Host and physical qualification remain separate.

## Typed review presentation (unreleased)

Every `PsbtEntrySigningPlanV1` contains `reviewFacts` schema 1: Core's presentation
level, typed findings, an informational-incoming flag and optional exact incoming
postage allocations. `AnalysisResult.findings` is the same machine-readable
finding set; legacy `warnings` remain human-readable detail only. Warning wording,
site origin and captions do not participate in classification. The admitted
parent-evidence subsets and preserved asset/authority boundaries are described
above. Core regenerates these facts when preflighting the final signing or
external-return request; hosts cannot supply review facts as authority.

Informational incoming presentation requires verified complete assets and flow,
owned selected ALL/DEFAULT operations, owned inscription destinations and whole
foreign postage preservation without gratuitous tail padding. Typed danger and
other substantive findings retain their risk floor. Core reads foreign commitments
directly from the PSBT, independently of the requesting application's format.

Established resolver failures use bounded `REVIEW_BLOCKED_V1:` JSON diagnostics
with a closed code, optional input index and conservatively established ownership.
The public `review_facts::parse_review_blocked_error` parser rejects unknown
versions/codes, extra keys and oversized payloads. Diagnostics include no outpoints,
source URLs or transaction bodies. Unknown legacy failures remain refusals.


## Per-transaction partial asset permissions

A software Taproot asset input may authorize one paired payment output with
SINGLE|ANYONECANPAY, or several fixed outputs with ALL|ANYONECANPAY. Core derives
the exact inscription IDs and rune holdings from current authenticated sources,
checks wallet ownership of the committed payment, and requires that payment to
cover the carrier (strictly exceed it for multiple outputs). Additional wallet
inputs, finalization, unqualified keys, rare sats and asset-creation artifacts
remain refused. Rune permissions currently require direct confirmed roots;
inscription-only ancestry tracing cannot prove rune ancestry.

The review remains a warning. It names only the input assets being authorized.
It cannot establish the final workflow, recipient, network fee or exclusivity
of a payment. Output asset assignments are withheld. Optional declarations are cross-checks;
no website identity or caller ordering grants authority. Returned PSBT transaction
structure and unrelated records remain unchanged.

A short-lived asset-index lag is retried at the shared read-only readiness gate,
before collecting review evidence: at most five observations over 7.5 seconds of
backoff. Persistent lag remains a typed refusal. Context/source/expiry checks and
final signing checks are unchanged; retries never sign or refresh an approval.
