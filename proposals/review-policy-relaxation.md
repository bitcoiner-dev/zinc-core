# Review policy relaxation proposal (2026-10-27)

Status: **proposal + prototype, needs explicit review**. Branch
`review-policy-relaxation-proposal`, cut from `review-ux-gallery-core`
(`baad077`). Not merged and not pushed. Items 1–3 relax or re-explain
`ReviewFactsV1` severity, which AGENTS.md treats as weakening a signing-review
invariant, so a reviewer must sign off on the safety reasoning below.

Nothing here changes signing eligibility. `derive_review_facts` still only
decides presentation (`level`, `informationalOnly`, `reasons`). Every refusal,
blocker and Danger path is unchanged, and hosts may still raise the level.

## Gallery outcome, before → after

| Scenario | Before | After |
|---|---|---|
| buy-rune, buy-two-runes | Warn, cause unstated | Safe, informational (routine incoming) |
| list-one, list-two | Warn, `findings: []` | Safe (not informational) |
| cardinal-swap | Warn | Warn, `reasons: [caution_findings]` |
| buy-padded, buy-five-outputs | Warn | Warn, `[caution_findings, incoming_assets_unverified]` |
| send-inscription, non-taproot, merge-postage, rare-sat-out, rune-default-own | Warn | Warn, `[caution_findings, wallet_assets_move]` |
| dust-output, high-fee | Warn | Warn, `[caution_findings]` |
| list-rune, list-two-runes, list-inscription-acp (new row) | refused | refused, unchanged (item 4) |
| every other row | unchanged | unchanged |

`list-inscription-acp` is a new exporter row. It confirms that a plain
inscription SINGLE|ANYONECANPAY listing with no sale declaration hits the same
`Security Violation: PSBT outputs exceed inputs` refusal as runes.

---

## 1. Routine incoming runes: **accept** (prototyped)

**Change.** `incoming_rune_outputs` in `src/review_facts.rs` lets the existing
routine-incoming rule cover runes. A rune buy rates `Safe` +
`informationalOnly` only when **all** of these hold:

- every existing routine condition still holds: selected operations are
  ALL/DEFAULT on owned inputs, foreign modes are ALL / SINGLE|ACP / Taproot
  DEFAULT, the only findings are foreign ACP/SINGLE or postage findings, and
  the structural gate passes (assets verified, sat flow reliable, fee > 0,
  counts and totals consistent, no dust);
- an explicit runestone is present: no cenotaph, burn, etching, mint, unknown
  mint amount, or protocol default transfer;
- the wallet's own inputs carry no runes, inscriptions or rare sats, so the
  wallet only spends plain bitcoin;
- the simulated allocation (ord `RuneUpdater` semantics: edicts, then pointer
  or first non-OP_RETURN output) puts every rune unit in a wallet-owned,
  non-OP_RETURN output;
- per rune id, units in equal units out, with at least one unit incoming. This
  is checked on top of the absence of burns, as defence in depth.

Each owned rune output gets an `incomingPostageAllocations` entry, so the
existing invariant `informationalOnly ⇔ allocations` still holds. Rune-only
outputs report the wallet's sat share. Runes are not bound to sats, so
foreign plain sats in that output are allowed. Inscription-bearing ranges are
still proven to sit wholly inside inscription outputs. Rune amounts stay in
`analysis.outputs[vout].runes`.

**Safety reasoning.** The wallet's exposure in a rune buy is the plain bitcoin
it spends, and its ALL/DEFAULT signatures commit those amounts and every
output. What could go wrong is on the receiving side: runes going elsewhere,
being burned, or being fewer than shown. Each of those fails a condition above
and falls back to Warn (or Danger for burns and cenotaphs). The trust placed in
the indexer's report of the seller's holdings is the same as for inscription
buys. The resolver's freshness blockers (`indexer_stale` and others) still
apply. Removing the rune guard does not widen inscription handling: the
inscription path and the `buy-*` inscription rows are
unchanged.

**Not covered (stays Warn):** sellers who keep rune change in their own
outputs, rune buys that also move the wallet's runes, and default transfers
without a runestone. Allowing foreign-to-foreign rune change is a possible
later extension. It would need a rule that wallet outputs receive exactly the
displayed units.

**Tests.** `routine_rune_buy_is_informational_and_names_its_runes` runs the
end-to-end generic review for one and two listings.
`rune_buy_routing_runes_elsewhere_is_never_routine` covers runes sent to the
seller (Warn) and to the OP_RETURN (refused).
`routine_rune_rule_rejects_each_unverified_rune_fact` mutates the real analysis
with a short delivery, an unknown id, a foreign output, the OP_RETURN, zero
units, no runestone, a default transfer, a mint, an etching, wallet runes,
unverified assets, unknown values, a missing input and a cenotaph.

## 2. Sale listings with an unsigned buyer input: **accept** (prototyped)

**Change.** `unselected_bound` now also accepts an input when the wallet's own
signatures commit to the whole transaction (`wallet_commits_all`):

- this is a constrained sale (`exact-transaction`, or
  `mandatory-same-input-all-signature`, whose scripts demand that ALL
  signature on the same input); and
- at least one selected operation is ALL/DEFAULT on a **Taproot** prevout.

`list-one` and `list-two` become `Safe` (not informational): the review is
clean, but it is not a routine incoming flow.

**Safety reasoning.** A BIP341 ALL/DEFAULT signature commits to every input
outpoint, every prevout amount and scriptPubKey, and every output. If the
wallet's signatures cannot be lifted into another transaction (no non-ALL
wallet signature stands alone), then whatever the buyer later signs, and with
any mode, cannot change what the wallet approved. The buyer can only decline
to complete it. The buyer's declared mode is therefore irrelevant to the
wallet. **Taproot is required** because a segwit v0 ALL signature commits only
to the signed input's own amount. A false amount on an earlier foreign input
would shift absolute sat offsets, and so where the wallet's inscription lands,
without invalidating the signature.

**Decision (2026-10-27): sale-only.** The same argument holds for generic
PSBTs (the wallet's exposure equals that of the transaction without the
unsigned input), and widening would give an attacker nothing new. It stays
limited to constrained sales anyway, whose payout and cardinal contribution
are verified separately, until the wider rule gets its own review. Note for
that review: the bound path does not check whether the wallet's own
inscriptions leave, so an outgoing send with no findings already rates Safe.

**Tests.** `listing_committed_by_wallet_all_signature_needs_no_buyer_binding`
runs the real sale review and plan and asserts Safe. It then checks that
SINGLE|ACP-only wallet signatures name `unbound_input` for input 1 (with and
without sale constraints), that the same whole-transaction signature outside a
constrained sale still names it, and that a non-Taproot prevout keeps the
input unbound.

## 3. Typed reasons for every Warn: **accept** (prototyped)

**Change.** `ReviewFactsV1.reasons: Vec<ReviewReasonV1>` (`code`, optional
`inputIndex`). It is serialized only when non-empty, so Safe and Danger facts,
and the shared `typed-review-v1.json` vectors, are byte-identical. Derivation
always names at least one reason for a Warn (asserted in the derivation
tests). `validate` rejects reasons on any other level, more than 64 reasons
and out-of-range indices, but still accepts a Warn without reasons, so plans
from a Core that predates them (including stored app vectors) validate.
Unknown codes fail parsing. The codes are:

| Code | Meaning (host copy is the host's call) |
|---|---|
| `assets_unverified` | inscription/rune data behind the analysis not verified |
| `sat_flow_unreliable` | a prevout value is unknown, so assets cannot be traced |
| `structure_inconsistent` | PSBT vs analysis counts, order, values or fee disagree |
| `no_wallet_signatures` | nothing for the wallet to sign |
| `caution_findings` | one or more findings carry their own caution; name them |
| `partial_commitment` | a wallet signature is not ALL/DEFAULT (not reported for constrained sales) |
| `signs_unowned_input` | a wallet signature on an input it does not own |
| `foreign_signature_unverified` (index) | another party's declared mode is unrecognized |
| `wallet_assets_move` | the wallet's own inscriptions, runes or rare sats move |
| `asset_creation` | inscription creation, rune etching or mint |
| `incoming_assets_unverified` | incoming assets do not land wholly and verifiably in wallet outputs |
| `unbound_input` (index) | another party can still change what that input commits to |

`unbound_input` is reported only when it is decisive (no findings). Otherwise
it would point at a seller's SINGLE|ACP input that is not the cause.
`caution_findings` covers zero fee and dust, which already have findings.

**Safety reasoning.** These are explanatory only, and no level changes because
of them. The derivation's gates are the same, now recorded instead of silently
returning Warn. One deliberate difference: the totals-vs-fee check is not
reported as `structure_inconsistent` when the sat flow is unreliable, because
the fee is suppressed in that case and `sat_flow_unreliable` already explains
it. The Warn result is unchanged.

**Host impact.** The app's review-facts parser must accept `reasons`, which is
an additive field. It should then show the reason instead of a generic "Not
fully verified" message. Older Core output has no `reasons`. A host that sees
Warn without reasons should keep its current generic copy.

**Tests.** Schema rejections are in
`facts_schema_rejects_unknown_versions_indices_and_danger_downgrades`, and
reasons are asserted in the item 1 and item 2 tests. The gallery confirms that
every Warn row carries at least one reason.

## 4. Bounded partial-PSBT listing review: **accept in principle, defer**

**Finding.** `prepare_selected_psbt` (`src/builder.rs`, the shared signing
preparation) refuses any PSBT whose outputs exceed its inputs. A
SINGLE|ANYONECANPAY listing (one coin paired with a larger payout) always hits
this, for runes and, now confirmed, for plain inscriptions. A sale declaration
does not help, because the sale path needs a complete transaction
(exact-transaction or mandatory same-input ALL).

**What a safe bounded review would commit to.** The rule is generic and keys
on sighash pairing, never on a marketplace:

- a typed declaration (for example `action: "list-paired-output"`). The shape
  must never be inferred from a PSBT that merely has outputs > inputs;
- every selected wallet operation is Taproot SINGLE|ACP (`0x83`). Taproot
  rejects SINGLE without a matching output, which avoids the legacy
  SIGHASH_SINGLE "sign 1" bug, and its ACP commits the signed input's own
  amount and script;
- input *i* pairs with output *i*, which pays a wallet-owned or declared payout
  script. The review states that amount and the net (payout − coin value);
- the complete asset set on each signed coin, from verified current sources
  (inscriptions, runes, rare sats), is declared and listed as leaving. There is
  no sat-flow, fee or destination claim for those assets, because the buyer
  chooses them;
- no other wallet input is signed. Other inputs and outputs are explicitly out
  of scope and labelled as such;
- the review states that the listing stays live until the coin is spent, and
  links to the existing cancellation flow.

**Why defer.** It needs a new analysis mode that skips sat flow and fee, a
bypass of the outputs ≤ inputs guard bounded to the declaration, its own
`commitmentScope` (for example `"paired-output-only"`), and host UX for "valid
until cancelled". That is a new authorization surface, not a severity tweak,
and it deserves its own review and threat-model entry. **Reject** any variant
that drops the guard without a declaration.

## 5. Rune sale declaration: **defer, scoped**

The sale path refuses rune- and rare-sat-bearing sources
(`sale.additional_asset_authorization_required`), and its analysis runs with
an empty `KnownRunes`. `SaleDeclarationV1` validation requires non-empty
`inscription_ids` (`sale.invalid_asset_set`), and the app's
`parseSaleDeclaration` mirrors that. The scope:

- add `runes: [{ runeId, amount }]` to the declaration. A sale needs at least
  one inscription or rune, and every rune on the sold coins must be declared;
  undeclared co-located runes are refused, as for inscriptions;
- analyze with the resolved `outpoint_runes`. Require an explicit runestone (or
  a verified default) that sends exactly the declared units to non-wallet
  outputs, with no burn, cenotaph or residue to unexpected outputs;
- reuse the payout and `maxCardinalContributionSats` checks unchanged;
- update `parseSaleDeclaration` on the host.

Most rune listings use the partial SINGLE|ACP shape, so a rune sale is only
broadly useful once item 4 exists. Build item 5 on top of item 4's
paired-output review rather than on the exact-transaction sale path alone.

## 6. Rune display fields in analyses: **accept** (prototyped)

**Change.** `RuneAmount::annotate` and `annotate_analysis_runes`
(`src/ordinals/runes.rs`) fill `name`, `divisibility` and `symbol` on input,
output and burned rune amounts. They use the resolver's
`ResolvedAssets.rune_infos` in `analyze_authenticated_foreign_review`, which
both purchase and generic foreign reviews use. Values already filled from the
wallet's cache win, and info keyed to a different id is ignored.

**Safety reasoning.** Display only: no policy reads these fields. The id check
stops mislabelled metadata from naming a different rune.

**Tests.** `rune_display_annotation_fills_only_matching_missing_fields`, plus
the item 1 end-to-end test, which asserts names on the inputs and outputs.

---

## 7. Large postage on a coin moving whole: **accept** (prototyped)

**Change.** `large_postage` (outputs over 10,000 sats) now fires only when the
output is not exactly the inscription's source coin. An output with the
source coin's value and the inscription at the same offset spans precisely
the source coin's sats. Before, sending an inscription that sits on a
20,000-sat coin, unchanged, raised a caution and hold-to-sign.

**Safety reasoning.** The check exists to catch burial: an inscription merged
into a large output alongside other sats. An output that is exactly the
source coin merged nothing. Growth from other inputs, an inscription that
shifts within its output, and outputs that grow past 10,000 sats are all
still flagged, and `postage_changed` is unchanged.

**Effect.** Incoming buys of 20,000-sat coins lose their informational
`large_postage` finding. `send-inscription` now carries only
`wallet_assets_move`. The shared `typed-review-v1.json` vectors store
analyses that include `large_postage` and still recompute identically, but
they no longer match fresh Core output for those rows.

**Tests.** `large_postage_flags_merges_not_a_whole_coin_moving` covers a whole
coin, an inner offset, a merge, small postage, growth past 10,000 and a split.

## Reviewer checklist

- [ ] Item 1: the rune routine conditions are sufficient (indexer trust equal to inscription buys).
- [ ] Item 2: the Taproot-only commit-all argument (now limited to constrained sales).
- [ ] Item 7: the same-coin exemption for `large_postage`.
- [ ] Item 3: the reason code set and names; the host parser and copy.
- [ ] Items 4 and 5: agree to defer, with item 4's declaration-gated design as the base.
- [ ] After merge: rebuild the app's WASM package through the app repo's `BUILDING.md` (no hand edits) and refresh its gallery fixtures.
