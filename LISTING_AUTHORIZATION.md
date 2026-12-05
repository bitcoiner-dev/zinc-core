# Passive listing authorization boundary (private work)

Ordinary generic signing is unchanged. A separate typed `authorize-sale` action
admits the narrow named-carrier disposal authority described below.

## What the signatures establish

| Signature | Commits to | Does not establish |
|---|---|---|
| Taproot SINGLE + ANYONECANPAY | Signed input, paired payout, transaction version/locktime | Other inputs/outputs, ordinal destination, whole-carrier preservation |
| Taproot ALL + ANYONECANPAY | Signed input, all outputs, version/locktime | Other inputs/order, ordinal destination after inserting inputs |
| Indispensable wallet ALL/DEFAULT in the same spending condition | The complete approved transaction | Future publication, execution or external recovery service availability |

The proof tests use existing disposable fixture keys, not a live wallet.
With a 330-sat carrier and a 100,330-sat paired payout, inserting 100,330 sats
before the carrier and a zero-valued OP_RETURN before the payout leaves the
seller's SINGLE+ACP signature valid. The seller receives the exact payout,
but every carrier sat becomes the 330-sat miner fee. A recovery ALL+ACP
signature similarly permits an input insertion that moves the original carrier
beyond the output ranges while leaving every output unchanged.

A coordinator may pin the final transaction, but can choose a different valid
completion. A recovery alternative does not constrain the sale alternative.
Template-validation helpers do not prove every future completion and are not
an authorization shortcut into wallet-owned keys.

## Approved boundary and implemented subset

Explicit sale approval may release the named inscriptions and their entire carrier
for a committed owned payment. This intentionally makes no guarantee about the
sold carrier's future destination or postage. All other wallet assets and funds
retain their existing protections. This is separate from counterparty disposal.

The initial software subset requires one authenticated, confirmed, fully classified
carrier and one owned payout per authorization, one indispensable wallet script
key signing SINGLE|ANYONECANPAY, and no finalization or additional wallet inputs.
Every co-located inscription must be named. The complete Taproot tree must be
disclosed; each leaf requires a wallet key and the internal key is wallet-owned.
Foreign co-signers are permitted only without an escape path. Independent entries
can batch distinct carriers; the payout of each entry is checked separately.
Minimum proceeds equal committed payout minus the entire carrier value.

Core returns source assets, carrier and minimum proceeds as typed facts. Future
buyer destination and miner fee remain unset. Signatures remain usable until the
source coin is spent; a local review timeout does not expire a released signature.
Exact request, account, chain, source and cached-review bindings remain mandatory.
Hardware, arbitrary scripts, rune/rare-sat carriers and implicit legacy request
conversion are outside this subset. Legacy multi-step listing/recovery compatibility
is not established. Recovery cannot borrow disposal authority or use unbound ACP.

## Remaining integration and qualification gates

1. Core derives the package graph, asset set, owned keys and payout commitments
   from bounded transaction bytes and current configured evidence. No caption,
   provider, origin, public key constant or supplied clean-asset label grants authority.
2. Authenticate setup inputs and complete co-assets; bind their exact parent
   outputs, full listed carrier and recoverable control. Refuse hidden spending
   branches, unrelated wallet inputs, ambiguous keys/leaves and unstable txids.
3. Treat incomplete sale templates as future authorizations. Do not report
   negative template arithmetic as a miner fee or promise a future buyer output.
4. Define and prove minimum net payout and maximum wallet contribution across
   permitted completions, duplicate-authorization cases and alternative branches.
   Recoveries require their own asset-preservation proof; sale authority cannot
   be borrowed by a recovery transaction.
5. Both shells show the actual Core facts, each inscription and its full
   destination/control information. Approval binds the exact package, profile,
   account, network and session. Partial/failed packages release no setup signature.
6. A generic compatibility decoder preserves requested operations and per-entry
   modes without inventing sale intent. Core discovers/proves supported formats;
   an untrusted typed declaration is only a constraint to validate.
7. Test single/multiple/co-located listings, public-key forms and missing origins;
   changed payment/prevout/leaf/input selection, hidden assets, fee theft, input
   reordering, package substitution, missing recovery, expiry, stale state,
   cancellation, worker restart and result-order/partial-release attacks.
8. Verify permitted signatures independently with existing disposable keys,
   run the same transactions under different providers/origins, and check live
   review screens without signing real transactions. No site-specific policy.
