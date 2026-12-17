# Pending-output CPFP provenance

Hosts may construct candidates but cannot supply clean classification. Capture
with `ZincWallet::capture_cpfp_anchor`, resolve through the configured Esplora/Ord
backends outside the wallet lock, then consume the opaque result with
`apply_verified_cpfp_anchor`. The WASM equivalent is `refreshCpfpAnchor`.

Unknown anchors require Core to trace their whole sat interval to confirmed,
indexed, clean descriptor-owned roots. Core authenticates parent transaction bytes,
prevouts, exact spend relationships and current chain/indexer observations. The ordinary path
rejects every Runestone. The default rune destination additionally requires every
input clean, including inputs outside its FIFO interval. Backend observations
retain the existing backend trust boundary; this is not independent consensus
validation or a guarantee of relay, confirmation or availability.

The separate `capture_rune_cpfp_anchor` path takes the proposed child PSBT
(the optional fifth argument of `refreshCpfpAnchor`). It admits direct Rune
transfers funded by confirmed wallet inputs only. Core checks the actual
parent layout, input signatures, exact spends, indexed holdings and sat
intervals. A send without a Runestone sends all balances to output 0.
An explicit transfer has a canonical Runestone at output 0 with one positive
edict per distinct Rune ID, in increasing ID order. Consecutive equal-postage
deliveries start at output 1 for a full send, or output 2 when output 1
returns a nonempty remainder to the wallet. Each delivery must receive exactly
the declared amount of its Rune and nothing else. Mints, etchings, pointers,
broadcast edicts and ambiguous or noncanonical layouts are refused. Only the
last, separate BTC change output can fund the child. Core independently traces
the balances and requires zero Runes there, plus the ordinary clean-root proof
for every contributing input. Even a Rune-free output overlapping protected
postage is refused. The child spends only this unspent change and returns a
non-dust amount to the wallet. Refresh the proof before signing.

For direct inscription transfers, use `capture_inscription_cpfp_anchor`
(the fifth argument is the exact child PSBT and the sixth is true in WASM).
Core verifies all confirmed wallet inputs and indexed inscription locations.
Every inscription carrier must precede all funding inputs and have an
equal-value Taproot delivery at the same index, preserving every offset.
Only the last, independently clean BTC return may pay the child. Mixed Rune
and inscription transfers, rare sats, Runestones, missing change and postage
overlap are refused. The same child and unspent checks apply at signing.

Own inputs admit installed key-only Taproot, native/nested SegWit and legacy
P2PKH descriptors. Legacy spends require an empty witness and a verified ALL
signature; their scriptSig is txid-bound.
Core verifies their actual ALL/DEFAULT signatures. SegWit signature bytes are
checked for Ord envelopes under both strict-DER S encodings; the model assumes
third parties cannot forge a new signature from the wallet key. Foreign SegWit,
Taproot key paths without a revealed full tree, deeper trees, P2WSH and unknown
witness programs remain unsupported. Foreign empty-witness legacy spends and
fully authenticated envelope-free single-leaf Taproot script paths are admitted.
No numerical signature-grinding assumption is used for foreign inputs.

Already-classified protected anchors take a separate preservation path. It never
clears protection or changes classification. Final exact-PSBT validation and
signing still enforce asset/postage/fee rules. Unknown reveal/carrier outputs do
not become clean merely because a child intends to preserve their value. If their
complete classification is unavailable, they stay refused.

Proofs bind descriptor identity, generations, tip and exact anchor/value, require
current fresh observations, expire after 120 seconds and cannot be serialized or constructed by
hosts. Reads have streamed body limits; graph depth, count, bytes, vbytes, inputs,
outputs, root count and total time are bounded. Limits are wallet policy, not
package/TRUC admission rules. Any failed proof leaves classification unchanged.

Stable refusal codes are `cpfp.anchor_stale`, `cpfp.anchor_no_longer_pending`,
`cpfp.anchor_provenance_unavailable`, `cpfp.anchor_resource_limit`,
`cpfp.anchor_protected`, `cpfp.anchor_foreign_sats`,
`cpfp.anchor_envelope_capable_input` and `cpfp.anchor_rune_route`.
The former host-authored clean-anchor/range API is removed.
