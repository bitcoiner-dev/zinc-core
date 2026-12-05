# Pending-output CPFP provenance

Hosts may construct candidates but cannot supply clean classification. Capture
with `ZincWallet::capture_cpfp_anchor`, resolve through the configured Esplora/Ord
backends outside the wallet lock, then consume the opaque result with
`apply_verified_cpfp_anchor`. The WASM equivalent is `refreshCpfpAnchor`.

Unknown anchors require Core to trace their whole sat interval to confirmed,
indexed, clean descriptor-owned roots. Core authenticates parent transaction bytes,
prevouts, exact spend relationships and current chain/indexer observations. No
runestone is admitted. The default rune destination additionally requires every
input clean, including inputs outside its FIFO interval. Backend observations
retain the existing backend trust boundary; this is not independent consensus
validation or a guarantee of relay, confirmation or availability.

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
