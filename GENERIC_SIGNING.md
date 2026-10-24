# Qualified generic signing (unreleased)

Core owns authority, classification and verified action facts. Site labels,
parents, keys, origins and offer terms are declarations to check. Hosts bind
approval to the exact request, Core plan, origin/account/network/session and
current configured sources, and revalidate before releasing signatures.

| Dimension | Enabled subset |
|---|---|
| Encodings | Canonical base64 PSBT v0; transaction v1/v2 |
| Script context | BIP342 TapScript, exact proven leaf and control block; no annex |
| Conditions | CHECKSIG, key conjunctions, `multi_a`, SHA256, CLTV/CSV conjunctions |
| Limits | 2,048 script bytes, eight distinct keys, AST depth 12, sixteen condition facts; eight disclosed leaves, control depth eight |
| Exact operations | ALL/DEFAULT on an owned selected key/leaf |
| Partial commitments | SINGLE, ALL-ACP, SINGLE-ACP only with an indispensable distinct selected wallet ALL/DEFAULT key in the same executed leaf; release together |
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
protected. Rune/rare-sat roots remain outside this subset.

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
modes, unbound protected partial signatures and v3 transactions remain refused.
Existing first-party/reveal/BIP322 paths are unchanged. Native/WASM and actual
browser/mobile qualification are separate evidence, not implied by this document.
