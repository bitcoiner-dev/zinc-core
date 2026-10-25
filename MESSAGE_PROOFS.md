# Message proof domains

The simple-login interface is unchanged. The `message_signing::full` module
provides full proofs and proofs of funds through Core's native and WASM wallet
APIs. Application integrations must enforce the separate request domains and
consent requirements described below. Native/WASM engine tests and an independent
consumer are necessary evidence, but do not qualify installed application flows
by themselves.

Full requests explicitly name `bip322-full`, UTF-8 and prefixed encoding. Core
constructs the BIP-322 virtual parent and child itself and returns `ful` followed
by the base64-encoded signed transaction. The initial subset is owned compressed
single-key P2PKH, P2SH-P2WPKH, P2WPKH and BIP86 P2TR key-path addresses in the
active account. Simple proofs remain restricted to their existing native SegWit
and Taproot subset. No arbitrary PSBT or `isMessage` bypass is accepted.

The full request can explicitly select virtual transaction version 0 or 2,
locktime and first-input sequence. Verification reports those exact conditions;
it does not present the virtual transaction as a payment. Only SIGHASH_ALL and,
for Taproot, DEFAULT are accepted. Annexes, arbitrary script paths and other
unqualified script families are not signed. The outcome adapter distinguishes
unsupported script verification (`inconclusive`) from a failed checked proof
(`invalid`). Supported cryptographic proofs return their time and selection facts.

Proofs of funds use a distinct `proof-of-funds` scheme and `pof`-prefixed finalized
PSBT encoding. They require a nonempty purpose and an ordered list of one to eight
explicit canonical outpoints. Only the selected active-account P2WPKH/P2TR funds
outputs are included; no holdings enumeration, descriptors, derivation paths or
cross-account data are added. Challenge addresses may use the full-proof subset.
Core reconstructs amounts and scripts from the wallet, and signatures commit to
the virtual first input, every selected outpoint and the sole zero-value OP_RETURN.
Removing the virtual input to create an ordinary spend invalidates the signatures.

`message_funds_selection` is a cached, explicitly selected view.
`sign_message_funds_offline` establishes control only. Cryptographic verification
always reports `currentUnspentEstablished: false`: it cannot prove that outputs
remain unspent, that the wallet disclosed all holdings, or that funds are reserved.

`observe_message_funds` separately authenticates the selected funding transaction
bytes, amounts, scripts, confirmation block and unspent state through the existing
paced Esplora client. It requires the expected genesis, a stable observed tip and
a bounded observation interval. `sign_message_funds` repeats that observation
immediately before private-key access. The opaque capture/resolve/consume API lets
shells release their wallet guard during backend work, then rejects changed
request/account/generation/backend context before consuming the observation.
WASM entrypoints return owned promises so locking can erase the live wallet
while reads are pending; no wrapper borrow is held across those reads.
Backend failure, spent outputs, altered
prevouts, unconfirmed funds, an inconsistent confirmation block or a changed tip
refuse signing. This is an observation under the configured backend trust model;
outputs can be spent after it. A verifier must consult its own current UTXO set.

Application integration must bind the exact message, challenge address, scheme,
encoding, time fields, purpose, selected outpoints and Core-resolved disclosure
facts to fresh user consent and the existing origin/grant/account/network/epoch
authorization. Purpose is a disclosed request field; BIP-322 signs the exact
message, so a purpose that must be cryptographically authenticated belongs in
that message too. Login must not silently become a funds disclosure. No device,
software, legacy or format fallback is permitted.

The specification and public full/funds vectors use Bitcoin BIPs revision
`d77863fb9e9be7829ad8bb51694b9ba80a786766`. See the provenance in
`assets/bip322/manifest.json`. Public vector private-key fields are omitted;
no recovery phrases were added. Decoder counts, script/witness elements and
encoded proof size are bounded before general Bitcoin decoding. Unsupported
resource combinations are refused, not claimed as universally supported.

## Historical Nested SegWit witness compatibility

`bip322-p2sh-p2wpkh` is a distinct explicit request scheme using only
`bare-base64` format. It implements the historical witness-only Nested SegWit
transport used by Xverse-compatible integrations. It is not finalized BIP-322
simple: `bip322-simple` still refuses P2SH, and the `smp` prefix is never used
for this compatibility domain. Standard full proofs remain unchanged.

The verifier accepts exactly a compressed public key and a low-S SIGHASH_ALL
ECDSA signature. It reconstructs only the P2WPKH redeem script, requires its P2SH
hash to equal the requested address, and binds the signature to the exact UTF-8
message and P2SH virtual output. Arbitrary P2SH scripts, extra witness elements,
other sighashes, and address/format substitutions are refused. Signing resolves
only the explicitly selected owned active-account address through the existing
software key boundary. Hardware and watch-only profiles retain their exclusions.
No network read, real transaction, or caller-supplied PSBT enters this proof.
