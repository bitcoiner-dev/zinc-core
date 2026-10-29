# Conditional signature composition proofs

Run `cargo test -p zinc-core --locked --lib shared_payment` for deterministic
synthetic signature, sat-flow and negative-control tests. The fixtures reuse public
test scalar bytes already used by this repository; no recovery phrase is added.

For an independent Bitcoin Core check, run:

```sh
python3 -I tests/proofs/shared_payment_regtest.py /tmp/fresh-proof-result.json
```

This requires the pinned Docker image named in the script. It creates its own
network-disabled regtest node, synthetic wallet and coins. It checks completed
transactions using `testmempoolaccept`, then removes only its labelled container.
It never opens a Zinc wallet or connects to a live Bitcoin network. The result
path must be new. Real Bitcoin Core signatures use disposable regtest keys only.

## Proven boundary

Two Taproot `ALL|ANYONECANPAY` signatures spending distinct 330-sat wallet coins
can commit to an identical 330-sat owned output. Both signatures remain valid in
one transaction spending 660 sats and returning 330 sats. Input reordering can
choose which known inscription reaches fees. Independent per-input full-value
return checks therefore do not establish a full-value aggregate wallet return.

The end-to-end Core regression obtains two releases from separate, independently
verified setup/sale/return packages in the same synthetic wallet. Their package
graphs do not prevent the same composition. A separate mixed-family proof shows
that a `SINGLE|ANYONECANPAY` sale and an `ALL|ANYONECANPAY` return can also share
one owned payment: the return input funds the sale's paired output. Recovery-only
duplicate detection therefore does not establish aggregate sale proceeds either.

`ALL` and `DEFAULT` bind the input vector and reject that composition. Different
fixed output scripts prevent two such return signatures sharing the one output;
this alone is not a proof against mixed-family overlap. `SINGLE|ANYONECANPAY` binds
each input's corresponding output, requiring a distinct paired payment for each
input in a valid completion.

These are proofs of signature scope, not new signing authority or proof of a
recovery registry. A batch boundary, review expiry, sale sibling, fresh process
or separate approval cannot cryptographically prevent reuse of released
`ALL|ANYONECANPAY` signatures. The approved policy allows the existing scoped return authorization with explicit
acceptance of this residual risk. Core must disclose that payments can be shared;
wallet review must not promise an exclusive refund. These proofs deliberately
continue to reproduce the risk; it has not been eliminated. Broader independent
request support and any claim of guaranteed recovery require separate review. A seed or older backup cannot reconstruct unpublished
signature history from the chain. Local bookkeeping alone cannot prove that
no compatible authorization was released elsewhere or before a restore.
This evidence does not establish relay or settlement for
arbitrary transactions or identify a transaction's business purpose.
