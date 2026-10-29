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

`ALL` and `DEFAULT` bind the input vector and reject that composition. Different
fixed output scripts prevent sharing the one output. `SINGLE|ANYONECANPAY` binds
each input's corresponding output, requiring a distinct paired payment for each
input in a valid completion.

These are proofs of signature scope, not new signing authority or proof of a
recovery registry. A batch boundary, review expiry, sale sibling, fresh process
or separate approval cannot cryptographically prevent reuse of released
`ALL|ANYONECANPAY` signatures. Independent recovery must remain gated until its
cross-request payment-reuse boundary is established, including restore, rollback
and reorg handling. This evidence does not establish relay or settlement for
arbitrary transactions or identify a transaction's business purpose.
