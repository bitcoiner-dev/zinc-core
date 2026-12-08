## Summary
<!-- What changed and why? -->

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy -p zinc-core -p zinc-core-wasm --locked --all-targets --all-features -- -D warnings`
- [ ] `cargo test -p zinc-core --locked --all-features`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc -p zinc-core --locked --no-deps --all-features`
- [ ] `cargo +1.88.0 check -p zinc-core --locked --lib --no-default-features` and `--all-features`
- [ ] Security / signing-policy impact considered (no weakened asset-preservation guards)
