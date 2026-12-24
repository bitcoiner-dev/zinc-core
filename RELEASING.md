# Release preparation

These commands build and verify artifacts; they do not publish crates or create
a GitHub release.

## Package layout

| Package | Version | Role |
| --- | --- | --- |
| zinc-esplora-client | 0.1.2 | Async-only Esplora client with Zinc request admission and current-state APIs |
| zinc-bdk-esplora | 0.1.2 | Async-only BDK adapter using the same explicitly named client |
| zinc-core | 0.17.0 | Pure-Rust wallet engine (`rlib`) |
| zinc-core-wasm | 0.17.0 | Workspace-internal `wasm-bindgen` adapter (`publish = false`) |

The helpers retain their upstream licenses and document differences in their
`ZINC-PATCH.md` files. They do not replace upstream crates globally. Normal
consumers need only `zinc-core`; consumers passing concrete Esplora client types
to Core must use the matching Zinc helper instead of the upstream client type.

## Local checks

Rust 1.88 is the library MSRV. Use Cargo 1.92 or newer for workspace packaging:
it stages the local workspace packages in a temporary local registry during
verification. Run from a clean checkout:

```sh
cargo fmt --all -- --check
cargo clippy -p zinc-core -p zinc-core-wasm --locked --all-targets --all-features -- -D warnings
cargo test -p zinc-core --locked --all-features
cargo test -p zinc-core-wasm --locked --lib --all-features
cargo check --workspace --locked --all-features
cargo check -p zinc-core --locked --no-default-features
cargo audit --deny warnings
cargo +1.88.0 check -p zinc-core --locked --lib --no-default-features
cargo +1.88.0 check -p zinc-core --locked --lib --all-features
cargo package --workspace --locked
```

Inspect the archives under `target/package/`. Workspace packaging verifies
the two helpers, `zinc-core`, and the internal `zinc-core-wasm` adapter.
Keep the adapter private (`publish = false`). Do not bypass verification.
Inspect the manifests and file lists for unwanted paths, identities and
secrets. Also run the WASM tests and production export audit in
`CONTRIBUTING.md`; native packaging alone does not qualify WASM or mobile builds.

Core's deterministic unit and mock-server tests remain public-source candidates.
The application release E2E harness is maintained separately. The helpers carry
no daemon tests; no daemon binaries are bundled or downloaded by these packages.

## Eventual publication

Publishing requires a separate explicit decision. The dependency order is
`zinc-esplora-client`, `zinc-bdk-esplora`, then `zinc-core`. Check each helper version in the registry
first. Reuse existing versions when unchanged. For a new helper version,
publish it first and verify its dependent package against the registry.
Verify a new native and WASM consumer with no local paths or patch overrides.
Publish matching source and checksum artifacts to GitHub only after those checks.

The public default branch rejects force pushes, so release commits must reach it
as fast-forwards. Commit as the project identity, check new history for personal
names, emails and local paths before pushing it, and preserve third-party
copyright and contribution notices.
