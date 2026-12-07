# zinc-core-wasm

WebAssembly (`wasm-bindgen`) adapter crate for [`zinc-core`](../../README.md).

This crate is a workspace-internal build target (`publish = false`) that wraps
the pure-Rust `zinc-core` library for browser and extension hosts without
pulling `wasm-bindgen`, `js-sys`, or panic-hook dependencies into native
`zinc-core` consumers.

## Building

From the repository root:

```bash
wasm-pack build crates/zinc-core-wasm --target web --release \
  --out-dir ../../target/wasm-audit --out-name zinc_core
node scripts/audit-wasm-exports.mjs target/wasm-audit/zinc_core_bg.wasm
```

Passing `--out-name zinc_core` preserves the canonical `zinc_core.js`,
`zinc_core.d.ts`, and `zinc_core_bg.wasm` artifact names.

## Features

- `default = ["network", "vault"]`: canonical production build (Esplora/Ord
  sync + version-3 vault helpers; Linked-Agents `sign-intent` exports omitted).
- `sign-intent`: opt-in Linked-Agents pairing and sign-intent bindings
  (tested in CI via `--features sign-intent`).
- `debug`: enables verbose `zinc-core/debug` diagnostics.
