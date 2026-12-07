# zinc-core-wasm

WebAssembly (`wasm-bindgen`) bindings for [`zinc-core`](../../README.md).

This crate is a workspace-internal packaging adapter (`publish = false`) built with
`wasm-pack` using `--out-name zinc_core`. Native Rust consumers should depend on
`zinc-core` directly.
