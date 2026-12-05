# Zinc BDK Esplora adapter

This is the Zinc-maintained `zinc-bdk-esplora` package, version 0.1.0. Upstream documentation is retained below for API context. Install
this package explicitly to use it with Zinc Core 0.13.0:

```toml
bdk_esplora = { package = "zinc-bdk-esplora", version = "=0.1.0" }
```

This package is async-only: upstream's blocking `EsploraExt` trait and the
`blocking*` features are not included.

See [Zinc changes](ZINC-PATCH.md) for provenance, differences and test setup.
The upstream installation and release instructions below refer to upstream,
not to this package.

---

# BDK Esplora

BDK Esplora extends [`esplora-client`] (with the extension trait
[`EsploraAsyncExt`]) to update [`bdk_chain`] structures from an Esplora server.

The extension traits are primarily intended to satisfy [`SyncRequest`]s with [`sync`] and
[`FullScanRequest`]s with [`full_scan`].

## Usage

For async-only:
```toml
bdk_esplora = { version = "0.19", features = ["async"] }
```

For async-only (with https):

You can additionally specify to use either rustls or native-tls, e.g. `async-https-native`.
```toml
bdk_esplora = { version = "0.19", features = ["async-https"] }
```

For async-only (with tokio):
```toml
bdk_esplora = { version = "0.19", features = ["async", "tokio"] }
```

To use the extension trait:
```rust
#[cfg(feature = "async")]
use bdk_esplora::EsploraAsyncExt;
```

For a full example, refer to [`example_wallet_esplora_async`](https://github.com/bitcoindevkit/bdk/tree/master/examples/example_wallet_esplora_async).

[`esplora-client`]: https://docs.rs/esplora-client/
[`bdk_chain`]: https://docs.rs/bdk-chain/
[`EsploraAsyncExt`]: crate::EsploraAsyncExt
[`SyncRequest`]: bdk_core::spk_client::SyncRequest
[`FullScanRequest`]: bdk_core::spk_client::FullScanRequest
[`sync`]: crate::EsploraAsyncExt::sync
[`full_scan`]: crate::EsploraAsyncExt::full_scan
