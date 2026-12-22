# Zinc BDK Esplora adapter

Based on the published `bdk_esplora` 0.22.3 source, licensed MIT OR Apache-2.0.
Both upstream license texts are retained. This is a Zinc-maintained package,
not an official Bitcoin Dev Kit release.

After finding chain agreement sequentially, the adapter reads missing historical
anchor hashes in height order with up to four concurrent requests, respecting a
smaller caller limit. Duplicate heights share one lookup within that update.

`sync_with_funding` starts from an operation-local BDK update. Core validates
the current outputs and spend status before passing it in. Already supplied
transactions are deduplicated against monitored txids. The adapter reconciles
all anchors together before returning. Standard sync starts with an empty update.

One `map_or(true, ...)` expression uses
the equivalent `is_none_or(...)` spelling for the workspace's lint checks. The package is named
`zinc-bdk-esplora`; its `esplora-client` dependency is explicitly aliased to
`zinc-esplora-client` 0.1.2. This keeps the adapter and Core on the same client
type without a consuming workspace's `[patch]` table. The library import remains
`bdk_esplora` for source compatibility. Version 0.1.2 adds optional shared
operation-local tip, recent-blocks, and block-height reuse across dual-wallet
roles during a single Esplora sync.

The package is async-only: upstream's blocking `EsploraExt` (`blocking_ext.rs`)
and the `blocking*` features are removed, because the client no longer has a
blocking implementation. Core uses only `EsploraAsyncExt`.

The upstream daemon-based integration harness is not included in this adapter
package. Core's deterministic backend/current-state contracts exercise this
adapter with its actual Zinc client. Neither this package nor its build scripts
download or start Bitcoin or Electrs daemons.
