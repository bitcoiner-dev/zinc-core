# Zinc Esplora extensions

Source: crates.io `esplora-client` 0.12.3, MIT (LICENSE retained).
The retained fork changes the async client and API types, and removes the
blocking client. This is more than a transport hook; review the complete fork before
replacing it with a published upstream version.

The runtime `Sleeper` gains default no-op before-request/after-response hooks.
GET attempts and the single POST dispatch invoke them. Zinc's SyncSleeper
implements these using Core's shared origin scheduler; BDK's internal HTTP
calls therefore participate without reimplementing BDK or Esplora parsing.
No broadcast retries are added. Other sleepers retain upstream behavior.

On native targets, ordinary and revalidating requests use separate reusable
HTTP connection pools for standard 20-second clients. Explicit proxies, URL
credentials, custom headers and custom timeouts stay isolated. Retry policy,
request snapshots and wallet data remain local to each client.

The async client also provides fresh script-hash statistics, confirmed-history
pagination, bounded batched outspend reads, and request-scoped transaction and
outspend snapshots. Core's current-state and Activity code calls these extensions.
The current-output path bounds each funding body response at 16 MiB and
individual outspend responses at 16 KiB. Individual checks use the same
fresh-read policy as batches and ignore any preloaded snapshot.
Removing the path patch without equivalent APIs fails package compilation.

This fork is packaged as `zinc-esplora-client` 0.1.2. The Rust library name is
still `esplora_client`; Cargo dependency aliases keep existing source imports
working. Core and `zinc-bdk-esplora` depend explicitly on this package. Consumers
do not need a `[patch]` table. It is a Zinc-maintained fork, not an official
Esplora Client release.

Version 0.1.2 raises `MAX_OUTSPENDS_BATCH_IDS` from 8 to 50 (matching upstream
`mempool/electrs`), adds bounded `/scripthash/{h}/txs/chain` page fetches
(16 MiB cap), and supports request-scoped shared chain reads (`SharedChainReads`)
so dual-wallet roles share tip, recent blocks, and block-height lookups within
a single sync.

Upstream authors and the MIT notice are retained. Core's mock-server contracts
exercise Zinc's extensions without Bitcoin or Electrs daemons. No production implementation was changed to introduce the new package.

The fork is async-only. Upstream's blocking client (`BlockingClient`,
`Builder::build_blocking`, the `Error::Minreq` variant and the `blocking*`
features) and its Minreq HTTP dependency are removed; Core uses only the async
client. The inherited daemon-based test suite compared the blocking and async
clients, so it is removed with them, together with its `electrsd` and
`lazy_static` dev-dependencies.
