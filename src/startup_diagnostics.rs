//! Explicit local diagnostic span hook. No storage, console or network output.
//! Native execution is unchanged unless a host installs a sink via [`set_sink`].

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

#[cfg_attr(not(feature = "network"), allow(dead_code))]
#[derive(Clone, Copy)]
pub(crate) enum Phase {
    InitialTip,
    Coverage,
    Funding,
    Validation,
    FinalTip,
    Apply,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::InitialTip => "initial-tip",
            Self::Coverage => "coverage",
            Self::Funding => "funding",
            Self::Validation => "validation",
            Self::FinalTip => "final-tip",
            Self::Apply => "apply",
        }
    }
}

/// Closed numeric diagnostic entry emitted to an optional host sink.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticEntry {
    pub event: &'static str,
    pub phase: &'static str,
    pub started_at_ms: f64,
    pub at: f64,
    pub duration_ms: f64,
    pub aborted: bool,
}

/// Host-installed diagnostic sink (used by `zinc-core-wasm` to bridge to a local benchmark hook).
pub struct DiagnosticSink {
    pub is_active: fn() -> bool,
    pub now_ms: fn() -> f64,
    pub emit: fn(&DiagnosticEntry),
}

static SINK: OnceLock<DiagnosticSink> = OnceLock::new();

/// Install the process/realm-wide diagnostic sink once. Subsequent calls are ignored.
pub fn set_sink(sink: DiagnosticSink) {
    let _ = SINK.set(sink);
}

/// Holds only numeric timing and static categories, never request/wallet data.
/// Dropping a failed or cancelled future records an aborted interval.
pub(crate) struct Span {
    event: &'static str,
    phase: &'static str,
    started: Option<web_time::Instant>,
    started_at_ms: f64,
}

impl Span {
    pub(crate) fn phase(phase: Phase) -> Self {
        Self::start("core-phase", phase.name())
    }

    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    pub(crate) fn admission(url: &str) -> Self {
        // The URL is inspected only to choose a fixed category; never retained.
        Self::start("core-admission", endpoint(url))
    }

    fn start(event: &'static str, phase: &'static str) -> Self {
        let (started, started_at_ms) = match SINK.get() {
            Some(sink) if (sink.is_active)() => (Some(web_time::Instant::now()), (sink.now_ms)()),
            _ => (None, 0.0),
        };
        Self {
            event,
            phase,
            started,
            started_at_ms,
        }
    }

    pub(crate) fn finish(mut self) {
        self.emit(false);
    }

    fn emit(&mut self, aborted: bool) {
        let Some(started) = self.started.take() else {
            return;
        };
        let Some(sink) = SINK.get() else {
            return;
        };
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        let entry = DiagnosticEntry {
            event: self.event,
            phase: self.phase,
            started_at_ms: self.started_at_ms,
            at: self.started_at_ms + duration_ms,
            duration_ms,
            aborted,
        };
        static EMITTED: AtomicUsize = AtomicUsize::new(0);
        // Hard bound per realm, even if the installed sink is unbounded.
        let mut current = EMITTED.load(Ordering::Relaxed);
        loop {
            if current >= 4096 {
                return;
            }
            match EMITTED.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        (sink.emit)(&entry);
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        self.emit(true);
    }
}

#[cfg_attr(not(feature = "network"), allow(dead_code))]
fn endpoint(url: &str) -> &'static str {
    let Some((_, rest)) = url.split_once("://") else {
        return "other";
    };
    let path_and_query = rest.find('/').map_or("", |slash| &rest[slash..]);
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    if path.ends_with("/blocks/tip/hash") {
        "tip"
    } else if path.contains("/scripthash/") {
        if path.ends_with("/utxo") {
            "utxo"
        } else {
            "script"
        }
    } else if path.contains("/tx/") || path == "/txs/outspends" {
        if path.contains("/outspend/") || path == "/txs/outspends" {
            "outspend"
        } else {
            "transaction"
        }
    } else if path.contains("/address/") {
        "address"
    } else if path.contains("/block-height/") {
        "block-hash"
    } else if path.contains("/blocks") {
        "blocks"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_never_echo_identifiers_or_queries() {
        for (path, expected) in [
            ("scripthash/private?secret=x", "script"),
            ("scripthash/private/utxo", "utxo"),
            ("tx/private/outspend/123", "outspend"),
            ("txs/outspends?txids=private", "outspend"),
            ("tx/private", "transaction"),
            ("blocks/tip/hash", "tip"),
            ("block-height/42", "block-hash"),
            ("blocks", "blocks"),
            ("private", "other"),
        ] {
            assert_eq!(
                endpoint(&format!("https://private.invalid/{path}")),
                expected
            );
        }
        assert_eq!(endpoint("not a URL with private data"), "other");
    }

    #[test]
    fn schema_is_closed_and_numeric() {
        let value = serde_json::to_value(DiagnosticEntry {
            event: "core-phase",
            phase: Phase::Coverage.name(),
            started_at_ms: 1.0,
            at: 2.0,
            duration_ms: 1.0,
            aborted: true,
        })
        .unwrap();
        let keys: std::collections::BTreeSet<_> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "event",
                "phase",
                "startedAtMs",
                "at",
                "durationMs",
                "aborted"
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(value["aborted"], true);
    }
}
