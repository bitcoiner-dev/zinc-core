//! One admission budget per HTTP origin, shared by all Core clients/tasks.
//!
//! Bounded startup dispatch followed by smooth steady-state admission prevents
//! address probes from exhausting a reverse proxy's burst allowance. Queued
//! calls remain cancellable and operation deadlines must include admission.
//! This is process/WASM-instance local, not a cross-device or cross-IP quota.

use crate::work_admission::{Permit, Priority, Ticket, WorkAdmission};
use esplora_client::Sleeper;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use web_time::Instant;

// Four immediate requests, then ~29/s for at most 192 total startup requests.
// This stays under the deployed 30/s Esplora rate and leaves about a third
// of the 20/s + 100 Ord burst for unpaced media. Ord, custom origins and
// registry overflow stay at ~15/s after startup.
// 192 covers a typical selected-account restore (discovery, coverage and
// funding reads) at the startup rate. It is NOT a
// continuously refilling token bucket. Only 60 seconds without dispatches or
// responses rearms startup. Wallet/account changes never reset the origin.
// Only the dedicated hosted Esplora origin has a known 30/s budget. Ramp
// from 67 to 42 ms (~24/s) over 40 consecutive successful responses. Leave
// headroom for other clients. Never change the shared burst or cooldown.
const HOSTED_ESPLORA: &str = "https://esplora.zincwallet.app";
const SPACING: Duration = Duration::from_millis(67);
const STARTUP_SPACING: Duration = Duration::from_millis(34);
const STARTUP_REQUESTS: u16 = 192;
const IMMEDIATE_REQUESTS: u8 = 4;
const IDLE_RESET: Duration = Duration::from_secs(60);
const MAX_ORIGINS: usize = 128;

#[derive(Clone)]
struct Schedule {
    hosted_successes: Option<u8>,
    next: Option<Instant>,
    cooldown: Option<Instant>,
    overloads: u32,
    startup_remaining: u16,
    immediate_remaining: u8,
    last_activity: Option<Instant>,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            hosted_successes: None,
            next: None,
            cooldown: None,
            overloads: 0,
            startup_remaining: STARTUP_REQUESTS,
            immediate_remaining: IMMEDIATE_REQUESTS,
            last_activity: None,
        }
    }
}

impl Schedule {
    fn steady_spacing(&self) -> Duration {
        let steps = self.hosted_successes.unwrap_or(0).min(40) / 8;
        SPACING.saturating_sub(Duration::from_millis(u64::from(steps) * 5))
    }

    fn wait(&self, now: Instant) -> Duration {
        // Overload cooldown is never bypassed, including by immediate credit.
        self.next
            .filter(|_| self.immediate_remaining == 0)
            .into_iter()
            .chain(self.cooldown)
            .max()
            .map_or(Duration::ZERO, |until| until.saturating_duration_since(now))
    }

    fn admit(&mut self, now: Instant) -> Duration {
        if self.overloads == 0
            && self
                .last_activity
                .is_some_and(|last| now.saturating_duration_since(last) >= IDLE_RESET)
            && self.cooldown.is_none_or(|until| until <= now)
        {
            self.startup_remaining = STARTUP_REQUESTS;
            self.immediate_remaining = IMMEDIATE_REQUESTS;
            self.next = None;
            if let Some(successes) = &mut self.hosted_successes {
                *successes = 0;
            }
        }
        let wait = self.wait(now);
        if wait.is_zero() {
            let spacing = if self.startup_remaining > 0 {
                STARTUP_SPACING
            } else {
                self.steady_spacing()
            };
            self.startup_remaining = self.startup_remaining.saturating_sub(1);
            self.immediate_remaining = self.immediate_remaining.saturating_sub(1);
            self.next = Some(now + spacing);
            self.last_activity = Some(now);
        }
        wait
    }

    fn observe(&mut self, now: Instant, status: u16, retry_after: Option<&str>) {
        self.last_activity = Some(now);
        if let Some(successes) = &mut self.hosted_successes {
            if (200..300).contains(&status) && self.cooldown.is_none_or(|until| until <= now) {
                *successes = successes.saturating_add(1).min(40);
            } else {
                *successes = 0;
            }
        }
        if matches!(status, 429 | 503) {
            // Never retry an overloaded provider with startup credit, even
            // after a long Retry-After. Resume at the conservative steady rate.
            self.startup_remaining = 0;
            self.immediate_remaining = 0;
            // Concurrent failures from the same wave share one backoff step.
            if self.cooldown.is_none_or(|until| until <= now) {
                self.overloads = self.overloads.saturating_add(1).min(5);
            }
            let backoff = Duration::from_secs((1u64 << self.overloads).min(30));
            let requested = crate::backend_error::parse_retry_after_ms(retry_after)
                .map(Duration::from_millis)
                .unwrap_or_default();
            let until = now + backoff.max(requested);
            self.cooldown = Some(self.cooldown.map_or(until, |old| old.max(until)));
        } else if (200..300).contains(&status) && self.cooldown.is_none_or(|until| until <= now) {
            // A success already in flight must not erase a newer overload.
            self.overloads = 0;
            self.cooldown = None;
        }
    }
}

struct ShellWaiter {
    ticket: Ticket,
    permit: Option<Permit>,
    expires: Instant,
}
#[derive(Default)]
struct ShellQueue {
    next_id: u32,
    waiting: HashMap<u32, ShellWaiter>,
}
struct Origin {
    turn: Arc<WorkAdmission>,
    schedule: Mutex<Schedule>,
    shell: Mutex<ShellQueue>,
}
impl Default for Origin {
    fn default() -> Self {
        Self {
            turn: WorkAdmission::new(1),
            schedule: Mutex::default(),
            shell: Mutex::default(),
        }
    }
}
const SHELL_LEASE: Duration = Duration::from_secs(1);
const SHELL_POLL: Duration = Duration::from_millis(25);
const MAX_SHELL_WAITERS: usize = 256;

#[derive(Default)]
struct Registry {
    origins: HashMap<String, Arc<Origin>>,
    // Bound memory even for callers creating arbitrary custom origins. Overflow
    // shares a conservative budget instead of silently bypassing pacing.
    overflow: Arc<Origin>,
}

impl Registry {
    fn get(&mut self, url: &str) -> Arc<Origin> {
        let Ok(url) = reqwest::Url::parse(url) else {
            return self.overflow.clone();
        };
        let key = url.origin().ascii_serialization();
        if let Some(origin) = self.origins.get(&key) {
            return origin.clone();
        }
        if self.origins.len() == MAX_ORIGINS {
            return self.overflow.clone();
        }
        let origin = Arc::new(Origin::for_key(&key));
        self.origins.insert(key, origin.clone());
        origin
    }
}

fn origin(url: &str) -> Arc<Origin> {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    if let Some(origin) = test_scope::get(url) {
        return origin;
    }
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(url)
}

// Socket fixtures own transient origins. Keep their complete production pacing
// state separate from unrelated negative-response fixtures after the bounded
// process registry fills. No override exists in release or WASM builds.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod test_scope {
    use super::*;

    fn registry() -> &'static Mutex<HashMap<String, Arc<Origin>>> {
        static SCOPES: OnceLock<Mutex<HashMap<String, Arc<Origin>>>> = OnceLock::new();
        SCOPES.get_or_init(Mutex::default)
    }

    pub(crate) struct Guard {
        key: String,
        origin: Arc<Origin>,
    }

    pub(crate) fn isolate(url: &str) -> Guard {
        isolate_as(url, "")
    }

    // Model the production policy behind a loopback fixture. Never direct
    // HTTP traffic at the hosted origin or share the fixture's rate state.
    pub(crate) fn isolate_hosted_esplora(url: &str) -> Guard {
        isolate_as(url, HOSTED_ESPLORA)
    }

    // Best-case admission from a fresh origin with healthy responses.
    pub(crate) fn fresh_delay(requests: usize, hosted: bool) -> Duration {
        let mut schedule = Schedule {
            hosted_successes: hosted.then_some(40),
            ..Default::default()
        };
        let now = Instant::now();
        schedule
            .project(now, requests)
            .saturating_duration_since(now)
    }

    fn isolate_as(url: &str, policy: &str) -> Guard {
        let url = reqwest::Url::parse(url).expect("fixture URL");
        let host = url.host_str().unwrap_or_default();
        let allowed = host == "localhost"
            || host.ends_with(".invalid")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        assert!(allowed, "test pacing scopes require a fixture origin");
        let key = url.origin().ascii_serialization();
        let origin = Arc::new(Origin::for_key(policy));
        let mut scopes = registry().lock().unwrap();
        assert!(!scopes.contains_key(&key), "fixture origin already owned");
        scopes.insert(key.clone(), origin.clone());
        Guard { key, origin }
    }

    pub(super) fn get(url: &str) -> Option<Arc<Origin>> {
        let key = reqwest::Url::parse(url)
            .ok()?
            .origin()
            .ascii_serialization();
        registry().lock().unwrap().get(&key).cloned()
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let mut scopes = registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if scopes
                .get(&self.key)
                .is_some_and(|origin| Arc::ptr_eq(origin, &self.origin))
            {
                scopes.remove(&self.key);
            }
        }
    }
}

impl Origin {
    fn for_key(key: &str) -> Self {
        let schedule = Schedule {
            hosted_successes: (key == HOSTED_ESPLORA).then_some(0),
            ..Default::default()
        };
        Self {
            schedule: Mutex::new(schedule),
            ..Self::default()
        }
    }

    fn snapshot(&self) -> Schedule {
        self.schedule
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn reap_shell(&self) {
        let now = Instant::now();
        self.shell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .waiting
            .retain(|_, waiter| waiter.expires > now);
    }
    async fn acquire(&self, priority: Priority) {
        let acquire = self.turn.acquire(priority);
        futures_util::pin_mut!(acquire);
        // A crashed shell cannot strand a queue ticket or reserve a rate slot.
        let _turn = loop {
            self.reap_shell();
            let tick = crate::builder::SyncSleeper::sleep(SHELL_POLL);
            futures_util::pin_mut!(tick);
            if let futures_util::future::Either::Left((permit, _)) =
                futures_util::future::select(acquire.as_mut(), tick).await
            {
                break permit;
            }
        };
        loop {
            let wait = {
                let mut state = self
                    .schedule
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = Instant::now();
                state.admit(now)
            };
            if wait.is_zero() {
                return;
            }
            // No slot is reserved while waiting. Cancellation drops the lock and
            // cannot leave phantom reservations delaying a later wallet request.
            crate::builder::SyncSleeper::sleep(wait).await;
        }
    }
}

// Forecast on a copy. No tickets or rate credit are consumed. Use current
// feedback only; never assume the next responses will improve throughput.
impl Schedule {
    fn project(&mut self, mut at: Instant, count: usize) -> Instant {
        for _ in 0..count {
            let wait = self.admit(at);
            if !wait.is_zero() {
                at += wait;
                let remaining = self.admit(at);
                debug_assert!(remaining.is_zero());
            }
        }
        at
    }
}

/// Project the sequential tip checks, all scripts and the closing tip.
/// When chain and Ord share an origin, they also share its remaining burst.
pub(crate) fn probe_delay(chain: &str, ord: Option<&str>, scripts: usize) -> Duration {
    let chain_origin = origin(chain);
    let mut schedule = chain_origin.snapshot();
    let start = Instant::now();
    let mut at = start;
    if let Some(url) = ord {
        at = schedule.project(at, 1);
        let ord_origin = origin(url);
        at = if Arc::ptr_eq(&ord_origin, &chain_origin) {
            schedule.project(at, 1)
        } else {
            ord_origin.snapshot().project(at, 1)
        };
    }
    schedule
        .project(at, scripts + 1)
        .saturating_duration_since(start)
}

pub(crate) async fn before_request(url: &str) {
    before_request_with_priority(url, Priority::Foreground).await;
}

pub(crate) async fn before_request_with_priority(url: &str, priority: Priority) {
    let timing = crate::startup_diagnostics::Span::admission(url);
    origin(url).acquire(priority).await;
    timing.finish();
}

pub fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
    origin(url)
        .schedule
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .observe(Instant::now(), status, retry_after);
}

/// Non-blocking admission for shell HTTP requests. Zero admits exactly one
/// request; a positive value is a delay to wait before asking again (not a
/// reservation). Shells pass origins only, through their existing trusted RPC.
pub fn backend_request_delay(url: &str) -> u32 {
    let origin = origin(url);
    origin.reap_shell();
    let mut ticket = origin.turn.register(Priority::Background);
    let Some(_permit) = ticket.poll(None) else {
        return 100;
    };
    let mut state = origin
        .schedule
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let wait = state.admit(now);
    if wait.is_zero() {
        0
    } else {
        wait.as_millis().saturating_add(1).min(u128::from(u32::MAX)) as u32
    }
}

/// Persistent background admission for shell presentation reads. IDs identify
/// only local queue entries, not wallets. Zero refuses a full queue; no bypass.
pub fn backend_request_begin(url: &str) -> u32 {
    begin_shell_request(url, Priority::Background)
}

/// Selected-screen reads share the same origin budget and cooldown. Fairness
/// still gives a queued background reader a turn after three foreground grants.
pub fn backend_request_begin_foreground(url: &str) -> u32 {
    begin_shell_request(url, Priority::Foreground)
}

fn begin_shell_request(url: &str, priority: Priority) -> u32 {
    let origin = origin(url);
    origin.reap_shell();
    let mut shell = origin
        .shell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if shell.waiting.len() >= MAX_SHELL_WAITERS {
        return 0;
    }
    let Some(id) = shell.next_id.checked_add(1) else {
        return 0;
    };
    shell.next_id = id;
    shell.waiting.insert(
        id,
        ShellWaiter {
            ticket: origin.turn.register(priority),
            permit: None,
            expires: Instant::now() + SHELL_LEASE,
        },
    );
    id
}
/// `u32::MAX` means expired/unknown: callers fail the attempt, never requeue or
/// replay it automatically. Positive delay keeps the same FIFO position.
pub fn backend_request_poll(url: &str, id: u32) -> u32 {
    let origin = origin(url);
    origin.reap_shell();
    let mut shell = origin
        .shell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(waiter) = shell.waiting.get_mut(&id) else {
        return u32::MAX;
    };
    waiter.expires = Instant::now() + SHELL_LEASE;
    if waiter.permit.is_none() {
        waiter.permit = waiter.ticket.poll(None);
    }
    if waiter.permit.is_none() {
        return SHELL_POLL.as_millis() as u32;
    }
    let wait = origin
        .schedule
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .admit(Instant::now());
    if wait.is_zero() {
        shell.waiting.remove(&id);
        0
    } else {
        wait.min(SHELL_POLL).as_millis().saturating_add(1) as u32
    }
}
pub fn backend_request_cancel(url: &str, id: u32) {
    origin(url)
        .shell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .waiting
        .remove(&id);
}

pub fn backend_response_observed(url: &str, status: u16, retry_after: Option<String>) {
    after_response(url, status, retry_after.as_deref());
}

/// Dispatch exactly once through Core's shared pacing policy. Use for raw
/// discovery/Ord/fee HTTP calls; Esplora (including BDK) uses `SyncSleeper` hooks.
/// No retries, redirects beyond reqwest's policy, or provider changes are added.
pub async fn send(builder: reqwest::RequestBuilder) -> Result<reqwest::Response, reqwest::Error> {
    send_with_priority(builder, Priority::Foreground).await
}

pub async fn send_background(
    builder: reqwest::RequestBuilder,
) -> Result<reqwest::Response, reqwest::Error> {
    send_with_priority(builder, Priority::Background).await
}

async fn send_with_priority(
    builder: reqwest::RequestBuilder,
    priority: Priority,
) -> Result<reqwest::Response, reqwest::Error> {
    let (client, request) = builder.build_split();
    let request = request?;
    let url = request.url().to_string();
    let timing = crate::startup_diagnostics::Span::admission(&url);
    origin(&url).acquire(priority).await;
    timing.finish();
    let response = client.execute(request).await?;
    after_response(
        &url,
        response.status().as_u16(),
        response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn fixture_scope_shares_real_pacing_and_restores_normal_origin_on_drop() {
        let url = "http://pacing-scope-owned.invalid";
        let normal = origin(url);
        let guard = test_scope::isolate(url);
        let scoped = origin(url);
        assert!(!Arc::ptr_eq(&normal, &scoped));
        assert!(Arc::ptr_eq(&scoped, &origin(&format!("{url}/other/path"))));
        assert!(test_scope::get("http://pacing-scope-unowned.invalid").is_none());
        after_response(url, 503, Some("12"));
        let foreground = backend_request_begin_foreground(url);
        assert!(backend_request_poll(url, foreground) > 0);
        assert_eq!(scoped.schedule.lock().unwrap().startup_remaining, 0);
        assert!(scoped.schedule.lock().unwrap().wait(Instant::now()) > Duration::from_secs(11));
        backend_request_cancel(url, foreground);
        drop(guard);
        assert!(test_scope::get(url).is_none());
        assert!(Arc::ptr_eq(&normal, &origin(url)));
    }

    #[test]
    fn shell_foreground_passes_background_fifo_but_preserves_its_fourth_turn() {
        let url = "https://shell-visible-balance-priority.invalid";
        let origin = origin(url);
        let background = backend_request_begin(url);
        let background_second = backend_request_begin(url);
        let foreground: Vec<_> = (0..4)
            .map(|_| backend_request_begin_foreground(url))
            .collect();
        assert!(backend_request_poll(url, background) > 0);
        assert!(backend_request_poll(url, foreground[1]) > 0);
        for ticket in &foreground[..3] {
            assert_eq!(backend_request_poll(url, *ticket), 0);
        }
        assert!(backend_request_poll(url, foreground[3]) > 0);
        assert!(backend_request_poll(url, background_second) > 0);
        assert_eq!(backend_request_poll(url, background), 0);
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS - 4
        );
        backend_request_cancel(url, foreground[3]);
        backend_request_cancel(url, background_second);
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS - 4
        );
        assert!(origin.shell.lock().unwrap().waiting.is_empty());
    }

    #[test]
    fn shell_foreground_cannot_bypass_shared_overload_cooldown() {
        let url = "https://shell-visible-balance-cooldown.invalid";
        after_response(url, 503, Some("12"));
        let foreground = backend_request_begin_foreground(url);
        assert!(backend_request_poll(url, foreground) > 0);
        assert_eq!(origin(url).schedule.lock().unwrap().startup_remaining, 0);
        backend_request_cancel(url, foreground);
        assert!(origin(url).shell.lock().unwrap().waiting.is_empty());
    }

    #[test]
    fn shell_fifo_cancellation_expiry_and_shared_credit() {
        let url = "https://shell-priority-test.invalid";
        let origin = origin(url);
        let first = backend_request_begin(url);
        let second = backend_request_begin(url);
        assert!(first > 0 && second > first);
        assert!(backend_request_poll(url, second) > 0);
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS
        );
        backend_request_cancel(url, first);
        assert_eq!(backend_request_poll(url, second), 0);
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS - 1
        );
        let abandoned = backend_request_begin(url);
        origin
            .shell
            .lock()
            .unwrap()
            .waiting
            .get_mut(&abandoned)
            .unwrap()
            .expires = Instant::now();
        origin.reap_shell();
        assert_eq!(backend_request_poll(url, abandoned), u32::MAX);
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS - 1
        );
    }

    #[test]
    fn shell_and_core_lanes_obey_the_same_cooldown_without_replay() {
        let url = "https://shell-cooldown-test.invalid";
        let origin = origin(url);
        after_response(url, 429, Some("12"));
        let id = backend_request_begin(url);
        assert!(backend_request_poll(url, id) > 0);
        let state = origin.schedule.lock().unwrap();
        assert_eq!(state.startup_remaining, 0);
        assert!(state.wait(Instant::now()) > Duration::from_secs(11));
        drop(state);
        backend_request_cancel(url, id);
        assert!(origin.shell.lock().unwrap().waiting.is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn mixed_priority_waiters_share_startup_and_cancel_without_rate_debt() {
        let origin = Origin::default();
        futures_util::future::join_all((0..6).map(|i| {
            origin.acquire(if i % 2 == 0 {
                Priority::Foreground
            } else {
                Priority::Background
            })
        }))
        .await;
        assert_eq!(
            origin.schedule.lock().unwrap().startup_remaining,
            STARTUP_REQUESTS - 6
        );
        let before = origin.schedule.lock().unwrap().startup_remaining;
        assert!(tokio::time::timeout(
            Duration::from_millis(1),
            origin.acquire(Priority::Background)
        )
        .await
        .is_err());
        assert_eq!(origin.schedule.lock().unwrap().startup_remaining, before);
    }

    #[test]
    fn origin_budget_ignores_path_credentials_and_default_port() {
        let mut registry = Registry::default();
        let a = registry.get("https://example.com/address/a");
        assert!(Arc::ptr_eq(
            &a,
            &registry.get("https://user:secret@example.com:443/tx/b?token=private")
        ));
        assert!(!Arc::ptr_eq(
            &a,
            &registry.get("https://example.com:444/tx/b")
        ));
        assert!(!registry.origins.keys().next().unwrap().contains("secret"));
    }

    #[test]
    fn registry_is_bounded_without_unpaced_overflow() {
        let mut registry = Registry::default();
        for i in 0..MAX_ORIGINS {
            registry.get(&format!("https://host{i}.invalid"));
        }
        assert!(Arc::ptr_eq(
            &registry.get("https://overflow-a.invalid"),
            &registry.get("https://overflow-b.invalid")
        ));
        assert_eq!(registry.origins.len(), MAX_ORIGINS);
    }

    #[test]
    fn cooldown_coalesces_honors_retry_after_and_survives_inflight_success() {
        let now = Instant::now();
        let mut s = Schedule::default();
        s.observe(now, 503, None);
        s.observe(now, 429, Some("12"));
        s.observe(now, 200, None);
        assert_eq!(s.overloads, 1);
        assert_eq!(s.wait(now), Duration::from_secs(12));
        s.observe(now + Duration::from_secs(12), 503, None);
        assert_eq!(
            s.wait(now + Duration::from_secs(12)),
            Duration::from_secs(4)
        );
        s.observe(now + Duration::from_secs(16), 200, None);
        assert_eq!(s.wait(now + Duration::from_secs(16)), Duration::ZERO);
        assert_eq!(s.overloads, 0);
        s.observe(now, 429, Some("999999"));
        assert_eq!(s.wait(now), Duration::from_secs(300));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn concurrent_clients_share_admission_and_cancellation_leaves_no_debt() {
        let origin = Origin::default();
        let start = Instant::now();
        futures_util::future::join_all((0..6).map(|_| origin.acquire(Priority::Foreground))).await;
        assert!(start.elapsed() >= STARTUP_SPACING * 2);
        // Timeout a queued caller; only the last dispatched request owns a slot.
        assert!(tokio::time::timeout(
            Duration::from_millis(1),
            origin.acquire(Priority::Foreground)
        )
        .await
        .is_err());
        let next = origin.schedule.lock().unwrap().next.unwrap();
        assert!(next <= Instant::now() + SPACING);
    }

    #[test]
    fn only_reviewed_esplora_can_ramp_and_overload_retires_the_ramp() {
        let mut registry = Registry::default();
        let now = Instant::now();
        for url in [
            "https://esplora.zincwallet.app.other.invalid",
            "https://esplora.zincwallet.app:444",
            "http://esplora.zincwallet.app",
            "https://ord.zincwallet.app",
            "https://esplora-signet.zincwallet.app",
        ] {
            let mut state = registry.get(url).snapshot();
            for _ in 0..60 {
                state.observe(now, 200, None);
            }
            assert_eq!(state.steady_spacing(), SPACING);
        }
        let hosted = registry.get("https://esplora.zincwallet.app:443/blocks");
        assert!(Arc::ptr_eq(&hosted, &registry.get(HOSTED_ESPLORA)));
        let mut state = hosted.snapshot();
        let mut time = state.project(now, usize::from(STARTUP_REQUESTS));
        for expected in [62, 57, 52, 47, 42, 42] {
            for _ in 0..8 {
                time = state.project(time, 1);
                state.observe(time, 200, None);
            }
            assert_eq!(state.steady_spacing(), Duration::from_millis(expected));
        }
        state.observe(time, 429, Some("12"));
        // Late successes during the cooldown cannot accelerate recovery.
        for _ in 0..40 {
            state.observe(time, 200, None);
        }
        assert_eq!(state.admit(time), Duration::from_secs(12));
        assert_eq!(state.steady_spacing(), SPACING);
        time += Duration::from_secs(12);
        assert!(state.admit(time).is_zero());
        assert_eq!(state.admit(time), SPACING);
        assert_eq!(state.startup_remaining, 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn probe_forecast_shares_origins_without_charging_or_reserving_slots() {
        let chain = "https://probe-chain.invalid";
        let ord = "https://probe-ord.invalid";
        let _a = test_scope::isolate(chain);
        let _b = test_scope::isolate(ord);
        let shared = format!("{chain}/ord");
        // Opening hash, two scripts and closing hash consume four immediate
        // slots. A shared Ord origin needs one additional paced admission.
        assert!(probe_delay(chain, Some(ord), 2).is_zero());
        assert_eq!(probe_delay(chain, Some(&shared), 2), STARTUP_SPACING);
        assert_eq!(
            origin(chain).snapshot().immediate_remaining,
            IMMEDIATE_REQUESTS
        );
        assert!(origin(ord).snapshot().next.is_none());
        after_response(ord, 503, Some("30"));
        assert!(probe_delay(chain, Some(ord), 2) > Duration::from_secs(28));
        assert!(probe_delay(chain, None, 2).is_zero());
    }

    #[test]
    fn same_script_count_can_fit_cold_but_exceed_a_warm_custom_budget() {
        let now = Instant::now();
        let mut state = Schedule::default();
        assert!(state.clone().project(now, 132) < now + Duration::from_secs(8));
        let warm = state.project(now, 400);
        assert!(state.clone().project(warm, 132) > warm + Duration::from_secs(8));
        let idle = warm + IDLE_RESET;
        assert!(state.project(idle, 132) < idle + Duration::from_secs(8));
    }

    #[test]
    fn startup_is_bounded_and_only_real_idle_rearms_it() {
        let now = Instant::now();
        let mut s = Schedule::default();
        for _ in 0..IMMEDIATE_REQUESTS {
            assert!(s.admit(now).is_zero());
        }
        assert_eq!(s.admit(now), STARTUP_SPACING);
        // Asking again while queued does not consume credit or reserve a slot.
        assert_eq!(
            s.startup_remaining,
            STARTUP_REQUESTS - u16::from(IMMEDIATE_REQUESTS)
        );
        let mut time = now;
        for _ in u16::from(IMMEDIATE_REQUESTS)..STARTUP_REQUESTS {
            time += STARTUP_SPACING;
            assert!(s.admit(time).is_zero());
        }
        time += STARTUP_SPACING;
        assert!(s.admit(time).is_zero());
        assert_eq!(s.admit(time), SPACING);
        time += SPACING;
        assert!(s.admit(time).is_zero());
        assert_eq!(s.startup_remaining, 0);
        // A normal gap/account transition cannot refill startup credit.
        time += IDLE_RESET.checked_sub(Duration::from_millis(1)).unwrap();
        assert!(s.admit(time).is_zero());
        assert_eq!(s.startup_remaining, 0);
        time += IDLE_RESET;
        assert!(s.admit(time).is_zero());
        assert_eq!(s.startup_remaining, STARTUP_REQUESTS - 1);
        assert_eq!(s.immediate_remaining, IMMEDIATE_REQUESTS - 1);
    }

    #[test]
    fn overload_drops_all_startup_credit_and_response_activity_prevents_refill() {
        let now = Instant::now();
        let mut s = Schedule::default();
        assert!(s.admit(now).is_zero());
        s.observe(now, 429, Some("120"));
        assert_eq!(s.startup_remaining, 0);
        assert_eq!(s.immediate_remaining, 0);
        assert_eq!(s.admit(now + IDLE_RESET), IDLE_RESET);
        assert!(s.admit(now + Duration::from_secs(120)).is_zero());
        assert_eq!(s.admit(now + Duration::from_secs(120)), SPACING);
        s.observe(now + Duration::from_secs(120), 200, None);
        assert_eq!(s.startup_remaining, 0);
        s.observe(now + Duration::from_secs(179), 200, None);
        assert!(s.admit(now + Duration::from_secs(180)).is_zero());
        assert_eq!(s.startup_remaining, 0);
    }

    #[test]
    fn bounded_startup_fits_deployed_ord_and_tight_esplora_budgets() {
        // Unpaced inscription media shares the Ord budget, so startup must
        // leave real burst headroom there, not merely avoid exhausting it.
        for (rate, capacity, headroom) in [(20.0, 100.0, 30.0), (30.0, 5.0, 1.0)] {
            let mut time = Instant::now();
            let mut last = time;
            let mut tokens = capacity;
            let mut lowest = capacity;
            let mut s = Schedule::default();
            for cycle in 0..3 {
                if cycle > 0 {
                    time += IDLE_RESET;
                }
                for _ in 0..500 {
                    let wait = s.admit(time);
                    if !wait.is_zero() {
                        time += wait;
                        assert!(s.admit(time).is_zero());
                    }
                    tokens = (tokens + time.saturating_duration_since(last).as_secs_f64() * rate)
                        .min(capacity);
                    assert!(
                        tokens >= 1.0,
                        "startup exceeds modeled provider burst budget"
                    );
                    lowest = lowest.min(tokens);
                    tokens -= 1.0;
                    last = time;
                }
                assert_eq!(s.startup_remaining, 0);
            }
            assert!(
                lowest >= headroom,
                "startup leaves {lowest:.1} of {capacity} burst tokens"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn raw_and_bdk_clients_share_budget_and_errors_are_not_replayed() {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        // Drain the shared startup allowance, without issuing HTTP traffic,
        // so this transport test exercises steady-state shared admission.
        for _ in 0..STARTUP_REQUESTS {
            origin(&server.url()).acquire(Priority::Foreground).await;
        }
        let tip = server
            .mock("GET", "/blocks/tip/height")
            .with_status(200)
            .with_body("100")
            .expect(1)
            .create_async()
            .await;
        let failure = server
            .mock("GET", "/address/a")
            .with_status(503)
            .with_header("Retry-After", "2")
            .expect(1)
            .create_async()
            .await;
        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        client.get_height().await.unwrap();
        // HTTP response latency may already consume part of the next interval.
        // Verify that the raw transport reserves the same shared schedule,
        // rather than requiring a fixed residual wall-clock sleep after BDK.
        let bdk_deadline = origin(&server.url()).schedule.lock().unwrap().next.unwrap();
        let result = send(reqwest::Client::new().get(format!("{}/address/a", server.url())))
            .await
            .unwrap();
        assert_eq!(result.status(), 503);
        assert!(origin(&server.url())
            .schedule
            .lock()
            .unwrap()
            .next
            .is_some_and(|deadline| deadline >= bdk_deadline + SPACING));
        assert!(
            origin(&server.url())
                .schedule
                .lock()
                .unwrap()
                .wait(Instant::now())
                > Duration::from_secs(1)
        );
        tip.assert_async().await;
        failure.assert_async().await;
    }
}
