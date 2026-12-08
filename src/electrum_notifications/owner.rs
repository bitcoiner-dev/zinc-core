use super::{
    protocol::{Protocol, MAX_MESSAGE_BYTES, REQUEST_TIMEOUT},
    websocket::WsStream,
    NotificationFailure, WatchScope,
};
use serde::Serialize;
use std::{
    fmt,
    net::{IpAddr, ToSocketAddrs},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::{watch, Semaphore},
    task::JoinHandle,
    time::{sleep, sleep_until, timeout, Instant},
};

const KEEPALIVE: Duration = Duration::from_secs(120);
// Cloudflare and common HTTP reverse proxies drop idle WebSockets around 100s;
// keep Electrum WebSocket sessions alive and verified end-to-end every 45s.
const KEEPALIVE_WS: Duration = Duration::from_secs(45);
static DNS_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    WebSocket,
}

/// TLS by default (`ssl://` for raw Electrum TCP or `wss://` for Electrum over
/// WebSocket). Plaintext (`tcp://` / `ws://`) is restricted to literal private
/// or loopback addresses or `localhost` for leased tests. No URL credentials,
/// query or fragment.
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationEndpoint {
    host: String,
    port: u16,
    tls: bool,
    transport: Transport,
    path: String,
}

impl fmt::Debug for NotificationEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationEndpoint")
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl NotificationEndpoint {
    pub fn parse(input: &str) -> Result<Self, NotificationFailure> {
        let invalid = NotificationFailure::Endpoint;
        if input.len() > 2048 {
            return Err(invalid);
        }
        let url = reqwest::Url::parse(input).map_err(|_| invalid)?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid);
        }
        let (tls, transport, default_port) = match url.scheme() {
            "ssl" => (true, Transport::Tcp, None),
            "tcp" => (false, Transport::Tcp, None),
            "wss" => (true, Transport::WebSocket, Some(443)),
            "ws" => (false, Transport::WebSocket, Some(80)),
            _ => return Err(invalid),
        };
        let path = match transport {
            Transport::Tcp => {
                if !matches!(url.path(), "" | "/") {
                    return Err(invalid);
                }
                String::new()
            }
            Transport::WebSocket => {
                let raw_path = url.path();
                if raw_path
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
                {
                    return Err(invalid);
                }
                if raw_path.is_empty() {
                    "/".to_owned()
                } else {
                    raw_path.to_owned()
                }
            }
        };
        let host = url
            .host_str()
            .ok_or(invalid)?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(invalid);
        }
        let port = url
            .port()
            .or(default_port)
            .filter(|port| *port != 0)
            .ok_or(invalid)?;
        if !tls && !plaintext_host(&host) {
            return Err(invalid);
        }
        Ok(Self {
            host,
            port,
            tls,
            transport,
            path,
        })
    }
}

fn plaintext_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
            Ok(IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
            Err(_) => false,
        }
}

/// A shell constructs this only while a wallet is open and visible. Replacing
/// or clearing it retires the previous socket and its entire script scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchRequest {
    pub endpoint: NotificationEndpoint,
    pub scope: WatchScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    Idle,
    Connecting,
    Subscribing,
    Ready,
    Backoff,
}

/// A bounded latest-value channel, not an unbounded event queue. `revision`
/// increases on initial/reconnected readiness and every distinct change hint.
/// A fresh read must acknowledge the revision captured BEFORE that read;
/// acknowledging the latest revision at completion would lose concurrent events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NotificationState {
    /// Changes on every scope/endpoint replacement, even within one wallet.
    pub scope_id: u64,
    pub generation: Option<u64>,
    pub status: NotificationStatus,
    pub revision: u64,
    pub covered_scripts: usize,
    pub failure: Option<NotificationFailure>,
}

/// Transport-only checkpoint. This does not certify wallet or asset data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotificationReadToken {
    scope_id: u64,
    generation: Option<u64>,
    revision: u64,
}

impl NotificationState {
    pub fn read_token(&self) -> Option<NotificationReadToken> {
        (self.status == NotificationStatus::Ready
            && self.generation.is_some()
            && self.covered_scripts > 0)
            .then_some(NotificationReadToken {
                scope_id: self.scope_id,
                generation: self.generation,
                revision: self.revision,
            })
    }

    /// Call only AFTER the shell applies successful, coherent Core + Ord reads.
    /// False means another read is required or polling fallback must resume.
    pub fn matches_completed_read(&self, token: NotificationReadToken) -> bool {
        self.read_token() == Some(token)
    }
}

pub struct NotificationOwner {
    request: watch::Sender<RequestSlot>,
    output: watch::Sender<NotificationState>,
    state: watch::Receiver<NotificationState>,
    task: JoinHandle<()>,
}

#[derive(Clone, Default)]
struct RequestSlot {
    serial: u64,
    request: Option<WatchRequest>,
}

struct Publisher {
    input: watch::Receiver<RequestSlot>,
    output: watch::Sender<NotificationState>,
    serial: u64,
}

impl Publisher {
    fn publish(
        &self,
        generation: Option<u64>,
        status: NotificationStatus,
        scripts: usize,
        failure: Option<NotificationFailure>,
        changed: bool,
    ) {
        // Hold the input read lock through publication. Replacement takes its
        // write lock then publishes the new context, so no retired actor can
        // republish a stale Ready state after replace() returns.
        let input = self.input.borrow();
        if input.serial != self.serial {
            return;
        }
        publish(
            &self.output,
            self.serial,
            generation,
            status,
            scripts,
            failure,
            changed,
        );
    }
}

impl NotificationOwner {
    /// Requires a Tokio runtime. The owner retains no private keys or wallet.
    pub fn start() -> Result<Self, NotificationFailure> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| NotificationFailure::Connection)?;
        let (request, input) = watch::channel(RequestSlot::default());
        let (output, state) = watch::channel(NotificationState {
            scope_id: 0,
            generation: None,
            status: NotificationStatus::Idle,
            revision: 0,
            covered_scripts: 0,
            failure: None,
        });
        let task = runtime.spawn(run(input, output.clone()));
        Ok(Self {
            request,
            output,
            state,
            task,
        })
    }

    pub fn replace(&self, request: Option<WatchRequest>) {
        self.request.send_if_modified(|current| {
            if current.request == request {
                false
            } else {
                current.serial = current
                    .serial
                    .checked_add(1)
                    .expect("notification scope counter exhausted");
                let generation = request.as_ref().map(|request| request.scope.generation());
                current.request = request;
                publish(
                    &self.output,
                    current.serial,
                    generation,
                    if generation.is_some() {
                        NotificationStatus::Connecting
                    } else {
                        NotificationStatus::Idle
                    },
                    0,
                    None,
                    false,
                );
                true
            }
        });
    }

    pub fn subscribe(&self) -> watch::Receiver<NotificationState> {
        self.state.clone()
    }

    /// A synchronous context fence: immediately hides an old generation even
    /// before the actor has had a chance to close its socket.
    pub fn snapshot(&self) -> NotificationState {
        self.state.borrow().clone()
    }
}

impl Drop for NotificationOwner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn publish(
    output: &watch::Sender<NotificationState>,
    scope_id: u64,
    generation: Option<u64>,
    status: NotificationStatus,
    scripts: usize,
    failure: Option<NotificationFailure>,
    changed: bool,
) {
    output.send_modify(|state| {
        if changed {
            state.revision = state.revision.saturating_add(1);
        }
        state.generation = generation;
        state.scope_id = scope_id;
        state.status = status;
        state.covered_scripts = scripts;
        state.failure = failure;
    });
}

async fn run(mut input: watch::Receiver<RequestSlot>, output: watch::Sender<NotificationState>) {
    loop {
        let slot = input.borrow_and_update().clone();
        let publisher = Publisher {
            input: input.clone(),
            output: output.clone(),
            serial: slot.serial,
        };
        match slot.request {
            None => {
                publisher.publish(None, NotificationStatus::Idle, 0, None, false);
                if input.changed().await.is_err() {
                    return;
                }
            }
            Some(request) => {
                // Biased cancellation is checked before connection work, every
                // protocol read/write and backoff. No detached socket task exists.
                tokio::select! {
                    biased;
                    _ = input.changed() => {},
                    () = reconnect(&request, &publisher) => {},
                }
            }
        }
    }
}

async fn reconnect(request: &WatchRequest, output: &Publisher) {
    let mut attempt: u32 = 0;
    loop {
        output.publish(
            Some(request.scope.generation()),
            NotificationStatus::Connecting,
            0,
            None,
            false,
        );
        let result = connection(request, output).await;
        if output.output.borrow().status == NotificationStatus::Ready {
            attempt = 0;
        }
        let failure = result.err().unwrap_or(NotificationFailure::Disconnected);
        output.publish(
            Some(request.scope.generation()),
            NotificationStatus::Backoff,
            0,
            Some(failure),
            false,
        );
        let base = 1u64 << attempt.min(6);
        // 0–25% jitter, capped at 60 s. One actor and a latest-value channel
        // keep resource use bounded even through sustained provider failure.
        let delay = Duration::from_millis(
            (base * 1000 + rand::random::<u64>() % (base * 250 + 1)).min(60_000),
        );
        sleep(delay).await;
        attempt = attempt.saturating_add(1);
    }
}

trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}

async fn connect(endpoint: &NotificationEndpoint) -> Result<Box<dyn Socket>, NotificationFailure> {
    let host = endpoint.host.clone();
    let port = endpoint.port;
    let slots = DNS_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(2)))
        .clone();
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| NotificationFailure::Connection)?;
    // A canceled system resolver may keep running. Its permit stays inside the
    // blocking task until it exits, preventing unbounded resolver/thread growth.
    let addresses = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|addresses| addresses.take(16).collect::<Vec<_>>())
    })
    .await
    .map_err(|_| NotificationFailure::Connection)?
    .map_err(|_| NotificationFailure::Connection)?;
    let mut stream = None;
    for address in addresses {
        if !endpoint.tls && !plaintext_host(&address.ip().to_string()) {
            continue;
        }
        if let Ok(socket) = TcpStream::connect(address).await {
            stream = Some(socket);
            break;
        }
    }
    let stream = stream.ok_or(NotificationFailure::Connection)?;
    stream
        .set_nodelay(true)
        .map_err(|_| NotificationFailure::Connection)?;
    if !endpoint.tls {
        return Ok(Box::new(stream));
    }
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<rustls::RootCertStore>();
    // rustls 0.23.48 deprecates the ring provider because it lacks post-quantum
    // key exchange. Moving to another provider is a separate, reviewed change.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| NotificationFailure::Tls)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(endpoint.host.clone())
        .map_err(|_| NotificationFailure::Endpoint)?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|_| NotificationFailure::Tls)?;
    Ok(Box::new(stream))
}

enum NotificationStream<S> {
    Tcp {
        reader: BufReader<S>,
        partial: Vec<u8>,
    },
    WebSocket(WsStream<S>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> NotificationStream<S> {
    fn keepalive_interval(&self) -> Duration {
        match self {
            Self::Tcp { .. } => KEEPALIVE,
            Self::WebSocket(_) => KEEPALIVE_WS,
        }
    }

    async fn write_message(&mut self, bytes: &[u8]) -> Result<(), NotificationFailure> {
        match self {
            Self::Tcp { reader, .. } => write(reader, bytes).await,
            Self::WebSocket(ws) => ws.write_text(bytes).await,
        }
    }

    async fn read_message(&mut self) -> Result<Vec<u8>, NotificationFailure> {
        match self {
            Self::Tcp { reader, partial } => read_frame(reader, partial).await,
            Self::WebSocket(ws) => ws.read_message().await,
        }
    }
}

async fn connection(request: &WatchRequest, output: &Publisher) -> Result<(), NotificationFailure> {
    let socket = timeout(REQUEST_TIMEOUT, connect(&request.endpoint))
        .await
        .map_err(|_| NotificationFailure::Timeout)??;
    let stream = match request.endpoint.transport {
        Transport::Tcp => NotificationStream::Tcp {
            reader: BufReader::new(socket),
            partial: Vec::new(),
        },
        Transport::WebSocket => NotificationStream::WebSocket(
            WsStream::handshake(
                socket,
                &request.endpoint.host,
                request.endpoint.port,
                request.endpoint.tls,
                &request.endpoint.path,
            )
            .await?,
        ),
    };
    run_session(stream, request, output).await
}

#[cfg(test)]
async fn session(
    socket: impl Socket,
    request: &WatchRequest,
    output: &Publisher,
) -> Result<(), NotificationFailure> {
    run_session(
        NotificationStream::Tcp {
            reader: BufReader::new(socket),
            partial: Vec::new(),
        },
        request,
        output,
    )
    .await
}

async fn run_session<S: Socket>(
    mut stream: NotificationStream<S>,
    request: &WatchRequest,
    output: &Publisher,
) -> Result<(), NotificationFailure> {
    output.publish(
        Some(request.scope.generation()),
        NotificationStatus::Subscribing,
        0,
        None,
        false,
    );
    let mut protocol = Protocol::new(&request.scope);
    stream.write_message(&protocol.start()).await?;
    let keepalive_interval = stream.keepalive_interval();
    let mut keepalive = Instant::now() + keepalive_interval;
    loop {
        let deadline = protocol.deadline().unwrap_or(keepalive);
        tokio::select! {
            biased;
            () = sleep_until(deadline) => {
                if protocol.deadline().is_some() { return Err(NotificationFailure::Timeout); }
                if let Some(ping) = protocol.ping() { stream.write_message(&ping).await?; }
                keepalive = Instant::now() + keepalive_interval;
            }
            message = stream.read_message() => {
                let (accepted, next) = protocol.accept(&message?)?;
                if let Some(next) = next { stream.write_message(&next).await?; }
                for request in protocol.fill_window() { stream.write_message(&request).await?; }
                if accepted.ready {
                    output.publish(Some(request.scope.generation()), NotificationStatus::Ready,
                        request.scope.script_count(), None, accepted.changed);
                }
            }
        }
    }
}

async fn write<S: AsyncWrite + Unpin>(
    socket: &mut S,
    bytes: &[u8],
) -> Result<(), NotificationFailure> {
    timeout(REQUEST_TIMEOUT, async {
        socket.write_all(bytes).await?;
        socket.flush().await
    })
    .await
    .map_err(|_| NotificationFailure::Timeout)?
    .map_err(|_| NotificationFailure::Connection)
}

// Unlike read_until, this never allocates an unbounded server-controlled line.
// Partial data lives outside the future so keepalive selection is cancel-safe.
async fn read_frame<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    partial: &mut Vec<u8>,
) -> Result<Vec<u8>, NotificationFailure> {
    loop {
        let bytes = reader
            .fill_buf()
            .await
            .map_err(|_| NotificationFailure::Connection)?;
        if bytes.is_empty() {
            return Err(NotificationFailure::Disconnected);
        }
        let end = bytes.iter().position(|byte| *byte == b'\n');
        let count = end.map_or(bytes.len(), |end| end + 1);
        if partial.len() + count > MAX_MESSAGE_BYTES {
            return Err(NotificationFailure::MessageLimit);
        }
        partial.extend_from_slice(&bytes[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(std::mem::take(partial));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{consensus::serialize, Network, ScriptBuf};
    use serde_json::{json, Value};
    use tokio::{io::AsyncReadExt, net::TcpListener};

    fn scope(generation: u64, script: u8) -> WatchScope {
        WatchScope::from_scripts(
            generation,
            Network::Regtest,
            [ScriptBuf::from_bytes(vec![script])],
        )
        .unwrap()
    }
    async fn listener() -> (TcpListener, NotificationEndpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            NotificationEndpoint::parse(&format!("tcp://{}", listener.local_addr().unwrap()))
                .unwrap();
        (listener, endpoint)
    }
    async fn rpc<S: AsyncRead + Unpin>(socket: &mut BufReader<S>) -> Value {
        let mut bytes = Vec::new();
        let message = timeout(Duration::from_secs(3), read_frame(socket, &mut bytes))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&message).unwrap()
    }
    async fn send<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut BufReader<S>, value: Value) {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        socket.write_all(&bytes).await.unwrap();
    }
    async fn bootstrap(listener: &TcpListener) -> (BufReader<TcpStream>, String) {
        let (socket, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut socket = BufReader::new(socket);
        let request = rpc(&mut socket).await;
        assert_eq!(request["method"], "server.version");
        send(
            &mut socket,
            json!({"id":request["id"],"result":["fixture","1.4"]}),
        )
        .await;
        let request = rpc(&mut socket).await;
        assert_eq!(request["method"], "blockchain.block.header");
        send(&mut socket,json!({"id":request["id"],"result":hex::encode(serialize(&bitcoin::blockdata::constants::genesis_block(Network::Regtest).header))})).await;
        let header = rpc(&mut socket).await;
        assert_eq!(header["method"], "blockchain.headers.subscribe");
        let script = rpc(&mut socket).await;
        assert_eq!(script["method"], "blockchain.scripthash.subscribe");
        send(&mut socket,json!({"id":header["id"],"result":{"height":1,"hex":hex::encode(serialize(&bitcoin::blockdata::constants::genesis_block(Network::Regtest).header))}})).await;
        send(&mut socket, json!({"id":script["id"],"result":null})).await;
        (socket, script["params"][0].as_str().unwrap().to_owned())
    }
    async fn observed(
        receiver: &mut watch::Receiver<NotificationState>,
        predicate: impl Fn(&NotificationState) -> bool,
    ) -> NotificationState {
        timeout(Duration::from_secs(4), async {
            loop {
                let state = receiver.borrow_and_update().clone();
                if predicate(&state) {
                    return state;
                }
                receiver.changed().await.unwrap();
            }
        })
        .await
        .expect("notification state deadline")
    }

    #[test]
    fn endpoint_policy_rejects_plaintext_remote_credentials_and_hidden_paths() {
        for input in [
            "tcp://example.org:50001",
            "tcp://electrum.lan:60001",
            "ssl://user:pass@example.org:50002",
            "ssl://example.org:50002/path",
            "ssl://example.org:50002?q=secret",
            "ssl://example.org:50002#secret",
            "https://example.org:443",
            "ws://example.org:80",
            "ssl://example.org",
            "ssl://example.org:0",
            "http://127.0.0.1:1",
        ] {
            assert!(NotificationEndpoint::parse(input).is_err(), "{input}");
        }
        for input in [
            "tcp://127.0.0.1:1",
            "tcp://192.168.1.2:3",
            "tcp://[::1]:4",
            "tcp://localhost:5",
            "ssl://example.org:50002",
        ] {
            let endpoint = NotificationEndpoint::parse(input).unwrap();
            assert!(!format!("{endpoint:?}").contains(input));
        }
    }

    #[tokio::test]
    async fn actual_socket_delivers_pending_confirmed_then_retires_on_lock() {
        let (listener, endpoint) = listener().await;
        let owner = NotificationOwner::start().unwrap();
        let mut state = owner.subscribe();
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(7, 0x51),
        }));
        let (mut socket, hash) = bootstrap(&listener).await;
        let first = observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        assert_eq!(
            (first.generation, first.covered_scripts, first.revision),
            (Some(7), 1, 1)
        );
        for (revision, status) in [(2, "a".repeat(64)), (3, "b".repeat(64))] {
            send(
                &mut socket,
                json!({"method":"blockchain.scripthash.subscribe","params":[hash,status]}),
            )
            .await;
            observed(&mut state, |s| s.revision == revision).await;
        }
        owner.replace(None);
        assert_eq!(owner.snapshot().status, NotificationStatus::Idle);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), socket.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(owner.snapshot().generation, None);
    }

    #[tokio::test]
    async fn same_wallet_scope_replacement_is_synchronously_fenced_and_closes_old_socket() {
        let (listener, endpoint) = listener().await;
        let owner = NotificationOwner::start().unwrap();
        let mut state = owner.subscribe();
        owner.replace(Some(WatchRequest {
            endpoint: endpoint.clone(),
            scope: scope(7, 0x51),
        }));
        let (mut old, old_hash) = bootstrap(&listener).await;
        let first = observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(7, 0x52),
        }));
        let immediate = owner.snapshot();
        assert!(immediate.scope_id > first.scope_id);
        assert_ne!(immediate.status, NotificationStatus::Ready);
        assert_eq!(immediate.covered_scripts, 0);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), old.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let (_new, new_hash) = bootstrap(&listener).await;
        assert_ne!(old_hash, new_hash);
        let fresh = observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        assert_eq!(fresh.scope_id, immediate.scope_id);
        assert!(fresh.revision > first.revision);
    }

    #[tokio::test]
    async fn disconnect_marks_coverage_unhealthy_and_reconnect_requires_another_read() {
        let (listener, endpoint) = listener().await;
        let owner = NotificationOwner::start().unwrap();
        let mut state = owner.subscribe();
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(1, 0x51),
        }));
        let (socket, _) = bootstrap(&listener).await;
        observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        drop(socket);
        let failed = observed(&mut state, |s| s.status == NotificationStatus::Backoff).await;
        assert_eq!(failed.covered_scripts, 0);
        assert_eq!(failed.failure, Some(NotificationFailure::Disconnected));
        let (_socket, _) = bootstrap(&listener).await;
        let recovered = observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        assert_eq!(recovered.revision, 2);
    }

    #[tokio::test]
    async fn paused_handshake_is_canceled_without_waiting_for_its_deadline() {
        let (listener, endpoint) = listener().await;
        let owner = NotificationOwner::start().unwrap();
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(1, 0x51),
        }));
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        assert_eq!(rpc(&mut socket).await["method"], "server.version");
        owner.replace(None);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), socket.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(owner.snapshot().status, NotificationStatus::Idle);
    }

    #[tokio::test]
    async fn dropping_owner_closes_socket_and_state_channel() {
        let (listener, endpoint) = listener().await;
        let owner = NotificationOwner::start().unwrap();
        let mut state = owner.subscribe();
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(1, 0x51),
        }));
        let (mut socket, _) = bootstrap(&listener).await;
        observed(&mut state, |s| s.status == NotificationStatus::Ready).await;
        drop(owner);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), socket.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        while state.changed().await.is_ok() {}
    }

    #[tokio::test]
    async fn retired_actor_cannot_republish_into_a_new_scope() {
        let owner = NotificationOwner::start().unwrap();
        let publisher = Publisher {
            input: owner.request.subscribe(),
            output: owner.output.clone(),
            serial: 0,
        };
        owner.replace(Some(WatchRequest {
            endpoint: NotificationEndpoint::parse("tcp://127.0.0.1:1").unwrap(),
            scope: scope(1, 0x51),
        }));
        let current = owner.snapshot();
        publisher.publish(Some(99), NotificationStatus::Ready, 10, None, true);
        assert_eq!(owner.snapshot(), current);
    }

    #[tokio::test]
    async fn bounded_frames_retain_partials_across_cancellation_and_reject_oversized_input() {
        let (read, mut write) = tokio::io::duplex(MAX_MESSAGE_BYTES * 2);
        let mut read = BufReader::new(read);
        let mut partial = Vec::new();
        write.write_all(b"part").await.unwrap();
        assert!(timeout(
            Duration::from_millis(10),
            read_frame(&mut read, &mut partial)
        )
        .await
        .is_err());
        assert_eq!(partial, b"part");
        write.write_all(b"ial\nnext\n").await.unwrap();
        assert_eq!(
            read_frame(&mut read, &mut partial).await.unwrap(),
            b"partial\n"
        );
        assert_eq!(
            read_frame(&mut read, &mut partial).await.unwrap(),
            b"next\n"
        );
        write
            .write_all(&vec![b'x'; MAX_MESSAGE_BYTES + 1])
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut read, &mut partial).await.err(),
            Some(NotificationFailure::MessageLimit)
        );
        assert!(partial.len() <= MAX_MESSAGE_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_handshake_and_ping_time_out_without_being_kept_alive_by_notifications() {
        for stall_ping in [false, true] {
            let request = WatchRequest {
                endpoint: NotificationEndpoint::parse("tcp://127.0.0.1:1").unwrap(),
                scope: scope(1, 0x51),
            };
            let (_input_sender, input) = watch::channel(RequestSlot {
                serial: 1,
                request: Some(request.clone()),
            });
            let (output, _state) = watch::channel(NotificationState {
                scope_id: 1,
                generation: Some(1),
                status: NotificationStatus::Connecting,
                revision: 0,
                covered_scripts: 0,
                failure: None,
            });
            let publisher = Publisher {
                input,
                output,
                serial: 1,
            };
            let (client, server) = tokio::io::duplex(8192);
            let task = tokio::spawn(async move { session(client, &request, &publisher).await });
            let mut server = BufReader::new(server);
            let version = rpc(&mut server).await;
            if !stall_ping {
                tokio::time::advance(REQUEST_TIMEOUT).await;
                assert_eq!(task.await.unwrap(), Err(NotificationFailure::Timeout));
                continue;
            }
            send(
                &mut server,
                json!({"id":version["id"],"result":["fixture","1.4"]}),
            )
            .await;
            let genesis = rpc(&mut server).await;
            let hex = hex::encode(serialize(
                &bitcoin::blockdata::constants::genesis_block(Network::Regtest).header,
            ));
            send(&mut server, json!({"id":genesis["id"],"result":hex})).await;
            let header = rpc(&mut server).await;
            let script = rpc(&mut server).await;
            send(
                &mut server,
                json!({"id":header["id"],"result":{"height":1,"hex":hex}}),
            )
            .await;
            send(&mut server, json!({"id":script["id"],"result":null})).await;
            tokio::task::yield_now().await;
            tokio::time::advance(KEEPALIVE).await;
            assert_eq!(rpc(&mut server).await["method"], "server.ping");
            send(&mut server,json!({"method":"blockchain.scripthash.subscribe","params":[script["params"][0],"a".repeat(64)]})).await;
            tokio::time::advance(REQUEST_TIMEOUT).await;
            assert_eq!(task.await.unwrap(), Err(NotificationFailure::Timeout));
        }
    }

    #[tokio::test]
    async fn event_during_read_scope_replacement_or_failure_cannot_acknowledge_old_read() {
        let owner = NotificationOwner::start().unwrap();
        let mut state = owner.snapshot();
        assert!(state.read_token().is_none());
        state.status = NotificationStatus::Ready;
        state.generation = Some(1);
        state.covered_scripts = 1;
        state.revision = 4;
        let read = state.read_token().unwrap();
        assert!(state.matches_completed_read(read));
        let mut changed = state.clone();
        changed.revision += 1;
        assert!(!changed.matches_completed_read(read));
        let mut replaced = state.clone();
        replaced.scope_id += 1;
        assert!(!replaced.matches_completed_read(read));
        let mut failed = state;
        failed.status = NotificationStatus::Backoff;
        assert!(!failed.matches_completed_read(read));
    }

    #[test]
    fn websocket_endpoint_policy_allows_remote_wss_and_rejects_remote_plaintext_ws() {
        assert!(NotificationEndpoint::parse("wss://electrum-ws.zincwallet.app").is_ok());
        assert!(NotificationEndpoint::parse("wss://electrum-ws.zincwallet.app:443/ws").is_ok());
        assert!(NotificationEndpoint::parse("ws://127.0.0.1:60002").is_ok());
        assert!(NotificationEndpoint::parse("ws://localhost:60002/").is_ok());
        assert!(NotificationEndpoint::parse("ws://10.0.0.5:60002").is_ok());
        // Remote plaintext ws:// must be rejected just like remote tcp://.
        assert_eq!(
            NotificationEndpoint::parse("ws://electrum-ws.zincwallet.app"),
            Err(NotificationFailure::Endpoint)
        );
        assert_eq!(
            NotificationEndpoint::parse("wss://user:pass@electrum-ws.zincwallet.app"),
            Err(NotificationFailure::Endpoint)
        );
        assert_eq!(
            NotificationEndpoint::parse("wss://electrum-ws.zincwallet.app/?token=1"),
            Err(NotificationFailure::Endpoint)
        );
    }

    async fn ws_server_handshake(socket: &mut BufReader<TcpStream>) {
        let mut key = None;
        let mut line = String::new();
        loop {
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((name, val)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    key = Some(val.trim().to_owned());
                }
            }
        }
        let accept = super::super::websocket::compute_accept_key(&key.expect("ws key"));
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        socket
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
    }

    async fn ws_server_read_text(socket: &mut BufReader<TcpStream>) -> Value {
        let mut hdr = [0u8; 2];
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0] & 0x0f, 0x1, "expected masked client text frame");
        assert_ne!(hdr[1] & 0x80, 0, "client frames must be masked");
        let len_code = hdr[1] & 0x7f;
        let len = if len_code == 126 {
            let mut ext = [0u8; 2];
            socket.read_exact(&mut ext).await.unwrap();
            usize::from(u16::from_be_bytes(ext))
        } else {
            usize::from(len_code)
        };
        let mut mask = [0u8; 4];
        socket.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        socket.read_exact(&mut payload).await.unwrap();
        for (idx, b) in payload.iter_mut().enumerate() {
            *b ^= mask[idx & 3];
        }
        serde_json::from_slice(&payload).unwrap()
    }

    async fn ws_server_send_frame(socket: &mut BufReader<TcpStream>, opcode: u8, payload: &[u8]) {
        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.push(0x80 | (opcode & 0x0f));
        if payload.len() <= 125 {
            frame.push(payload.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        socket.get_mut().write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn websocket_notification_owner_handshakes_reaches_ready_and_receives_push_hints() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = NotificationEndpoint::parse(&format!(
            "ws://{}/ws",
            listener.local_addr().unwrap()
        ))
        .unwrap();

        let owner = NotificationOwner::start().unwrap();
        let mut states = owner.subscribe();
        owner.replace(Some(WatchRequest {
            endpoint,
            scope: scope(7, 0x51),
        }));

        let (raw_socket, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut server = BufReader::new(raw_socket);
        ws_server_handshake(&mut server).await;

        let version = ws_server_read_text(&mut server).await;
        assert_eq!(version["method"], "server.version");
        ws_server_send_frame(
            &mut server,
            0x1,
            serde_json::to_vec(&json!({"id": version["id"], "result": ["ws-fixture", "1.4"]}))
                .unwrap()
                .as_slice(),
        )
        .await;

        let genesis = ws_server_read_text(&mut server).await;
        assert_eq!(genesis["method"], "blockchain.block.header");
        let genesis_hex = hex::encode(serialize(
            &bitcoin::blockdata::constants::genesis_block(Network::Regtest).header,
        ));
        ws_server_send_frame(
            &mut server,
            0x1,
            serde_json::to_vec(&json!({"id": genesis["id"], "result": genesis_hex}))
                .unwrap()
                .as_slice(),
        )
        .await;

        let header = ws_server_read_text(&mut server).await;
        let script = ws_server_read_text(&mut server).await;
        let scripthash = script["params"][0].as_str().unwrap().to_owned();
        // Send a server Ping control frame before responses to exercise Ping/Pong handling.
        ws_server_send_frame(&mut server, 0x9, b"hb").await;
        // Batch both responses in a single newline-delimited WebSocket text frame.
        let mut batched = serde_json::to_vec(
            &json!({"id": header["id"], "result": {"height": 100, "hex": genesis_hex}}),
        )
        .unwrap();
        batched.push(b'\n');
        batched.extend_from_slice(
            &serde_json::to_vec(&json!({"id": script["id"], "result": null})).unwrap(),
        );
        ws_server_send_frame(&mut server, 0x1, &batched).await;

        // Read client Pong reply to our Ping.
        let mut pong_hdr = [0u8; 2];
        server.read_exact(&mut pong_hdr).await.unwrap();
        assert_eq!(pong_hdr[0] & 0x0f, 0xA, "expected Pong reply");
        let mut pong_mask = [0u8; 4];
        server.read_exact(&mut pong_mask).await.unwrap();
        let mut pong_body = vec![0u8; usize::from(pong_hdr[1] & 0x7f)];
        server.read_exact(&mut pong_body).await.unwrap();
        for (idx, b) in pong_body.iter_mut().enumerate() {
            *b ^= pong_mask[idx & 3];
        }
        assert_eq!(pong_body, b"hb");

        // Wait for Ready state.
        let ready = timeout(Duration::from_secs(3), async {
            loop {
                let s = states.borrow_and_update().clone();
                if s.status == NotificationStatus::Ready {
                    break s;
                }
                states.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(ready.covered_scripts, 1);
        let initial_rev = ready.revision;

        // Push a scripthash status change over WebSocket and confirm revision advances.
        ws_server_send_frame(
            &mut server,
            0x1,
            serde_json::to_vec(&json!({
                "method": "blockchain.scripthash.subscribe",
                "params": [scripthash, "b".repeat(64)]
            }))
            .unwrap()
            .as_slice(),
        )
        .await;

        let updated = timeout(Duration::from_secs(3), async {
            loop {
                let s = states.borrow_and_update().clone();
                if s.revision > initial_rev {
                    break s;
                }
                states.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(updated.status, NotificationStatus::Ready);
        assert_eq!(updated.revision, initial_rev + 1);
    }
}
