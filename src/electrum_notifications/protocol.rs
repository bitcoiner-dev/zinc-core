use super::WatchScope;
use bitcoin::{block::Header, consensus::deserialize, Network};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};
use tokio::time::Instant;

pub(super) const MAX_MESSAGE_BYTES: usize = 65_536;
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const REQUEST_WINDOW: usize = 16;

/// Closed failure codes: never include a server response, URL or wallet identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationFailure {
    #[error("invalid notification endpoint")]
    Endpoint,
    #[error("notification connection failed")]
    Connection,
    #[error("notification TLS validation failed")]
    Tls,
    #[error("notification deadline exceeded")]
    Timeout,
    #[error("notification connection closed")]
    Disconnected,
    #[error("notification message exceeds its bound")]
    MessageLimit,
    #[error("invalid notification protocol message")]
    Protocol,
    #[error("notification server rejected a request")]
    Rejected,
    #[error("notification server is on another network")]
    WrongNetwork,
}

enum Pending {
    Version,
    Genesis,
    Header,
    Script(String),
    Ping,
}

#[derive(Default)]
struct ScriptStatus {
    value: Option<String>,
    // A notification can precede its subscription response. The latter must
    // acknowledge coverage without overwriting the more recent notification.
    notified: bool,
}

pub(super) struct Protocol {
    network: Network,
    remaining: VecDeque<String>,
    scripts: BTreeMap<String, ScriptStatus>,
    pending: BTreeMap<u64, (Pending, Instant)>,
    next_id: u64,
    genesis_verified: bool,
    header_acked: bool,
    header_notified: bool,
    header: Option<(u64, bitcoin::BlockHash)>,
    ready: bool,
}

pub(super) struct Accepted {
    pub ready: bool,
    pub changed: bool,
}

impl Protocol {
    pub fn new(scope: &WatchScope) -> Self {
        Self {
            network: scope.network(),
            remaining: scope.hashes().iter().cloned().collect(),
            scripts: BTreeMap::new(),
            pending: BTreeMap::new(),
            next_id: 1,
            genesis_verified: false,
            header_acked: false,
            header_notified: false,
            header: None,
            ready: false,
        }
    }

    fn request(&mut self, kind: Pending, method: &str, params: Value) -> Vec<u8> {
        let id = self.next_id;
        self.next_id += 1;
        self.pending.insert(id, (kind, Instant::now()));
        let mut message = serde_json::to_vec(&json!({"id":id,"method":method,"params":params}))
            .expect("fixed JSON RPC request");
        message.push(b'\n');
        message
    }

    pub fn start(&mut self) -> Vec<u8> {
        // Electrs 3.3 speaks 1.4, not the newer protocol which removes these
        // methods. We close the socket on scope changes; 1.4 has no unsubscribe.
        self.request(Pending::Version, "server.version", json!(["Zinc", "1.4"]))
    }

    pub fn fill_window(&mut self) -> Vec<Vec<u8>> {
        let mut requests = Vec::new();
        if !self.genesis_verified {
            return requests;
        }
        if !self.header_acked
            && !self
                .pending
                .values()
                .any(|(p, _)| matches!(p, Pending::Header))
        {
            requests.push(self.request(Pending::Header, "blockchain.headers.subscribe", json!([])));
        }
        while self.pending.len() < REQUEST_WINDOW {
            let Some(hash) = self.remaining.pop_front() else {
                break;
            };
            self.scripts.insert(hash.clone(), ScriptStatus::default());
            requests.push(self.request(
                Pending::Script(hash.clone()),
                "blockchain.scripthash.subscribe",
                json!([hash]),
            ));
        }
        requests
    }

    pub fn ping(&mut self) -> Option<Vec<u8>> {
        (self.ready && self.pending.is_empty())
            .then(|| self.request(Pending::Ping, "server.ping", json!([])))
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .map(|(_, at)| *at + REQUEST_TIMEOUT)
            .min()
    }

    /// Returns a handshake request only after validating its predecessor.
    pub fn accept(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Accepted, Option<Vec<u8>>), NotificationFailure> {
        use NotificationFailure::{Protocol as Invalid, Rejected, WrongNetwork};
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(NotificationFailure::MessageLimit);
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| Invalid)?;
        let object = value.as_object().ok_or(Invalid)?;
        let mut changed = false;
        let mut next = None;
        if let Some(id) = object.get("id").filter(|id| !id.is_null()) {
            let (pending, _) = self
                .pending
                .remove(&id.as_u64().ok_or(Invalid)?)
                .ok_or(Invalid)?;
            if object.get("error").is_some_and(|error| !error.is_null()) {
                return Err(Rejected);
            }
            let result = object.get("result").ok_or(Invalid)?;
            match pending {
                Pending::Version => {
                    let version = result
                        .as_array()
                        .filter(|a| a.len() == 2)
                        .and_then(|a| a[1].as_str())
                        .ok_or(Invalid)?;
                    if version != "1.4" {
                        return Err(Invalid);
                    }
                    next =
                        Some(self.request(Pending::Genesis, "blockchain.block.header", json!([0])));
                }
                Pending::Genesis => {
                    let header = decode_header(result)?;
                    if header.block_hash()
                        != bitcoin::blockdata::constants::genesis_block(self.network).block_hash()
                    {
                        return Err(WrongNetwork);
                    }
                    self.genesis_verified = true;
                }
                Pending::Header => {
                    let header = header_status(result)?;
                    if !self.header_notified {
                        self.header = Some(header);
                    }
                    self.header_acked = true;
                }
                Pending::Script(hash) => {
                    let status = script_status(result)?;
                    let entry = self.scripts.get_mut(&hash).ok_or(Invalid)?;
                    if !entry.notified {
                        entry.value = status;
                    }
                }
                Pending::Ping => {
                    if !result.is_null() {
                        return Err(Invalid);
                    }
                }
            }
        } else {
            // No requests are accepted from the server. All subscription
            // notifications are bounded and must refer to a requested script.
            if object.contains_key("result") || object.contains_key("error") {
                return Err(Invalid);
            }
            let params = object
                .get("params")
                .and_then(Value::as_array)
                .ok_or(Invalid)?;
            match object
                .get("method")
                .and_then(Value::as_str)
                .ok_or(Invalid)?
            {
                "blockchain.scripthash.subscribe" => {
                    if params.len() != 2 {
                        return Err(Invalid);
                    }
                    let hash = params[0].as_str().ok_or(Invalid)?;
                    let entry = self.scripts.get_mut(hash).ok_or(Invalid)?;
                    let status = script_status(&params[1])?;
                    changed = self.ready && entry.value != status;
                    entry.value = status;
                    entry.notified = true;
                }
                "blockchain.headers.subscribe" => {
                    if !self.genesis_verified || params.len() != 1 {
                        return Err(Invalid);
                    }
                    let header = header_status(&params[0])?;
                    changed = self.ready && self.header != Some(header);
                    self.header = Some(header);
                    self.header_notified = true;
                }
                _ => return Err(Invalid),
            }
        }
        let became_ready = !self.ready
            && self.genesis_verified
            && self.header_acked
            && self.remaining.is_empty()
            && self.pending.is_empty();
        self.ready |= became_ready;
        // Every new connection forces reconciliation even if all statuses are
        // null: a transaction may have arrived between the HTTP read and setup.
        Ok((
            Accepted {
                ready: self.ready,
                changed: changed || became_ready,
            },
            next,
        ))
    }
}

fn decode_header(value: &Value) -> Result<Header, NotificationFailure> {
    let text = value
        .as_str()
        .filter(|text| text.len() == 160)
        .ok_or(NotificationFailure::Protocol)?;
    let bytes = hex::decode(text).map_err(|_| NotificationFailure::Protocol)?;
    deserialize(&bytes).map_err(|_| NotificationFailure::Protocol)
}

fn header_status(value: &Value) -> Result<(u64, bitcoin::BlockHash), NotificationFailure> {
    let height = value
        .get("height")
        .and_then(Value::as_u64)
        .filter(|height| u32::try_from(*height).is_ok())
        .ok_or(NotificationFailure::Protocol)?;
    Ok((
        height,
        decode_header(value.get("hex").ok_or(NotificationFailure::Protocol)?)?.block_hash(),
    ))
}

fn script_status(value: &Value) -> Result<Option<String>, NotificationFailure> {
    if value.is_null() {
        return Ok(None);
    }
    let status = value
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(NotificationFailure::Protocol)?;
    Ok(Some(status.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{consensus::serialize, ScriptBuf};

    fn scope(count: u32) -> WatchScope {
        WatchScope::from_scripts(
            1,
            Network::Regtest,
            (0..count).map(|n| ScriptBuf::from_bytes(n.to_le_bytes().to_vec())),
        )
        .unwrap()
    }
    fn reply(
        protocol: &mut Protocol,
        id: u64,
        value: Value,
    ) -> Result<Accepted, NotificationFailure> {
        protocol
            .accept(&serde_json::to_vec(&json!({"id":id,"result":value})).unwrap())
            .map(|v| v.0)
    }
    fn header(network: Network, height: u64) -> Value {
        json!({"height":height,"hex":hex::encode(serialize(&bitcoin::blockdata::constants::genesis_block(network).header))})
    }
    fn verified(count: u32) -> Protocol {
        let mut protocol = Protocol::new(&scope(count));
        protocol.start();
        let (_, next) = protocol
            .accept(br#"{"id":1,"result":["mempool-electrs","1.4"]}"#)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&next.unwrap()).unwrap()["method"],
            "blockchain.block.header"
        );
        reply(&mut protocol, 2, header(Network::Regtest, 0)["hex"].clone()).unwrap();
        protocol
    }
    fn ready() -> Protocol {
        let mut protocol = verified(1);
        assert_eq!(protocol.fill_window().len(), 2);
        assert!(!reply(&mut protocol, 4, Value::Null).unwrap().ready);
        let accepted = reply(&mut protocol, 3, header(Network::Regtest, 10)).unwrap();
        assert!(accepted.ready && accepted.changed);
        protocol
    }
    fn notify(
        protocol: &mut Protocol,
        method: &str,
        params: Value,
    ) -> Result<Accepted, NotificationFailure> {
        protocol
            .accept(&serde_json::to_vec(&json!({"method":method,"params":params})).unwrap())
            .map(|v| v.0)
    }

    #[test]
    fn no_wallet_hashes_are_sent_before_network_identity_is_verified() {
        for network in [Network::Bitcoin, Network::Testnet, Network::Signet] {
            let mut protocol = Protocol::new(&scope(1));
            protocol.start();
            assert_eq!(protocol.fill_window().len(), 0);
            reply(&mut protocol, 1, json!(["electrs", "1.4"])).unwrap();
            assert_eq!(protocol.fill_window().len(), 0);
            assert_eq!(
                reply(&mut protocol, 2, header(network, 0)["hex"].clone()).err(),
                Some(NotificationFailure::WrongNetwork)
            );
            assert_eq!(protocol.fill_window().len(), 0);
            assert!(protocol.scripts.is_empty());
        }
    }

    #[test]
    fn request_window_and_full_acknowledgment_bound_readiness() {
        let mut protocol = verified(40);
        let mut requests = protocol.fill_window();
        assert_eq!(requests.len(), REQUEST_WINDOW);
        assert_eq!(protocol.fill_window().len(), 0);
        let mut saw_ready = false;
        while let Some(request) = requests.pop() {
            let value: Value = serde_json::from_slice(&request).unwrap();
            let result = if value["method"] == "blockchain.headers.subscribe" {
                header(Network::Regtest, 9)
            } else {
                Value::Null
            };
            let accepted = reply(&mut protocol, value["id"].as_u64().unwrap(), result).unwrap();
            assert!(!saw_ready);
            saw_ready = accepted.ready;
            requests.extend(protocol.fill_window());
            assert!(protocol.pending.len() <= REQUEST_WINDOW);
        }
        assert!(saw_ready);
        assert_eq!(protocol.scripts.len(), 40);
    }

    #[test]
    fn initial_and_reconnected_ready_always_require_a_catch_up_read() {
        for _ in 0..2 {
            assert!(ready().ready);
        }
        // ready() asserts the initial changed hint even with entirely null history.
    }

    #[test]
    fn pending_confirmed_removed_and_duplicate_statuses_are_distinguished() {
        let mut protocol = ready();
        let hash = protocol.scripts.keys().next().unwrap().clone();
        for status in [Some("a".repeat(64)), Some("b".repeat(64)), None] {
            let params = json!([hash, status]);
            assert!(
                notify(
                    &mut protocol,
                    "blockchain.scripthash.subscribe",
                    params.clone()
                )
                .unwrap()
                .changed
            );
            assert!(
                !notify(&mut protocol, "blockchain.scripthash.subscribe", params)
                    .unwrap()
                    .changed
            );
        }
    }

    #[test]
    fn notification_before_subscription_ack_cannot_be_overwritten_by_stale_ack() {
        let mut protocol = verified(1);
        protocol.fill_window();
        let hash = protocol.scripts.keys().next().unwrap().clone();
        notify(
            &mut protocol,
            "blockchain.scripthash.subscribe",
            json!([hash, "c".repeat(64)]),
        )
        .unwrap();
        reply(&mut protocol, 4, Value::Null).unwrap();
        assert_eq!(protocol.scripts[&hash].value, Some("c".repeat(64)));
        let recent = header(Network::Regtest, 12);
        notify(
            &mut protocol,
            "blockchain.headers.subscribe",
            json!([recent.clone()]),
        )
        .unwrap();
        assert!(
            reply(&mut protocol, 3, header(Network::Regtest, 11))
                .unwrap()
                .changed
        );
        assert_eq!(protocol.header, Some(header_status(&recent).unwrap()));
    }

    #[test]
    fn header_reorgs_include_same_height_and_rollback() {
        let mut protocol = ready();
        let mut reorg = bitcoin::blockdata::constants::genesis_block(Network::Regtest).header;
        reorg.nonce += 1;
        let value = json!({"height":10,"hex":hex::encode(serialize(&reorg))});
        assert!(
            notify(
                &mut protocol,
                "blockchain.headers.subscribe",
                json!([value.clone()])
            )
            .unwrap()
            .changed
        );
        assert!(
            !notify(
                &mut protocol,
                "blockchain.headers.subscribe",
                json!([value])
            )
            .unwrap()
            .changed
        );
        assert!(
            notify(
                &mut protocol,
                "blockchain.headers.subscribe",
                json!([header(Network::Regtest, 9)])
            )
            .unwrap()
            .changed
        );
    }

    #[test]
    fn malformed_or_unrelated_messages_fail_closed() {
        let cases = [
            json!([]),
            json!({}),
            json!({"id":999,"result":null}),
            json!({"id":"4","result":null}),
            json!({"method":"server.request","params":[]}),
            json!({"method":"blockchain.scripthash.subscribe","params":["unknown",null]}),
            json!({"method":"blockchain.headers.subscribe","params":[{"height":-1,"hex":"00"}]}),
            json!({"id":1,"error":{"message":"sensitive server data"}}),
        ];
        for case in cases {
            let mut protocol = ready();
            assert!(
                protocol
                    .accept(&serde_json::to_vec(&case).unwrap())
                    .is_err(),
                "{case}"
            );
        }
        assert_eq!(
            ready().accept(&vec![b'x'; MAX_MESSAGE_BYTES + 1]).err(),
            Some(NotificationFailure::MessageLimit)
        );
        for status in [json!(0), json!("a"), json!("z".repeat(64)), json!([])] {
            let mut protocol = ready();
            let hash = protocol.scripts.keys().next().unwrap().clone();
            assert!(notify(
                &mut protocol,
                "blockchain.scripthash.subscribe",
                json!([hash, status])
            )
            .is_err());
        }
    }

    #[test]
    fn ping_is_single_flight_and_does_not_erase_request_deadlines() {
        let mut protocol = ready();
        assert!(protocol.ping().is_some());
        let deadline = protocol.deadline();
        assert!(protocol.ping().is_none());
        let hash = protocol.scripts.keys().next().unwrap().clone();
        notify(
            &mut protocol,
            "blockchain.scripthash.subscribe",
            json!([hash, null]),
        )
        .unwrap();
        assert_eq!(protocol.deadline(), deadline);
        assert!(!reply(&mut protocol, 5, Value::Null).unwrap().changed);
        assert!(protocol.deadline().is_none());
    }
}
