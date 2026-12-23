//! Deterministic performance scorecard across realistic Zinc wallet personas.
//!
//! Run with:
//! `cargo test --lib --profile release --config 'profile.release.lto="off"' perf_scorecard -- --ignored --nocapture --test-threads=1`
//!
//! Measures real `zinc-core` Esplora + Ord + Persistence + Idle Refresh paths against
//! an in-process loopback server with zero external dependencies, reporting exact
//! per-endpoint HTTP counts, body bytes, elapsed time, snapshot size, and projected
//! client-pacer wall time (matching `backend_pacing.rs`).

use crate::{
    builder::{configured_esplora_client, AddressScheme, Seed64, WalletBuilder},
    current_state::fetch_esplora_wallet_with_policy,
    ordinals::OrdClient,
    ZincWallet,
};
use bitcoin::{
    hashes::{sha256, Hash},
    Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[derive(Default, Clone)]
struct EndpointCounts {
    counts: BTreeMap<String, usize>,
    bytes: usize,
    posted_bytes: usize,
    output_items: usize,
}

impl EndpointCounts {
    fn record(&mut self, bucket: &str, response_bytes: usize) {
        *self.counts.entry(bucket.to_owned()).or_insert(0) += 1;
        self.bytes += response_bytes;
    }

    fn total_requests(&self) -> usize {
        self.counts.values().sum()
    }

    fn summary(&self) -> String {
        self.counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Clone)]
struct MockUtxo {
    txid: Txid,
    vout: u32,
    value: u64,
    height: Option<u32>,
    #[allow(dead_code)]
    script: ScriptBuf,
    address: String,
    inscriptions: Vec<(String, i64, u64)>, // (id, number, offset)
    runes: Vec<(String, u128)>,            // (spaced_rune, amount)
    sat_ranges: Vec<(u64, u64)>,
}

struct MockChain {
    tip_height: u32,
    blocks: HashMap<u32, BlockHash>,
    txs: HashMap<Txid, (Transaction, Option<u32>)>,
    /// Script sha256 hex -> list of UTXOs currently unspent on that script
    utxos_by_scripthash: HashMap<String, Vec<MockUtxo>>,
    /// Script sha256 hex -> confirmed txids in newest-first order (for `/txs/chain`)
    confirmed_txs_by_scripthash: HashMap<String, Vec<Txid>>,
    /// Script sha256 hex -> (`confirmed_tx_count`, `mempool_tx_count`)
    script_tx_counts: HashMap<String, (u32, u32)>,
    spent: HashMap<String, (u32, u64)>,
    /// `OutPoint` string -> `MockUtxo`
    utxos_by_outpoint: HashMap<String, MockUtxo>,
    /// Inscription ID -> JSON Value
    inscriptions_by_id: HashMap<String, Value>,
    /// Unspaced or spaced rune name -> JSON Value
    runes_by_name: HashMap<String, Value>,
    esplora_metrics: EndpointCounts,
    ord_metrics: EndpointCounts,
}

impl MockChain {
    fn new(tip_height: u32) -> Self {
        let mut blocks = HashMap::new();
        blocks.insert(
            0,
            bitcoin::constants::genesis_block(Network::Regtest).block_hash(),
        );
        for h in 1..=tip_height {
            blocks.insert(h, block_hash_for(h));
        }
        Self {
            tip_height,
            blocks,
            txs: HashMap::new(),
            utxos_by_scripthash: HashMap::new(),
            confirmed_txs_by_scripthash: HashMap::new(),
            script_tx_counts: HashMap::new(),
            utxos_by_outpoint: HashMap::new(),
            spent: HashMap::new(),
            inscriptions_by_id: HashMap::new(),
            runes_by_name: HashMap::new(),
            esplora_metrics: EndpointCounts::default(),
            ord_metrics: EndpointCounts::default(),
        }
    }

    fn advance_tip(&mut self) -> u32 {
        self.tip_height += 1;
        let h = self.tip_height;
        self.blocks.insert(h, block_hash_for(h));
        h
    }

    fn tip_hash(&self) -> BlockHash {
        self.blocks[&self.tip_height]
    }

    fn take_metrics(&mut self) -> (EndpointCounts, EndpointCounts) {
        (
            std::mem::take(&mut self.esplora_metrics),
            std::mem::take(&mut self.ord_metrics),
        )
    }

    #[allow(clippy::type_complexity)]
    fn add_funding_tx(
        &mut self,
        tx: Transaction,
        height: Option<u32>,
        owned_vouts: Vec<(
            u32,
            String,
            Vec<(String, i64, u64)>,
            Vec<(String, u128)>,
            Vec<(u64, u64)>,
        )>,
    ) {
        let txid = tx.compute_txid();
        self.txs.insert(txid, (tx.clone(), height));
        let mut touched_scripts = HashSet::new();
        for (vout, address, inscriptions, runes, sat_ranges) in owned_vouts {
            let txout = &tx.output[vout as usize];
            let value = txout.value.to_sat();
            let script = txout.script_pubkey.clone();
            let sh = sha256::Hash::hash(script.as_bytes()).to_string();
            let op_str = format!("{txid}:{vout}");
            for (id, number, offset) in &inscriptions {
                self.inscriptions_by_id.insert(
                    id.clone(),
                    json!({
                        "id": id,
                        "number": number,
                        "satpoint": format!("{txid}:{vout}:{offset}"),
                        "content_type": "image/webp",
                        "value": value,
                        "content_length": 4096,
                        "timestamp": 1_700_000_000u64,
                        "genesis_height": height.unwrap_or(self.tip_height),
                        "genesis_fee": 1500,
                        "output_value": value,
                        "address": address,
                    }),
                );
            }
            let utxo = MockUtxo {
                txid,
                vout,
                value,
                height,
                script,
                address,
                inscriptions,
                runes,
                sat_ranges,
            };
            self.utxos_by_scripthash
                .entry(sh.clone())
                .or_default()
                .push(utxo.clone());
            self.utxos_by_outpoint.insert(op_str, utxo);
            touched_scripts.insert(sh);
        }
        for sh in touched_scripts {
            let entry = self.script_tx_counts.entry(sh.clone()).or_insert((0, 0));
            if height.is_some() {
                entry.0 += 1;
                self.confirmed_txs_by_scripthash
                    .entry(sh)
                    .or_default()
                    .push(txid);
            } else {
                entry.1 += 1;
            }
        }
    }

    // Spend one confirmed output to an unrelated script. Keep both transactions
    // in history so paging, script totals and live inventory describe one chain.
    fn retire(&mut self, sh: &str) {
        let coin = self.utxos_by_scripthash.get_mut(sh).unwrap().pop().unwrap();
        let op = OutPoint::new(coin.txid, coin.vout);
        self.utxos_by_outpoint.remove(&op.to_string()).unwrap();
        let totals = self.spent.entry(sh.to_owned()).or_default();
        totals.0 += 1;
        totals.1 += coin.value;
        let mut spend = make_tx(
            0,
            vec![TxOut {
                value: Amount::from_sat(coin.value - 1000),
                script_pubkey: ScriptBuf::new(),
            }],
        );
        spend.input[0].previous_output = op;
        let id = spend.compute_txid();
        self.txs.insert(id, (spend, Some(self.tip_height)));
        self.confirmed_txs_by_scripthash
            .get_mut(sh)
            .unwrap()
            .push(id);
        self.script_tx_counts.get_mut(sh).unwrap().0 += 1;
    }

    fn register_rune(&mut self, index: usize) -> String {
        let spaced = rune_name_for(index);
        let unspaced: String = spaced.chars().filter(|c| *c != '•').collect();
        let entry = json!({
            "id": format!("50:{}", index + 1),
            "entry": {
                "spaced_rune": spaced,
                "divisibility": 2,
                "symbol": "R",
                "terms": { "amount": 1000, "cap": 100_000 }
            },
            "mintable": false,
            "parent": null
        });
        self.runes_by_name.insert(spaced.clone(), entry.clone());
        self.runes_by_name.insert(unspaced, entry);
        spaced
    }
}

fn block_hash_for(height: u32) -> BlockHash {
    let mut bytes = [0u8; 32];
    bytes[0..4].copy_from_slice(&height.to_le_bytes());
    bytes[31] = 0x11;
    BlockHash::from_byte_array(bytes)
}

fn rune_name_for(index: usize) -> String {
    let mut n = index;
    let mut suffix = [b'A'; 4];
    for i in (0..4).rev() {
        suffix[i] = b'A' + (n % 26) as u8;
        n /= 26;
    }
    format!(
        "ZINC•SCORE•{}",
        std::str::from_utf8(&suffix).expect("ascii")
    )
}

fn make_tx(seed: u32, outputs: Vec<TxOut>) -> Transaction {
    let mut prev_bytes = [0u8; 32];
    prev_bytes[0..4].copy_from_slice(&seed.to_le_bytes());
    prev_bytes[31] = 0x55;
    let mut input = TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(prev_bytes), 0),
        ..Default::default()
    };
    input.witness.push([0x33u8; 64]);
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![input],
        output: outputs,
    }
}

fn tx_status_json(chain: &MockChain, height: Option<u32>) -> Value {
    match height {
        Some(h) => json!({
            "confirmed": true,
            "block_height": h,
            "block_hash": chain.blocks[&h].to_string(),
            "block_time": 1_700_000_000u64 + u64::from(h) * 600,
        }),
        None => json!({ "confirmed": false }),
    }
}

fn tx_body_json(chain: &MockChain, tx: &Transaction, height: Option<u32>) -> String {
    let txid = tx.compute_txid();
    let prev = tx.input[0].previous_output;
    let prev_script = chain
        .txs
        .get(&prev.txid)
        .map(|(parent, _)| {
            parent.output[prev.vout as usize]
                .script_pubkey
                .to_hex_string()
        })
        .unwrap_or_default();
    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let prev_val = total_out.saturating_add(1_000);
    json!({
        "txid": txid.to_string(),
        "version": 2,
        "locktime": 0,
        "vin": [{
            "txid": tx.input[0].previous_output.txid.to_string(),
            "vout": tx.input[0].previous_output.vout,
            "prevout": { "scriptpubkey": prev_script, "value": prev_val },
            "scriptsig": "",
            "witness": tx.input[0].witness.iter().map(hex::encode).collect::<Vec<_>>(),
            "sequence": u32::MAX,
            "is_coinbase": false
        }],
        "vout": tx.output.iter().map(|o| json!({
            "scriptpubkey": o.script_pubkey.to_hex_string(),
            "value": o.value.to_sat()
        })).collect::<Vec<_>>(),
        "size": tx.total_size(),
        "weight": tx.weight().to_wu(),
        "fee": 1000,
        "status": tx_status_json(chain, height),
    })
    .to_string()
}

fn handle_esplora(
    chain: &mut MockChain,
    method: &str,
    target: &str,
) -> (u16, &'static str, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (bucket, status, content_type, body) = if method == "GET" && path == "/blocks/tip/hash" {
        (
            "GET /blocks/tip/hash",
            200,
            "text/plain",
            chain.tip_hash().to_string(),
        )
    } else if method == "GET" && path == "/blocks" {
        let start = chain.tip_height;
        let low = start.saturating_sub(9).max(1);
        let blocks: Vec<Value> = (low..=start)
            .rev()
            .map(|h| {
                json!({
                    "height": h,
                    "id": chain.blocks[&h].to_string(),
                    "version": 1,
                    "timestamp": 1_700_000_000u64 + u64::from(h) * 600,
                    "tx_count": 1,
                    "size": 100,
                    "weight": 400,
                    "merkle_root": "00".repeat(32),
                    "mediantime": 1_699_999_000u64 + u64::from(h) * 600,
                    "nonce": 0,
                    "bits": 0,
                    "difficulty": 1.0
                })
            })
            .collect();
        (
            "GET /blocks",
            200,
            "application/json",
            json!(blocks).to_string(),
        )
    } else if let Some(h_str) = path.strip_prefix("/block-height/") {
        let h: u32 = h_str.parse().unwrap_or(0);
        let hash = chain
            .blocks
            .get(&h)
            .copied()
            .unwrap_or_else(|| block_hash_for(h));
        ("GET /block-height/{h}", 200, "text/plain", hash.to_string())
    } else if let Some(rest) = path.strip_prefix("/scripthash/") {
        if let Some(sh) = rest.strip_suffix("/utxo") {
            let list = chain
                .utxos_by_scripthash
                .get(sh)
                .map(|utxos| {
                    utxos
                        .iter()
                        .map(|u| {
                            json!({
                                "txid": u.txid.to_string(),
                                "vout": u.vout,
                                "value": u.value,
                                "status": tx_status_json(chain, u.height)
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (
                "GET /scripthash/{h}/utxo",
                200,
                "application/json",
                json!(list).to_string(),
            )
        } else if let Some((sh, after_str)) = rest.split_once("/txs/chain") {
            let after: Option<Txid> = after_str
                .strip_prefix('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().expect("valid cursor txid"));
            // Newest-first (reverse of insertion order), matching mempool-electrs.
            let ordered: Vec<Txid> = chain
                .confirmed_txs_by_scripthash
                .get(sh)
                .map(|v| v.iter().copied().rev().collect())
                .unwrap_or_default();
            let start = match after {
                None => 0,
                Some(cursor) => ordered
                    .iter()
                    .position(|id| *id == cursor)
                    .map_or(ordered.len(), |pos| pos + 1),
            };
            let page_ids = &ordered[start..(start + 25).min(ordered.len())];
            let mut body = String::from("[");
            for (idx, txid) in page_ids.iter().enumerate() {
                if idx > 0 {
                    body.push(',');
                }
                let (tx, height) = &chain.txs[txid];
                body.push_str(&tx_body_json(chain, tx, *height));
            }
            body.push(']');
            (
                "GET /scripthash/{h}/txs/chain",
                200,
                "application/json",
                body,
            )
        } else {
            let sh = rest;
            let (conf_txs, mem_txs) = chain.script_tx_counts.get(sh).copied().unwrap_or((0, 0));
            let (conf_count, conf_sum, mem_count, mem_sum) = chain
                .utxos_by_scripthash
                .get(sh)
                .map_or((0, 0, 0, 0), |utxos| {
                    let mut cc = 0u32;
                    let mut cs = 0u64;
                    let mut mc = 0u32;
                    let mut ms = 0u64;
                    for u in utxos {
                        if u.height.is_some() {
                            cc += 1;
                            cs += u.value;
                        } else {
                            mc += 1;
                            ms += u.value;
                        }
                    }
                    (cc, cs, mc, ms)
                });
            let (spent_count, spent_sum) = chain.spent.get(sh).copied().unwrap_or_default();
            let body = json!({
                "chain_stats": {
                    "tx_count": conf_txs,
                    "funded_txo_count": conf_count + spent_count,
                    "funded_txo_sum": conf_sum + spent_sum,
                    "spent_txo_count": spent_count,
                    "spent_txo_sum": spent_sum
                },
                "mempool_stats": {
                    "tx_count": mem_txs,
                    "funded_txo_count": mem_count,
                    "funded_txo_sum": mem_sum,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0
                }
            })
            .to_string();
            ("GET /scripthash/{h}", 200, "application/json", body)
        }
    } else if path == "/txs/outspends" {
        let txids_param = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("txids="))
            .unwrap_or("");
        let rows: Vec<Value> = txids_param
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|id_str| {
                let txid: Txid = id_str.parse().expect("valid txid");
                let width = chain.txs.get(&txid).map_or(1, |(tx, _)| tx.output.len());
                Value::Array(vec![json!({"spent": false}); width])
            })
            .collect();
        (
            "GET /txs/outspends",
            200,
            "application/json",
            Value::Array(rows).to_string(),
        )
    } else if let Some(rest) = path.strip_prefix("/tx/") {
        if rest.contains("/outspend/") {
            (
                "GET /tx/{id}/outspend/{v}",
                200,
                "application/json",
                json!({"spent": false}).to_string(),
            )
        } else if let Some(txid_str) = rest.strip_suffix("/status") {
            let txid: Txid = txid_str.parse().expect("valid txid");
            let height = chain.txs.get(&txid).and_then(|(_, h)| *h);
            (
                "GET /tx/{id}/status",
                200,
                "application/json",
                tx_status_json(chain, height).to_string(),
            )
        } else {
            let txid: Txid = rest.parse().expect("valid txid");
            let (tx, height) = chain.txs.get(&txid).expect("known txid");
            let body = tx_body_json(chain, tx, *height);
            ("GET /tx/{id}", 200, "application/json", body)
        }
    } else {
        panic!("Unhandled Esplora route: {method} {target}");
    };
    chain.esplora_metrics.record(bucket, body.len());
    (status, content_type, body)
}

fn handle_ord(
    chain: &mut MockChain,
    method: &str,
    target: &str,
    req_body: &[u8],
) -> (u16, &'static str, String) {
    let path = target.split('?').next().unwrap_or(target);
    let (bucket, status, content_type, body) = if method == "GET" && path == "/blockheight" {
        (
            "GET /blockheight",
            200,
            "text/plain",
            chain.tip_height.to_string(),
        )
    } else if method == "GET" && path == "/blockhash" {
        (
            "GET /blockhash",
            200,
            "text/plain",
            chain.tip_hash().to_string(),
        )
    } else if let Some(h_str) = path.strip_prefix("/blockhash/") {
        let h: u32 = h_str.parse().unwrap_or(0);
        let hash = chain
            .blocks
            .get(&h)
            .copied()
            .unwrap_or_else(|| block_hash_for(h));
        ("GET /blockhash/{h}", 200, "text/plain", hash.to_string())
    } else if method == "POST" && path == "/outputs" {
        let outpoints: Vec<String> = serde_json::from_slice(req_body).expect("outpoints json");
        chain.ord_metrics.output_items += outpoints.len();
        let entries: Vec<Value> = outpoints
            .iter()
            .map(|op| {
                let u = chain.utxos_by_outpoint.get(op).expect("known outpoint");
                let mut runes_map = serde_json::Map::new();
                for (name, amt) in &u.runes {
                    runes_map.insert(
                        name.clone(),
                        json!({
                            "amount": amt.to_string(),
                            "divisibility": 2,
                            "symbol": "R"
                        }),
                    );
                }
                let insc_ids: Vec<&str> = u
                    .inscriptions
                    .iter()
                    .map(|(id, _, _)| id.as_str())
                    .collect();
                json!({
                    "indexed": true,
                    "address": u.address,
                    "outpoint": op,
                    "transaction": u.txid.to_string(),
                    "value": u.value,
                    "sat_ranges": u.sat_ranges,
                    "inscriptions": insc_ids,
                    "runes": Value::Object(runes_map)
                })
            })
            .collect();
        (
            "POST /outputs",
            200,
            "application/json",
            Value::Array(entries).to_string(),
        )
    } else if method == "POST" && path == "/inscriptions" {
        let ids: Vec<String> = serde_json::from_slice(req_body).expect("inscription ids json");
        let entries: Vec<Value> = ids
            .iter()
            .map(|id| {
                chain
                    .inscriptions_by_id
                    .get(id)
                    .expect("known inscription")
                    .clone()
            })
            .collect();
        (
            "POST /inscriptions",
            200,
            "application/json",
            Value::Array(entries).to_string(),
        )
    } else if let Some(id) = path.strip_prefix("/inscription/") {
        let entry = chain
            .inscriptions_by_id
            .get(id)
            .expect("known inscription")
            .to_string();
        ("GET /inscription/{id}", 200, "application/json", entry)
    } else if let Some(raw_name) = path.strip_prefix("/rune/") {
        let decoded = percent_decode(raw_name);
        let entry = chain
            .runes_by_name
            .get(&decoded)
            .unwrap_or_else(|| panic!("unknown rune: {decoded}"))
            .to_string();
        ("GET /rune/{name}", 200, "application/json", entry)
    } else {
        panic!("Unhandled Ord route: {method} {target}");
    };
    chain.ord_metrics.posted_bytes += req_body.len();
    chain.ord_metrics.record(bucket, body.len());
    (status, content_type, body)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

async fn serve_connection(mut stream: TcpStream, chain: Arc<Mutex<MockChain>>, is_ord: bool) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.lines();
        let first_line = lines.next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_owned();
        let target = parts.next().unwrap_or("/").to_owned();
        let content_length: usize = lines
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
        }
        let req_body = buf[header_end..header_end + content_length].to_vec();
        buf.drain(..header_end + content_length);

        let (status, content_type, body) = {
            let mut guard = chain.lock().unwrap();
            if is_ord {
                handle_ord(&mut guard, &method, &target, &req_body)
            } else {
                handle_esplora(&mut guard, &method, &target)
            }
        };
        let status_text = if status == 200 { "OK" } else { "ERR" };
        let resp = format!(
            "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err()
            || stream.write_all(body.as_bytes()).await.is_err()
        {
            return;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Server {
    Esplora,
    HostedEsplora,
    Ord,
}

async fn spawn_server(
    chain: Arc<Mutex<MockChain>>,
    server: Server,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    crate::backend_pacing::test_scope::Guard,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let is_ord = server == Server::Ord;
    let guard = if server == Server::HostedEsplora {
        crate::backend_pacing::test_scope::isolate_hosted_esplora(&url)
    } else {
        crate::backend_pacing::test_scope::isolate(&url)
    };
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let chain = chain.clone();
            tokio::spawn(serve_connection(stream, chain, is_ord));
        }
    });
    (url, handle, guard)
}

fn new_dual_wallet(seed_byte: u8, primary_scope: bool, persistence: Option<&str>) -> ZincWallet {
    let mut builder =
        WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([seed_byte; 64]))
            .with_scheme(AddressScheme::Dual);
    if let Some(json) = persistence {
        builder = builder.with_persistence(json).expect("valid persistence");
    }
    let mut wallet = builder.build().expect("build dual wallet");
    wallet.set_primary_address_scope(primary_scope);
    wallet
}

async fn run_esplora_and_ord_sync(
    wallet: &mut ZincWallet,
    esplora_url: &str,
    ord_url: &str,
    bulk_inscriptions: bool,
    batch_outspends: bool,
) {
    let client = configured_esplora_client(esplora_url).unwrap();
    let sync = wallet.prepare_esplora_requests(false);
    let (taproot_update, payment_update) =
        fetch_esplora_wallet_with_policy(&client, sync, 20, 5, batch_outspends)
            .await
            .expect("dual wallet esplora sync");
    wallet
        .apply_current_state(taproot_update, payment_update)
        .expect("apply_current_state");

    let mut ord = OrdClient::new(ord_url.to_owned());
    if bulk_inscriptions {
        ord = ord.with_bulk_inscriptions();
    }
    let ctx = wallet.ord_chain_context();
    let reconciled = ord
        .reconcile_chain_holdings(ctx)
        .await
        .expect("reconcile_chain_holdings");
    wallet
        .apply_reconciled_ord_holdings(reconciled)
        .expect("apply_reconciled_ord_holdings");
    assert!(wallet.ordinals_verified());
}

#[derive(Clone)]
struct PersonaSpec {
    id: &'static str,
    name: &'static str,
    seed: u8,
    primary_scope: bool,
    btc_utxos: usize,
    inscription_utxos: usize,
    inscriptions_per_utxo: usize,
    rune_utxos: usize,
    distinct_runes: usize,
    distinct_heights: u32,
    rotating_addresses: usize,  // 0 => primary address only
    high_fanout_outputs: usize, // >2048 triggers single-outspend fallback
    pending_btc_utxos: usize,
    pending_rune_utxos: usize,
    sat_ranges_per_utxo: usize,
    bulk_inscriptions: bool,
}

fn populate_persona(spec: &PersonaSpec, probe_wallet: &ZincWallet) -> MockChain {
    let tip = 300u32;
    let mut chain = MockChain::new(tip);
    let rune_names: Vec<String> = (0..spec.distinct_runes)
        .map(|i| chain.register_rune(i))
        .collect();

    let taproot_addrs: Vec<(String, ScriptBuf)> = if spec.rotating_addresses == 0 {
        let a = probe_wallet.peek_taproot_address(0);
        vec![(a.to_string(), a.script_pubkey())]
    } else {
        (0..spec.rotating_addresses as u32)
            .map(|i| {
                let a = probe_wallet.peek_taproot_address(i);
                (a.to_string(), a.script_pubkey())
            })
            .collect()
    };

    let payment_addrs: Vec<(String, ScriptBuf)> = if spec.rotating_addresses == 0 {
        let a = probe_wallet.peek_payment_address(0).unwrap();
        vec![(a.to_string(), a.script_pubkey())]
    } else {
        (0..spec.rotating_addresses as u32)
            .map(|i| {
                let a = probe_wallet.peek_payment_address(i).unwrap();
                (a.to_string(), a.script_pubkey())
            })
            .collect()
    };

    let make_ranges = |base: u64, value: u64, chunks: usize| -> Vec<(u64, u64)> {
        if chunks <= 1 || value < chunks as u64 {
            return vec![(base, base + value)];
        }
        let step = value / chunks as u64;
        let mut ranges = Vec::with_capacity(chunks);
        let mut cur = base;
        let mut rem = value;
        for i in 0..chunks {
            let len = if i + 1 == chunks { rem } else { step };
            ranges.push((cur, cur + len));
            cur += len + 10_000; // non-contiguous to mimic split/consolidated sats
            rem -= len;
        }
        ranges
    };

    let height_for = |idx: usize| -> u32 {
        let spread = spec.distinct_heights.max(1);
        100 + ((idx as u32) % spread)
    };

    let mut tx_seed = 1u32;
    let mut insc_num = 100_000i64;
    let mut sat_cursor = 10_000_000_100u64;

    // 1. Confirmed BTC UTXOs on payment address(es)
    for i in 0..spec.btc_utxos {
        let (addr, spk) = &payment_addrs[i % payment_addrs.len()];
        let val = 50_000 + (i as u64) * 100;
        let tx = make_tx(
            tx_seed,
            vec![TxOut {
                value: Amount::from_sat(val),
                script_pubkey: spk.clone(),
            }],
        );
        tx_seed += 1;
        let ranges = make_ranges(sat_cursor, val, 1);
        sat_cursor += val + 50_000;
        chain.add_funding_tx(
            tx,
            Some(height_for(i)),
            vec![(0, addr.clone(), vec![], vec![], ranges)],
        );
    }

    // 2. Confirmed Inscription UTXOs on taproot address(es)
    for i in 0..spec.inscription_utxos {
        let (addr, spk) = &taproot_addrs[i % taproot_addrs.len()];
        let val = 10_000u64;
        let tx = make_tx(
            tx_seed,
            vec![TxOut {
                value: Amount::from_sat(val),
                script_pubkey: spk.clone(),
            }],
        );
        let txid = tx.compute_txid();
        tx_seed += 1;
        let mut inscs = Vec::with_capacity(spec.inscriptions_per_utxo);
        for k in 0..spec.inscriptions_per_utxo {
            inscs.push((format!("{txid}i{k}"), insc_num, (k as u64) * 546));
            insc_num += 1;
        }
        let ranges = make_ranges(sat_cursor, val, spec.sat_ranges_per_utxo);
        sat_cursor += val + 500_000;
        chain.add_funding_tx(
            tx,
            Some(height_for(i + spec.btc_utxos)),
            vec![(0, addr.clone(), inscs, vec![], ranges)],
        );
    }

    // 3. Confirmed Rune UTXOs on taproot address(es)
    for i in 0..spec.rune_utxos {
        let (addr, spk) = &taproot_addrs[i % taproot_addrs.len()];
        let val = 546u64;
        let mut outs = vec![TxOut {
            value: Amount::from_sat(val),
            script_pubkey: spk.clone(),
        }];
        // Optional high-fanout airdrop tx on the very first rune UTXO (exceeds BATCH_OUTPUTS = 2048)
        if i == 0 && spec.high_fanout_outputs > 1 {
            let filler = probe_wallet.peek_taproot_address(999).script_pubkey();
            outs.resize(
                spec.high_fanout_outputs,
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: filler,
                },
            );
        }
        let tx = make_tx(tx_seed, outs);
        tx_seed += 1;
        let rune = rune_names[i % rune_names.len()].clone();
        let ranges = make_ranges(sat_cursor, val, 1);
        sat_cursor += val + 50_000;
        chain.add_funding_tx(
            tx,
            Some(height_for(i + spec.btc_utxos + spec.inscription_utxos)),
            vec![(0, addr.clone(), vec![], vec![(rune, 10_000)], ranges)],
        );
    }

    // 4. Unconfirmed pending BTC & Rune UTXOs
    for _i in 0..spec.pending_btc_utxos {
        let (addr, spk) = &payment_addrs[0];
        let val = 25_000u64;
        let tx = make_tx(
            tx_seed,
            vec![TxOut {
                value: Amount::from_sat(val),
                script_pubkey: spk.clone(),
            }],
        );
        tx_seed += 1;
        let ranges = make_ranges(sat_cursor, val, 1);
        sat_cursor += val + 50_000;
        chain.add_funding_tx(tx, None, vec![(0, addr.clone(), vec![], vec![], ranges)]);
    }
    for i in 0..spec.pending_rune_utxos {
        let (addr, spk) = &taproot_addrs[0];
        let val = 546u64;
        let tx = make_tx(
            tx_seed,
            vec![TxOut {
                value: Amount::from_sat(val),
                script_pubkey: spk.clone(),
            }],
        );
        tx_seed += 1;
        let rune = rune_names[i % rune_names.len()].clone();
        let ranges = make_ranges(sat_cursor, val, 1);
        sat_cursor += val + 50_000;
        chain.add_funding_tx(
            tx,
            None,
            vec![(0, addr.clone(), vec![], vec![(rune, 5_000)], ranges)],
        );
    }

    chain
}

fn format_op(
    out: &mut String,
    persona: &str,
    esplora_policy: Server,
    op: &str,
    esplora: &EndpointCounts,
    ord: &EndpointCounts,
    wall_ms: f64,
    extra: &str,
) {
    use std::fmt::Write as _;
    let e_reqs = esplora.total_requests();
    let o_reqs = ord.total_requests();
    let total_reqs = e_reqs + o_reqs;
    #[allow(clippy::cast_precision_loss)]
    let kb = (esplora.bytes + ord.bytes) as f64 / 1024.0;
    let paced_s = (crate::backend_pacing::test_scope::fresh_delay(
        e_reqs,
        esplora_policy == Server::HostedEsplora,
    ) + crate::backend_pacing::test_scope::fresh_delay(o_reqs, false))
    .as_secs_f64();
    let _ = writeln!(
        out,
        "| {persona:<28} | {op:<22} | {e_reqs:>5} | {o_reqs:>5} | {total_reqs:>5} | {kb:>7.1} KiB | {paced_s:>6.2}s | {wall_ms:>7.1}ms | {extra} post_bytes={} output_items={}",
        ord.posted_bytes, ord.output_items
    );
    if !esplora.counts.is_empty() {
        let _ = writeln!(out, "    Esplora: {}", esplora.summary());
    }
    if !ord.counts.is_empty() {
        let _ = writeln!(out, "    Ord:     {}", ord.summary());
    }
}

async fn run_persona(spec: PersonaSpec, esplora: Server) -> String {
    let mut out = String::new();
    let label = format!("{} {}", spec.id, spec.name);
    let probe_wallet = new_dual_wallet(spec.seed, spec.primary_scope, None);
    let chain = Arc::new(Mutex::new(populate_persona(&spec, &probe_wallet)));

    // Op A: First sync / restore from empty wallet (fresh process pacer)
    let (esplora_url_a, e_handle_a, _e_guard_a) = spawn_server(chain.clone(), esplora).await;
    let (ord_url_a, o_handle_a, _o_guard_a) = spawn_server(chain.clone(), Server::Ord).await;

    let mut wallet = new_dual_wallet(spec.seed, spec.primary_scope, None);
    let t0 = Instant::now();
    run_esplora_and_ord_sync(
        &mut wallet,
        &esplora_url_a,
        &ord_url_a,
        spec.bulk_inscriptions,
        true,
    )
    .await;
    let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (e_m, o_m) = chain.lock().unwrap().take_metrics();
    format_op(
        &mut out,
        &label,
        esplora,
        "A. First sync",
        &e_m,
        &o_m,
        dt_ms,
        &format!(
            "utxos={} insc={} runes={}",
            wallet.list_utxos().len(),
            wallet.inscriptions.len(),
            wallet.rune_balances().len()
        ),
    );
    e_handle_a.abort();
    o_handle_a.abort();

    // Op B: Cold reopen (export_changeset -> fresh process pacer -> hydrate -> refresh at same tip)
    let t_exp = Instant::now();
    let changeset_json = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
    let exp_ms = t_exp.elapsed().as_secs_f64() * 1000.0;

    let t_hyd = Instant::now();
    let mut reopened = new_dual_wallet(spec.seed, spec.primary_scope, Some(&changeset_json));
    let hyd_ms = t_hyd.elapsed().as_secs_f64() * 1000.0;

    let (esplora_url, e_handle, _e_guard) = spawn_server(chain.clone(), esplora).await;
    let (ord_url, o_handle, _o_guard) = spawn_server(chain.clone(), Server::Ord).await;

    let t_ref = Instant::now();
    run_esplora_and_ord_sync(
        &mut reopened,
        &esplora_url,
        &ord_url,
        spec.bulk_inscriptions,
        true,
    )
    .await;
    let ref_ms = t_ref.elapsed().as_secs_f64() * 1000.0;
    let (e_m, o_m) = chain.lock().unwrap().take_metrics();
    format_op(
        &mut out,
        &label,
        esplora,
        "B. Cold reopen+refresh",
        &e_m,
        &o_m,
        ref_ms,
        &format!(
            "snap={:.1}KB exp={:.1}ms hyd={:.1}ms",
            {
                #[allow(clippy::cast_precision_loss)]
                {
                    changeset_json.len() as f64 / 1024.0
                }
            },
            exp_ms,
            hyd_ms
        ),
    );

    assert_eq!(o_m.output_items, reopened.classified_outpoints.len());
    let previous_inscriptions = reopened.inscriptions.clone();
    let previous_balances = reopened.rune_balances.clone();
    let previous_runes = reopened.outpoint_runes.clone();
    let previous_rare = reopened.rare_sat_outpoints.clone();
    let previous_protected = reopened.inscribed_utxos.clone();
    let previous_classified = reopened.classified_outpoints.clone();

    // Op C: Warm new-block refresh (+1 block, 1 new small BTC receive on payment addr)
    {
        let mut guard = chain.lock().unwrap();
        let new_h = guard.advance_tip();
        let pay = reopened.peek_payment_address(0).unwrap();
        let tx = make_tx(
            999_000 + u32::from(spec.seed),
            vec![TxOut {
                value: Amount::from_sat(12_345),
                script_pubkey: pay.script_pubkey(),
            }],
        );
        guard.add_funding_tx(
            tx,
            Some(new_h),
            vec![(
                0,
                pay.to_string(),
                vec![],
                vec![],
                vec![(500_000_000_000, 500_000_012_345)],
            )],
        );
    }
    let t_nb = Instant::now();
    run_esplora_and_ord_sync(
        &mut reopened,
        &esplora_url,
        &ord_url,
        spec.bulk_inscriptions,
        true,
    )
    .await;
    let nb_ms = t_nb.elapsed().as_secs_f64() * 1000.0;
    let (e_m, o_m) = chain.lock().unwrap().take_metrics();
    assert_eq!(o_m.output_items, 1, "{label}");
    assert_eq!(reopened.inscriptions, previous_inscriptions);
    assert_eq!(reopened.rune_balances, previous_balances);
    assert_eq!(reopened.outpoint_runes, previous_runes);
    assert!(previous_rare
        .iter()
        .all(|(op, summary)| reopened.rare_sat_outpoints.get(op) == Some(summary)));
    assert!(previous_protected.is_subset(&reopened.inscribed_utxos));
    assert!(previous_classified.is_subset(&reopened.classified_outpoints));
    assert_eq!(
        reopened.classified_outpoints.len(),
        previous_classified.len() + 1
    );
    format_op(
        &mut out,
        &label,
        esplora,
        "C. Warm +1blk (+1 UTXO)",
        &e_m,
        &o_m,
        nb_ms,
        "warm rune+insc caches",
    );

    if !spec.bulk_inscriptions {
        e_handle.abort();
        o_handle.abort();
        out.push('\n');
        return out;
    }

    // Op D: Idle probe (same tip vs new tip)
    if spec.pending_btc_utxos + spec.pending_rune_utxos > 0 {
        let eligible = reopened
            .capture_idle_refresh(&esplora_url, &ord_url)
            .is_some();
        use std::fmt::Write as _;
        writeln!(out, "    Pending idle capture eligible={eligible}").unwrap();
    } else if let Some(cap) = reopened.capture_idle_refresh(&esplora_url, &ord_url) {
        let start = Instant::now();
        let obs = cap.fetch().await;
        let _ = reopened.apply_idle_refresh_observation(obs);
        run_esplora_and_ord_sync(
            &mut reopened,
            &esplora_url,
            &ord_url,
            spec.bulk_inscriptions,
            true,
        )
        .await;
        let armed = reopened.finish_idle_refresh();
        let (e, o) = chain.lock().unwrap().take_metrics();
        assert_eq!(o.output_items, 0);
        format_op(
            &mut out,
            &label,
            esplora,
            "D0. Probe + sync",
            &e,
            &o,
            start.elapsed().as_secs_f64() * 1000.0,
            &format!("armed={armed}"),
        );

        let t_idle = Instant::now();
        let cap_same = reopened
            .capture_idle_refresh(&esplora_url, &ord_url)
            .expect("idle capture");
        let obs_same = cap_same.fetch().await;
        let skipped = reopened.apply_idle_refresh_observation(obs_same);
        let idle_ms = t_idle.elapsed().as_secs_f64() * 1000.0;
        let (e_m, o_m) = chain.lock().unwrap().take_metrics();
        assert!(skipped, "same-tip idle probe should skip full sync");
        format_op(
            &mut out,
            &label,
            esplora,
            "D1. Idle probe (same)",
            &e_m,
            &o_m,
            idle_ms,
            "SKIPPED full sync",
        );

        chain.lock().unwrap().advance_tip();
        let t_miss = Instant::now();
        let cap_miss = reopened
            .capture_idle_refresh(&esplora_url, &ord_url)
            .expect("idle capture miss");
        let obs_miss = cap_miss.fetch().await;
        let skipped_miss = reopened.apply_idle_refresh_observation(obs_miss);
        let miss_ms = t_miss.elapsed().as_secs_f64() * 1000.0;
        let (e_m, o_m) = chain.lock().unwrap().take_metrics();
        assert!(!skipped_miss, "new-tip idle probe must not skip");
        format_op(
            &mut out,
            &label,
            esplora,
            "D2. Idle probe (+1blk)",
            &e_m,
            &o_m,
            miss_ms,
            "fast tip abort",
        );
    }

    e_handle.abort();
    o_handle.abort();
    out.push('\n');
    out
}

#[tokio::test]
#[ignore = "Manual performance scorecard; run with --ignored --nocapture"]
async fn zinc_core_performance_scorecard() {
    let personas = vec![
        PersonaSpec {
            id: "P1",
            name: "Everyday 2-addr",
            seed: 11,
            primary_scope: true,
            btc_utxos: 5,
            inscription_utxos: 6,
            inscriptions_per_utxo: 1,
            rune_utxos: 4,
            distinct_runes: 3,
            distinct_heights: 12,
            rotating_addresses: 0,
            high_fanout_outputs: 0,
            pending_btc_utxos: 0,
            pending_rune_utxos: 0,
            sat_ranges_per_utxo: 1,
            bulk_inscriptions: true,
        },
        PersonaSpec {
            id: "P2",
            name: "Heavy 2-addr Ord (hosted)",
            seed: 22,
            primary_scope: true,
            btc_utxos: 30,
            inscription_utxos: 450,
            inscriptions_per_utxo: 1,
            rune_utxos: 20,
            distinct_runes: 5,
            distinct_heights: 50,
            rotating_addresses: 0,
            high_fanout_outputs: 0,
            pending_btc_utxos: 0,
            pending_rune_utxos: 0,
            sat_ranges_per_utxo: 1,
            bulk_inscriptions: true,
        },
        PersonaSpec {
            id: "P2b",
            name: "Heavy 2-addr Ord (custom)",
            seed: 23,
            primary_scope: true,
            btc_utxos: 30,
            inscription_utxos: 450,
            inscriptions_per_utxo: 1,
            rune_utxos: 20,
            distinct_runes: 5,
            distinct_heights: 50,
            rotating_addresses: 0,
            high_fanout_outputs: 0,
            pending_btc_utxos: 0,
            pending_rune_utxos: 0,
            sat_ranges_per_utxo: 1,
            bulk_inscriptions: false,
        },
        PersonaSpec {
            id: "P3",
            name: "Rotating Sparrow/Ledger",
            seed: 33,
            primary_scope: false,
            btc_utxos: 100,
            inscription_utxos: 30,
            inscriptions_per_utxo: 1,
            rune_utxos: 20,
            distinct_runes: 4,
            distinct_heights: 40,
            rotating_addresses: 60, // 30 populated taproot + 60 payment scripts
            high_fanout_outputs: 0,
            pending_btc_utxos: 0,
            pending_rune_utxos: 0,
            sat_ranges_per_utxo: 1,
            bulk_inscriptions: true,
        },
        PersonaSpec {
            id: "P4",
            name: "Runes Trader/Minter 2-addr",
            seed: 44,
            primary_scope: true,
            btc_utxos: 30,
            inscription_utxos: 20,
            inscriptions_per_utxo: 1,
            rune_utxos: 200,
            distinct_runes: 80,
            distinct_heights: 60,
            rotating_addresses: 0,
            high_fanout_outputs: 2_500, // crosses BATCH_OUTPUTS = 2048
            pending_btc_utxos: 1,
            pending_rune_utxos: 1,
            sat_ranges_per_utxo: 1,
            bulk_inscriptions: true,
        },
        PersonaSpec {
            id: "P5",
            name: "Multi-Insc & Rare-Sat",
            seed: 55,
            primary_scope: true,
            btc_utxos: 20,
            inscription_utxos: 150,
            inscriptions_per_utxo: 4, // 600 inscriptions packed into 150 UTXOs
            rune_utxos: 10,
            distinct_runes: 3,
            distinct_heights: 30,
            rotating_addresses: 0,
            high_fanout_outputs: 0,
            pending_btc_utxos: 0,
            pending_rune_utxos: 0,
            sat_ranges_per_utxo: 16, // fragmented sat_ranges
            bulk_inscriptions: true,
        },
    ];

    println!();
    println!("========================================================================================================================");
    println!("* Fresh-origin pacing estimate, excludes prior admission debt. Body sizes exclude headers.");
    println!("ZINC-CORE PERFORMANCE SCORECARD (Esplora batch_outspends=true, parallel=5, stop_gap=20, real pacer active)");
    println!("========================================================================================================================");
    println!(
        "| {:<28} | {:<22} | {:>5} | {:>5} | {:>5} | {:>10} | {:>7} | {:>9} | Notes",
        "Persona", "Operation", "Espl", "Ord", "Total", "Responses", "Est.*", "Measured"
    );
    println!(
        "|{:-<30}|{:-<24}|{:-<7}|{:-<7}|{:-<7}|{:-<12}|{:-<9}|{:-<11}|{:-<24}",
        "", "", "", "", "", "", "", "", ""
    );

    // Keep every original row on the generic policy. The paired hosted
    // fixture has the same scripts, wallet seed and responses as P3.
    let mut hosted = personas
        .iter()
        .find(|spec| spec.id == "P3")
        .unwrap()
        .clone();
    hosted.id = "P3h";
    hosted.name = "Rotating hosted Esplora";
    let reports = futures_util::future::join_all(
        personas
            .into_iter()
            .map(|spec| run_persona(spec, Server::Esplora))
            .chain(std::iter::once(run_persona(hosted, Server::HostedEsplora))),
    )
    .await;
    for report in reports {
        print!("{report}");
    }
}

/// Matched fixtures vary one dimension at a time. Use isolated origins for
/// cold reads, then keep the actual pacer and wallet alive across transitions.
#[tokio::test]
#[ignore = "Manual scaling scorecard; loopback HTTP with real client pacing"]
async fn scaling_perf_scorecard() {
    for (label, scripts, retired, witness_bytes, batch, esplora) in [
        ("S1 control", 1, 0, 64, true, Server::Esplora),
        ("S2 custom Esplora", 1, 0, 64, false, Server::Esplora),
        ("S3 reused address", 1, 320, 64, true, Server::Esplora),
        ("S4 large witnesses", 1, 0, 131_072, true, Server::Esplora),
        ("S5 rotating", 128, 0, 64, true, Server::Esplora),
        (
            "S5h rotating hosted",
            128,
            0,
            64,
            true,
            Server::HostedEsplora,
        ),
    ] {
        let mut wallet = new_dual_wallet(77, scripts == 1, None);
        let live = 64usize.max(scripts);
        let mut fixture = MockChain::new(300);
        for i in 0..retired + live {
            let addr = wallet.peek_payment_address((i % scripts) as u32).unwrap();
            let spk = addr.script_pubkey();
            let mut tx = make_tx(
                i as u32 + 1,
                vec![TxOut {
                    value: Amount::from_sat(20_000),
                    script_pubkey: spk.clone(),
                }],
            );
            tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![0x33; witness_bytes]]);
            let start = 10_000_000_100 + i as u64 * 50_000;
            fixture.add_funding_tx(
                tx,
                Some(300),
                vec![(
                    0,
                    addr.to_string(),
                    vec![],
                    vec![],
                    vec![(start, start + 20_000)],
                )],
            );
            if i < retired {
                fixture.retire(&sha256::Hash::hash(spk.as_bytes()).to_string());
            }
        }
        assert_eq!(fixture.utxos_by_scripthash.len(), scripts);
        let chain = Arc::new(Mutex::new(fixture));
        let (base, bh, _bg) = spawn_server(chain.clone(), esplora).await;
        let (ord, oh, _og) = spawn_server(chain.clone(), Server::Ord).await;
        println!("\n{label} scripts={scripts} live={live} retired={retired} witness_bytes_each={witness_bytes} batch_outspends={batch}");
        for phase in ["first", "tip_only", "retire_48"] {
            if phase == "retire_48" && witness_bytes == 64 {
                break;
            }
            if phase != "first" {
                let mut guard = chain.lock().unwrap();
                guard.advance_tip();
                if phase == "retire_48" {
                    let sh = guard.utxos_by_scripthash.keys().next().unwrap().clone();
                    for _ in 0..48 {
                        guard.retire(&sh);
                    }
                }
            }
            let before = wallet.wallet_data_generation();
            let start = Instant::now();
            run_esplora_and_ord_sync(&mut wallet, &base, &ord, true, batch).await;
            let elapsed = start.elapsed();
            let (e, o) = chain.lock().unwrap().take_metrics();
            let expected = if phase == "retire_48" {
                live - 48
            } else {
                live
            };
            let inventory = |w: &ZincWallet| {
                w.list_utxos()
                    .into_iter()
                    .map(|coin| (format!("{}:{}", coin.txid, coin.vout), coin.value_sats))
                    .collect::<BTreeMap<_, _>>()
            };
            let wanted = chain
                .lock()
                .unwrap()
                .utxos_by_outpoint
                .iter()
                .map(|(op, u)| (op.clone(), u.value))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(wanted.len(), expected);
            assert_eq!(inventory(&wallet), wanted);
            assert_eq!(o.output_items, if phase == "first" { expected } else { 0 });
            assert_eq!(wallet.classified_outpoints.len(), expected);
            if phase == "retire_48" {
                assert_eq!(e.counts.get("GET /tx/{id}/status"), Some(&48));
                assert!(!e.counts.contains_key("GET /tx/{id}"));
            }
            if batch {
                assert!(
                    e.counts
                        .get("GET /txs/outspends")
                        .copied()
                        .unwrap_or_default()
                        <= expected.div_ceil(50)
                );
                assert!(!e.counts.contains_key("GET /tx/{id}/outspend/{v}"));
            } else {
                assert!(!e.counts.contains_key("GET /txs/outspends"));
            }
            let start = Instant::now();
            let snapshot = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
            let export = start.elapsed();
            let start = Instant::now();
            let restored = new_dual_wallet(77, scripts == 1, Some(&snapshot));
            let hydrate = start.elapsed();
            assert_eq!(inventory(&restored), wanted);
            println!("  {phase} live={expected} elapsed_ms={} requests={} response_bytes={} post_bytes={} output_items={} snapshot_bytes={} export_us={} hydrate_us={} wallet_generation_changed={}\n    {} | {}",
                elapsed.as_millis(), e.total_requests() + o.total_requests(), e.bytes + o.bytes, o.posted_bytes, o.output_items, snapshot.len(),
                export.as_micros(), hydrate.as_micros(), before != wallet.wallet_data_generation(), e.summary(), o.summary());
            if scripts > 1 && phase == "first" {
                let cap = wallet
                    .capture_idle_refresh(&base, &ord)
                    .expect("rotating idle capture");
                let start = Instant::now();
                let obs = cap.fetch().await;
                assert!(!wallet.apply_idle_refresh_observation(obs));
                let (e, o) = chain.lock().unwrap().take_metrics();
                println!(
                    "  first_idle_observation elapsed_ms={} stats_requests={} funded_scripts={} | {} | {}",
                    start.elapsed().as_millis(),
                    e.counts
                        .get("GET /scripthash/{h}")
                        .copied()
                        .unwrap_or_default(),
                    scripts,
                    e.summary(),
                    o.summary()
                );
                let hosted = esplora == Server::HostedEsplora;
                if hosted {
                    // Count distinct revealed scripts independently. The
                    // changed-tip sync may recheck a previously empty script.
                    let request = wallet.prepare_requests(false);
                    let mut revealed = HashSet::new();
                    for role in std::iter::once(request.taproot).chain(request.payment) {
                        let crate::SyncRequestType::Incremental(mut role) = role else {
                            panic!("expected an incremental read");
                        };
                        revealed.extend(role.iter_spks_with_expected_txids().map(|item| item.spk));
                    }
                    assert!(revealed.len() >= scripts);
                    assert_eq!(e.counts.get("GET /scripthash/{h}"), Some(&revealed.len()));
                    assert_eq!(e.counts.get("GET /blocks/tip/hash"), Some(&2));
                } else {
                    assert_eq!(e.total_requests() + o.total_requests(), 0);
                }
                // First observation never authorizes skipping. Include the
                // real same-tip fallback before measuring a repeat probe.
                let start = Instant::now();
                run_esplora_and_ord_sync(&mut wallet, &base, &ord, true, batch).await;
                let armed = wallet.finish_idle_refresh();
                assert_eq!(armed, hosted);
                assert_eq!(inventory(&wallet), wanted);
                let (e, o) = chain.lock().unwrap().take_metrics();
                println!(
                    "  idle_fallback elapsed_ms={} armed={armed} requests={}",
                    start.elapsed().as_millis(),
                    e.total_requests() + o.total_requests()
                );
                let start = Instant::now();
                let obs = wallet
                    .capture_idle_refresh(&base, &ord)
                    .unwrap()
                    .fetch()
                    .await;
                let skipped = wallet.apply_idle_refresh_observation(obs);
                assert_eq!(skipped, hosted);
                let (e, o) = chain.lock().unwrap().take_metrics();
                println!(
                    "  idle_repeat elapsed_ms={} skipped={skipped} requests={}",
                    start.elapsed().as_millis(),
                    e.total_requests() + o.total_requests()
                );
            }
        }
        bh.abort();
        oh.abort();
    }
}
