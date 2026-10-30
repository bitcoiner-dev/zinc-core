//! Opt-in consensus oracle for Zinc signatures. No browser, mainnet backend,
//! live request, mnemonic input, or product runtime change is involved.
use super::*;
use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bdk_wallet::KeychainKind;
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{Address, Amount, OutPoint, Transaction, TxIn, TxOut, Witness};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

struct Node {
    directory: PathBuf,
    process: Child,
    cli: PathBuf,
    port: u16,
}
impl Node {
    fn start() -> Self {
        let daemon = std::env::var_os("ZINC_REGTEST_BITCOIND")
            .map(PathBuf::from)
            .expect("explicit bitcoind path required");
        let cli = std::env::var_os("ZINC_REGTEST_BITCOIN_CLI")
            .map(PathBuf::from)
            .expect("explicit bitcoin-cli path required");
        assert!(daemon.is_absolute() && cli.is_absolute());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let directory = std::env::temp_dir().join(format!(
            "zinc-signing-regtest-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        let log = std::fs::File::create(directory.join("node.log")).unwrap();
        let process = Command::new(daemon)
            .arg(format!("-datadir={}", directory.display()))
            .args([
                "-regtest",
                "-server=1",
                "-networkactive=0",
                "-listen=0",
                "-dnsseed=0",
                "-discover=0",
                "-listenonion=0",
                "-txindex=1",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-fallbackfee=0.00001",
            ])
            .arg(format!("-rpcport={port}"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start owned regtest node");
        let mut node = Self {
            directory,
            process,
            cli,
            port,
        };
        let start = Instant::now();
        loop {
            if let Ok(info) = node.try_rpc("getblockchaininfo", &[], false) {
                assert_eq!(info["chain"], "regtest");
                break;
            }
            if let Some(status) = node.process.try_wait().unwrap() {
                panic!(
                    "owned node exited {status}: {}",
                    std::fs::read_to_string(node.directory.join("node.log")).unwrap()
                );
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "node startup deadline"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(node.rpc("getconnectioncount", &[], false), 0);
        assert_eq!(
            node.rpc("getnetworkinfo", &[], false)["networkactive"],
            false
        );
        node.rpc("createwallet", &[json!("synthetic-miner")], false);
        node.mine(101);
        node
    }
    fn try_rpc(&self, method: &str, params: &[Value], wallet: bool) -> Result<Value, String> {
        // There is no arbitrary RPC facility or public server parameter. The only
        // spend command funds disposable fixtures on this owned, P2P-disabled node.
        assert!([
            "getblockchaininfo",
            "getconnectioncount",
            "getnetworkinfo",
            "createwallet",
            "getnewaddress",
            "generatetoaddress",
            "sendtoaddress",
            "getrawtransaction",
            "testmempoolaccept",
            "getrawmempool",
            "stop"
        ]
        .contains(&method));
        let mut command = Command::new(&self.cli);
        command
            .arg(format!("-datadir={}", self.directory.display()))
            .args(["-regtest", "-rpcconnect=127.0.0.1"])
            .arg(format!("-rpcport={}", self.port));
        if wallet {
            command.arg("-rpcwallet=synthetic-miner");
        }
        let mut child = command
            .arg("-stdin")
            .arg(method)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut stdin = child.stdin.take().unwrap();
        for value in params {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            assert!(!text.contains('\n') && !text.contains('\r'));
            writeln!(stdin, "{text}").map_err(|e| e.to_string())?;
        }
        drop(stdin);
        let started = Instant::now();
        while child.try_wait().map_err(|e| e.to_string())?.is_none() {
            if started.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("local RPC deadline: {method}"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let text = String::from_utf8(out.stdout).unwrap();
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!(text.trim())))
    }
    fn rpc(&self, method: &str, params: &[Value], wallet: bool) -> Value {
        self.try_rpc(method, params, wallet)
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }
    fn mine(&self, count: u32) {
        assert_eq!(
            self.rpc("getblockchaininfo", &[], false)["chain"],
            "regtest"
        );
        let address = self.rpc("getnewaddress", &[], true);
        self.rpc("generatetoaddress", &[json!(count), address], true);
    }
    fn fund(&self, script: &ScriptBuf, sats: u64) -> (Transaction, u32) {
        assert_eq!(
            self.rpc("getblockchaininfo", &[], false)["chain"],
            "regtest"
        );
        assert!(sats <= 500_000);
        let address = Address::from_script(script, bitcoin::Network::Regtest).unwrap();
        let amount = Value::Number(
            serde_json::Number::from_str(&format!(
                "{}.{:08}",
                sats / 100_000_000,
                sats % 100_000_000
            ))
            .unwrap(),
        );
        let id = self.rpc("sendtoaddress", &[json!(address.to_string()), amount], true);
        let raw = self.rpc("getrawtransaction", &[id], false);
        let tx: Transaction = deserialize(&hex::decode(raw.as_str().unwrap()).unwrap()).unwrap();
        let vout = tx
            .output
            .iter()
            .position(|o| o.script_pubkey == *script && o.value.to_sat() == sats)
            .unwrap();
        (tx, u32::try_from(vout).unwrap())
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.try_rpc("stop", &[], false);
        let start = Instant::now();
        while self.process.try_wait().ok().flatten().is_none()
            && start.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
        }
        let _ = self.process.wait();
        // This path is freshly created by this instance, never caller-supplied.
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn counterparty() -> Keypair {
    let mut scalar = [0u8; 32];
    scalar[31] = 3;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&scalar).unwrap())
}
fn counterparty_script() -> ScriptBuf {
    ScriptBuf::new_p2tr(
        &Secp256k1::new(),
        counterparty().x_only_public_key().0,
        None,
    )
}
fn counterparty_anchor_script() -> ScriptBuf {
    ScriptBuf::new_p2wpkh(
        &bitcoin::PublicKey::new(counterparty().public_key())
            .wpubkey_hash()
            .unwrap(),
    )
}
fn record(psbt: &mut Psbt, index: usize, coin: &(Transaction, u32)) {
    psbt.inputs[index].witness_utxo = Some(coin.0.output[coin.1 as usize].clone());
    psbt.inputs[index].non_witness_utxo = Some(coin.0.clone());
}
fn input(coin: &(Transaction, u32)) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(coin.0.compute_txid(), coin.1),
        sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        ..Default::default()
    }
}
fn output(sats: u64, script: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script,
    }
}
fn sign_foreign_keypath(psbt: &mut Psbt, index: usize) {
    let coins = (0..psbt.inputs.len())
        .map(|i| psbt.spend_utxo(i).unwrap())
        .collect::<Vec<_>>();
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_key_spend_signature_hash(index, &Prevouts::All(&coins), TapSighashType::Default)
        .unwrap();
    let secp = Secp256k1::new();
    psbt.inputs[index].tap_key_sig = Some(bitcoin::taproot::Signature {
        signature: secp.sign_schnorr_no_aux_rand(
            &Message::from_digest(hash.to_byte_array()),
            &counterparty().tap_tweak(&secp, None).to_keypair(),
        ),
        sighash_type: TapSighashType::Default,
    });
}
fn sign_foreign_anchor(psbt: &mut Psbt, index: usize) {
    psbt.inputs[index].sighash_type = Some(bitcoin::EcdsaSighashType::All.into());
    let (message, _) = psbt
        .sighash_ecdsa(index, &mut SighashCache::new(&psbt.unsigned_tx))
        .unwrap();
    psbt.inputs[index].partial_sigs.insert(
        bitcoin::PublicKey::new(counterparty().public_key()),
        bitcoin::ecdsa::Signature {
            signature: Secp256k1::new().sign_ecdsa(&message, &counterparty().secret_key()),
            sighash_type: bitcoin::EcdsaSighashType::All,
        },
    );
}
fn verify_partial(psbt: &Psbt, index: usize) {
    let record = &psbt.inputs[index];
    assert!(
        record.tap_key_sig.is_some() || !record.tap_script_sigs.is_empty(),
        "signature must actually exist"
    );
    let coins = (0..psbt.inputs.len())
        .map(|i| psbt.spend_utxo(i).unwrap())
        .collect::<Vec<_>>();
    let secp = Secp256k1::verification_only();
    if let Some(sig) = record.tap_key_sig {
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(index, &Prevouts::All(&coins), sig.sighash_type)
            .unwrap();
        let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(
            &coins[index].script_pubkey.as_bytes()[2..],
        )
        .unwrap();
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(hash.to_byte_array()),
            &key,
        )
        .unwrap();
    }
    for ((key, leaf), sig) in &record.tap_script_sigs {
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                index,
                &Prevouts::All(&coins),
                *leaf,
                sig.sighash_type,
            )
            .unwrap();
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(hash.to_byte_array()),
            key,
        )
        .unwrap();
    }
}
fn final_standard(psbt: &Psbt) -> Transaction {
    let mut tx = psbt.unsigned_tx.clone();
    for (i, record) in psbt.inputs.iter().enumerate() {
        if let Some(sig) = record.tap_key_sig {
            tx.input[i].witness = Witness::from_slice(&[sig.to_vec()]);
        } else if let Some((key, sig)) = record.partial_sigs.iter().next() {
            tx.input[i].witness = Witness::from_slice(&[sig.to_vec(), key.to_bytes()]);
            if let Some(redeem) = &record.redeem_script {
                let bytes =
                    bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec()).unwrap();
                tx.input[i].script_sig = bitcoin::script::Builder::new()
                    .push_slice(bytes)
                    .into_script();
            }
        }
    }
    tx
}

struct Coins {
    root: (Transaction, u32),
    payment: (Transaction, u32),
    anchor: (Transaction, u32),
    padding: (Transaction, u32),
    buyer: (Transaction, u32),
}
fn fixture_with_coins(
    payment_type: PaymentAddressType,
    tweaked: bool,
    node: &Node,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>, Coins) {
    let (_, mut request, mut assets) = super::fixture(tweaked);
    let mut wallet =
        WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
            .with_scheme(AddressScheme::Dual)
            .with_payment_address_type(payment_type)
            .build()
            .unwrap();
    wallet
        .vault_wallet
        .reveal_next_address(KeychainKind::External);
    let payment_address = wallet.get_payment_address().unwrap();
    let coins = Coins {
        root: node.fund(&wallet.peek_taproot_address(0).script_pubkey(), 20_000),
        payment: node.fund(&payment_address.script_pubkey(), 10_000),
        anchor: node.fund(&counterparty_anchor_script(), 5_000),
        padding: node.fund(&counterparty_script(), 1_000),
        buyer: node.fund(&counterparty_script(), 500_000),
    };
    node.mine(1);
    let info = node.rpc("getblockchaininfo", &[], false);
    let block = BlockId {
        height: u32::try_from(info["blocks"].as_u64().unwrap()).unwrap(),
        hash: info["bestblockhash"].as_str().unwrap().parse().unwrap(),
    };
    for (branch, coin) in [
        (&mut wallet.vault_wallet, &coins.root),
        (wallet.payment_wallet.as_mut().unwrap(), &coins.payment),
    ] {
        let mut graph = TxGraph::<ConfirmationBlockTime>::default();
        let _ = graph.insert_tx(coin.0.clone());
        let _ = graph.insert_anchor(
            coin.0.compute_txid(),
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1_000,
            },
        );
        branch
            .apply_update(bdk_wallet::Update {
                tx_update: graph.into(),
                chain: Some(branch.latest_checkpoint().insert(block)),
                last_active_indices: [(KeychainKind::External, 0)].into_iter().collect(),
            })
            .unwrap();
    }
    wallet.chain_observed_at_unix = Some(wasm_now_secs());
    wallet.mark_current_wallet_outpoints_classified_for_test();
    let original = decode(&request.entries[0]).unwrap();
    let mut parent = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![input(&coins.root), input(&coins.anchor)],
        output: vec![
            original.unsigned_tx.output[0].clone(),
            output(4_000, counterparty_anchor_script()),
        ],
    })
    .unwrap();
    for (i, coin) in [&coins.root, &coins.anchor].into_iter().enumerate() {
        record(&mut parent, i, coin);
    }
    // A foreign signature already present must survive Zinc's batch unchanged.
    sign_foreign_anchor(&mut parent, 1);
    parent.inputs[1].unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xfa,
            key: vec![1],
        },
        vec![2],
    );
    for asset in &mut assets {
        asset.satpoint.outpoint = input(&coins.root).previous_output;
    }
    wallet.inscriptions = assets.clone();
    wallet.inscribed_utxos = assets.iter().map(|a| a.satpoint.outpoint).collect();
    request.entries[0].psbt = ZincWallet::encode_psbt_base64(&parent);
    request.entries[0].options.sign_inputs = Some(vec![0]);
    for (position, entry) in request.entries.iter_mut().enumerate().skip(1) {
        let mut p = decode(entry).unwrap();
        p.unsigned_tx.input[0] = TxIn {
            previous_output: OutPoint::new(parent.unsigned_tx.compute_txid(), 0),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        };
        p.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
        p.inputs[0].witness_utxo = Some(parent.unsigned_tx.output[0].clone());
        if position == 1 {
            p.unsigned_tx.output[0] = output(120_000, payment_address.script_pubkey());
        }
        entry.psbt = ZincWallet::encode_psbt_base64(&p);
        assert!(entry.sale.is_none() && entry.purchase.is_none());
    }
    (wallet, request, assets, coins)
}

fn complete_sale(signed: &Psbt, coins: &Coins) -> (Psbt, Transaction) {
    let mut p = signed.clone();
    // SINGLE|ACP keeps the paired payment while independent buyer funding is
    // prepended/appended. The full 20k carrier arrives in the first output.
    p.unsigned_tx.input.insert(0, input(&coins.padding));
    p.inputs.insert(0, Default::default());
    record(&mut p, 0, &coins.padding);
    p.unsigned_tx.input.push(input(&coins.buyer));
    p.inputs.push(Default::default());
    record(&mut p, 2, &coins.buyer);
    p.unsigned_tx
        .output
        .insert(0, output(21_000, counterparty_script()));
    p.outputs.insert(0, Default::default());
    p.unsigned_tx
        .output
        .push(output(379_000, counterparty_script()));
    p.outputs.push(Default::default());
    finish_sale(&mut p);
    let tx = sale_transaction(&p);
    (p, tx)
}
fn finish_sale(p: &mut Psbt) {
    sign_foreign_keypath(p, 0);
    sign_foreign_keypath(p, 2);
    let (script, version) = p.inputs[1].tap_scripts.values().next().unwrap();
    let leaf = TapLeafHash::from_script(script, *version);
    let coins = (0..p.inputs.len())
        .map(|i| p.spend_utxo(i).unwrap())
        .collect::<Vec<_>>();
    let hash = SighashCache::new(&p.unsigned_tx)
        .taproot_script_spend_signature_hash(
            1,
            &Prevouts::All(&coins),
            leaf,
            TapSighashType::Default,
        )
        .unwrap();
    p.inputs[1].tap_script_sigs.insert(
        (counterparty().x_only_public_key().0, leaf),
        bitcoin::taproot::Signature {
            signature: Secp256k1::new().sign_schnorr_no_aux_rand(
                &Message::from_digest(hash.to_byte_array()),
                &counterparty(),
            ),
            sighash_type: TapSighashType::Default,
        },
    );
}
fn sale_transaction(p: &Psbt) -> Transaction {
    let mut tx = final_standard(p);
    let (control, (script, version)) = p.inputs[1].tap_scripts.iter().next().unwrap();
    let leaf = TapLeafHash::from_script(script, *version);
    let counterparty_key = counterparty().x_only_public_key().0;
    let seller = p.inputs[1]
        .tap_script_sigs
        .iter()
        .find(|((key, _), _)| *key != counterparty_key)
        .unwrap()
        .1;
    let other = p.inputs[1]
        .tap_script_sigs
        .get(&(counterparty_key, leaf))
        .unwrap();
    tx.input[1].witness = Witness::from_slice(&[
        other.to_vec(),
        seller.to_vec(),
        script.to_bytes(),
        control.serialize(),
    ]);
    tx
}
fn complete_return(signed: &Psbt, coins: &Coins) -> (Psbt, Transaction) {
    let mut p = signed.clone();
    p.unsigned_tx.input.push(input(&coins.padding));
    p.inputs.push(Default::default());
    record(&mut p, 1, &coins.padding);
    sign_foreign_keypath(&mut p, 1);
    let tx = final_standard(&p);
    (p, tx)
}
fn check(
    node: &Node,
    rows: &mut Vec<Value>,
    variant: &str,
    name: &str,
    transactions: &[Transaction],
    allowed: bool,
    reason: Option<&str>,
) {
    let before = node.rpc("getrawmempool", &[], false);
    let result = node.rpc(
        "testmempoolaccept",
        &[json!(transactions
            .iter()
            .map(serialize_hex)
            .collect::<Vec<_>>())],
        false,
    );
    let last = result.as_array().unwrap().last().unwrap();
    let actual = last["allowed"].as_bool();
    let rejection = last
        .get("reject-reason")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ancestors_valid = result
        .as_array()
        .unwrap()
        .iter()
        .take(transactions.len() - 1)
        .all(|row| row["allowed"] == true);
    let passed = actual == Some(allowed)
        && ancestors_valid
        && reason.is_none_or(|s| rejection.contains(s))
        && before == node.rpc("getrawmempool", &[], false);
    let row = json!({"variant":variant,"case":name,"passed":passed,"expectedAllowed":allowed,
        "actualAllowed":actual,"result":result,"mempoolUnchanged":before == node.rpc("getrawmempool", &[], false)});
    println!("{variant}: {name}: passed={passed}");
    rows.push(row);
}

#[test]
fn regtest_fixture_contract_is_declaration_free_and_uses_only_disposable_keys() {
    for tweaked in [false, true] {
        let (mut wallet, mut request, assets) = super::fixture(tweaked);
        assert_eq!(wallet.network(), bitcoin::Network::Regtest);
        assert_eq!(request.entries.len(), 3);
        assert!(request
            .entries
            .iter()
            .all(|e| e.sale.is_none() && e.purchase.is_none()));
        super::prepare(&mut wallet, &request, assets).unwrap();
        request.review = Some(
            wallet
                .preflight_psbt_batch_plan(&request)
                .unwrap()
                .review_binding(),
        );
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        for result in signed {
            verify_partial(
                &decode(&PsbtSigningEntryV1 {
                    psbt: result.psbt,
                    ..request.entries[0].clone()
                })
                .unwrap(),
                0,
            );
        }
        let mut changed = request.clone();
        changed.entries[2].options.sighash = Some(0x82);
        assert!(wallet.sign_psbt_batch(&changed).is_err());
    }
}

#[test]
#[ignore = "Explicit isolated regtest integration; local bitcoind and fresh report path required"]
fn regtest_zinc_listing_signatures_are_consensus_valid() {
    let report = PathBuf::from(
        std::env::var_os("ZINC_REGTEST_SIGNING_REPORT").expect("fresh report path required"),
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report)
        .unwrap();
    let node = Node::start();
    let version = node.rpc("getnetworkinfo", &[], false)["subversion"].clone();
    let mut rows = Vec::new();
    for payment in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
    ] {
        for tweaked in [false, true] {
            let variant = format!(
                "{payment:?}/{}",
                if tweaked {
                    "bip86-leaf-and-internal"
                } else {
                    "raw-leaf-and-internal"
                }
            );
            let (mut wallet, mut request, assets, coins) =
                fixture_with_coins(payment, tweaked, &node);
            let review = super::prepare(&mut wallet, &request, assets).unwrap();
            assert_eq!(review.entries.len(), 3);
            request.review = Some(
                wallet
                    .preflight_psbt_batch_plan(&request)
                    .unwrap()
                    .review_binding(),
            );
            let signed = wallet.sign_psbt_batch(&request).unwrap();
            let psbts = signed
                .iter()
                .zip(&request.entries)
                .map(|(result, entry)| {
                    assert_eq!(result.id, entry.id);
                    let original = decode(entry).unwrap();
                    let p = Psbt::deserialize(&STANDARD.decode(&result.psbt).unwrap()).unwrap();
                    assert_eq!(original.unsigned_tx, p.unsigned_tx);
                    assert_eq!(original.outputs, p.outputs);
                    p
                })
                .collect::<Vec<_>>();
            assert_eq!(
                psbts[0].inputs[1],
                decode(&request.entries[0]).unwrap().inputs[1]
            );
            crate::tests::scoped_signing::verify_selected(&psbts[0], 0);
            for p in &psbts[1..] {
                verify_partial(p, 0);
            }
            assert_eq!(psbts[1].inputs[0].tap_script_sigs.len(), 1);
            assert_eq!(
                psbts[1].inputs[0]
                    .tap_script_sigs
                    .values()
                    .next()
                    .unwrap()
                    .sighash_type,
                TapSighashType::SinglePlusAnyoneCanPay
            );
            assert_eq!(
                psbts[2].inputs[0].tap_key_sig.unwrap().sighash_type,
                TapSighashType::AllPlusAnyoneCanPay
            );
            let parent = final_standard(&psbts[0]);
            let (sale_psbt, sale) = complete_sale(&psbts[1], &coins);
            let (return_psbt, recovery) = complete_return(&psbts[2], &coins);
            check(
                &node,
                &mut rows,
                &variant,
                "Zinc setup signatures",
                std::slice::from_ref(&parent),
                true,
                None,
            );
            check(
                &node,
                &mut rows,
                &variant,
                "Zinc sale plus coordinator and buyer signatures",
                &[parent.clone(), sale.clone()],
                true,
                None,
            );
            check(
                &node,
                &mut rows,
                &variant,
                "Zinc recovery plus fee sponsor signature",
                &[parent.clone(), recovery.clone()],
                true,
                None,
            );
            check(
                &node,
                &mut rows,
                &variant,
                "unbroadcast parent required",
                std::slice::from_ref(&sale),
                false,
                Some("missing"),
            );
            let mut missing = parent.clone();
            missing.input[0].witness = Witness::new();
            check(
                &node,
                &mut rows,
                &variant,
                "missing Zinc setup signature",
                &[missing],
                false,
                Some("script"),
            );
            let mut missing = sale.clone();
            let mut witness = missing.input[1].witness.to_vec();
            witness[0] = vec![];
            missing.input[1].witness = Witness::from_slice(&witness);
            check(
                &node,
                &mut rows,
                &variant,
                "missing coordinator signature",
                &[parent.clone(), missing],
                false,
                Some("script"),
            );
            let mut changed = sale_psbt.clone();
            changed.unsigned_tx.output[1].value -= Amount::from_sat(1);
            finish_sale(&mut changed);
            check(
                &node,
                &mut rows,
                &variant,
                "changed seller payment with fresh counterparty signatures",
                &[parent.clone(), sale_transaction(&changed)],
                false,
                Some("script"),
            );
            let mut changed = sale_psbt.clone();
            changed.unsigned_tx.output[1].script_pubkey = counterparty_script();
            finish_sale(&mut changed);
            check(
                &node,
                &mut rows,
                &variant,
                "changed seller destination with fresh counterparty signatures",
                &[parent.clone(), sale_transaction(&changed)],
                false,
                Some("script"),
            );
            let mut changed = sale_psbt.clone();
            changed.unsigned_tx.output[2].value -= Amount::from_sat(1);
            finish_sale(&mut changed);
            check(
                &node,
                &mut rows,
                &variant,
                "sale permits changes outside paired payment",
                &[parent.clone(), sale_transaction(&changed)],
                true,
                None,
            );
            let mut changed = sale.clone();
            let mut witness = changed.input[1].witness.to_vec();
            witness[3][0] ^= 1;
            changed.input[1].witness = Witness::from_slice(&witness);
            check(
                &node,
                &mut rows,
                &variant,
                "wrong tapscript control block",
                &[parent.clone(), changed],
                false,
                Some("script"),
            );
            let mut changed = sale.clone();
            let mut witness = changed.input[1].witness.to_vec();
            *witness[1].last_mut().unwrap() = 0x81;
            changed.input[1].witness = Witness::from_slice(&witness);
            check(
                &node,
                &mut rows,
                &variant,
                "wrong seller sighash byte",
                &[parent.clone(), changed],
                false,
                Some("script"),
            );
            let mut changed = return_psbt.clone();
            changed.unsigned_tx.output[0].value -= Amount::from_sat(1);
            sign_foreign_keypath(&mut changed, 1);
            check(
                &node,
                &mut rows,
                &variant,
                "recovery commits every output despite sponsor",
                &[parent, final_standard(&changed)],
                false,
                Some("script"),
            );
            // The listing's stable-id setup spends Taproot plus a native anchor.
            // Exercise native/nested owned ECDSA spending separately instead of
            // inventing a nested-input ancestor unsupported by the real policy.
            let mut payment_psbt = Psbt::from_unsigned_tx(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![input(&coins.payment)],
                output: vec![output(
                    9_000,
                    wallet.peek_payment_address(0).unwrap().script_pubkey(),
                )],
            })
            .unwrap();
            record(&mut payment_psbt, 0, &coins.payment);
            if payment == PaymentAddressType::NestedSegwit {
                payment_psbt.inputs[0].redeem_script = Some(
                    wallet
                        .payment_wallet
                        .as_ref()
                        .unwrap()
                        .public_descriptor(KeychainKind::External)
                        .at_derivation_index(0)
                        .unwrap()
                        .derived_descriptor(&Secp256k1::new())
                        .unwrap()
                        .explicit_script()
                        .unwrap(),
                );
            }
            let signed_payment = wallet
                .sign_psbt(
                    &ZincWallet::encode_psbt_base64(&payment_psbt),
                    Some(crate::SignOptions {
                        sign_inputs: Some(vec![0]),
                        finalize: false,
                        ..Default::default()
                    }),
                )
                .unwrap();
            let signed_payment =
                Psbt::deserialize(&STANDARD.decode(signed_payment).unwrap()).unwrap();
            crate::tests::scoped_signing::verify_selected(&signed_payment, 0);
            assert_eq!(signed_payment.unsigned_tx, payment_psbt.unsigned_tx);
            check(
                &node,
                &mut rows,
                &variant,
                "Zinc payment branch ECDSA signature",
                &[final_standard(&signed_payment)],
                true,
                None,
            );
            // No signed payload leaves this process. Only public transaction ids
            // and validation outcomes are retained in the report.
        }
    }
    assert_eq!(node.rpc("getconnectioncount", &[], false), 0);
    assert_eq!(
        node.rpc("getnetworkinfo", &[], false)["networkactive"],
        false
    );
    let node_directory = node.directory.clone();
    drop(node);
    let cleaned = !node_directory.exists();
    let passed = rows.iter().filter(|r| r["passed"] == true).count();
    let summary = json!({"network":"regtest", "nodeVersion":version,
        "signer":"Zinc Core sign_psbt_batch", "realFunds":false, "mainnetSigning":false,
        "externalConnections":0, "websiteReceivedSignatures":false,
        "ownedNodeStoppedAndDataRemoved":cleaned,
        "assetEvidence":"synthetic inscription facts; no live Ord indexer",
        "summary":{"passed":passed,"failed":rows.len()-passed}, "cases":rows});
    file.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .unwrap();
    file.sync_all().unwrap();
    assert!(cleaned, "owned regtest node cleanup must finish");
    assert_eq!(
        passed,
        rows.len(),
        "read complete local report: {}",
        report.display()
    );
}
