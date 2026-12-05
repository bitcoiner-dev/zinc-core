//! Bounded exact-byte package graphs. Graph validity is not relay admission.
use crate::psbt_batch::PsbtBatchRequestV1;
use bitcoin::{OutPoint, Psbt, Txid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PACKAGE_ENTRIES: usize = 8;
pub const MAX_PACKAGE_DEPTH: usize = 4;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageDeclarationV1 {
    pub parents: Vec<String>,
    pub alternatives: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageFactsV1 {
    pub entry_id: String,
    pub parents: Vec<String>,
    pub alternatives: Vec<String>,
    pub depth: usize,
    pub relay_status: String,
}
#[derive(Debug)]
pub(crate) struct PackageGraph {
    pub parents: Vec<BTreeSet<usize>>,
    pub alternatives: Vec<BTreeSet<usize>>,
    pub depths: Vec<usize>,
    pub explicit: bool,
}
impl PackageGraph {
    pub fn resolve(request: &PsbtBatchRequestV1, psbts: &[Psbt]) -> Result<Self, String> {
        let n = request.entries.len();
        if n == 0 || n > MAX_PACKAGE_ENTRIES || psbts.len() != n {
            return Err("sale.unsupported_package".into());
        }
        let explicit = request
            .entries
            .iter()
            .any(|e| e.sale.as_ref().is_some_and(|s| s.package.is_some()));
        if explicit
            && request.entries.iter().any(|e| {
                e.sale
                    .as_ref()
                    .is_none_or(|s| s.package.is_none() || s.parent_entry_id.is_some())
            })
        {
            return Err("package.inconsistent_declarations".into());
        }
        if !explicit && n > 3 {
            return Err("sale.unsupported_package".into());
        }
        let ids: BTreeMap<_, _> = request
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id.as_str(), i))
            .collect();
        let txids: BTreeMap<Txid, usize> = psbts
            .iter()
            .enumerate()
            .map(|(i, p)| (p.unsigned_tx.compute_txid(), i))
            .collect();
        if ids.len() != n || txids.len() != n {
            return Err("package.duplicate_transaction".into());
        }
        let mut parents = vec![BTreeSet::new(); n];
        let mut alternatives = vec![BTreeSet::new(); n];
        let mut ancestors = vec![BTreeSet::new(); n];
        let mut depths = vec![0; n];
        let mut spends: BTreeMap<OutPoint, Vec<usize>> = BTreeMap::new();
        for (i, p) in psbts.iter().enumerate() {
            let mut seen = BTreeSet::new();
            for (k, input) in p.unsigned_tx.input.iter().enumerate() {
                if !seen.insert(input.previous_output) {
                    return Err("sale.duplicate_input".into());
                }
                spends.entry(input.previous_output).or_default().push(i);
                if let Some(&j) = txids.get(&input.previous_output.txid) {
                    if j >= i {
                        return Err("package.cycle_or_unsorted_parent".into());
                    }
                    if psbts[j]
                        .unsigned_tx
                        .output
                        .get(input.previous_output.vout as usize)
                        != p.spend_utxo(k).ok()
                    {
                        return Err("sale.invalid_ancestry".into());
                    }
                    parents[i].insert(j);
                }
            }
            for &j in &parents[i] {
                let inherited = ancestors[j].clone();
                ancestors[i].extend(inherited);
                ancestors[i].insert(j);
                depths[i] = depths[i].max(depths[j] + 1);
                for k in 0..psbts[j].inputs.len() {
                    if psbts[j].inputs[k]
                        .final_script_sig
                        .as_ref()
                        .is_some_and(|script| !script.is_empty())
                        || !psbts[j]
                            .spend_utxo(k)
                            .is_ok_and(|o| o.script_pubkey.is_p2tr() || o.script_pubkey.is_p2wpkh())
                    {
                        return Err("sale.unstable_parent_txid".into());
                    }
                }
            }
            if depths[i] > MAX_PACKAGE_DEPTH {
                return Err("package.depth_exceeded".into());
            }
            let sale = request.entries[i]
                .sale
                .as_ref()
                .ok_or("sale.unsupported_package")?;
            if let Some(declaration) = &sale.package {
                let parse_ids = |values: &[String]| -> Result<BTreeSet<usize>, String> {
                    if values.len() > MAX_PACKAGE_ENTRIES {
                        return Err("package.scope_exceeded".into());
                    }
                    let parsed = values
                        .iter()
                        .map(|v| {
                            ids.get(v.as_str())
                                .copied()
                                .ok_or_else(|| "package.unknown_entry".to_string())
                        })
                        .collect::<Result<BTreeSet<_>, _>>()?;
                    if parsed.len() != values.len() || parsed.contains(&i) {
                        return Err("package.duplicate_or_self_reference".into());
                    }
                    Ok(parsed)
                };
                if parse_ids(&declaration.parents)? != parents[i] {
                    return Err("sale.invalid_ancestry".into());
                }
                alternatives[i] = parse_ids(&declaration.alternatives)?;
            } else if i == 0 {
                if sale.parent_entry_id.is_some() || !parents[i].is_empty() {
                    return Err("sale.invalid_ancestry".into());
                }
            } else {
                if parents[i] != BTreeSet::from([0])
                    || sale.parent_entry_id.as_deref() != Some(request.entries[0].id.as_str())
                    || request.entries[0]
                        .sale
                        .as_ref()
                        .is_none_or(|s| s.action != "move-into-sale-script")
                {
                    return Err("sale.invalid_ancestry".into());
                }
                alternatives[i].extend((1..n).filter(|j| *j != i));
            }
        }
        let overlaps = |a: usize, b: usize| {
            psbts[a].unsigned_tx.input.iter().any(|x| {
                psbts[b]
                    .unsigned_tx
                    .input
                    .iter()
                    .any(|y| x.previous_output == y.previous_output)
            })
        };
        for i in 0..n {
            for &j in &alternatives[i] {
                if !alternatives[j].contains(&i)
                    || !overlaps(i, j)
                    || ancestors[i].contains(&j)
                    || ancestors[j].contains(&i)
                {
                    return Err("package.invalid_alternatives".into());
                }
                if !explicit
                    && request.entries[i].sale.as_ref().unwrap().action
                        == request.entries[j].sale.as_ref().unwrap().action
                {
                    return Err("sale.conflicting_execution_branch".into());
                }
            }
            if ancestors[i]
                .iter()
                .any(|a| ancestors[i].iter().any(|b| alternatives[*a].contains(b)))
            {
                return Err("package.incompatible_ancestors".into());
            }
        }
        for users in spends.values() {
            for (pos, &a) in users.iter().enumerate() {
                for &b in users.iter().skip(pos + 1) {
                    // Reuse is permitted only in expressly exclusive branches,
                    // never from an ancestor and descendant on the same path.
                    let aa = ancestors[a]
                        .iter()
                        .copied()
                        .chain([a])
                        .collect::<BTreeSet<_>>();
                    let bb = ancestors[b]
                        .iter()
                        .copied()
                        .chain([b])
                        .collect::<BTreeSet<_>>();
                    if !aa
                        .iter()
                        .any(|x| bb.iter().any(|y| alternatives[*x].contains(y)))
                    {
                        return Err("sale.conflicting_execution_branch".into());
                    }
                }
            }
        }
        // Require one connected graph, including alternative conflicts. An
        // unrelated transaction cannot borrow this package's verified label.
        let mut connected = BTreeSet::from([0]);
        loop {
            let previous = connected.len();
            for i in 0..n {
                if parents[i]
                    .iter()
                    .chain(&alternatives[i])
                    .any(|j| connected.contains(j))
                {
                    connected.insert(i);
                }
                if connected.contains(&i) {
                    connected.extend(parents[i].iter().chain(&alternatives[i]).copied());
                }
            }
            if previous == connected.len() {
                break;
            }
        }
        // Independent passive listings do not borrow another entry's policy:
        // each has its own classified carrier and committed payout. All other
        // package domains retain the connected-graph requirement.
        let independent_authorizations = explicit
            && request.entries.iter().all(|e| {
                e.sale
                    .as_ref()
                    .is_some_and(|s| s.action == "authorize-sale")
            })
            && parents.iter().all(BTreeSet::is_empty)
            && alternatives.iter().all(BTreeSet::is_empty);
        if connected.len() != n && !independent_authorizations {
            return Err("package.disconnected_graph".into());
        }
        Ok(Self {
            parents,
            alternatives,
            depths,
            explicit,
        })
    }
    pub fn facts(&self, request: &PsbtBatchRequestV1, i: usize) -> Option<PackageFactsV1> {
        self.explicit.then(|| PackageFactsV1 {
            entry_id: request.entries[i].id.clone(),
            parents: self.parents[i]
                .iter()
                .map(|j| request.entries[*j].id.clone())
                .collect(),
            alternatives: self.alternatives[i]
                .iter()
                .map(|j| request.entries[*j].id.clone())
                .collect(),
            depth: self.depths[i],
            relay_status: "not-established-by-signatures".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psbt_batch::PsbtSigningEntryV1;
    use crate::sale::{SaleDeclarationV1, SalePayoutV1};
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut};
    fn script() -> ScriptBuf {
        ScriptBuf::from_hex("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
    }
    fn node(prev: Vec<(OutPoint, TxOut)>, tag: u32) -> Psbt {
        let mut p = Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(tag),
            input: prev
                .iter()
                .map(|(o, _)| TxIn {
                    previous_output: *o,
                    ..Default::default()
                })
                .collect(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(1000),
                    script_pubkey: script()
                };
                2
            ],
        })
        .unwrap();
        for (input, (_, output)) in p.inputs.iter_mut().zip(prev) {
            input.witness_utxo = Some(output);
        }
        p
    }
    fn external(tag: u8) -> (OutPoint, TxOut) {
        (
            OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
            TxOut {
                value: Amount::from_sat(3000),
                script_pubkey: script(),
            },
        )
    }
    fn link(p: &Psbt, vout: u32) -> (OutPoint, TxOut) {
        (
            OutPoint::new(p.unsigned_tx.compute_txid(), vout),
            p.unsigned_tx.output[vout as usize].clone(),
        )
    }
    fn request(
        psbts: &[Psbt],
        parents: Vec<Vec<&str>>,
        alternatives: Vec<Vec<&str>>,
    ) -> PsbtBatchRequestV1 {
        PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: psbts
                .iter()
                .enumerate()
                .map(|(i, _)| PsbtSigningEntryV1 {
                    parent_evidence: None,
                    id: format!("n{i}"),
                    psbt: String::new(),
                    encoding: "base64".into(),
                    options: Default::default(),
                    operations: None,
                    caption: None,
                    purchase: None,
                    sale: Some(SaleDeclarationV1 {
                        action: "sale".into(),
                        inscription_ids: vec![],
                        miner_fee_sats: 0,
                        max_cardinal_contribution_sats: 0,
                        payout: Some(SalePayoutV1 {
                            output_index: 0,
                            amount_sats: 1,
                        }),
                        parent_entry_id: None,
                        script_operations: None,
                        offer: None,
                        package: Some(PackageDeclarationV1 {
                            parents: parents[i]
                                .iter()
                                .map(std::string::ToString::to_string)
                                .collect(),
                            alternatives: alternatives[i]
                                .iter()
                                .map(std::string::ToString::to_string)
                                .collect(),
                        }),
                    }),
                })
                .collect(),
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn multi_parent_diamond_is_exact_connected_and_topologically_bounded() {
        let root = node(vec![external(10)], 0);
        let a = node(vec![link(&root, 0)], 1);
        let b = node(vec![link(&root, 1)], 2);
        let join = node(vec![link(&a, 0), link(&b, 0)], 3);
        let psbts = vec![root, a, b, join];
        let req = request(
            &psbts,
            vec![vec![], vec!["n0"], vec!["n0"], vec!["n1", "n2"]],
            vec![vec![]; 4],
        );
        let graph = PackageGraph::resolve(&req, &psbts).unwrap();
        assert_eq!(graph.depths, vec![0, 1, 1, 2]);
        assert_eq!(graph.parents[3], BTreeSet::from([1, 2]));
        let mut unstable = psbts.clone();
        unstable[0].inputs[0].final_script_sig = Some(ScriptBuf::from_hex("51").unwrap());
        assert_eq!(
            PackageGraph::resolve(&req, &unstable).unwrap_err(),
            "sale.unstable_parent_txid"
        );
        let mut missing = req.clone();
        missing.entries[3]
            .sale
            .as_mut()
            .unwrap()
            .package
            .as_mut()
            .unwrap()
            .parents
            .pop();
        assert!(PackageGraph::resolve(&missing, &psbts).is_err());
        let mut changed = psbts.clone();
        changed[3].inputs[1].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1001);
        assert!(PackageGraph::resolve(&req, &changed).is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn graph_cannot_join_incompatible_branches_or_invent_alternatives() {
        let root = node(vec![external(10)], 0);
        let a = node(vec![link(&root, 0)], 1);
        let b = node(vec![link(&root, 0)], 2);
        let join = node(vec![link(&a, 0), link(&b, 0)], 3);
        let psbts = vec![root, a, b, join];
        let req = request(
            &psbts,
            vec![vec![], vec!["n0"], vec!["n0"], vec!["n1", "n2"]],
            vec![vec![], vec!["n2"], vec!["n1"], vec![]],
        );
        assert_eq!(
            PackageGraph::resolve(&req, &psbts).unwrap_err(),
            "package.incompatible_ancestors"
        );
        let mut no = req.clone();
        no.entries[1]
            .sale
            .as_mut()
            .unwrap()
            .package
            .as_mut()
            .unwrap()
            .alternatives
            .clear();
        assert!(PackageGraph::resolve(&no, &psbts).is_err());
        let mut p = psbts[..3].to_vec();
        p[2] = node(vec![link(&p[0], 1)], 2);
        let r = request(
            &p,
            vec![vec![], vec!["n0"], vec!["n0"]],
            vec![vec![], vec!["n2"], vec!["n1"]],
        );
        assert_eq!(
            PackageGraph::resolve(&r, &p).unwrap_err(),
            "package.invalid_alternatives"
        );
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn graph_limits_depth_count_stability_and_disconnected_requests() {
        let mut p = vec![node(vec![external(10)], 0)];
        for i in 1..6 {
            p.push(node(vec![link(&p[i - 1], 0)], i as u32));
        }
        let ids = (0..6).map(|i| format!("n{i}")).collect::<Vec<_>>();
        let parents = (0..6)
            .map(|i| {
                if i == 0 {
                    vec![]
                } else {
                    vec![ids[i - 1].as_str()]
                }
            })
            .collect::<Vec<_>>();
        let r = request(&p, parents, vec![vec![]; 6]);
        assert_eq!(
            PackageGraph::resolve(&r, &p).unwrap_err(),
            "package.depth_exceeded"
        );
        let p = vec![node(vec![external(10)], 0), node(vec![external(11)], 1)];
        let r = request(&p, vec![vec![], vec![]], vec![vec![], vec![]]);
        assert_eq!(
            PackageGraph::resolve(&r, &p).unwrap_err(),
            "package.disconnected_graph"
        );
        let mut p = vec![node(vec![external(10)], 0)];
        p[0].inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = ScriptBuf::new();
        p.push(node(vec![link(&p[0], 0)], 1));
        let r = request(&p, vec![vec![], vec!["n0"]], vec![vec![], vec![]]);
        assert_eq!(
            PackageGraph::resolve(&r, &p).unwrap_err(),
            "sale.unstable_parent_txid"
        );
        let p = vec![node(vec![external(10)], 0); 9];
        let r = request(&p, vec![vec![]; 9], vec![vec![]; 9]);
        assert_eq!(
            PackageGraph::resolve(&r, &p).unwrap_err(),
            "sale.unsupported_package"
        );
    }
}
