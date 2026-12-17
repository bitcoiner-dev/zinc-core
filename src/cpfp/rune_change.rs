//! Strictly separate the Rune transfer from the sats used to pay the child.
//! Only the last BTC output of a direct Rune transfer is eligible.
#[cfg(any(feature = "network", test))]
use super::TxOut;
#[cfg(feature = "network")]
use super::{BTreeMap, CpfpAnchorCapture, OutPoint};
use super::{HashSet, ScriptBuf, Transaction, MAX_ROOTS};
use ordinals::{Artifact, Runestone};

fn route() -> String {
    "cpfp.anchor_rune_route".into()
}

// Accept a full default send or a canonical sequence of explicit deliveries.
// The marker is always first. Any default remainder must belong to the
// wallet. The final, unaddressed output is the only candidate for CPFP.
pub(super) fn validate_layout(
    tx: &Transaction,
    vout: u32,
    owned: &HashSet<ScriptBuf>,
) -> Result<(), String> {
    let (change, rest) = tx.output.split_last().ok_or_else(route)?;
    let (first, postage) = rest.split_first().ok_or_else(route)?;
    if !(2..=MAX_ROOTS).contains(&tx.input.len())
        || rest.len() != vout as usize
        || !owned.contains(&change.script_pubkey)
    {
        return Err(route());
    }
    if postage.is_empty() {
        return if first.script_pubkey.is_op_return() {
            Err(route())
        } else {
            Ok(())
        };
    }
    if first.value != bitcoin::Amount::ZERO
        || first.script_pubkey.len() > crate::MAX_STANDARD_RUNESTONE_SCRIPT_BYTES
        || postage
            .iter()
            .any(|o| o.script_pubkey.is_op_return() || o.value != postage[0].value)
    {
        return Err(route());
    }
    let Some(Artifact::Runestone(rs)) = Runestone::decipher(tx) else {
        return Err(route());
    };
    let start = rs.edicts.first().ok_or_else(route)?.output;
    if !matches!(start, 1 | 2)
        || (start == 2 && !owned.contains(&postage[0].script_pubkey))
        || start as usize + rs.edicts.len() != rest.len()
        || rs.mint.is_some()
        || rs.etching.is_some()
        || rs.pointer.is_some()
        || rs.encipher() != first.script_pubkey
    {
        return Err(route());
    }
    let mut previous = ordinals::RuneId::default();
    for (index, edict) in (start..).zip(&rs.edicts) {
        if edict.id <= previous || edict.output != index || edict.amount == 0 {
            return Err(route());
        }
        previous = edict.id;
    }
    Ok(())
}

#[cfg(feature = "network")]
pub(super) fn verify(
    capture: &CpfpAnchorCapture,
    tx: &Transaction,
    roots: &BTreeMap<OutPoint, TxOut>,
    assets: &crate::ordinals::ResolvedAssets,
) -> Result<(), String> {
    if !assets.inscriptions.is_empty()
        || assets.outpoint_runes.is_empty()
        || assets
            .outpoint_runes
            .values()
            .flatten()
            .any(|(id, _)| !assets.rune_infos.contains_key(id))
        || assets
            .protected_outpoints
            .iter()
            .any(|op| !assets.outpoint_runes.contains_key(op))
    {
        return Err("cpfp.anchor_protected".into());
    }
    verify_allocations(tx, capture.anchor, roots, &assets.outpoint_runes)
}

// The ancestry tracer conserves each ID with checked u128 arithmetic. Match
// its result to every explicit delivery: Ord can clamp an oversized edict or
// add an implicit remainder to the first recipient when a return is missing.
#[cfg(feature = "network")]
fn verify_allocations(
    tx: &Transaction,
    anchor: OutPoint,
    roots: &BTreeMap<OutPoint, TxOut>,
    holdings: &std::collections::HashMap<OutPoint, Vec<(String, u128)>>,
) -> Result<(), String> {
    let mut allocations =
        crate::ancestry::AncestryEvidence::trace_direct_transfer(tx, roots, holdings)
            .map_err(|_| route())?;
    if allocations.contains_key(&anchor) {
        return Err(route());
    }
    let output = |i| OutPoint::new(anchor.txid, i);
    match Runestone::decipher(tx) {
        None if allocations.len() == 1 && allocations.contains_key(&output(0)) => Ok(()),
        Some(Artifact::Runestone(rs)) => {
            if rs.edicts.first().ok_or_else(route)?.output == 2 {
                allocations.remove(&output(1)).ok_or_else(route)?;
            }
            for edict in rs.edicts {
                let held = allocations
                    .remove(&output(edict.output))
                    .ok_or_else(route)?;
                if held.as_slice() != [(edict.id.to_string(), edict.amount)] {
                    return Err(route());
                }
            }
            if !allocations.is_empty() {
                return Err(route());
            }
            Ok(())
        }
        _ => Err(route()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Amount, TxIn};
    use ordinals::{Edict, RuneId};
    #[test]
    fn direct_transfer_never_accepts_rune_change_or_ambiguous_routes() {
        let wallet = ScriptBuf::from_bytes(vec![0x51]);
        let owned = [wallet.clone()].into();
        let coin = TxOut {
            value: Amount::from_sat(546),
            script_pubkey: wallet,
        };
        let id = RuneId {
            block: 840_000,
            tx: 1,
        };
        let stone = || Runestone {
            edicts: vec![Edict {
                id,
                amount: 60,
                output: 2,
            }],
            ..Default::default()
        };
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default(); 2],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: stone().encipher(),
                },
                coin.clone(),
                coin.clone(),
                coin,
            ],
        };
        assert!(validate_layout(&tx, 3, &owned).is_ok());
        for index in [0, 1, 2, 4] {
            assert!(validate_layout(&tx, index, &owned).is_err());
        }
        for case in [
            "pointer",
            "edict",
            "split",
            "zero",
            "mint",
            "etch",
            "extra",
            "malformed",
        ] {
            let mut changed = stone();
            match case {
                "pointer" => changed.pointer = Some(3),
                "edict" => changed.edicts[0].output = 3,
                "split" => changed.edicts[0].output = 4,
                "zero" => changed.edicts[0].amount = 0,
                "mint" => changed.mint = Some(id),
                "etch" => changed.etching = Some(Default::default()),
                "extra" => changed.edicts.extend(stone().edicts),
                _ => {}
            }
            tx.output[0].script_pubkey = if case == "malformed" {
                ScriptBuf::from_bytes(vec![0x6a, 0x5d, 1, 0x80])
            } else {
                changed.encipher()
            };
            assert!(validate_layout(&tx, 3, &owned).is_err(), "{case}");
        }
        tx.output.drain(0..2);
        assert!(validate_layout(&tx, 1, &owned).is_ok());
        assert!(validate_layout(&tx, 0, &owned).is_err());
        tx.output.pop();
        assert!(validate_layout(&tx, 0, &owned).is_err());
    }

    #[cfg(feature = "network")]
    #[test]
    fn batch_requires_exact_deliveries_and_separate_clean_change() {
        use bitcoin::{hashes::Hash, Txid};
        let wallet = ScriptBuf::from_bytes(vec![0x51]);
        let owned = [wallet.clone()].into();
        let out = |script| TxOut {
            value: Amount::from_sat(546),
            script_pubkey: script,
        };
        let op = |n| OutPoint::new(Txid::all_zeros(), n);
        let roots = (0..2).map(|i| (op(i), out(wallet.clone()))).collect();
        let a = RuneId {
            block: 840_000,
            tx: 1,
        };
        let b = RuneId {
            block: 840_001,
            tx: 1,
        };
        let large = u128::from(u64::MAX) + 4;
        let held = |x, y| -> std::collections::HashMap<_, _> {
            [(op(0), vec![(a.to_string(), x), (b.to_string(), y)])].into()
        };
        let batch = |start| {
            let rs = Runestone {
                edicts: vec![
                    Edict {
                        id: a,
                        amount: large,
                        output: start,
                    },
                    Edict {
                        id: b,
                        amount: 13,
                        output: start + 1,
                    },
                ],
                ..Default::default()
            };
            let mut output = vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: rs.encipher(),
            }];
            if start == 2 {
                output.push(out(wallet.clone()));
            }
            output.extend([
                out(ScriptBuf::from_bytes(vec![0x52])),
                out(ScriptBuf::from_bytes(vec![0x53])),
                out(wallet.clone()),
            ]);
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: (0..2)
                    .map(|i| TxIn {
                        previous_output: op(i),
                        ..Default::default()
                    })
                    .collect(),
                output,
            }
        };
        for start in [1, 2] {
            let mut tx = batch(start);
            let index = start + 2;
            let anchor = OutPoint::new(tx.compute_txid(), index);
            validate_layout(&tx, index, &owned).unwrap();
            for i in 0..index {
                assert!(validate_layout(&tx, i, &owned).is_err());
            }
            let check = |h| verify_allocations(&tx, anchor, &roots, &h);
            check(held(large, if start == 1 { 13 } else { 14 })).unwrap();
            assert!(check(held(large - 1, 14)).is_err());
            assert!(check(held(large, 12)).is_err());
            assert!(check(held(large, if start == 1 { 14 } else { 13 })).is_err());
            let mut extra = held(large, 13);
            extra.get_mut(&op(0)).unwrap().push(("840002:1".into(), 1));
            assert_eq!(check(extra).is_ok(), start == 2);
            let mut overflow = held(u128::MAX, 13);
            overflow.insert(op(1), vec![(a.to_string(), 1)]);
            assert!(check(overflow).is_err());
            if start == 2 {
                let mut foreign = tx.clone();
                foreign.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0x52]);
                assert!(validate_layout(&foreign, index, &owned).is_err());
            }
            let Some(Artifact::Runestone(rs)) = Runestone::decipher(&tx) else {
                panic!()
            };
            for target in [0, start, index, index + 1] {
                let mut bad = Runestone {
                    edicts: rs.edicts.clone(),
                    ..Default::default()
                };
                bad.edicts[1].output = target;
                tx.output[0].script_pubkey = bad.encipher();
                assert!(validate_layout(&tx, index, &owned).is_err());
            }
            tx.output[0].script_pubkey = rs.encipher();
            tx.output.pop();
            tx.output.last_mut().unwrap().script_pubkey = wallet.clone();
            assert!(validate_layout(&tx, index - 1, &owned).is_err());
        }
    }
}
