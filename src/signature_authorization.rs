//! Signature commitments describe which transaction fields a signature binds.
//! These facts alone do not authorize a key, asset disposal, or signature.
use bitcoin::Psbt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputCommitmentV1 {
    pub input_index: usize,
    pub sighash: u8,
    pub commits_all_inputs: bool,
    pub commits_all_outputs: bool,
    pub committed_output_indices: Vec<usize>,
    pub additional_inputs_allowed: bool,
    /// Compatible partial authorizations can share a payment, including a
    /// SINGLE|ACP signature combined with an ALL|ACP signature. This is not
    /// a claim of exclusive per-authorization proceeds.
    pub shared_payment_possible: bool,
}

pub fn input_commitment(
    psbt: &Psbt,
    input_index: usize,
    sighash: u8,
) -> Result<InputCommitmentV1, String> {
    let record = psbt
        .inputs
        .get(input_index)
        .ok_or("authorization.invalid_input")?;
    let prevout = psbt
        .spend_utxo(input_index)
        .map_err(|_| "authorization.missing_prevout")?;
    if psbt.inputs.len() != psbt.unsigned_tx.input.len()
        || psbt.outputs.len() != psbt.unsigned_tx.output.len()
        || ![0, 1, 3, 0x81, 0x83].contains(&sighash)
        || sighash == 0 && !prevout.script_pubkey.is_p2tr()
        || record
            .sighash_type
            .is_some_and(|mode| mode.to_u32() != u32::from(sighash))
    {
        return Err("authorization.invalid_sighash".into());
    }
    let single = sighash & 3 == 3;
    if single && input_index >= psbt.unsigned_tx.output.len() {
        return Err("authorization.missing_paired_output".into());
    }
    let anyone_can_pay = sighash & 0x80 != 0;
    Ok(InputCommitmentV1 {
        input_index,
        sighash,
        commits_all_inputs: !anyone_can_pay,
        commits_all_outputs: !single,
        committed_output_indices: if single {
            vec![input_index]
        } else {
            (0..psbt.outputs.len()).collect()
        },
        additional_inputs_allowed: anyone_can_pay,
        shared_payment_possible: anyone_can_pay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
        Witness,
    };
    fn fixture() -> Psbt {
        // Public synthetic script bytes only; no keys or recovery phrases.
        let script = ScriptBuf::from_bytes([vec![0x51, 0x20], vec![2; 32]].concat());
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: (0..2)
                .map(|i| TxIn {
                    previous_output: OutPoint {
                        vout: i,
                        ..OutPoint::null()
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: (0..3)
                .map(|_| TxOut {
                    value: Amount::from_sat(330),
                    script_pubkey: script.clone(),
                })
                .collect(),
        })
        .unwrap();
        for input in &mut psbt.inputs {
            input.witness_utxo = Some(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: script.clone(),
            });
        }
        psbt
    }
    #[test]
    fn commitment_facts_match_all_supported_modes_without_mutating_the_request() {
        let psbt = fixture();
        let before = psbt.serialize();
        for mode in [0, 1, 3, 129, 131] {
            let fact = input_commitment(&psbt, 1, mode).unwrap();
            assert_eq!(fact.commits_all_inputs, mode & 128 == 0);
            assert_eq!(fact.additional_inputs_allowed, mode & 128 != 0);
            assert_eq!(fact.shared_payment_possible, mode & 128 != 0);
            assert_eq!(
                fact.committed_output_indices,
                if mode & 3 == 3 {
                    vec![1]
                } else {
                    vec![0, 1, 2]
                }
            );
        }
        assert_eq!(before, psbt.serialize());
    }
    #[test]
    fn undefined_none_conflicting_and_missing_single_output_modes_refuse() {
        let mut psbt = fixture();
        for mode in [2, 4, 128, 130, 132, 255] {
            assert!(input_commitment(&psbt, 0, mode).is_err());
        }
        psbt.inputs[0].sighash_type = Some(bitcoin::TapSighashType::All.into());
        assert!(input_commitment(&psbt, 0, 131).is_err());
        assert!(input_commitment(&psbt, 2, 1).is_err());
        psbt.unsigned_tx.output.truncate(1);
        psbt.outputs.truncate(1);
        assert!(input_commitment(&psbt, 1, 131).is_err());
    }
    #[test]
    fn same_psbt_does_not_establish_business_intent_or_payment_ownership() {
        let mut psbt = fixture();
        let before = input_commitment(&psbt, 0, 131).unwrap();
        // A zero-valued, foreign or different-script paired output has the
        // same commitment scope. The authorization policy must reject unsafe
        // disposal; a sighash fact must not invent a sale or a safe payment.
        psbt.unsigned_tx.output[0] = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        };
        assert_eq!(before, input_commitment(&psbt, 0, 131).unwrap());
    }
}
