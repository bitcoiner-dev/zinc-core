use crate::ordinals::shield::{
    analyze_psbt, analyze_psbt_with_scope, audit_psbt, is_safe_to_spend, WarningLevel,
};
use bitcoin::psbt::{Input, Psbt};
use bitcoin::transaction::Transaction;
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};
use std::collections::HashMap;
use std::collections::HashSet;
use std::str::FromStr;

// Helper to create a dummy PSBT
fn create_dummy_psbt(inputs: &[(u64, Option<u64>)], outputs: &[u64]) -> Psbt {
    let mut tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![],
    };

    let mut psbt_inputs = vec![];

    for (i, (value, _inscription_offset)) in inputs.iter().enumerate() {
        tx.input.push(bitcoin::TxIn {
            previous_output: OutPoint {
                txid: Txid::from_str(
                    "0000000000000000000000000000000000000000000000000000000000000000",
                )
                .unwrap(),
                vout: u32::try_from(i).unwrap(),
            },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::default(),
        });

        let input = Input {
            witness_utxo: Some(TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: ScriptBuf::new(), // Dummy script
            }),
            ..Default::default()
        };
        psbt_inputs.push(input);
    }

    for value in outputs {
        tx.output.push(TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: ScriptBuf::new(), // Dummy script
        });
    }

    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs = psbt_inputs;
    psbt
}

#[test]
fn test_tight_squeeze_burn() {
    // Input: 10,000 sats. Inscription @ 9,999.
    // Output: 9,999 sats.
    // Fee: 1 sat.
    // Expectation: DANGER (Burned to fee).

    let inputs = vec![(10_000, Some(9_999))];
    let outputs = vec![9_999];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    // Build known inscriptions map
    let mut known_inscriptions = HashMap::new();
    // (txid, vout) -> (id, offset)
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 9_999_u64)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    assert_eq!(
        result.warning_level,
        WarningLevel::Danger,
        "Inscription at 9,999 should be burned if output is 9,999"
    );
    assert!(result
        .inscriptions_burned
        .contains(&"Inscription 0".to_string()));
}

// Salvage shape (input 10k → [546 postage, recovery], fee in the tail) with the inscription at offset 0:
// it lands in the padded output and is NOT burned. The shield returns Warn (postage was reduced), which
// the service gate ALLOWS — it only refuses Danger/burned. So an offset-0 salvage proceeds.
#[test]
fn test_salvage_offset_zero_is_allowed() {
    let inputs = vec![(10_000, Some(0))];
    let outputs = vec![546, 9_254]; // 200 sats fee in the tail
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 0_u64)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();
    // The gate refuses only on Danger or a burned inscription; postage-reduction Warn is allowed.
    assert_ne!(
        result.warning_level,
        WarningLevel::Danger,
        "offset-0 inscription is preserved (in the postage output) → not Danger"
    );
    assert!(
        result.inscriptions_burned.is_empty(),
        "offset-0 inscription is not burned"
    );
}

// Same salvage shape, but the inscription is near the END of the UTXO (offset 9,900), which falls in
// the fee tail → BURNED. The shield must flag Danger so the service gate (assertPsbtPreservesInscriptions)
// refuses to sign. This is the core safety guarantee for sat-surgery.
#[test]
fn test_salvage_high_offset_burn_is_blocked() {
    let inputs = vec![(10_000, Some(9_900))];
    let outputs = vec![546, 9_254]; // outputs cover sats 0..9_800; sats 9_800..10_000 are fee
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 9_900_u64)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();
    assert_eq!(
        result.warning_level,
        WarningLevel::Danger,
        "a mid/high-offset inscription that falls in the fee tail must be flagged Danger"
    );
    assert!(
        result
            .inscriptions_burned
            .contains(&"Inscription 0".to_string()),
        "the burned inscription must be reported so the gate can refuse it"
    );
}

#[test]
fn nonzero_op_return_burns_inscription() {
    // The first inscription lands in a value-bearing OP_RETURN output. A
    // second inscription reaches a normal output whose size-change warning
    // must not downgrade the burn from Danger to Warn.
    let mut psbt = create_dummy_psbt(&[(20_000, None)], &[546, 19_454]);
    psbt.unsigned_tx.output[0].script_pubkey = ScriptBuf::new_op_return([]);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![
            ("burned-inscription".to_string(), 0),
            ("preserved-inscription".to_string(), 1_000),
        ],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    assert_eq!(result.warning_level, WarningLevel::Danger);
    assert_eq!(
        result.inscriptions_burned,
        vec!["burned-inscription".to_string()]
    );
    assert_eq!(
        result.inscription_destinations["burned-inscription"].vout,
        None
    );
    assert_eq!(
        result.inscription_destinations["preserved-inscription"].vout,
        Some(1)
    );
    assert_eq!(result.outputs[0].inscriptions.len(), 0);
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.contains("unspendable OP_RETURN")));
}

#[test]
fn test_survivor_boundary() {
    // Input: 10,000 sats. Inscription @ 9,999.
    // Output: 10,000 sats.
    // Fee: 0 sats.
    // Expectation: SAFE.

    let inputs = vec![(10_000, Some(9_999))];
    let outputs = vec![10_000];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 9_999_u64)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    assert_eq!(result.warning_level, WarningLevel::Safe);
    assert_eq!(result.inscriptions_burned.len(), 0);
}

#[test]
fn test_multi_inscription_utxo() {
    // Input: 20,000 sats.
    // Inscr A @ 5,000. Inscr B @ 15,000.
    // Output 0: 10,000 sats.
    // Output 1: 10,000 sats.
    // Expectation: A -> Out 0, B -> Out 1.

    let inputs = vec![(20_000, None)];
    let outputs = vec![10_000, 10_000];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![
            ("Inscription 0".to_string(), 5_000),
            ("Inscription 1".to_string(), 15_000),
        ],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    // Verify A moved to Output 0
    let a_dest = result
        .inscription_destinations
        .get("Inscription 0")
        .unwrap();
    assert_eq!(a_dest.vout, Some(0));

    // Verify B moved to Output 1
    let b_dest = result
        .inscription_destinations
        .get("Inscription 1")
        .unwrap();
    assert_eq!(b_dest.vout, Some(1));
}

#[test]
fn test_mixed_inputs_order() {
    // Input 0: 5,000 (Clean)
    // Input 1: 5,000 (Inscr @ 0)
    // Output 0: 6,000
    // Expectation: Output 0 takes all Input 0 (5k) + 1k of Input 1.
    // Inscr @ 0 of Input 1 is the 5,001st sat overall.
    // Output 0 capacity is 6,000. So Inscr lands @ offset 5,000 of Output 0. SAFE.

    let inputs = vec![(5_000, None), (5_000, Some(0))];
    let outputs = vec![6_000];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[1].previous_output.txid, 1),
        vec![("Inscription 0".to_string(), 0)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    let dest = result
        .inscription_destinations
        .get("Inscription 0")
        .unwrap();
    assert_eq!(dest.vout, Some(0));
}

#[test]
fn test_blind_spot_missing_witness() {
    // Input 0: Value UNKNOWN (Missing witness_utxo)
    // Input 1: Inscription
    // Expectation: ERROR / CANNOT ANALYZE

    let mut psbt = create_dummy_psbt(&[(10_000, None), (10_000, Some(0))], &[20_000]);
    // Sabotage Input 0
    psbt.inputs[0].witness_utxo = None;

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[1].previous_output.txid, 1),
        vec![("Inscription 0".to_string(), 0)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest);
    assert!(result.is_err(), "Should fail if input value is unknown");
}

#[test]
fn test_burial_warning() {
    // Input 0: Inscr (546 sats)
    // Input 1: Payment (1 BTC = 100,000,000 sats)
    // Output 0: 100,000,546 (Consolidated)
    // Expectation: WARN (Merging inscr into large output)

    let inputs = vec![(546, Some(0)), (100_000_000, None)];
    let outputs = vec![100_000_546];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 0)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();
    assert_eq!(
        result.warning_level,
        WarningLevel::Warn,
        "Should warn when burying inscription"
    );
}

#[test]
fn test_random_offset_pointer() {
    // Input: 10,000. Inscription @ 3,500.
    // Output 0: 3,500.
    // Output 1: 6,500.
    // Expectation: Inscr is sat index 3,500 (3,501st sat).
    // Output 0 takes indices 0-3,499.
    // Output 1 takes indices 3,500-9,999.
    // Inscr lands at index 0 of Output 1.

    let inputs = vec![(10_000, Some(3_500))];
    let outputs = vec![3_500, 6_500];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let mut known_inscriptions = HashMap::new();
    known_inscriptions.insert(
        (psbt.unsigned_tx.input[0].previous_output.txid, 0),
        vec![("Inscription 0".to_string(), 3_500)],
    );

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest).unwrap();

    let dest = result
        .inscription_destinations
        .get("Inscription 0")
        .unwrap();
    assert_eq!(dest.vout, Some(1));
    assert_eq!(dest.offset, 0);
}

#[test]
fn test_split_transaction_safe() {
    // Current Split Flow:
    // Input 0: 100,000 sats (Clean BTC)
    // Output 0: 10,000 sats
    // Output 1: 10,000 sats
    // Output 2: 79,000 sats (Change)
    // Fee: 1,000 sats
    // Expectation: SAFE. No inscriptions.

    let inputs = vec![(100_000, None)];
    let outputs = vec![10_000, 10_000, 79_000];
    let psbt = create_dummy_psbt(&inputs, &outputs);

    let known_inscriptions = HashMap::new(); // Empty

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest)
        .expect("Should analyze successfully even if no inscriptions");

    assert_eq!(result.warning_level, WarningLevel::Safe);
    assert!(result.inscription_destinations.is_empty());
    assert_eq!(result.inscriptions_burned.len(), 0);
    assert_eq!(result.fee_sats, 1_000);
}

#[test]
fn test_missing_witness_utxo_error() {
    // Input 0: Value 100,000, but MISSING witness_utxo info in PSBT input
    // Expectation: diagnostic-only invalid Ord data.

    let mut psbt = create_dummy_psbt(&[(100_000, None)], &[99_000]);
    // Sabotage input
    psbt.inputs[0].witness_utxo = None;

    let known_inscriptions = HashMap::new();

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest);

    assert!(result.is_err());
    let err = result.unwrap_err();
    match err {
        crate::ordinals::error::OrdError::InvalidData(msg) => {
            assert!(
                msg.contains("missing witness_utxo data"),
                "Error message should mention missing witness_utxo"
            );
        }
        crate::ordinals::error::OrdError::RareSatProtectionUnverified { .. } => {
            panic!("missing PSBT data must remain a request failure")
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn test_fallback_to_non_witness_utxo() {
    // Input 0: Missing witness_utxo, but HAS non_witness_utxo (Legacy/SegWit via PSBT fallback)
    // Expectation: SAFE (Should fallback and read value)

    let mut psbt = create_dummy_psbt(&[(10_000, None)], &[9_000]);

    // 1. Remove witness_utxo
    psbt.inputs[0].witness_utxo = None;

    // 2. Add non_witness_utxo (Legacy TxOut)
    let legacy_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
        input: vec![], // Inputs don't matter for this check usually, just the output at vout
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    psbt.inputs[0].non_witness_utxo = Some(legacy_tx);

    let known_inscriptions = HashMap::new();

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest)
        .expect("Should succeed by falling back to non_witness_utxo");

    assert_eq!(result.warning_level, WarningLevel::Safe);
    assert_eq!(result.fee_sats, 1_000);
}
#[test]
fn test_analyze_sighash_warning() {
    // Input 0: SIGHASH_NONE (Danger)
    // Expectation: DANGER + Warning in result

    let inputs = vec![(10_000, None)];
    let outputs = vec![9_000];
    let mut psbt = create_dummy_psbt(&inputs, &outputs);

    // Set dangerous SIGHASH (SIGHASH_NONE = 2)
    psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(2));

    let known_inscriptions: HashMap<(Txid, u32), Vec<(String, u64)>> = HashMap::new();

    let result = analyze_psbt(&psbt, &known_inscriptions, bitcoin::Network::Regtest)
        .expect("Analysis should succeed");

    assert_eq!(
        result.warning_level,
        WarningLevel::Danger,
        "SIGHASH_NONE should trigger Danger"
    );
    assert!(!result.warnings.is_empty(), "Should have warnings");
    assert!(
        result.warnings[0].contains("SIGHASH_NONE"),
        "Warning should mention SIGHASH_NONE"
    );
}

#[test]
fn is_safe_to_spend_reflects_membership() {
    let op = OutPoint {
        txid: Txid::from_str("0000000000000000000000000000000000000000000000000000000000000000")
            .unwrap(),
        vout: 7,
    };
    let mut protected = HashSet::new();
    assert!(
        is_safe_to_spend(&op, &protected),
        "unknown outpoint is spendable"
    );
    protected.insert(op);
    assert!(
        !is_safe_to_spend(&op, &protected),
        "protected outpoint is not spendable"
    );
}

#[test]
fn audit_psbt_accepts_a_clean_psbt() {
    // One funded input, one output, no known inscriptions → analysis succeeds.
    let psbt = create_dummy_psbt(&[(10_000, None)], &[9_000]);
    let known = HashMap::new();
    assert!(audit_psbt(&psbt, &known, None, bitcoin::Network::Regtest).is_ok());
}

#[test]
fn audit_and_analyze_respect_input_scope_subset() {
    let psbt = create_dummy_psbt(&[(10_000, None), (20_000, None)], &[25_000]);
    let known = HashMap::new();
    // Scope limited to input 0 only.
    assert!(audit_psbt(&psbt, &known, Some(&[0]), bitcoin::Network::Regtest).is_ok());
    let scoped =
        analyze_psbt_with_scope(&psbt, &known, Some(&[0]), bitcoin::Network::Regtest).unwrap();
    let full = analyze_psbt(&psbt, &known, bitcoin::Network::Regtest).unwrap();
    // Both analyses complete; full sees both inputs, scoped is constrained to one.
    let _ = (&scoped, &full);
}

/// Ordinal offsets are absolute across ALL inputs. Under the ordinary dapp
/// pattern signPsbt(psbt, { signInputs: [1] }) the shield used to skip input 0
/// before accumulating its value, which understated the inscription's absolute
/// offset by 10,000 sats. It then mapped the inscription into output 0 and
/// reported a concrete destination with a 0 fee — affirmatively telling the
/// user a burn was safe.
#[test]
fn partial_scope_keeps_absolute_offsets_across_unscoped_inputs() {
    // Input 0 (unscoped): 10,000. Input 1 (scoped): 10,000 with an inscription
    // at relative offset 0, so absolute offset 10,000. The single 10,000-sat
    // output covers sats [0, 10,000) only — the inscription is in the fee.
    let psbt = create_dummy_psbt(&[(10_000, None), (10_000, None)], &[10_000]);

    let mut known: HashMap<(Txid, u32), Vec<(String, u64)>> = HashMap::new();
    known.insert(
        (
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap(),
            1,
        ),
        vec![("inscription_a".to_string(), 0)],
    );

    let scoped =
        analyze_psbt_with_scope(&psbt, &known, Some(&[1]), bitcoin::Network::Regtest).unwrap();

    assert!(
        scoped.sat_flow_reliable,
        "every input has a witness_utxo, so the sat flow is fully known"
    );
    assert_eq!(
        scoped.inscriptions_burned,
        vec!["inscription_a".to_string()],
        "the inscription lands past the last output and is burned to fee"
    );
    assert_eq!(
        scoped.warning_level,
        WarningLevel::Danger,
        "a burn must be Danger, not a safe-looking destination"
    );
    assert_eq!(
        scoped.inscription_destinations["inscription_a"].vout, None,
        "burned inscriptions must not report a concrete destination output"
    );
    assert_eq!(
        scoped.fee_sats, 10_000,
        "total_input_value must include unscoped inputs or the fee collapses to 0"
    );
}

/// If any input's value is genuinely unknown the absolute ordering is
/// guesswork, so no destination or fee may be published at all.
#[test]
fn unknown_unscoped_input_suppresses_destinations_and_fee() {
    let mut psbt = create_dummy_psbt(&[(10_000, None), (10_000, None)], &[10_000]);
    // Input 0 is outside the scope AND has no prevout metadata at all.
    psbt.inputs[0].witness_utxo = None;

    let mut known: HashMap<(Txid, u32), Vec<(String, u64)>> = HashMap::new();
    known.insert(
        (
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap(),
            1,
        ),
        vec![("inscription_a".to_string(), 0)],
    );

    let scoped =
        analyze_psbt_with_scope(&psbt, &known, Some(&[1]), bitcoin::Network::Regtest).unwrap();

    assert!(
        !scoped.sat_flow_reliable,
        "an unvalued input must mark the sat flow unreliable"
    );
    assert!(
        scoped.inscription_destinations.is_empty(),
        "a computed-but-wrong destination is worse than none"
    );
    assert!(
        scoped.inscriptions_burned.is_empty(),
        "the burn list is derived from the same broken offsets"
    );
    assert_eq!(scoped.fee_sats, 0, "the fee cannot be computed");
    assert_eq!(
        scoped.warning_level,
        WarningLevel::Danger,
        "unverifiable inscription movement must escalate to Danger"
    );
}

/// An empty inscription cache and a verified-clean wallet produce identical
/// sat-flow results, so the verdict must carry which one it was.
#[test]
fn unverified_asset_data_downgrades_a_clean_verdict() {
    use crate::ordinals::shield::{analyze_psbt_with_context, ShieldContext};

    let psbt = create_dummy_psbt(&[(10_000, None)], &[9_000]);
    let known_inscriptions = HashMap::new();
    let known_runes = crate::ordinals::shield::KnownRunes::new();
    let known_rare_sats = crate::ordinals::shield::KnownRareSats::new();
    let mint_terms = HashMap::new();

    let verified = analyze_psbt_with_context(
        &psbt,
        &ShieldContext {
            known_inscriptions: &known_inscriptions,
            known_runes: &known_runes,
            known_rare_sats: &known_rare_sats,
            input_scope: None,
            network: bitcoin::Network::Regtest,
            mint_terms: &mint_terms,
            assets_verified: true,
        },
    )
    .unwrap();
    assert_eq!(verified.warning_level, WarningLevel::Safe);
    assert!(verified.assets_verified);

    let unverified = analyze_psbt_with_context(
        &psbt,
        &ShieldContext {
            known_inscriptions: &known_inscriptions,
            known_runes: &known_runes,
            known_rare_sats: &known_rare_sats,
            input_scope: None,
            network: bitcoin::Network::Regtest,
            mint_terms: &mint_terms,
            assets_verified: false,
        },
    )
    .unwrap();
    assert!(
        !unverified.assets_verified,
        "the UI must be able to tell 'nothing known' from 'nothing at risk'"
    );
    assert_eq!(
        unverified.warning_level,
        WarningLevel::Warn,
        "an unverified inscription set must not read as Safe"
    );
    assert!(
        unverified.warnings.iter().any(|w| w.contains("unverified")),
        "an explicit warning must explain the downgrade"
    );
}

#[test]
fn analyze_psbt_with_scope_rejects_out_of_range_index() {
    let psbt = create_dummy_psbt(&[(10_000, None)], &[9_000]);
    let known = HashMap::new();
    assert!(
        analyze_psbt_with_scope(&psbt, &known, Some(&[5]), bitcoin::Network::Regtest).is_err(),
        "an out-of-range scope index must be rejected"
    );
}

#[test]
fn test_scoped_analysis_still_burns_via_unscoped_input_offset() {
    // REGRESSION (de72535 — the 2026-07 audit's shield-offset P0): ordinal sat offsets are
    // ABSOLUTE across the whole input list, so a scoped (partial-sign) analysis must still
    // advance the running offset by the UNSCOPED inputs' values. Two 10k inputs; the
    // inscription sits at local offset 9,000 in input[1], i.e. absolute 10,000 + 9,000 =
    // 19,000. With a single 15,000-sat output the tx pays 5,000 to fee and sat 19,000 lands
    // in that fee tail — the inscription is BURNED. Under the ordinary dapp pattern
    // signPsbt(psbt, { signInputs: [1] }), a version that skipped unscoped input[0] would
    // place the inscription at offset 9,000, inside the output, and report a safe destination
    // for a burn — showing "safe" for a burn.
    let psbt = create_dummy_psbt(&[(10_000, None), (10_000, None)], &[15_000]);
    let outpoint1 = psbt.unsigned_tx.input[1].previous_output;
    let mut known = HashMap::new();
    known.insert(
        (outpoint1.txid, outpoint1.vout),
        vec![("Inscription 0".to_string(), 9_000_u64)],
    );

    let scoped =
        analyze_psbt_with_scope(&psbt, &known, Some(&[1]), bitcoin::Network::Regtest).unwrap();
    assert_eq!(
        scoped.warning_level,
        WarningLevel::Danger,
        "a burned inscription must stay Danger under a scoped signInputs:[1] analysis, \
         got {:?} (burned {:?})",
        scoped.warning_level,
        scoped.inscriptions_burned,
    );
    assert!(
        scoped
            .inscriptions_burned
            .contains(&"Inscription 0".to_string()),
        "the inscription at absolute offset 19,000 is burned to the 5,000-sat fee tail"
    );
}
